use anyhow::{anyhow, Result};
use bitvec::prelude::*;
use bytes::{Bytes, BytesMut};
use librqbit_core::hash_id::Id20;
use librqbit_peer_protocol::{Handshake, Message, Request};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::time::timeout;

use super::mapper::BLOCK_SIZE;
use super::metainfo::parse_bencode_token_len;
use super::speedometer::Speedometer;

pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_millis(6000);

#[derive(Debug, Clone)]
pub enum WireCommand {
    Request { index: u32, begin: u32, length: u32 },
    Cancel { index: u32, begin: u32, length: u32 },
    Have { index: u32 },
    Bitfield { bits: BitVec<u8, Msb0> },
    SendPiece { index: u32, begin: u32, data: Bytes },
    Choke,
    Unchoke,
    Interested,
    NotInterested,
    ExtendedHandshake { metadata_size: Option<usize> },
    RequestMetadata { piece: u32, ut_metadata_id: u8 },
    SendMetadataPiece {
        piece: u32,
        total_size: usize,
        data: Bytes,
        ut_metadata_id: u8,
    },
    RejectMetadata { piece: u32, ut_metadata_id: u8 },
}

#[derive(Debug, Clone)]
pub enum WireEvent {
    Connected { wire_id: usize, addr: SocketAddr },
    HandshakeOk {
        wire_id: usize,
        peer_id: [u8; 20],
        peer_extended: bool,
    },
    Choke { wire_id: usize },
    Unchoke { wire_id: usize },
    Interested { wire_id: usize },
    NotInterested { wire_id: usize },
    Have { wire_id: usize, piece_idx: u32 },
    Bitfield {
        wire_id: usize,
        bits: BitVec<u8, Msb0>,
    },
    BlockReceived {
        wire_id: usize,
        piece_idx: u32,
        begin: u32,
        data: Bytes,
    },
    BlockPartial {
        wire_id: usize,
        piece_idx: u32,
        begin: u32,
        data: Bytes,
    },
    BlockRequestReceived {
        wire_id: usize,
        piece_idx: u32,
        begin: u32,
        length: u32,
    },
    ExtendedHandshake {
        wire_id: usize,
        ut_metadata_id: Option<u8>,
        metadata_size: Option<usize>,
    },
    MetadataPieceReceived {
        wire_id: usize,
        piece: u32,
        total_size: usize,
        data: Bytes,
    },
    MetadataRequestReceived {
        wire_id: usize,
        piece: u32,
        ut_metadata_id: u8,
    },
    SpeedUpdate { wire_id: usize, speed: usize },
    PexPeers { peers: Vec<SocketAddr> },
    Disconnected { wire_id: usize },
}

#[derive(Debug, Clone)]
pub struct PendingBlockRequest {
    pub real_piece: u32,
    pub real_offset: u32,
    pub length: u32,
    pub v_idx: usize,
    pub block_idx: usize,
    pub requested_at: std::time::Instant,
}

pub struct WireSession {
    pub id: usize,
    pub addr: SocketAddr,
    pub am_choking: bool,
    pub am_interested: bool,
    pub peer_choking: bool,
    pub peer_interested: bool,
    pub peer_extended: bool,
    pub ut_metadata_id: Option<u8>,
    pub metadata_size: Option<usize>,
    pub peer_pieces: BitVec<u8, Msb0>,
    pub pending_requests: HashMap<(u32, u32), PendingBlockRequest>,
    pub downloaded_blocks: usize,
    pub download_speed: usize,
    pub last_rx_at: std::time::Instant,
    pub choked_at: Option<std::time::Instant>,
    pub connected_at: std::time::Instant,
    pub cmd_tx: mpsc::Sender<WireCommand>,
}

impl WireSession {
    pub fn new(
        id: usize,
        addr: SocketAddr,
        num_real_pieces: usize,
        cmd_tx: mpsc::Sender<WireCommand>,
    ) -> Self {
        let now = std::time::Instant::now();
        Self {
            id,
            addr,
            am_choking: true,
            am_interested: false,
            peer_choking: true,
            peer_interested: false,
            peer_extended: false,
            ut_metadata_id: None,
            metadata_size: None,
            peer_pieces: bitvec![u8, Msb0; 0; num_real_pieces],
            pending_requests: HashMap::new(),
            downloaded_blocks: 0,
            download_speed: 0,
            last_rx_at: now,
            choked_at: Some(now),
            connected_at: now,
            cmd_tx,
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn run_peer_connection<S>(
    wire_id: usize,
    addr: SocketAddr,
    stream: S,
    info_hash: [u8; 20],
    my_peer_id: [u8; 20],
    allow_pex: bool,
    event_tx: mpsc::Sender<WireEvent>,
    cmd_rx: mpsc::Receiver<WireCommand>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let res = run_peer_connection_inner(
        wire_id,
        addr,
        stream,
        info_hash,
        my_peer_id,
        allow_pex,
        &event_tx,
        cmd_rx,
    )
    .await;
    let _ = event_tx.send(WireEvent::Disconnected { wire_id }).await;
    res
}

#[allow(clippy::too_many_arguments)]
async fn run_peer_connection_inner<S>(
    wire_id: usize,
    _addr: SocketAddr,
    mut stream: S,
    info_hash: [u8; 20],
    my_peer_id: [u8; 20],
    allow_pex: bool,
    event_tx: &mpsc::Sender<WireEvent>,
    mut cmd_rx: mpsc::Receiver<WireCommand>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let my_handshake = Handshake::new(Id20::new(info_hash), Id20::new(my_peer_id));
    let mut hs_buf = [0u8; 68];
    let _ = my_handshake.serialize_unchecked_len(&mut hs_buf);
    hs_buf[25] |= 0x10;
    stream.write_all(&hs_buf).await?;

    let mut remote_hs = [0u8; 68];
    timeout(HANDSHAKE_TIMEOUT, stream.read_exact(&mut remote_hs))
        .await
        .map_err(|_| anyhow!("Peer handshake timed out"))??;

    let (peer_handshake, _) = Handshake::deserialize(&remote_hs)
        .map_err(|e| anyhow!("Failed to deserialize handshake: {:?}", e))?;

    if peer_handshake.info_hash.0 != info_hash {
        return Err(anyhow!("InfoHash mismatch from peer"));
    }

    let peer_extended = (remote_hs[25] & 0x10) != 0;

    let _ = event_tx
        .send(WireEvent::HandshakeOk {
            wire_id,
            peer_id: peer_handshake.peer_id.0,
            peer_extended,
        })
        .await;

    let (mut read_half, mut write_half) = tokio::io::split(stream);
    let mut in_buffer = BytesMut::with_capacity(64 * 1024);
    let mut last_partial_sent_len: usize = 0;
    let mut write_buf = vec![0u8; 256];
    let mut out_batch = Vec::with_capacity(4096);
    let mut speedometer = Speedometer::new(5);
    let mut last_speed_emit = std::time::Instant::now() - std::time::Duration::from_secs(1);
    let mut emitted_nonzero = false;

    let ext_ids_fn: fn() -> librqbit_peer_protocol::extended::PeerExtendedMessageIds =
        librqbit_peer_protocol::extended::PeerExtendedMessageIds::default;
    let ext_ids = &ext_ids_fn;
    let mut keep_alive_interval = tokio::time::interval(Duration::from_secs(60));

    loop {
        tokio::select! {
            _ = keep_alive_interval.tick() => {
                let _ = write_half.write_all(&[0, 0, 0, 0]).await;
            }

            cmd = cmd_rx.recv() => {
                let Some(first_cmd) = cmd else {
                    break;
                };
                out_batch.clear();
                append_wire_cmd(&mut out_batch, first_cmd, &mut write_buf, ext_ids, allow_pex);
                // Drain queued commands (e.g. bursts of 17-byte Request frames) into one TCP write.
                while out_batch.len() < 32 * 1024 {
                    match cmd_rx.try_recv() {
                        Ok(next_cmd) => {
                            append_wire_cmd(&mut out_batch, next_cmd, &mut write_buf, ext_ids, allow_pex)
                        }
                        Err(_) => break,
                    }
                }
                if !out_batch.is_empty() && write_half.write_all(&out_batch).await.is_err() {
                    break;
                }
            }

            read_res = read_half.read_buf(&mut in_buffer) => {
                match read_res {
                    Ok(0) => break,
                    Ok(n) => {
                        speedometer.add(n);
                        let spd = speedometer.speed();
                        if (!emitted_nonzero && spd > 0)
                            || last_speed_emit.elapsed() >= std::time::Duration::from_millis(250)
                        {
                            if event_tx.try_send(WireEvent::SpeedUpdate { wire_id, speed: spd }).is_ok() {
                                last_speed_emit = std::time::Instant::now();
                                if spd > 0 {
                                    emitted_nonzero = true;
                                }
                            }
                        }

                        while in_buffer.len() >= 4 {
                            let len_prefix = u32::from_be_bytes([
                                in_buffer[0], in_buffer[1], in_buffer[2], in_buffer[3],
                            ]) as usize;

                            if len_prefix > 2 * 1024 * 1024 {
                                break;
                            }

                            let total_len = 4 + len_prefix;
                            if in_buffer.len() < total_len {
                                if len_prefix >= 10
                                    && in_buffer.len() >= 5
                                    && in_buffer[4] == 7
                                    && in_buffer.len() >= 13
                                {
                                    let expected_payload = len_prefix - 9;
                                    if expected_payload <= BLOCK_SIZE {
                                        let avail = in_buffer.len() - 13;
                                        if avail > 0
                                            && avail < expected_payload
                                            && avail.saturating_sub(last_partial_sent_len) >= 4096
                                        {
                                            let piece_idx = u32::from_be_bytes([
                                                in_buffer[5], in_buffer[6], in_buffer[7], in_buffer[8],
                                            ]);
                                            let begin = u32::from_be_bytes([
                                                in_buffer[9], in_buffer[10], in_buffer[11], in_buffer[12],
                                            ]);
                                            let frag = Bytes::copy_from_slice(&in_buffer[13..]);
                                            if event_tx
                                                .try_send(WireEvent::BlockPartial {
                                                    wire_id,
                                                    piece_idx,
                                                    begin,
                                                    data: frag,
                                                })
                                                .is_ok()
                                            {
                                                last_partial_sent_len = avail;
                                            }
                                        }
                                    }
                                }
                                break;
                            }

                            last_partial_sent_len = 0;

                            if len_prefix == 0 {
                                let _ = in_buffer.split_to(4);
                                continue;
                            }

                            if len_prefix >= 2 && in_buffer[4] == 20 {
                                let ext_id = in_buffer[5];
                                let payload = &in_buffer[6..total_len];

                                if ext_id == 0 {
                                    if let Ok(serde_bencode::value::Value::Dict(dict)) = serde_bencode::from_bytes(payload) {
                                        let mut ut_metadata_id = None;
                                        let mut metadata_size = None;

                                        if let Some(serde_bencode::value::Value::Dict(m_dict)) = dict.get(&b"m"[..]) {
                                            if let Some(serde_bencode::value::Value::Int(id)) = m_dict.get(&b"ut_metadata"[..]) {
                                                ut_metadata_id = Some(*id as u8);
                                            }
                                        }
                                        if let Some(serde_bencode::value::Value::Int(sz)) = dict.get(&b"metadata_size"[..]) {
                                            metadata_size = Some(*sz as usize);
                                        }

                                        let _ = event_tx.send(WireEvent::ExtendedHandshake {
                                            wire_id,
                                            ut_metadata_id,
                                            metadata_size,
                                        }).await;
                                    }
                                } else if ext_id == 1 {
                                    if let Ok(header_len) = parse_bencode_token_len(payload) {
                                        let dict_bytes = &payload[..header_len];
                                        let raw_data = &payload[header_len..];

                                        if let Ok(serde_bencode::value::Value::Dict(dict)) = serde_bencode::from_bytes(dict_bytes) {
                                            let msg_type = dict.get(&b"msg_type"[..]).and_then(|v| match v {
                                                serde_bencode::value::Value::Int(i) => Some(*i),
                                                _ => None,
                                            });
                                            let piece = dict.get(&b"piece"[..]).and_then(|v| match v {
                                                serde_bencode::value::Value::Int(i) => Some(*i as u32),
                                                _ => None,
                                            });
                                            let total_size = dict.get(&b"total_size"[..]).and_then(|v| match v {
                                                serde_bencode::value::Value::Int(i) => Some(*i as usize),
                                                _ => None,
                                            });

                                            match msg_type {
                                                Some(1) => {
                                                    if let (Some(p), Some(ts)) = (piece, total_size) {
                                                        let _ = event_tx.send(WireEvent::MetadataPieceReceived {
                                                            wire_id,
                                                            piece: p,
                                                            total_size: ts,
                                                            data: Bytes::copy_from_slice(raw_data),
                                                        }).await;
                                                    }
                                                }
                                                Some(0) => {
                                                    if let Some(p) = piece {
                                                        let _ = event_tx.send(WireEvent::MetadataRequestReceived {
                                                            wire_id,
                                                            piece: p,
                                                            ut_metadata_id: 1,
                                                        }).await;
                                                    }
                                                }
                                                _ => {}
                                            }
                                        }
                                    }
                                } else if ext_id == 2 && allow_pex {
                                    let peers = parse_pex_payload(payload);
                                    if !peers.is_empty() {
                                        let _ = event_tx.try_send(WireEvent::PexPeers { peers });
                                    }
                                }

                                let _ = in_buffer.split_to(total_len);
                                continue;
                            }

                            let msg_slice = &in_buffer[..total_len];
                            match Message::deserialize(msg_slice, &[]) {
                                Ok((msg, _consumed)) => {
                                    match msg {
                                        Message::Choke => {
                                            let _ = event_tx.send(WireEvent::Choke { wire_id }).await;
                                        }
                                        Message::Unchoke => {
                                            let _ = event_tx.send(WireEvent::Unchoke { wire_id }).await;
                                        }
                                        Message::Interested => {
                                            let _ = event_tx.send(WireEvent::Interested { wire_id }).await;
                                        }
                                        Message::NotInterested => {
                                            let _ = event_tx.send(WireEvent::NotInterested { wire_id }).await;
                                        }
                                        Message::Have(piece_idx) => {
                                            let _ = event_tx.send(WireEvent::Have { wire_id, piece_idx }).await;
                                        }
                                        Message::Bitfield(buf) => {
                                            let bits = BitVec::<u8, Msb0>::from_slice(buf.as_ref());
                                            let _ = event_tx.send(WireEvent::Bitfield { wire_id, bits }).await;
                                        }
                                        Message::Piece(piece) => {
                                            let (b0, b1) = piece.data();
                                            let mut data_vec = Vec::with_capacity(b0.len() + b1.len());
                                            data_vec.extend_from_slice(b0);
                                            data_vec.extend_from_slice(b1);
                                            let _ = event_tx.send(WireEvent::BlockReceived {
                                                wire_id,
                                                piece_idx: piece.index,
                                                begin: piece.begin,
                                                data: Bytes::from(data_vec),
                                            }).await;
                                        }
                                        Message::Request(req) => {
                                            let _ = event_tx.send(WireEvent::BlockRequestReceived {
                                                wire_id,
                                                piece_idx: req.index,
                                                begin: req.begin,
                                                length: req.length,
                                            }).await;
                                        }
                                        _ => {}
                                    }
                                }
                                Err(_) => {
                                    // Malformed frame discarded cleanly.
                                }
                            }

                            let _ = in_buffer.split_to(total_len);
                        }
                    }
                    Err(_) => break,
                }
            }
        }
    }

    Ok(())
}

fn append_wire_cmd(
    out: &mut Vec<u8>,
    cmd: WireCommand,
    write_buf: &mut [u8],
    ext_ids: &fn() -> librqbit_peer_protocol::extended::PeerExtendedMessageIds,
    allow_pex: bool,
) {
    let push_serialized = |out: &mut Vec<u8>, write_buf: &mut [u8], msg: Message<'_>| {
        if let Ok(len) = msg.serialize(write_buf, ext_ids) {
            out.extend_from_slice(&write_buf[..len]);
        }
    };
    let push_ext = |out: &mut Vec<u8>, msg_id: u8, header: &[u8], body: &[u8]| {
        let len_prefix = (2 + header.len() + body.len()) as u32;
        out.extend_from_slice(&len_prefix.to_be_bytes());
        out.push(20);
        out.push(msg_id);
        out.extend_from_slice(header);
        out.extend_from_slice(body);
    };

    match cmd {
        WireCommand::Request { index, begin, length } => {
            push_serialized(out, write_buf, Message::Request(Request { index, begin, length }));
        }
        WireCommand::Cancel { index, begin, length } => {
            push_serialized(out, write_buf, Message::Cancel(Request { index, begin, length }));
        }
        WireCommand::Have { index } => push_serialized(out, write_buf, Message::Have(index)),
        WireCommand::Interested => push_serialized(out, write_buf, Message::Interested),
        WireCommand::NotInterested => push_serialized(out, write_buf, Message::NotInterested),
        WireCommand::Choke => push_serialized(out, write_buf, Message::Choke),
        WireCommand::Unchoke => push_serialized(out, write_buf, Message::Unchoke),
        WireCommand::Bitfield { bits } => {
            let bit_bytes = bits.as_raw_slice();
            let len_prefix = (1 + bit_bytes.len()) as u32;
            out.extend_from_slice(&len_prefix.to_be_bytes());
            out.push(5);
            out.extend_from_slice(bit_bytes);
        }
        WireCommand::SendPiece { index, begin, data } => {
            let len_prefix = (9 + data.len()) as u32;
            out.extend_from_slice(&len_prefix.to_be_bytes());
            out.push(7);
            out.extend_from_slice(&index.to_be_bytes());
            out.extend_from_slice(&begin.to_be_bytes());
            out.extend_from_slice(&data);
        }
        WireCommand::ExtendedHandshake { metadata_size } => {
            let pex = if allow_pex { "6:ut_pexi2e" } else { "" };
            let payload = match metadata_size {
                Some(sz) => format!("d1:md11:ut_metadatai1e{pex}e13:metadata_sizei{}ee", sz),
                None => format!("d1:md11:ut_metadatai1e{pex}ee"),
            };
            push_ext(out, 0, payload.as_bytes(), &[]);
        }
        WireCommand::RequestMetadata { piece, ut_metadata_id } => {
            let payload = format!("d8:msg_typei0e5:piecei{}ee", piece);
            push_ext(out, ut_metadata_id, payload.as_bytes(), &[]);
        }
        WireCommand::SendMetadataPiece { piece, total_size, data, ut_metadata_id } => {
            let header = format!("d8:msg_typei1e5:piecei{}e10:total_sizei{}ee", piece, total_size);
            push_ext(out, ut_metadata_id, header.as_bytes(), &data);
        }
        WireCommand::RejectMetadata { piece, ut_metadata_id } => {
            let payload = format!("d8:msg_typei2e5:piecei{}ee", piece);
            push_ext(out, ut_metadata_id, payload.as_bytes(), &[]);
        }
    }
}

pub fn parse_pex_payload(payload: &[u8]) -> Vec<SocketAddr> {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

    let Ok(serde_bencode::value::Value::Dict(dict)) = serde_bencode::from_bytes(payload) else {
        return Vec::new();
    };
    let mut peers = Vec::new();
    if let Some(serde_bencode::value::Value::Bytes(added)) = dict.get(&b"added"[..]) {
        for chunk in added.chunks_exact(6).take(50) {
            let ip = Ipv4Addr::new(chunk[0], chunk[1], chunk[2], chunk[3]);
            let port = u16::from_be_bytes([chunk[4], chunk[5]]);
            if port != 0 && !ip.is_unspecified() {
                peers.push(SocketAddr::V4(SocketAddrV4::new(ip, port)));
            }
        }
    }
    if peers.len() < 50 {
        if let Some(serde_bencode::value::Value::Bytes(added6)) = dict.get(&b"added6"[..]) {
            for chunk in added6.chunks_exact(18).take(50 - peers.len()) {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&chunk[..16]);
                let ip = Ipv6Addr::from(octets);
                let port = u16::from_be_bytes([chunk[16], chunk[17]]);
                if port != 0 && !ip.is_unspecified() {
                    peers.push(SocketAddr::V6(SocketAddrV6::new(ip, port, 0, 0)));
                }
            }
        }
    }
    peers
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_pex_payload_extracts_compact_v4_and_v6_peers() {
        // added = 1.2.3.4:6881 (01 02 03 04 1A E1) + invalid 0.0.0.0:0
        let mut raw = Vec::from(&b"d5:added12:"[..]);
        raw.extend_from_slice(&[1, 2, 3, 4, 0x1A, 0xE1, 0, 0, 0, 0, 0, 0]);
        raw.extend_from_slice(b"6:added618:");
        raw.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0x14, 0xE9]);
        raw.push(b'e');

        let parsed = parse_pex_payload(&raw);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0], "1.2.3.4:6881".parse::<SocketAddr>().unwrap());
        assert_eq!(parsed[1], "[2001:db8::1]:5353".parse::<SocketAddr>().unwrap());
    }
}
