use anyhow::{anyhow, Result};
use byteorder::{BigEndian, ByteOrder};
use reqwest::header::USER_AGENT;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::time::timeout;

use crate::net::outbound::{is_restricted_ip, validate_url};
use crate::net::OutboundPolicy;

pub const TRACKER_TIMEOUT: Duration = Duration::from_secs(15);
pub const TRACKER_NUMWANT: i32 = 200;
const UDP_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(4);
const UDP_MAX_ATTEMPTS: usize = 3;

async fn udp_send_and_recv_with_retry(
    socket: &UdpSocket,
    req: &[u8],
    res: &mut [u8],
    attempt_timeout: Duration,
    max_attempts: usize,
) -> Result<usize> {
    let attempts = max_attempts.max(1);
    for attempt in 0..attempts {
        socket.send(req).await?;
        match timeout(attempt_timeout, socket.recv(res)).await {
            Ok(Ok(len)) => return Ok(len),
            Ok(Err(e)) => return Err(e.into()),
            Err(_) if attempt + 1 < attempts => continue,
            Err(elapsed) => return Err(elapsed.into()),
        }
    }
    unreachable!()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrackerEvent {
    Started,
    Stopped,
    Completed,
    Interval,
}

impl TrackerEvent {
    pub fn as_str(&self) -> &'static str {
        match self {
            TrackerEvent::Started => "started",
            TrackerEvent::Stopped => "stopped",
            TrackerEvent::Completed => "completed",
            TrackerEvent::Interval => "",
        }
    }

    pub fn to_udp_action(&self) -> u32 {
        match self {
            TrackerEvent::Interval => 0,
            TrackerEvent::Completed => 1,
            TrackerEvent::Started => 2,
            TrackerEvent::Stopped => 3,
        }
    }
}

pub struct TrackerClient;

impl TrackerClient {
    pub fn build_http_client() -> reqwest::Client {
        reqwest::Client::builder()
            .timeout(TRACKER_TIMEOUT)
            // Disallow redirects so public trackers cannot bounce an announce into localhost/LAN.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap_or_else(|_| reqwest::Client::new())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn announce_http(
        client: &reqwest::Client,
        outbound: OutboundPolicy,
        url: &str,
        info_hash: [u8; 20],
        peer_id: [u8; 20],
        port: u16,
        uploaded: u64,
        downloaded: u64,
        left: u64,
        event: TrackerEvent,
        user_agent: &str,
    ) -> Result<Vec<SocketAddr>> {
        // Option 2 guard: protect localhost/LAN/CGNAT/metadata from malicious HTTP tracker URLs
        // while keeping OutboundPolicy::PERMISSIVE test trackers working.
        validate_url(url, false, outbound)
            .await
            .map_err(|e| anyhow!("Tracker URL blocked by outbound policy: {e}"))?;

        let mut encoded_hash = String::with_capacity(60);
        for b in &info_hash {
            encoded_hash.push_str(&format!("%{:02X}", b));
        }

        let mut encoded_peer_id = String::with_capacity(60);
        for &b in &peer_id {
            if b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_' || b == b'~' {
                encoded_peer_id.push(b as char);
            } else {
                encoded_peer_id.push_str(&format!("%{:02X}", b));
            }
        }

        let delimiter = if url.contains('?') { "&" } else { "?" };
        let event_param = if event != TrackerEvent::Interval {
            format!("&event={}", event.as_str())
        } else {
            String::new()
        };

        let request_url = format!(
            "{}{}info_hash={}&peer_id={}&port={}&uploaded={}&downloaded={}&left={}&compact=1&numwant={}{}",
            url,
            delimiter,
            encoded_hash,
            encoded_peer_id,
            port,
            uploaded,
            downloaded,
            left,
            TRACKER_NUMWANT,
            event_param
        );

        let response = client
            .get(&request_url)
            .header(USER_AGENT, user_agent)
            .send()
            .await?
            .bytes()
            .await?;

        let value: serde_bencode::value::Value = serde_bencode::from_bytes(&response)?;
        if let serde_bencode::value::Value::Dict(dict) = value {
            if let Some(serde_bencode::value::Value::Bytes(fail)) = dict.get(&b"failure reason"[..])
            {
                return Err(anyhow!(
                    "Tracker returned failure: {:?}",
                    String::from_utf8_lossy(fail)
                ));
            }

            let mut peers = Vec::new();
            if let Some(serde_bencode::value::Value::Bytes(peers_bytes)) = dict.get(&b"peers"[..])
            {
                for chunk in peers_bytes.chunks_exact(6) {
                    let ip = Ipv4Addr::new(chunk[0], chunk[1], chunk[2], chunk[3]);
                    let port = BigEndian::read_u16(&chunk[4..6]);
                    peers.push(SocketAddr::V4(SocketAddrV4::new(ip, port)));
                }
            } else if let Some(serde_bencode::value::Value::List(peer_list)) =
                dict.get(&b"peers"[..])
            {
                for item in peer_list {
                    if let serde_bencode::value::Value::Dict(p_dict) = item {
                        let ip_str = p_dict.get(&b"ip"[..]).and_then(|v| match v {
                            serde_bencode::value::Value::Bytes(b) => {
                                String::from_utf8(b.clone()).ok()
                            }
                            _ => None,
                        });
                        let p_port = p_dict.get(&b"port"[..]).and_then(|v| match v {
                            serde_bencode::value::Value::Int(p) => Some(*p as u16),
                            _ => None,
                        });
                        if let (Some(ip), Some(p)) = (ip_str, p_port) {
                            if let Ok(addr) = format!("{}:{}", ip, p).parse::<SocketAddr>() {
                                peers.push(addr);
                            }
                        }
                    }
                }
            }

            return Ok(peers);
        }

        Ok(Vec::new())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn announce_udp(
        outbound: OutboundPolicy,
        url: &str,
        info_hash: [u8; 20],
        peer_id: [u8; 20],
        listen_port: u16,
        uploaded: u64,
        downloaded: u64,
        left: u64,
        event: TrackerEvent,
    ) -> Result<Vec<SocketAddr>> {
        let host_port = url.strip_prefix("udp://").unwrap_or(url);
        let host_port = host_port.split('/').next().unwrap_or(host_port);

        let mut addrs = tokio::net::lookup_host(host_port).await?;
        let target = addrs
            .find(|a| a.is_ipv4() && (outbound.allow_private || !is_restricted_ip(a.ip())))
            .ok_or_else(|| {
                anyhow!("UDP tracker resolved to no permitted IPv4 address: {host_port}")
            })?;

        let socket = UdpSocket::bind("0.0.0.0:0").await?;
        socket.connect(target).await?;

        let transaction_id: u32 = rand::random();
        let mut req = [0u8; 16];
        BigEndian::write_u64(&mut req[0..8], 0x41727101980);
        BigEndian::write_u32(&mut req[8..12], 0);
        BigEndian::write_u32(&mut req[12..16], transaction_id);

        let mut res = [0u8; 16];
        let conn_len = udp_send_and_recv_with_retry(
            &socket,
            &req,
            &mut res,
            UDP_ATTEMPT_TIMEOUT,
            UDP_MAX_ATTEMPTS,
        )
        .await?;
        if conn_len < 16 {
            return Err(anyhow!("Truncated UDP connection response"));
        }

        let res_action = BigEndian::read_u32(&res[0..4]);
        let res_transaction_id = BigEndian::read_u32(&res[4..8]);
        if res_action != 0 || res_transaction_id != transaction_id {
            return Err(anyhow!("Invalid UDP connection response"));
        }
        let connection_id = BigEndian::read_u64(&res[8..16]);

        let announce_transaction_id: u32 = rand::random();
        let mut announce_req = [0u8; 98];
        BigEndian::write_u64(&mut announce_req[0..8], connection_id);
        BigEndian::write_u32(&mut announce_req[8..12], 1);
        BigEndian::write_u32(&mut announce_req[12..16], announce_transaction_id);
        announce_req[16..36].copy_from_slice(&info_hash);
        announce_req[36..56].copy_from_slice(&peer_id);
        BigEndian::write_u64(&mut announce_req[56..64], downloaded);
        BigEndian::write_u64(&mut announce_req[64..72], left);
        BigEndian::write_u64(&mut announce_req[72..80], uploaded);
        BigEndian::write_u32(&mut announce_req[80..84], event.to_udp_action());
        BigEndian::write_u32(&mut announce_req[84..88], 0);
        let key: u32 = rand::random();
        BigEndian::write_u32(&mut announce_req[88..92], key);
        BigEndian::write_i32(&mut announce_req[92..96], TRACKER_NUMWANT);
        BigEndian::write_u16(&mut announce_req[96..98], listen_port);

        let mut announce_res = [0u8; 4096];
        let len = udp_send_and_recv_with_retry(
            &socket,
            &announce_req,
            &mut announce_res,
            UDP_ATTEMPT_TIMEOUT,
            UDP_MAX_ATTEMPTS,
        )
        .await?;

        if len < 20 {
            return Err(anyhow!("Truncated UDP announce response"));
        }

        let ann_action = BigEndian::read_u32(&announce_res[0..4]);
        let ann_trans_id = BigEndian::read_u32(&announce_res[4..8]);
        if ann_action != 1 || ann_trans_id != announce_transaction_id {
            return Err(anyhow!("Invalid UDP announce response"));
        }

        let mut peers = Vec::new();
        for chunk in announce_res[20..len].chunks_exact(6) {
            let ip = Ipv4Addr::new(chunk[0], chunk[1], chunk[2], chunk[3]);
            let port = BigEndian::read_u16(&chunk[4..6]);
            peers.push(SocketAddr::V4(SocketAddrV4::new(ip, port)));
        }

        Ok(peers)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn announce(
        client: &reqwest::Client,
        outbound: OutboundPolicy,
        url: &str,
        info_hash: [u8; 20],
        peer_id: [u8; 20],
        port: u16,
        uploaded: u64,
        downloaded: u64,
        left: u64,
        event: TrackerEvent,
        user_agent: &str,
    ) -> Result<Vec<SocketAddr>> {
        if url.starts_with("udp://") {
            Self::announce_udp(
                outbound, url, info_hash, peer_id, port, uploaded, downloaded, left, event,
            )
            .await
        } else if url.starts_with("http://") || url.starts_with("https://") {
            Self::announce_http(
                client, outbound, url, info_hash, peer_id, port, uploaded, downloaded, left, event,
                user_agent,
            )
            .await
        } else {
            Err(anyhow!("Unsupported tracker protocol: {}", url))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn udp_retry_recovers_dropped_packet_and_parses_over_1024_bytes() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(server_addr).await.unwrap();

        tokio::spawn(async move {
            let mut buf = [0u8; 32];
            let (_, peer) = server.recv_from(&mut buf).await.unwrap();
            // Simulate dropping the first UDP packet before answering the retry.
            let (_, peer2) = server.recv_from(&mut buf).await.unwrap();
            assert_eq!(peer, peer2);
            let mut reply = vec![0u8; 20 + 200 * 6];
            reply[0..4].copy_from_slice(&1u32.to_be_bytes());
            server.send_to(&reply, peer2).await.unwrap();
        });

        let mut res = [0u8; 4096];
        let len = udp_send_and_recv_with_retry(
            &client,
            b"ping",
            &mut res,
            Duration::from_millis(80),
            3,
        )
        .await
        .unwrap();
        assert_eq!(len, 20 + 200 * 6);
        assert_eq!(TRACKER_NUMWANT, 200);
    }
}
