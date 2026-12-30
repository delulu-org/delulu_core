//! Zero-copy, on-demand HLS remuxer for separately hosted fragmented MP4
//! video and audio streams (the `videoplayback` links extracted for
//! YouTube's MP4 DASH formats).
//!
//! Nothing is transcoded and the media is never downloaded in full. The
//! server reads each source's `ftyp + moov + sidx` header (a few KB, with
//! HTTP Range requests), builds an index from the `sidx` box, then answers
//! HLS playlist requests from that index and relays raw `moof + mdat`
//! fragments straight from the upstream servers to the player.
//!
//! Layout expected from a source (what YouTube's `rqh=1` MP4 formats serve):
//!
//! ```text
//! ftyp | moov (mvex/trex, empty stbl) | sidx | [moof+mdat] x N
//! ```
//!
//! `sidx` lists every fragment as `(byte size, duration)`; each reference is
//! one `moof + mdat` pair whose first sample is a keyframe (SAP type 1), so
//! every fragment is already a valid, independent HLS/CMAF segment.

use anyhow::{anyhow, bail, Context, Result};
use bytes::Bytes;
use futures_util::future::join_all;
use futures_util::StreamExt;
use std::collections::{HashMap, HashSet};

/// How many bytes of the source header are fetched in the first probe. Enough
/// for `ftyp + moov + sidx` of most videos; extended on demand.
const META_HEAD_BYTES: u64 = 4096;
/// Hard upper bound for source metadata parsing, to defend against bogus boxes.
const MAX_META_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TrackKind {
    Video,
    Audio,
}

#[derive(Debug, Clone)]
pub struct Fragment {
    /// Absolute byte offset of the `moof` box in the source file.
    pub offset: u64,
    /// Total bytes of the fragment (`moof + mdat`).
    pub size: u64,
    /// Duration in `sidx` timescale units.
    pub duration_ticks: u64,
}

#[derive(Debug, Clone)]
pub struct Track {
    pub kind: TrackKind,
    pub url: String,
    /// Timescale used for the HLS segment durations (`sidx` timescale).
    pub timescale: u32,
    pub duration_ticks: u64,
    /// `ftyp + moov` bytes, served as the HLS init segment (`EXT-X-MAP`).
    pub init: Bytes,
    pub fragments: Vec<Fragment>,
    /// RFC 6381 codec string, e.g. `avc1.640028` / `mp4a.40.2`. Empty if unknown.
    pub codec: String,
    /// Display size for video tracks, if present in `tkhd`.
    pub resolution: Option<(u32, u32)>,
    /// Average media bitrate in bits per second.
    pub bandwidth: u64,
    /// True when every fragment starts with a SAP of type 1 or 2, i.e. each
    /// fragment is independently decodable (safe to advertise
    /// `EXT-X-INDEPENDENT-SEGMENTS` and to seek to any segment).
    pub independent: bool,
}

impl Track {
    pub fn duration_secs(&self) -> f64 {
        self.duration_ticks as f64 / self.timescale as f64
    }

    pub fn fragment_duration_secs(&self, fragment: &Fragment) -> f64 {
        fragment.duration_ticks as f64 / self.timescale as f64
    }
}

// ===========================================================================
// Source indexing
// ===========================================================================

/// Fetch the minimal metadata of a fragmented MP4 source and build a track
/// index from it. Only a few KB are transferred; media bytes stay untouched
/// on the upstream server until a player requests a specific segment.
pub async fn fetch_track(client: &wreq::Client, url: &str) -> Result<Track> {
    let (mut buf, mut total) = fetch_range_capped(client, url, 0, META_HEAD_BYTES - 1).await?;

    let mut off: u64 = 0;
    let mut init_end: Option<u64> = None;
    let mut moov: Option<MoovInfo> = None;
    let mut sidx: Option<Sidx> = None;
    let mut sidx_end: u64 = 0;

    loop {
        // Make sure the box header at `off` is buffered.
        while (buf.len() as u64) < off + 16 {
            if let Some(t) = total {
                if off + 8 > t {
                    bail!("unexpected end of source at {off} bytes while reading box header");
                }
            }
            extend_to(client, url, &mut buf, off + 16, &mut total).await?;
            if (buf.len() as u64) < off + 16 {
                // Near EOF, 8 bytes of header are enough.
                break;
            }
        }
        let rel = off as usize;
        let header = read_box_header(&buf[rel..])
            .ok_or_else(|| anyhow!("truncated MP4 box header at offset {off}"))?;
        let size = if header.to_eof {
            total.ok_or_else(|| anyhow!("MP4 box at offset {off} extends to EOF of unknown-size source"))? - off
        } else {
            header.size
        };
        if size < header.header_len as u64 {
            bail!("malformed MP4 box at offset {off}: size {size}");
        }
        let end = off
            .checked_add(size)
            .ok_or_else(|| anyhow!("MP4 box at offset {off} overflows"))?;
        if end > MAX_META_BYTES {
            bail!(
                "source metadata at offset {off} is too large ({size} bytes); expected ftyp+moov+sidx"
            );
        }
        if end > buf.len() as u64 {
            extend_to(client, url, &mut buf, end, &mut total).await?;
            if end > buf.len() as u64 {
                bail!(
                    "unexpected end of source: needed {end} bytes of metadata, got {}",
                    buf.len()
                );
            }
        }
        let payload = &buf[rel + header.header_len..end as usize];
        match &header.typ {
            b"ftyp" | b"free" | b"skip" => {}
            b"moov" => {
                moov = Some(parse_moov(payload)?);
                init_end = Some(end);
            }
            b"sidx" => {
                sidx = Some(parse_sidx(payload)?);
                sidx_end = end;
            }
            other => bail!(
                "unsupported source layout: found box '{}' at offset {off} before sidx \
                 (expected ftyp + moov + sidx)",
                String::from_utf8_lossy(other)
            ),
        }
        off = end;
        if sidx.is_some() {
            break;
        }
        if let Some(t) = total {
            if off >= t {
                break;
            }
        }
    }

    let moov = moov.ok_or_else(|| anyhow!("source has no 'moov' box"))?;
    if !moov.fragmented {
        bail!(
            "source is a regular (non-fragmented) MP4; only fragmented MP4 (fMP4) \
             sources with an sidx index are supported"
        );
    }
    let sidx = sidx.ok_or_else(|| {
        anyhow!("source has no 'sidx' box; only fragmented MP4 with an sidx index is supported")
    })?;
    let init_end = init_end.ok_or_else(|| anyhow!("source has no 'moov' box"))?;

    if moov.track.handler != *b"vide" && moov.track.handler != *b"soun" {
        bail!(
            "unsupported track handler '{}' (expected video or audio)",
            String::from_utf8_lossy(&moov.track.handler)
        );
    }
    if sidx.timescale == 0 {
        bail!("sidx box has a zero timescale");
    }
    if sidx.reference_id != 0 && moov.track.track_id != 0 && sidx.reference_id != moov.track.track_id {
        bail!(
            "sidx references track {} but the source's only track has ID {}",
            sidx.reference_id,
            moov.track.track_id
        );
    }

    let mut cursor = sidx_end
        .checked_add(sidx.first_offset)
        .ok_or_else(|| anyhow!("sidx first_offset overflows the file size"))?;
    let mut fragments = Vec::with_capacity(sidx.refs.len());
    let mut duration_ticks: u64 = 0;
    let mut media_bytes: u64 = 0;
    let mut independent = true;
    for r in &sidx.refs {
        if r.reference_type != 0 {
            bail!("hierarchical sidx (reference_type = 1) is not supported");
        }
        if r.size == 0 {
            bail!("sidx contains an empty fragment reference");
        }
        independent &= r.starts_with_sap && r.sap_type <= 2;
        fragments.push(Fragment {
            offset: cursor,
            size: r.size,
            duration_ticks: r.duration_ticks,
        });
        duration_ticks = duration_ticks.saturating_add(r.duration_ticks);
        media_bytes += r.size;
        cursor = cursor
            .checked_add(r.size)
            .ok_or_else(|| anyhow!("sidx references overflow the file size"))?;
    }
    if fragments.is_empty() {
        bail!("sidx box contains no fragment references");
    }
    if duration_ticks == 0 {
        bail!("sidx box describes zero total duration");
    }
    if let Some(t) = total {
        if cursor > t {
            bail!("sidx references {cursor} bytes but the source is only {t} bytes long");
        }
    }

    let kind = if moov.track.handler == *b"vide" {
        TrackKind::Video
    } else {
        TrackKind::Audio
    };
    let resolution = if kind == TrackKind::Video && moov.track.width > 0 && moov.track.height > 0 {
        Some((moov.track.width, moov.track.height))
    } else {
        None
    };
    let bandwidth = ((media_bytes as u128 * 8 * sidx.timescale as u128) / duration_ticks as u128)
        .min(u64::MAX as u128) as u64;

    Ok(Track {
        kind,
        url: url.to_string(),
        timescale: sidx.timescale,
        duration_ticks,
        init: Bytes::copy_from_slice(&buf[..init_end as usize]),
        fragments,
        codec: moov.track.codec,
        resolution,
        bandwidth,
        independent,
    })
}

/// Read `[start, end_inclusive]` from a URL, never consuming more than the
/// requested number of bytes even if the server ignores the Range header.
/// Returns the bytes along with the total file size when the server reports it.
async fn fetch_range_capped(
    client: &wreq::Client,
    url: &str,
    start: u64,
    end_inclusive: u64,
) -> Result<(Vec<u8>, Option<u64>)> {
    let want = end_inclusive
        .checked_sub(start)
        .ok_or_else(|| anyhow!("invalid byte range {start}-{end_inclusive}"))?
        + 1;
    let resp = client
        .get(url)
        .header(wreq::header::RANGE, format!("bytes={start}-{end_inclusive}"))
        .header(wreq::header::ACCEPT_ENCODING, "identity")
        .send()
        .await
        .with_context(|| format!("requesting bytes {start}-{end_inclusive} of source"))?;
    let status = resp.status();
    if status != wreq::StatusCode::PARTIAL_CONTENT && status != wreq::StatusCode::OK {
        bail!("source returned HTTP {status} for bytes {start}-{end_inclusive}");
    }

    let (range_start, total) = parse_content_range(resp.headers());
    if status == wreq::StatusCode::OK {
        if start != 0 || (range_start.is_some() && range_start != Some(0)) {
            bail!("source ignored the Range request (asked for bytes {start}-{end_inclusive})");
        }
    } else if let Some(rs) = range_start {
        if rs != start {
            bail!("source returned bytes starting at {rs}, expected {start}");
        }
    }

    let take = want as usize;
    let mut out = Vec::with_capacity(take.min(64 * 1024));
    let mut stream = resp.bytes_stream();
    while out.len() < take {
        let Some(chunk) = stream.next().await else { break };
        let chunk = chunk.context("reading source bytes")?;
        let remaining = take - out.len();
        if chunk.len() <= remaining {
            out.extend_from_slice(&chunk);
        } else {
            out.extend_from_slice(&chunk[..remaining]);
        }
    }
    Ok((out, total))
}

/// Append bytes to `buf` until it holds at least `end` bytes, fetching only
/// the missing suffix from the source.
async fn extend_to(
    client: &wreq::Client,
    url: &str,
    buf: &mut Vec<u8>,
    end: u64,
    total: &mut Option<u64>,
) -> Result<()> {
    let target = end.min(MAX_META_BYTES);
    while (buf.len() as u64) < target {
        let start = buf.len() as u64;
        if let Some(t) = *total {
            if start >= t {
                break;
            }
        }
        let (chunk, tot) = fetch_range_capped(client, url, start, target - 1).await?;
        if let Some(t) = tot {
            *total = Some(t);
        }
        if chunk.is_empty() {
            break;
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(())
}

/// Parse `Content-Range: bytes <start>-<end>/<total|*>` into `(start, end, total)`.
fn parse_content_range_span(headers: &wreq::header::HeaderMap) -> Option<(u64, u64, Option<u64>)> {
    let v = headers.get(wreq::header::CONTENT_RANGE)?.to_str().ok()?;
    let rest = v.trim().strip_prefix("bytes ")?;
    let (span, total) = rest.split_once('/')?;
    let (start, end) = span.split_once('-')?;
    let start = start.trim().parse::<u64>().ok()?;
    let end = end.trim().parse::<u64>().ok()?;
    let total = total.trim().parse::<u64>().ok();
    Some((start, end, total))
}

fn parse_content_range(headers: &wreq::header::HeaderMap) -> (Option<u64>, Option<u64>) {
    match parse_content_range_span(headers) {
        Some((start, _, total)) => (Some(start), total),
        None => (None, None),
    }
}

// ===========================================================================
// Minimal ISO BMFF (MP4) parsing
// ===========================================================================

struct BoxHeader {
    size: u64,
    header_len: usize,
    typ: [u8; 4],
    /// size field was 0: the box extends to the end of the file.
    to_eof: bool,
}

fn read_box_header(bytes: &[u8]) -> Option<BoxHeader> {
    if bytes.len() < 8 {
        return None;
    }
    let size32 = u32::from_be_bytes(bytes[0..4].try_into().ok()?) as u64;
    let typ: [u8; 4] = bytes[4..8].try_into().ok()?;
    if size32 == 1 {
        if bytes.len() < 16 {
            return None;
        }
        let size = u64::from_be_bytes(bytes[8..16].try_into().ok()?);
        Some(BoxHeader { size, header_len: 16, typ, to_eof: false })
    } else if size32 == 0 {
        Some(BoxHeader { size: 0, header_len: 8, typ, to_eof: true })
    } else {
        Some(BoxHeader { size: size32, header_len: 8, typ, to_eof: false })
    }
}

struct Mp4Box<'a> {
    typ: [u8; 4],
    payload: &'a [u8],
}

fn split_boxes(data: &[u8]) -> Vec<Mp4Box<'_>> {
    let mut out = Vec::new();
    let mut rest = data;
    while rest.len() >= 8 {
        let size32 = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]) as u64;
        let typ: [u8; 4] = [rest[4], rest[5], rest[6], rest[7]];
        let (size, header_len) = if size32 == 1 {
            if rest.len() < 16 {
                break;
            }
            let s = u64::from_be_bytes([
                rest[8], rest[9], rest[10], rest[11], rest[12], rest[13], rest[14], rest[15],
            ]);
            (s, 16usize)
        } else if size32 == 0 {
            (rest.len() as u64, 8usize)
        } else {
            (size32, 8usize)
        };
        if size < header_len as u64 || size > rest.len() as u64 {
            break;
        }
        let size = size as usize;
        out.push(Mp4Box { typ, payload: &rest[header_len..size] });
        rest = &rest[size..];
    }
    out
}

fn child<'a>(boxes: &[Mp4Box<'a>], typ: &[u8; 4]) -> Option<&'a [u8]> {
    boxes.iter().find(|b| &b.typ == typ).map(|b| b.payload)
}

fn be_u32(bytes: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_be_bytes(bytes.get(off..off + 4)?.try_into().ok()?))
}

fn be_u64(bytes: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_be_bytes(bytes.get(off..off + 8)?.try_into().ok()?))
}

struct Sidx {
    reference_id: u32,
    timescale: u32,
    first_offset: u64,
    refs: Vec<SidxRef>,
}

struct SidxRef {
    reference_type: u8,
    size: u64,
    duration_ticks: u64,
    starts_with_sap: bool,
    sap_type: u8,
}

fn parse_sidx(payload: &[u8]) -> Result<Sidx> {
    if payload.len() < 20 {
        bail!("truncated sidx box");
    }
    let version = payload[0];
    let reference_id = be_u32(payload, 4).ok_or_else(|| anyhow!("truncated sidx box"))?;
    let timescale = be_u32(payload, 8).ok_or_else(|| anyhow!("truncated sidx box"))?;
    let mut p = 12usize;
    let first_offset = if version == 0 {
        p += 4; // earliest_presentation_time
        let fo = be_u32(payload, p).ok_or_else(|| anyhow!("truncated sidx box"))? as u64;
        p += 4;
        fo
    } else {
        p += 8; // earliest_presentation_time
        let fo = be_u64(payload, p).ok_or_else(|| anyhow!("truncated sidx box"))?;
        p += 8;
        fo
    };
    p += 2; // reserved
    let count = u16::from_be_bytes(
        payload
            .get(p..p + 2)
            .ok_or_else(|| anyhow!("truncated sidx box"))?
            .try_into()
            .unwrap(),
    ) as usize;
    p += 2;
    if payload.len() < p + count * 12 {
        bail!("truncated sidx references ({count} declared)");
    }
    let mut refs = Vec::with_capacity(count);
    for _ in 0..count {
        let a = be_u32(payload, p).unwrap();
        let duration_ticks = be_u32(payload, p + 4).unwrap() as u64;
        let sap = be_u32(payload, p + 8).unwrap();
        refs.push(SidxRef {
            reference_type: (a >> 31) as u8,
            size: (a & 0x7fff_ffff) as u64,
            duration_ticks,
            starts_with_sap: sap & 0x8000_0000 != 0,
            sap_type: ((sap >> 28) & 0x07) as u8,
        });
        p += 12;
    }
    Ok(Sidx { reference_id, timescale, first_offset, refs })
}

struct MoovInfo {
    fragmented: bool,
    #[allow(dead_code)]
    timescale: u32,
    #[allow(dead_code)]
    duration: u64,
    track: TrackInfo,
}

struct TrackInfo {
    track_id: u32,
    handler: [u8; 4],
    codec: String,
    width: u32,
    height: u32,
}

fn parse_moov(payload: &[u8]) -> Result<MoovInfo> {
    let top = split_boxes(payload);
    let fragmented = top.iter().any(|b| &b.typ == b"mvex");
    let mvhd = child(&top, b"mvhd").ok_or_else(|| anyhow!("moov: missing mvhd box"))?;
    let (timescale, duration) = parse_mvhd(mvhd)?;
    let traks: Vec<&[u8]> = top.iter().filter(|b| &b.typ == b"trak").map(|b| b.payload).collect();
    if traks.is_empty() {
        bail!("moov: missing trak box");
    }
    if traks.len() > 1 {
        bail!(
            "source contains {} tracks in a single file; expected a video-only or audio-only \
             stream (pass the separate video and audio URLs instead of a muxed file)",
            traks.len()
        );
    }
    let track = parse_trak(traks[0])?;
    Ok(MoovInfo { fragmented, timescale, duration, track })
}

fn parse_mvhd(payload: &[u8]) -> Result<(u32, u64)> {
    let version = *payload.first().ok_or_else(|| anyhow!("truncated mvhd box"))?;
    let (ts_off, dur_off_64) = if version == 1 { (20, true) } else { (12, false) };
    let timescale = be_u32(payload, ts_off).ok_or_else(|| anyhow!("truncated mvhd box"))?;
    let duration = if dur_off_64 {
        be_u64(payload, 24).ok_or_else(|| anyhow!("truncated mvhd box"))?
    } else {
        be_u32(payload, 16).ok_or_else(|| anyhow!("truncated mvhd box"))? as u64
    };
    Ok((timescale, duration))
}

fn parse_trak(payload: &[u8]) -> Result<TrackInfo> {
    let trak = split_boxes(payload);
    let tkhd = child(&trak, b"tkhd").ok_or_else(|| anyhow!("trak: missing tkhd box"))?;
    let (width, height, track_id) = parse_tkhd(tkhd);

    let mdia = child(&trak, b"mdia").ok_or_else(|| anyhow!("trak: missing mdia box"))?;
    let mdia = split_boxes(mdia);
    let hdlr = child(&mdia, b"hdlr").ok_or_else(|| anyhow!("mdia: missing hdlr box"))?;
    let handler: [u8; 4] = hdlr
        .get(8..12)
        .ok_or_else(|| anyhow!("truncated hdlr box"))?
        .try_into()
        .unwrap();
    let minf = child(&mdia, b"minf").ok_or_else(|| anyhow!("mdia: missing minf box"))?;
    let stbl = child(&split_boxes(minf), b"stbl").ok_or_else(|| anyhow!("minf: missing stbl box"))?;
    let stbl = split_boxes(stbl);
    let stsd = child(&stbl, b"stsd").ok_or_else(|| anyhow!("stbl: missing stsd box"))?;
    let codec = parse_stsd_codec(stsd, &handler);

    Ok(TrackInfo { track_id, handler, codec, width, height })
}

/// Returns `(display_width, display_height, track_ID)` from a `tkhd` payload.
fn parse_tkhd(payload: &[u8]) -> (u32, u32, u32) {
    let Some(&version) = payload.first() else { return (0, 0, 0) };
    let (id_off, w_off, h_off) = if version == 1 { (20, 88, 92) } else { (12, 76, 80) };
    let id = be_u32(payload, id_off).unwrap_or(0);
    let w = be_u32(payload, w_off).unwrap_or(0) >> 16;
    let h = be_u32(payload, h_off).unwrap_or(0) >> 16;
    (w, h, id)
}

/// Extract an RFC 6381 codec string from the first `stsd` sample entry.
fn parse_stsd_codec(stsd: &[u8], handler: &[u8; 4]) -> String {
    // stsd payload: version/flags (4) + entry_count (4) + sample entries.
    let Some(entries) = stsd.get(8..) else { return String::new() };
    let entries = split_boxes(entries);
    let Some(entry) = entries.first() else { return String::new() };
    let format = entry.typ;
    // VisualSampleEntry and AudioSampleEntry have fixed fields before the
    // codec-specific child boxes (avcC, av1C, esds, ...).
    let fixed = if handler == b"vide" { 78 } else { 28 };
    let cfg = entry.payload.get(fixed..).map(split_boxes).unwrap_or_default();
    let fallback = || String::from_utf8_lossy(&format).trim_end_matches('\0').to_string();

    match &format {
        b"avc1" | b"avc3" => child(&cfg, b"avcC")
            .and_then(|c| avc_codec(&format, c))
            .unwrap_or_else(&fallback),
        b"av01" => child(&cfg, b"av1C")
            .and_then(av1_codec)
            .unwrap_or_else(|| "av01".to_string()),
        b"vp09" => child(&cfg, b"vpcC")
            .and_then(vp9_codec)
            .unwrap_or_else(|| "vp09".to_string()),
        b"mp4a" => child(&cfg, b"esds")
            .and_then(esds_codec)
            .unwrap_or_else(|| "mp4a.40.2".to_string()),
        b"Opus" => "opus".to_string(),
        // Codec strings we cannot derive reliably are left out rather than
        // advertising a wrong one; the player can still probe the container.
        b"hvc1" | b"hev1" => String::new(),
        _ => {
            let f = fallback();
            if f.is_empty() { String::new() } else { f }
        }
    }
}

/// `avcC`: configurationVersion, profile, profile_compatibility, level.
/// `format` is the sample entry type (`avc1` or `avc3`).
fn avc_codec(format: &[u8; 4], avcc: &[u8]) -> Option<String> {
    let p = *avcc.get(1)?;
    let c = *avcc.get(2)?;
    let l = *avcc.get(3)?;
    let prefix = std::str::from_utf8(format).ok()?;
    Some(format!("{prefix}.{p:02x}{c:02x}{l:02x}"))
}

/// `av1C`: seq_profile, seq_level_idx_0, seq_tier_0, bit depth.
fn av1_codec(av1c: &[u8]) -> Option<String> {
    let b1 = *av1c.get(1)?;
    let b2 = *av1c.get(2)?;
    let profile = b1 >> 5;
    let level = b1 & 0x1f;
    let tier = if b2 & 0x80 != 0 { 'H' } else { 'M' };
    let high_bitdepth = b2 & 0x40 != 0;
    let twelve_bit = b2 & 0x20 != 0;
    let depth = if twelve_bit {
        12
    } else if high_bitdepth {
        10
    } else {
        8
    };
    Some(format!("av01.{profile}.{level:02}{tier}.{depth:02}"))
}

/// `vpcC` (full box): profile, level, bitDepth(4b)+chromaSubsampling(3b)+videoFullRangeFlag(1b).
fn vp9_codec(vpcc: &[u8]) -> Option<String> {
    let profile = *vpcc.get(4)?;
    let level = *vpcc.get(5)?;
    let depth = *vpcc.get(6)? >> 4;
    Some(format!("vp09.{profile:02}.{level:02}.{depth:02}"))
}

/// `mp4a` + `esds`: walk MPEG-4 descriptors down to the AudioSpecificConfig
/// and read the audio object type (2 = AAC-LC, 5 = HE-AAC, 29 = HE-AACv2).
fn esds_codec(esds: &[u8]) -> Option<String> {
    // esds is a FullBox: 4 bytes of version/flags before the descriptors.
    let aot = scan_descriptors(esds.get(4..)?)?;
    Some(format!("mp4a.40.{aot}"))
}

fn scan_descriptors(mut data: &[u8]) -> Option<u32> {
    while data.len() >= 2 {
        let tag = data[0];
        let mut p = 1usize;
        let mut size = 0usize;
        let mut complete = false;
        for _ in 0..4 {
            let b = *data.get(p)?;
            p += 1;
            size = (size << 7) | (b & 0x7f) as usize;
            if b & 0x80 == 0 {
                complete = true;
                break;
            }
        }
        if !complete {
            return None;
        }
        let end = p.saturating_add(size).min(data.len());
        let body = &data[p..end];
        match tag {
            // ES_DescrTag: ES_ID(2) + flags(1), then nested descriptors.
            0x03 if body.len() > 3 => {
                if let Some(aot) = scan_descriptors(&body[3..]) {
                    return Some(aot);
                }
            }
            // DecoderConfigDescriptor: 13 bytes of fixed fields, then nested descriptors.
            0x04 if body.len() > 13 => {
                if let Some(aot) = scan_descriptors(&body[13..]) {
                    return Some(aot);
                }
            }
            // DecoderSpecificInfo: AudioSpecificConfig.
            0x05 if body.len() >= 2 => {
                let mut aot = (body[0] >> 3) as u32;
                if aot == 31 {
                    aot = 32 + (((body[0] as u32 & 0x07) << 3) | (body[1] as u32 >> 5));
                }
                return Some(aot);
            }
            _ => {}
        }
        data = &data[end..];
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn be32(v: u32) -> [u8; 4] {
        v.to_be_bytes()
    }

    #[test]
    fn reads_regular_and_large_box_headers() {
        let mut plain = Vec::new();
        plain.extend_from_slice(&be32(16));
        plain.extend_from_slice(b"ftyp");
        plain.extend_from_slice(b"isom0000");
        let h = read_box_header(&plain).unwrap();
        assert_eq!(&h.typ, b"ftyp");
        assert_eq!(h.size, 16);
        assert_eq!(h.header_len, 8);
        assert!(!h.to_eof);

        let mut large = Vec::new();
        large.extend_from_slice(&be32(1));
        large.extend_from_slice(b"mdat");
        let big: u64 = 5_000_000_000;
        large.extend_from_slice(&be32((big >> 32) as u32));
        large.extend_from_slice(&be32(big as u32));
        let h = read_box_header(&large).unwrap();
        assert_eq!(&h.typ, b"mdat");
        assert_eq!(h.size, 5_000_000_000);
        assert_eq!(h.header_len, 16);
    }

    fn sidx_box(version: u8, timescale: u32, first_offset: u64, refs: &[(u32, u32)]) -> Vec<u8> {
        let mut p = vec![version, 0, 0, 0];
        p.extend_from_slice(&be32(7)); // reference_ID
        p.extend_from_slice(&be32(timescale));
        if version == 0 {
            p.extend_from_slice(&be32(0)); // earliest_presentation_time
            p.extend_from_slice(&be32(first_offset as u32));
        } else {
            p.extend_from_slice(&0u64.to_be_bytes());
            p.extend_from_slice(&first_offset.to_be_bytes());
        }
        p.extend_from_slice(&[0, 0]); // reserved
        p.extend_from_slice(&(refs.len() as u16).to_be_bytes());
        for (size, dur) in refs {
            p.extend_from_slice(&be32(*size));
            p.extend_from_slice(&be32(*dur));
            p.extend_from_slice(&be32(0x9000_0000)); // starts_with_SAP + SAP type 1
        }
        p
    }

    #[test]
    fn parses_sidx_references() {
        let payload = sidx_box(0, 12288, 0, &[(711_108, 69_632), (96_583, 37_376)]);
        let s = parse_sidx(&payload).unwrap();
        assert_eq!(s.reference_id, 7);
        assert_eq!(s.timescale, 12288);
        assert_eq!(s.first_offset, 0);
        assert_eq!(s.refs.len(), 2);
        assert_eq!(s.refs[0].reference_type, 0);
        assert_eq!(s.refs[0].size, 711_108);
        assert_eq!(s.refs[0].duration_ticks, 69_632);
        assert!(s.refs[0].starts_with_sap);
        assert_eq!(s.refs[0].sap_type, 1);
        assert_eq!(s.refs[1].size, 96_583);

        // SAP flags: starts_with_SAP clear -> not independent; type 3 is not a
        // random-access point either.
        let mut not_sap = sidx_box(0, 12288, 0, &[(100, 10)]);
        let last = not_sap.len() - 4;
        not_sap[last..].copy_from_slice(&be32(0x3000_0000));
        let s = parse_sidx(&not_sap).unwrap();
        assert!(!s.refs[0].starts_with_sap);
        assert_eq!(s.refs[0].sap_type, 3);

        let payload = sidx_box(1, 44_100, 1234, &[(100, 440_320)]);
        let s = parse_sidx(&payload).unwrap();
        assert_eq!(s.first_offset, 1234);
        assert_eq!(s.refs[0].duration_ticks, 440_320);
    }

    #[test]
    fn parses_content_range() {
        let mut h = wreq::header::HeaderMap::new();
        h.insert(
            wreq::header::CONTENT_RANGE,
            wreq::header::HeaderValue::from_static("bytes 0-4095/29101174"),
        );
        assert_eq!(parse_content_range(&h), (Some(0), Some(29_101_174)));
        assert_eq!(parse_content_range_span(&h), Some((0, 4095, Some(29_101_174))));
        h.insert(
            wreq::header::CONTENT_RANGE,
            wreq::header::HeaderValue::from_static("bytes 1170-712277/*"),
        );
        assert_eq!(parse_content_range(&h), (Some(1170), None));
        assert_eq!(parse_content_range_span(&h), Some((1170, 712_277, None)));
        h.insert(
            wreq::header::CONTENT_RANGE,
            wreq::header::HeaderValue::from_static("garbage"),
        );
        assert_eq!(parse_content_range_span(&h), None);
    }

    #[test]
    fn parses_tkhd_track_id_and_display_size() {
        // version 0: track_ID at byte 12, width/height (16.16 fixed point) at 76/80.
        let mut v0 = vec![0u8; 84];
        v0[12..16].copy_from_slice(&be32(3));
        v0[76..80].copy_from_slice(&be32(1920 << 16));
        v0[80..84].copy_from_slice(&be32(1080 << 16));
        assert_eq!(parse_tkhd(&v0), (1920, 1080, 3));

        // version 1: track_ID at byte 20, width/height at 88/92.
        let mut v1 = vec![0u8; 96];
        v1[0] = 1;
        v1[20..24].copy_from_slice(&be32(1));
        v1[88..92].copy_from_slice(&be32(3840 << 16));
        v1[92..96].copy_from_slice(&be32(2160 << 16));
        assert_eq!(parse_tkhd(&v1), (3840, 2160, 1));
    }

    #[test]
    fn builds_codec_strings() {
        assert_eq!(avc_codec(b"avc1", &[1, 0x64, 0x00, 0x28]).unwrap(), "avc1.640028");
        assert_eq!(avc_codec(b"avc3", &[1, 0x4d, 0x40, 0x1f]).unwrap(), "avc3.4d401f");
        // AV1 main profile, level 8, main tier, 8-bit: av01.0.08M.08
        assert_eq!(av1_codec(&[0x81, 0x08, 0x0c, 0x00]).unwrap(), "av01.0.08M.08");
        // AV1 profile 0, level 12, high tier, 10-bit: av01.0.12H.10
        assert_eq!(av1_codec(&[0x81, 0x0c, 0xc0, 0x00]).unwrap(), "av01.0.12H.10");

        // esds with ES_Descr -> DecoderConfig -> DecoderSpecificInfo (AAC-LC: 00010 000 = 0x10 0x10)
        let esds = [
            0u8, 0, 0, 0, // version/flags
            0x03, 0x19, 0x00, 0x01, 0x00, // ES_Descr: ES_ID=1, flags=0
            // DecoderConfig fixed 13 bytes: objectTypeIndication=0x40, streamType,
            // bufferSizeDB(3), maxBitrate(4), avgBitrate(4)
            0x04, 0x11, 0x40, 0x15, 0x00, 0x00, 0x00, 0x00, 0x01, 0xf4, 0x00, 0x00, 0x01, 0xf4,
            0x00,
            0x05, 0x02, 0x10, 0x10, // DecoderSpecificInfo: AudioSpecificConfig
            0x06, 0x01, 0x02, // SLConfig
        ];
        assert_eq!(esds_codec(&esds).unwrap(), "mp4a.40.2");
    }
}

const AUDIO_VARIANT: &str = "a";
const MAX_VARIANT_DRIFT_SECS: f64 = 1.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CodecPreference {
    #[default]
    Avc,
    Av1,
}

pub struct Session {
    pub videos: Vec<Track>,
    pub audio: Track,
}

impl Session {
    pub async fn new(
        client: &wreq::Client,
        video_urls: &[String],
        audio_url: &str,
        prefer_codec: CodecPreference,
    ) -> Result<Self> {
        if video_urls.is_empty() {
            bail!("at least one video URL is required");
        }
        let video_futs = video_urls.iter().map(|url| fetch_track(client, url));
        let (video_results, audio_res) =
            tokio::join!(join_all(video_futs), fetch_track(client, audio_url));
        let audio = audio_res?;

        if audio.kind != TrackKind::Audio {
            bail!("the audio URL is not audio-only");
        }
        let mut videos: Vec<Track> = video_results
            .into_iter()
            .zip(video_urls)
            .filter_map(|(res, url)| match res {
                Ok(t) if t.kind == TrackKind::Video => Some(t),
                Ok(_) => {
                    tracing::warn!("[YouTube Remux] Dropping non-video track {url}");
                    None
                }
                Err(e) => {
                    tracing::warn!("[YouTube Remux] Dropping failed video track {url}: {e}");
                    None
                }
            })
            .collect();
        if videos.is_empty() {
            bail!("no valid video-only MP4 tracks found");
        }

        let mut seen = HashSet::new();
        videos.retain(|v| seen.insert(v.url.clone()));
        videos.sort_by_key(|v| v.bandwidth);
        dedupe_resolutions(&mut videos, prefer_codec);
        retain_aligned(&mut videos);

        Ok(Self { videos, audio })
    }

    pub fn track(&self, variant: &str) -> Option<&Track> {
        if variant == AUDIO_VARIANT {
            return Some(&self.audio);
        }
        let index = variant.strip_prefix('v')?.parse::<usize>().ok()?;
        self.videos.get(index)
    }

    pub fn master_playlist(&self, token: &str) -> String {
        let q = if token.is_empty() {
            String::new()
        } else {
            format!("?token={token}")
        };
        let mut out = String::from("#EXTM3U\n#EXT-X-VERSION:7\n");
        if self.videos.iter().all(|v| v.independent) && self.audio.independent {
            out.push_str("#EXT-X-INDEPENDENT-SEGMENTS\n");
        }
        out.push_str(&format!(
            "#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID=\"audio\",NAME=\"Default\",DEFAULT=YES,AUTOSELECT=YES,URI=\"{AUDIO_VARIANT}/index.m3u8{q}\"\n"
        ));
        for (i, video) in self.videos.iter().enumerate() {
            let mut codecs: Vec<&str> = Vec::new();
            if !video.codec.is_empty() {
                codecs.push(&video.codec);
            }
            if !self.audio.codec.is_empty() {
                codecs.push(&self.audio.codec);
            }
            let bandwidth = (video.bandwidth + self.audio.bandwidth).max(1);
            out.push_str(&format!(
                "#EXT-X-STREAM-INF:BANDWIDTH={bandwidth},AVERAGE-BANDWIDTH={bandwidth}"
            ));
            if let Some((w, h)) = video.resolution {
                out.push_str(&format!(",RESOLUTION={w}x{h}"));
            }
            if !codecs.is_empty() {
                out.push_str(&format!(",CODECS=\"{}\"", codecs.join(",")));
            }
            out.push_str(",AUDIO=\"audio\"\n");
            out.push_str(&format!("v{i}/index.m3u8{q}\n"));
        }
        out
    }

    pub fn media_playlist(&self, track: &Track, token: &str) -> String {
        let q = if token.is_empty() {
            String::new()
        } else {
            format!("?token={token}")
        };
        let max_dur = track
            .fragments
            .iter()
            .map(|f| track.fragment_duration_secs(f))
            .fold(0.0_f64, f64::max);
        let target_duration = (max_dur.ceil() as u64).max(1);

        let mut out = format!(
            "#EXTM3U\n#EXT-X-VERSION:7\n#EXT-X-TARGETDURATION:{target_duration}\n\
             #EXT-X-MEDIA-SEQUENCE:0\n#EXT-X-PLAYLIST-TYPE:VOD\n\
             #EXT-X-MAP:URI=\"init.mp4{q}\"\n"
        );
        for (i, fragment) in track.fragments.iter().enumerate() {
            out.push_str(&format!(
                "#EXTINF:{:.6},\n{i}.m4s{q}\n",
                track.fragment_duration_secs(fragment)
            ));
        }
        out.push_str("#EXT-X-ENDLIST\n");
        out
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CodecFamily {
    Avc,
    Av1,
    Other,
}

fn codec_family(codec: &str) -> CodecFamily {
    if codec.starts_with("avc1.") || codec.starts_with("avc3.") {
        CodecFamily::Avc
    } else if codec.starts_with("av01.") {
        CodecFamily::Av1
    } else {
        CodecFamily::Other
    }
}

fn dedupe_resolutions(videos: &mut Vec<Track>, prefer: CodecPreference) {
    let mut by_res: HashMap<(u32, u32), usize> = HashMap::new();
    let mut keep = vec![false; videos.len()];
    for (i, v) in videos.iter().enumerate() {
        let Some(res) = v.resolution else {
            keep[i] = true;
            continue;
        };
        match by_res.get_mut(&res) {
            None => {
                by_res.insert(res, i);
                keep[i] = true;
            }
            Some(best) => {
                let rank = |family: CodecFamily| match (prefer, family) {
                    (CodecPreference::Avc, CodecFamily::Avc)
                    | (CodecPreference::Av1, CodecFamily::Av1) => 0u8,
                    (_, CodecFamily::Avc | CodecFamily::Av1) => 1,
                    (_, CodecFamily::Other) => 2,
                };
                if rank(codec_family(&v.codec)) < rank(codec_family(&videos[*best].codec)) {
                    keep[*best] = false;
                    *best = i;
                    keep[i] = true;
                }
            }
        }
    }
    let mut idx = 0;
    videos.retain(|_| {
        let k = keep[idx];
        idx += 1;
        k
    });
}

fn is_aligned(a: &Track, b: &Track) -> bool {
    if a.fragments.len() != b.fragments.len() {
        return false;
    }
    let mut start_a = 0.0_f64;
    let mut start_b = 0.0_f64;
    let mut peak_drift = 0.0_f64;
    for (fa, fb) in a.fragments.iter().zip(&b.fragments) {
        start_a += a.fragment_duration_secs(fa);
        start_b += b.fragment_duration_secs(fb);
        peak_drift = peak_drift.max((start_b - start_a).abs());
    }
    peak_drift <= MAX_VARIANT_DRIFT_SECS
}

fn retain_aligned(videos: &mut Vec<Track>) {
    if videos.len() <= 1 {
        return;
    }

    // Pick the variant aligned with the largest consensus group; break ties by highest bandwidth
    // (videos are sorted ascending by bandwidth, so higher index = higher bandwidth).
    let Some(ref_idx) = (0..videos.len()).max_by_key(|&i| {
        let aligned_count = videos.iter().filter(|v| is_aligned(&videos[i], v)).count();
        (aligned_count, i)
    }) else {
        return;
    };

    let reference = videos[ref_idx].clone();
    videos.retain(|variant| {
        if !is_aligned(&reference, variant) {
            tracing::warn!(
                "[YouTube Remux] Dropping misaligned variant ({}x{}): {} segments vs reference {}",
                variant.resolution.map(|r| r.0).unwrap_or(0),
                variant.resolution.map(|r| r.1).unwrap_or(0),
                variant.fragments.len(),
                reference.fragments.len()
            );
            return false;
        }
        true
    });
}

#[cfg(test)]
mod alignment_tests {
    use super::*;

    fn dummy_track(url: &str, bandwidth: u64, seg_durations: &[u64]) -> Track {
        Track {
            url: url.to_string(),
            kind: TrackKind::Video,
            codec: "avc1.640028".to_string(),
            bandwidth,
            resolution: Some((1920, 1080)),
            timescale: 1000,
            duration_ticks: seg_durations.iter().sum(),
            init: Bytes::new(),
            fragments: seg_durations
                .iter()
                .enumerate()
                .map(|(i, &d)| Fragment {
                    offset: (i as u64) * 1000,
                    size: 1000,
                    duration_ticks: d,
                })
                .collect(),
            independent: true,
        }
    }

    #[test]
    fn retain_aligned_drops_bad_v0_and_keeps_consensus_variants() {
        let mut videos = vec![
            dummy_track("bad_v0", 500_000, &[5000]),
            dummy_track("good_720", 1_500_000, &[5000, 5000, 5000]),
            dummy_track("good_1080", 3_000_000, &[5000, 5000, 5000]),
            dummy_track("bad_drift", 4_000_000, &[8000, 5000, 2000]),
        ];
        retain_aligned(&mut videos);
        let urls: Vec<&str> = videos.iter().map(|v| v.url.as_str()).collect();
        assert_eq!(urls, vec!["good_720", "good_1080"]);
    }
}
