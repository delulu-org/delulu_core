use bytes::{Bytes, BytesMut};
use std::collections::VecDeque;
use std::ops::Range;

pub const BLOCK_SIZE: usize = 16384; // 16 KB

#[derive(Clone, Debug)]
pub struct BlockArrival {
    pub v_idx: usize,
    pub v_offset: usize,
    pub data: Bytes,
}

#[derive(Clone, Debug)]
pub struct PartialArrival {
    pub v_idx: usize,
    pub v_offset: usize,
    pub avail: usize,
}

#[derive(Debug, Clone)]
pub struct PieceBuffer {
    pub length: usize,
    pub parts: usize,
    pub remainder: usize,
    pub missing: usize,
    pub buffered: usize,
    pub buffer: Vec<Option<Bytes>>,
    pub partials: Vec<Option<BytesMut>>,
    pub cancellations: Vec<usize>,
    pub reservations: usize,
    pub flushed: bool,
    pub stored_bytes: usize,
    pub playhead_ranges: VecDeque<Range<usize>>,
    requested: Vec<bool>,
    playhead_ordered: bool,
}

impl PieceBuffer {
    pub fn new(length: usize) -> Self {
        let parts = length.div_ceil(BLOCK_SIZE);
        let remainder = if length % BLOCK_SIZE != 0 {
            length % BLOCK_SIZE
        } else if length == 0 {
            0
        } else {
            BLOCK_SIZE
        };

        Self {
            length,
            parts,
            remainder,
            missing: length,
            buffered: 0,
            // Lazily allocated on first block/partial/playhead so idle pieces cost 0 heap bytes.
            buffer: Vec::new(),
            partials: Vec::new(),
            cancellations: Vec::new(),
            reservations: 0,
            flushed: false,
            stored_bytes: 0,
            playhead_ranges: VecDeque::new(),
            requested: Vec::new(),
            playhead_ordered: false,
        }
    }

    #[inline]
    pub fn block_size(&self, idx: usize) -> usize {
        if idx == self.parts.saturating_sub(1) {
            self.remainder
        } else {
            BLOCK_SIZE
        }
    }

    #[inline]
    pub fn block_offset(&self, idx: usize) -> usize {
        idx * BLOCK_SIZE
    }

    pub fn reserve(&mut self) -> Option<usize> {
        if self.flushed {
            return None;
        }
        while let Some(cancelled) = self.cancellations.pop() {
            if !self.has(cancelled) {
                return Some(cancelled);
            }
        }
        if !self.playhead_ordered {
            if self.reservations < self.parts {
                let res = self.reservations;
                self.reservations += 1;
                Some(res)
            } else {
                None
            }
        } else {
            loop {
                let (mut start, end) = match self.playhead_ranges.front() {
                    Some(range) => (range.start, range.end),
                    None => return None,
                };
                while start < end && (self.requested[start] || self.has(start)) {
                    start += 1;
                }
                if start >= end {
                    self.playhead_ranges.pop_front();
                    continue;
                }
                self.requested[start] = true;
                if start + 1 >= end {
                    self.playhead_ranges.pop_front();
                } else if let Some(range) = self.playhead_ranges.front_mut() {
                    range.start = start + 1;
                }
                return Some(start);
            }
        }
    }

    pub fn install_playhead(&mut self, block_idx: usize) {
        if self.flushed || self.parts == 0 {
            return;
        }
        let block = block_idx.min(self.parts - 1);
        if !self.playhead_ordered {
            if block == 0 {
                return;
            }
            if self.requested.len() < self.parts {
                self.requested.resize(self.parts, false);
            }
            for i in 0..self.parts {
                self.requested[i] = i < self.reservations || self.has(i);
            }
            self.playhead_ordered = true;
        } else if let Some(front) = self.playhead_ranges.front() {
            if front.start == block && front.end == self.parts {
                return;
            }
        }
        self.playhead_ranges.push_front(block..self.parts);
    }

    pub fn cancel(&mut self, idx: usize) {
        if self.flushed || idx >= self.parts {
            return;
        }
        self.cancellations.push(idx);
    }

    #[inline]
    pub fn has(&self, idx: usize) -> bool {
        idx < self.buffer.len() && self.buffer[idx].is_some()
    }

    #[inline]
    pub fn get(&self, idx: usize) -> Option<&Bytes> {
        self.buffer.get(idx).and_then(|o| o.as_ref())
    }

    pub fn set(&mut self, idx: usize, data: Bytes) -> bool {
        if self.flushed || idx >= self.parts {
            return false;
        }
        if self.buffer.len() < self.parts {
            self.buffer.resize(self.parts, None);
        }
        if idx < self.partials.len() {
            self.partials[idx] = None;
        }
        if self.buffer[idx].is_none() {
            let len = data.len();
            self.buffered += 1;
            self.missing = self.missing.saturating_sub(len);
            self.buffer[idx] = Some(data);
            self.stored_bytes += len;
        }
        self.buffered == self.parts
    }

    pub fn write_partial(&mut self, idx: usize, frag: &[u8]) -> (Option<Bytes>, usize) {
        if self.flushed || idx >= self.parts || self.has(idx) || frag.is_empty() {
            let have = self
                .partials
                .get(idx)
                .and_then(|o| o.as_ref())
                .map(|p| p.len())
                .unwrap_or(0);
            return (None, have);
        }
        if self.partials.len() < self.parts {
            self.partials.resize(self.parts, None);
        }
        let expected = self.block_size(idx);
        let slot = self.partials[idx].get_or_insert_with(|| BytesMut::with_capacity(expected));
        let have = slot.len();
        if have < expected {
            let skip = have.min(frag.len());
            let take = (frag.len() - skip).min(expected - have);
            slot.extend_from_slice(&frag[skip..skip + take]);
        }
        let have = slot.len();
        if have >= expected {
            let full = self.partials[idx]
                .take()
                .expect("partial slot present")
                .freeze();
            let len = full.len();
            if self.buffer.len() < self.parts {
                self.buffer.resize(self.parts, None);
            }
            self.buffer[idx] = Some(full.clone());
            self.buffered += 1;
            self.missing = self.missing.saturating_sub(len);
            self.stored_bytes += len;
            (Some(full), have)
        } else {
            (None, have)
        }
    }

    #[inline]
    pub fn reset_partial(&mut self, idx: usize) {
        if idx < self.partials.len() {
            self.partials[idx] = None;
        }
    }

    #[inline]
    pub fn available(&self, idx: usize, rel: usize, want: usize) -> Option<Bytes> {
        if let Some(b) = self.get(idx) {
            if rel < b.len() {
                let n = b.len().saturating_sub(rel).min(want);
                return Some(b.slice(rel..rel + n));
            }
            return None;
        }
        if let Some(p) = self.partials.get(idx).and_then(|o| o.as_ref()) {
            if !p.is_empty() && rel < p.len() {
                let n = p.len().saturating_sub(rel).min(want);
                return Some(Bytes::copy_from_slice(&p[rel..rel + n]));
            }
        }
        None
    }

    pub fn mark_complete(&mut self) {
        self.flushed = true;
        self.buffered = self.parts;
        self.missing = 0;
        self.reservations = self.parts;
        self.buffer = Vec::new();
        self.partials = Vec::new();
        self.cancellations = Vec::new();
        self.playhead_ranges = VecDeque::new();
        self.requested = Vec::new();
        self.playhead_ordered = false;
        self.stored_bytes = 0;
    }

    pub fn flush(&mut self) -> Option<Bytes> {
        if self.buffered != self.parts || self.flushed {
            return None;
        }
        let mut out = BytesMut::with_capacity(self.length);
        for b in &self.buffer {
            if let Some(bytes) = b {
                out.extend_from_slice(bytes);
            } else {
                return None;
            }
        }
        self.flushed = true;
        self.buffer = Vec::new();
        self.partials = Vec::new();
        self.cancellations = Vec::new();
        self.playhead_ranges = VecDeque::new();
        self.requested = Vec::new();
        self.stored_bytes = 0;
        Some(out.freeze())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn playhead_starts_request_at_the_block_containing_the_read_byte() {
        let mut p = PieceBuffer::new(512 * 1024);
        p.install_playhead(400_000 / BLOCK_SIZE);
        for expected in 24..32 {
            assert_eq!(p.reserve(), Some(expected));
        }
        assert_eq!(p.reserve(), None);
    }

    #[test]
    fn playhead_seek_back_refetches_only_the_missing_head_prefix() {
        let mut p = PieceBuffer::new(512 * 1024);
        p.install_playhead(24);
        while p.reserve().is_some() {}
        p.install_playhead(5);
        for expected in 5..24 {
            assert_eq!(p.reserve(), Some(expected));
        }
        assert_eq!(p.reserve(), None);
        // Sequential pass later reaching block 0 still fetches missing head blocks 0..5.
        p.install_playhead(0);
        for expected in 0..5 {
            assert_eq!(p.reserve(), Some(expected));
        }
        assert_eq!(p.reserve(), None);
    }

    #[test]
    fn lazy_buffers_allocate_on_demand_and_release_on_flush() {
        let mut p = PieceBuffer::new(2 * BLOCK_SIZE);
        assert_eq!(p.buffer.capacity(), 0);
        assert_eq!(p.partials.capacity(), 0);
        assert_eq!(p.requested.capacity(), 0);
        assert!(!p.has(0));

        let (done, have) = p.write_partial(0, &[0xAAu8; 4096]);
        assert!(done.is_none());
        assert_eq!(have, 4096);
        assert_eq!(p.available(0, 0, 1024).unwrap().len(), 1024);

        assert!(!p.set(0, Bytes::from(vec![0x11u8; BLOCK_SIZE])));
        assert!(p.set(1, Bytes::from(vec![0x22u8; BLOCK_SIZE])));
        let flushed = p.flush().unwrap();
        assert_eq!(flushed.len(), 2 * BLOCK_SIZE);
        assert_eq!(p.buffer.capacity(), 0);
        assert_eq!(p.partials.capacity(), 0);
        assert_eq!(p.requested.capacity(), 0);
    }

    #[test]
    fn write_partial_completing_before_set_resizes_buffer() {
        let mut p = PieceBuffer::new(2 * BLOCK_SIZE);
        let (done, have) = p.write_partial(1, &vec![0x55u8; BLOCK_SIZE]);
        assert!(done.is_some());
        assert_eq!(have, BLOCK_SIZE);
        assert!(p.has(1));
    }
}
