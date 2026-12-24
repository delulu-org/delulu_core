use std::ops::Range;

pub const VIRTUAL_PIECE_SIZE: usize = 512 * 1024; // 512 KB
pub const BLOCK_SIZE: usize = 16 * 1024; // 16 KB

/// PieceMapper translates between fine-grained 512KB virtual pieces (used by
/// the scheduler, streaming player, and memory buffer) and native BitTorrent pieces
/// (used by remote peers and SHA-1 verification).
#[derive(Debug, Clone)]
pub struct PieceMapper {
    pub virtual_piece_len: usize,
    pub real_piece_len: usize,
    pub ratio: usize,
    pub num_virtual_pieces: usize,
    pub num_real_pieces: usize,
    pub total_length: u64,
}

impl PieceMapper {
    pub fn new(total_length: u64, real_piece_len: usize, enable_virtual: bool) -> Self {
        let real_piece_len = real_piece_len.max(1);
        let virtual_piece_len = if enable_virtual
            && real_piece_len > VIRTUAL_PIECE_SIZE
            && real_piece_len % VIRTUAL_PIECE_SIZE == 0
        {
            VIRTUAL_PIECE_SIZE
        } else {
            real_piece_len
        };

        let ratio = (real_piece_len / virtual_piece_len).max(1);
        let num_virtual_pieces = if total_length == 0 {
            0
        } else {
            total_length.div_ceil(virtual_piece_len as u64) as usize
        };
        let num_real_pieces = if total_length == 0 {
            0
        } else {
            total_length.div_ceil(real_piece_len as u64) as usize
        };

        Self {
            virtual_piece_len,
            real_piece_len,
            ratio,
            num_virtual_pieces,
            num_real_pieces,
            total_length,
        }
    }

    #[inline]
    pub fn virtual_to_real(&self, virtual_idx: usize) -> usize {
        virtual_idx / self.ratio
    }

    #[inline]
    pub fn virtual_piece_len_at(&self, virtual_idx: usize) -> usize {
        if virtual_idx == self.num_virtual_pieces.saturating_sub(1) {
            let rem = (self.total_length % self.virtual_piece_len as u64) as usize;
            if rem > 0 {
                rem
            } else {
                self.virtual_piece_len
            }
        } else {
            self.virtual_piece_len
        }
    }

    #[inline]
    pub fn real_piece_len_at(&self, real_idx: usize) -> usize {
        if real_idx == self.num_real_pieces.saturating_sub(1) {
            let rem = (self.total_length % self.real_piece_len as u64) as usize;
            if rem > 0 {
                rem
            } else {
                self.real_piece_len
            }
        } else {
            self.real_piece_len
        }
    }

    #[inline]
    pub fn real_to_virtual_range(&self, real_idx: usize) -> Range<usize> {
        let start = real_idx * self.ratio;
        let end = (start + self.ratio).min(self.num_virtual_pieces);
        start..end
    }

    /// Translates internal virtual coordinates (v_idx, v_offset, len) to wire coordinates using u64 to avoid 32-bit overflow.
    #[inline]
    pub fn to_wire_request(&self, v_idx: usize, v_offset: usize, len: usize) -> (u32, u32, u32) {
        let global_pos = (v_idx as u64) * (self.virtual_piece_len as u64) + v_offset as u64;
        let real_piece_u64 = self.real_piece_len as u64;
        let real_idx = (global_pos / real_piece_u64) as u32;
        let real_offset = (global_pos % real_piece_u64) as u32;
        (real_idx, real_offset, len as u32)
    }

    /// Translates wire coordinates (real_idx, real_offset) back to virtual coordinates using u64 to avoid 32-bit overflow.
    #[inline]
    pub fn from_wire_block(&self, real_idx: u32, real_offset: u32) -> (usize, usize) {
        let global_pos = (real_idx as u64) * (self.real_piece_len as u64) + real_offset as u64;
        let v_piece_u64 = self.virtual_piece_len as u64;
        let v_idx = (global_pos / v_piece_u64) as usize;
        let v_offset = (global_pos % v_piece_u64) as usize;
        (v_idx, v_offset)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_beyond_4gib_without_overflow() {
        let mapper = PieceMapper::new(8 * 1024 * 1024 * 1024, 4 * 1024 * 1024, true);
        let v_idx = 10_000; // 5 GiB offset at 512 KiB virtual pieces
        let (real_idx, real_off, len) = mapper.to_wire_request(v_idx, 16384, 16384);
        assert_eq!(len, 16384);
        let (round_v, round_off) = mapper.from_wire_block(real_idx, real_off);
        assert_eq!(round_v, v_idx);
        assert_eq!(round_off, 16384);
    }
}
