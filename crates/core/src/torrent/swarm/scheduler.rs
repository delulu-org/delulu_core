use std::collections::HashMap;

use super::piece_buffer::PieceBuffer;

pub const BLOCK_SIZE: usize = 16 * 1024;
pub const SPEED_THRESHOLD: usize = 3 * BLOCK_SIZE; // 48 KB/s
pub const DEFAULT_LOOKAHEAD_BUFFER: usize = 15 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct Selection {
    pub id: usize,
    pub from: usize,
    pub to: usize,
    pub offset: usize,
    pub priority: usize,
    pub read_from: usize,
    pub select_to: usize,
}

impl Selection {
    pub fn new(
        id: usize,
        from: usize,
        to: usize,
        priority: usize,
        lookahead_pieces: Option<usize>,
    ) -> Self {
        let select_to = if let Some(buf_pieces) = lookahead_pieces {
            to.min(from + buf_pieces)
        } else {
            to
        };

        Self {
            id,
            from,
            to,
            offset: 0,
            priority,
            read_from: from,
            select_to,
        }
    }

    pub fn update_cursor(&mut self, current_piece: usize, lookahead_pieces: Option<usize>) {
        self.read_from = current_piece;
        if let Some(buf_pieces) = lookahead_pieces {
            self.select_to = self.to.min(current_piece + buf_pieces);
        } else {
            self.select_to = self.to;
        }
    }
}

pub struct DeluluScheduler;

impl DeluluScheduler {
    #[inline]
    pub fn calculate_pipeline_size(unchoked_peers: usize) -> usize {
        let unchoked = unchoked_peers as f64;
        let normal_range = 1.0 - (0.0_f64).max((1.0_f64).min((unchoked - 1.0) / 29.0));
        (45.0 * normal_range.powi(4) + 5.0).round() as usize
    }

    #[inline]
    pub fn calculate_lookahead_pieces(virtual_piece_len: usize, buffer_bytes: Option<usize>) -> usize {
        let buf = buffer_bytes.unwrap_or(DEFAULT_LOOKAHEAD_BUFFER);
        (buf / virtual_piece_len.max(1)).max(1)
    }

    pub fn try_hotswap(
        current_wire_id: usize,
        current_wire_speed: usize,
        piece: &mut PieceBuffer,
        piece_reservations: &mut [Option<usize>],
        peer_speeds: &HashMap<usize, usize>,
        is_critical: bool,
    ) -> Option<(usize, Vec<usize>)> {
        if current_wire_speed < BLOCK_SIZE {
            return None;
        }

        let mut slowest_victim: Option<usize> = None;
        let mut min_speed = usize::MAX;

        for (idx, &res) in piece_reservations.iter().enumerate() {
            if let Some(other_id) = res {
                if other_id != current_wire_id && !piece.has(idx) {
                    let other_speed = peer_speeds.get(&other_id).copied().unwrap_or(0);
                    let should_hotswap = if is_critical {
                        other_speed < current_wire_speed && other_speed <= min_speed
                    } else {
                        other_speed < SPEED_THRESHOLD
                            && 2 * other_speed <= current_wire_speed
                            && other_speed <= min_speed
                    };

                    if should_hotswap {
                        slowest_victim = Some(other_id);
                        min_speed = other_speed;
                    }
                }
            }
        }

        if let Some(victim_id) = slowest_victim {
            let mut freed = Vec::new();
            for (idx, res) in piece_reservations.iter_mut().enumerate() {
                if *res == Some(victim_id) && !piece.has(idx) {
                    *res = None;
                    piece.cancel(idx);
                    piece.reset_partial(idx);
                    freed.push(idx);
                }
            }
            Some((victim_id, freed))
        } else {
            None
        }
    }
}
