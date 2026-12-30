use anyhow::Result;
use bytes::Bytes;
use parking_lot::RwLock;
use std::collections::HashSet;
use std::sync::Arc;
use tokio::sync::broadcast;

use super::mapper::{PieceMapper, BLOCK_SIZE};
use super::piece_buffer::{BlockArrival, PartialArrival, PieceBuffer};
use super::scheduler::{Selection, DeluluScheduler, DEFAULT_LOOKAHEAD_BUFFER};
use super::storage::StorageManager;

pub const STREAM_CHUNK_SIZE: usize = 64 * 1024;

pub struct LocklessFileStream {
    storage: StorageManager,
    mapper: PieceMapper,
    pieces: Arc<RwLock<Vec<PieceBuffer>>>,
    block_rx: broadcast::Receiver<BlockArrival>,
    partial_rx: broadcast::Receiver<PartialArrival>,
    selections: Arc<RwLock<Vec<Selection>>>,
    update_notify: Arc<tokio::sync::Notify>,
    critical_pieces: Option<Arc<RwLock<HashSet<usize>>>>,
    #[allow(dead_code)]
    global_start: u64,
    global_end: u64,
    current_pos: u64,
    current_v_piece: usize,
    selection_id: usize,
    piece_cache: Option<(usize, Bytes)>,
    lookahead_bytes: usize,
}

impl LocklessFileStream {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        storage: StorageManager,
        mapper: PieceMapper,
        pieces: Arc<RwLock<Vec<PieceBuffer>>>,
        block_rx: broadcast::Receiver<BlockArrival>,
        partial_rx: broadcast::Receiver<PartialArrival>,
        selections: Arc<RwLock<Vec<Selection>>>,
        update_notify: Arc<tokio::sync::Notify>,
        critical_pieces: Option<Arc<RwLock<HashSet<usize>>>>,
        start: u64,
        end: u64,
        selection_id: usize,
    ) -> Self {
        let start_v_piece = (start / mapper.virtual_piece_len as u64) as usize;
        storage.lock_piece(start_v_piece);

        if let Some(ref crit) = critical_pieces {
            let mut c = crit.write();
            for i in 0..4 {
                c.insert(start_v_piece + i);
            }
        }

        Self {
            storage,
            mapper,
            pieces,
            block_rx,
            partial_rx,
            selections,
            update_notify,
            critical_pieces,
            global_start: start,
            global_end: end,
            current_pos: start,
            current_v_piece: start_v_piece,
            selection_id,
            piece_cache: None,
            lookahead_bytes: DEFAULT_LOOKAHEAD_BUFFER,
        }
    }

    pub fn with_lookahead(mut self, bytes: usize) -> Self {
        self.lookahead_bytes = bytes;
        self
    }

    fn advance_pos(&mut self, bytes_read: usize) {
        self.current_pos += bytes_read as u64;
        let next_v_piece = (self.current_pos / self.mapper.virtual_piece_len as u64) as usize;
        if next_v_piece != self.current_v_piece {
            self.storage.unlock_piece(self.current_v_piece);
            self.storage.lock_piece(next_v_piece);

            if let Some(ref crit) = self.critical_pieces {
                let mut c = crit.write();
                c.remove(&self.current_v_piece);
                for i in 0..4 {
                    c.insert(next_v_piece + i);
                }
            }

            self.current_v_piece = next_v_piece;

            // If an earlier probe left `next_v_piece` in playhead-ordered mode, re-align its
            // request head to our entry block so sequential playback never stalls on skipped head blocks.
            let next_offset = (self.current_pos % self.mapper.virtual_piece_len as u64) as usize;
            if let Some(pb) = self.pieces.write().get_mut(next_v_piece) {
                pb.install_playhead(next_offset / BLOCK_SIZE);
            }

            let lookahead = if self.lookahead_bytes == 0 {
                None
            } else {
                Some(DeluluScheduler::calculate_lookahead_pieces(
                    self.mapper.virtual_piece_len,
                    Some(self.lookahead_bytes),
                ))
            };
            let mut selections = self.selections.write();
            if let Some(sel) = selections.iter_mut().find(|s| s.id == self.selection_id) {
                sel.update_cursor(next_v_piece, lookahead);
                self.update_notify.notify_one();
            }
        }
    }

    fn check_piece_buffer(&self, v_piece: usize, v_offset: usize, remaining: usize) -> Option<Bytes> {
        let block_idx = v_offset / BLOCK_SIZE;
        let block_rel = v_offset % BLOCK_SIZE;
        let pieces = self.pieces.read();
        pieces
            .get(v_piece)
            .and_then(|p| p.available(block_idx, block_rel, remaining))
    }

    fn loaded_piece(&mut self, v_piece: usize) -> Option<Bytes> {
        if let Some((idx, ref buf)) = self.piece_cache {
            if idx == v_piece {
                return Some(buf.clone());
            }
        }
        let buf = self.storage.get_virtual_piece(v_piece)?;
        if self.storage.is_virtual_committed(v_piece) {
            self.piece_cache = Some((v_piece, buf.clone()));
        }
        Some(buf)
    }

    fn heal_stranded_piece(&self, v_piece: usize) {
        let needs_heal = {
            let pieces = self.pieces.read();
            pieces.get(v_piece).is_some_and(|p| p.flushed)
                && !self.storage.has_in_circular(v_piece)
                && self.storage.get_virtual_piece(v_piece).is_none()
        };
        if !needs_heal {
            return;
        }
        self.storage.reset_virtual_range(&(v_piece..v_piece + 1));
        if let Some(p) = self.pieces.write().get_mut(v_piece) {
            if p.flushed && self.storage.get_virtual_piece(v_piece).is_none() {
                *p = PieceBuffer::new(self.mapper.virtual_piece_len_at(v_piece));
                self.update_notify.notify_one();
            }
        }
    }

    pub async fn next_chunk(&mut self) -> Result<Option<Bytes>> {
        if self.current_pos > self.global_end {
            return Ok(None);
        }

        // Clamped to STREAM_CHUNK_SIZE before casting to usize so >4 GiB open-ended
        // streams on 32-bit Android (armv7) never truncate `remaining`.
        let remaining = (self.global_end - self.current_pos + 1).min(STREAM_CHUNK_SIZE as u64) as usize;
        let v_piece = self.current_v_piece;
        let v_offset = (self.current_pos % self.mapper.virtual_piece_len as u64) as usize;

        self.storage.lock_piece(v_piece);

        if let Some(piece_bytes) = self.loaded_piece(v_piece) {
            if v_offset < piece_bytes.len() {
                let slice_len = (piece_bytes.len() - v_offset).min(remaining);
                let chunk = piece_bytes.slice(v_offset..v_offset + slice_len);
                self.advance_pos(slice_len);
                return Ok(Some(chunk));
            }
        }

        if let Some(chunk) = self.check_piece_buffer(v_piece, v_offset, remaining) {
            self.advance_pos(chunk.len());
            return Ok(Some(chunk));
        }

        self.heal_stranded_piece(v_piece);

        if let Some(ref crit) = self.critical_pieces {
            let mut c = crit.write();
            for i in 0..4 {
                c.insert(v_piece + i);
            }
            drop(c);
            self.update_notify.notify_one();
        }

        loop {
            if let Some(piece_bytes) = self.loaded_piece(v_piece) {
                if v_offset < piece_bytes.len() {
                    let slice_len = (piece_bytes.len() - v_offset).min(remaining);
                    let chunk = piece_bytes.slice(v_offset..v_offset + slice_len);
                    self.advance_pos(slice_len);
                    return Ok(Some(chunk));
                }
            }

            if let Some(chunk) = self.check_piece_buffer(v_piece, v_offset, remaining) {
                self.advance_pos(chunk.len());
                return Ok(Some(chunk));
            }

            tokio::select! {
                res = self.block_rx.recv() => {
                    match res {
                        Ok(block) => {
                            if block.v_idx == v_piece {
                                let block_start = block.v_offset;
                                let block_end = block_start + block.data.len();

                                if v_offset >= block_start && v_offset < block_end {
                                    let rel_offset = v_offset - block_start;
                                    let avail = block.data.len() - rel_offset;
                                    let slice_len = avail.min(remaining);
                                    let chunk = block.data.slice(rel_offset..rel_offset + slice_len);
                                    self.advance_pos(slice_len);
                                    return Ok(Some(chunk));
                                }
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => {
                            if let Some(piece_bytes) = self.loaded_piece(v_piece) {
                                if v_offset < piece_bytes.len() {
                                    let slice_len = (piece_bytes.len() - v_offset).min(remaining);
                                    let chunk = piece_bytes.slice(v_offset..v_offset + slice_len);
                                    self.advance_pos(slice_len);
                                    return Ok(Some(chunk));
                                }
                            }
                            if let Some(chunk) = self.check_piece_buffer(v_piece, v_offset, remaining) {
                                self.advance_pos(chunk.len());
                                return Ok(Some(chunk));
                            }
                        }
                        Err(broadcast::error::RecvError::Closed) => {
                            return Ok(None);
                        }
                    }
                }
                res = async {
                    loop {
                        match self.partial_rx.recv().await {
                            Ok(pa) if pa.v_idx != v_piece => continue,
                            other => break other,
                        }
                    }
                } => {
                    match res {
                        Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(broadcast::error::RecvError::Closed) => return Ok(None),
                    }
                }
            }
        }
    }
}

impl Drop for LocklessFileStream {
    fn drop(&mut self) {
        self.storage.unlock_piece(self.current_v_piece);
        if let Some(ref crit) = self.critical_pieces {
            let mut c = crit.write();
            for i in 0..4 {
                c.remove(&(self.current_v_piece + i));
            }
        }
        self.selections.write().retain(|s| s.id != self.selection_id);
        self.update_notify.notify_one();
    }
}
