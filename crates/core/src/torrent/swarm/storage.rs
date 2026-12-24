use anyhow::{anyhow, Result};
use bitvec::prelude::*;
use bytes::Bytes;
use parking_lot::RwLock;
use sha1::{Digest, Sha1};
use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;
use tracing::warn;

use super::mapper::PieceMapper;
use super::metainfo::Torrent;

#[cfg(any(target_os = "android", target_os = "ios"))]
pub const DEFAULT_RAM_ONLY_CACHE_BYTES: usize = 24 * 1024 * 1024;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub const DEFAULT_RAM_ONLY_CACHE_BYTES: usize = 45 * 1024 * 1024;

#[cfg(any(target_os = "android", target_os = "ios"))]
pub const DEFAULT_INFLIGHT_CACHE_BYTES: usize = 16 * 1024 * 1024;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub const DEFAULT_INFLIGHT_CACHE_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone)]
#[allow(dead_code)]
struct CircularSlot {
    idx: usize,
    data: Bytes,
    atime: Instant,
    committed: bool,
}

#[derive(Debug)]
pub struct CircularStorage {
    max_bytes: usize,
    current_bytes: usize,
    slots: HashMap<usize, CircularSlot>,
    locked_pieces: HashSet<usize>,
}

impl CircularStorage {
    pub fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            current_bytes: 0,
            slots: HashMap::new(),
            locked_pieces: HashSet::new(),
        }
    }

    pub fn lock_piece(&mut self, idx: usize) {
        self.locked_pieces.insert(idx);
    }

    pub fn unlock_piece(&mut self, idx: usize) {
        self.locked_pieces.remove(&idx);
    }

    pub fn is_locked(&self, idx: usize) -> bool {
        self.locked_pieces.contains(&idx)
    }

    pub fn get(&mut self, idx: usize) -> Option<Bytes> {
        if let Some(slot) = self.slots.get_mut(&idx) {
            slot.atime = Instant::now();
            Some(slot.data.clone())
        } else {
            None
        }
    }

    pub fn has(&self, idx: usize) -> bool {
        self.slots.contains_key(&idx)
    }

    pub fn put(&mut self, idx: usize, data: Bytes, selected_ranges: &[(usize, usize)]) -> bool {
        let mut evicted = Vec::new();
        self.put_collecting(idx, data, selected_ranges, &mut evicted)
    }

    fn put_collecting(
        &mut self,
        idx: usize,
        data: Bytes,
        selected_ranges: &[(usize, usize)],
        evicted: &mut Vec<usize>,
    ) -> bool {
        let piece_len = data.len();

        if let Some(slot) = self.slots.get_mut(&idx) {
            self.current_bytes = self.current_bytes.saturating_sub(slot.data.len()) + piece_len;
            slot.data = data;
            slot.atime = Instant::now();
            slot.committed = false;
            return true;
        }

        if self.slots.is_empty() && piece_len > self.max_bytes {
            return false;
        }

        while self.current_bytes + piece_len > self.max_bytes && !self.slots.is_empty() {
            let mut oldest_unselected: Option<(usize, Instant)> = None;
            let mut oldest_selected: Option<(usize, Instant)> = None;

            for (p_idx, slot) in &self.slots {
                if !slot.committed || self.locked_pieces.contains(p_idx) {
                    continue;
                }
                let is_selected = selected_ranges
                    .iter()
                    .any(|(from, to)| *p_idx >= *from && *p_idx <= *to);
                if is_selected {
                    if oldest_selected.is_none() || slot.atime < oldest_selected.unwrap().1 {
                        oldest_selected = Some((*p_idx, slot.atime));
                    }
                } else if oldest_unselected.is_none() || slot.atime < oldest_unselected.unwrap().1 {
                    oldest_unselected = Some((*p_idx, slot.atime));
                }
            }

            match oldest_unselected.or(oldest_selected).map(|(p, _)| p) {
                Some(evict_idx) => {
                    if let Some(removed) = self.slots.remove(&evict_idx) {
                        self.current_bytes = self.current_bytes.saturating_sub(removed.data.len());
                        evicted.push(evict_idx);
                    }
                }
                None => return false,
            }
        }

        if self.current_bytes + piece_len > self.max_bytes {
            return false;
        }

        self.current_bytes += piece_len;
        self.slots.insert(
            idx,
            CircularSlot {
                idx,
                data,
                atime: Instant::now(),
                committed: false,
            },
        );
        true
    }

    pub fn put_evicting_furthest(
        &mut self,
        idx: usize,
        data: Bytes,
        selected_ranges: &[(usize, usize)],
    ) -> (bool, Vec<usize>) {
        let mut evicted = Vec::new();
        if self.put_collecting(idx, data.clone(), selected_ranges, &mut evicted) {
            return (true, evicted);
        }
        let piece_len = data.len();
        if piece_len > self.max_bytes {
            return (false, evicted);
        }
        let in_selected = |p: usize| selected_ranges.iter().any(|(from, to)| p >= *from && p <= *to);
        let idx_selected = in_selected(idx);
        while self.current_bytes + piece_len > self.max_bytes {
            // Only evict unlocked slots that are less urgent than `idx` (outside selected ranges, or higher index ahead of playhead)
            let victim = self
                .slots
                .keys()
                .copied()
                .filter(|&p| {
                    !self.locked_pieces.contains(&p)
                        && ((idx_selected && !in_selected(p)) || p > idx)
                })
                .max();
            let Some(evict_idx) = victim else {
                break;
            };
            if let Some(removed) = self.slots.remove(&evict_idx) {
                self.current_bytes = self.current_bytes.saturating_sub(removed.data.len());
                evicted.push(evict_idx);
            }
        }
        if self.put_collecting(idx, data, selected_ranges, &mut evicted) {
            (true, evicted)
        } else {
            (false, evicted)
        }
    }

    pub fn drop_slot(&mut self, idx: usize) {
        if let Some(removed) = self.slots.remove(&idx) {
            self.current_bytes = self.current_bytes.saturating_sub(removed.data.len());
        }
    }

    pub fn clear(&mut self) {
        self.slots.clear();
        self.locked_pieces.clear();
        self.current_bytes = 0;
    }

    pub fn len_bytes(&self) -> usize {
        self.current_bytes
    }

    pub fn mark_committed(&mut self, idx: usize) {
        if let Some(slot) = self.slots.get_mut(&idx) {
            slot.committed = true;
        }
    }
}

#[cfg(windows)]
fn mark_sparse(file: &fs::File) -> std::io::Result<()> {
    use std::os::windows::io::AsRawHandle;

    #[link(name = "kernel32")]
    extern "system" {
        fn DeviceIoControl(
            h_device: *mut core::ffi::c_void,
            dw_io_control_code: u32,
            lp_in_buffer: *mut core::ffi::c_void,
            n_in_buffer_size: u32,
            lp_out_buffer: *mut core::ffi::c_void,
            n_out_buffer_size: u32,
            lp_bytes_returned: *mut u32,
            lp_overlapped: *mut core::ffi::c_void,
        ) -> i32;
    }

    const FSCTL_SET_SPARSE: u32 = 0x0009_00C4;
    let mut returned = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            FSCTL_SET_SPARSE,
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            0,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(not(windows))]
fn mark_sparse(_file: &fs::File) -> std::io::Result<()> {
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PunchOutcome {
    Punched,
    Unsupported,
}

#[cfg(windows)]
fn punch_hole(file: &fs::File, offset: u64, len: u64) -> std::io::Result<PunchOutcome> {
    use std::os::windows::io::AsRawHandle;

    if len == 0 {
        return Ok(PunchOutcome::Punched);
    }
    let Some(end) = offset.checked_add(len) else {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "punch offset overflow"));
    };
    let (Ok(start_i64), Ok(end_i64)) = (i64::try_from(offset), i64::try_from(end)) else {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "punch offset exceeds i64::MAX"));
    };

    #[repr(C)]
    struct FileZeroDataInformation {
        file_offset: i64,
        beyond_final_zero: i64,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn DeviceIoControl(
            h_device: *mut core::ffi::c_void,
            dw_io_control_code: u32,
            lp_in_buffer: *mut core::ffi::c_void,
            n_in_buffer_size: u32,
            lp_out_buffer: *mut core::ffi::c_void,
            n_out_buffer_size: u32,
            lp_bytes_returned: *mut u32,
            lp_overlapped: *mut core::ffi::c_void,
        ) -> i32;
    }

    const FSCTL_SET_ZERO_DATA: u32 = 0x0009_80C8;
    const ERROR_INVALID_FUNCTION: i32 = 1;
    const ERROR_NOT_SUPPORTED: i32 = 50;
    const ERROR_USER_MAPPED_FILE: i32 = 1224;

    let mut info = FileZeroDataInformation {
        file_offset: start_i64,
        beyond_final_zero: end_i64,
    };
    let mut returned = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            FSCTL_SET_ZERO_DATA,
            (&mut info as *mut FileZeroDataInformation).cast(),
            std::mem::size_of::<FileZeroDataInformation>() as u32,
            std::ptr::null_mut(),
            0,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    if ok != 0 {
        return Ok(PunchOutcome::Punched);
    }
    let err = std::io::Error::last_os_error();
    match err.raw_os_error() {
        Some(ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED | ERROR_USER_MAPPED_FILE) => {
            Ok(PunchOutcome::Unsupported)
        }
        _ => Err(err),
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn punch_hole(file: &fs::File, offset: u64, len: u64) -> std::io::Result<PunchOutcome> {
    use std::os::unix::io::AsRawFd;

    if len == 0 {
        return Ok(PunchOutcome::Punched);
    }
    let (Ok(off), Ok(sz)) = (i64::try_from(offset), i64::try_from(len)) else {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "punch offset exceeds i64::MAX"));
    };
    let res = unsafe {
        libc::fallocate64(
            file.as_raw_fd(),
            libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
            off,
            sz,
        )
    };
    if res == 0 {
        return Ok(PunchOutcome::Punched);
    }
    let err = std::io::Error::last_os_error();
    match err.raw_os_error() {
        Some(e) if e == libc::EOPNOTSUPP || e == libc::ENOTSUP || e == libc::ENOSYS => {
            Ok(PunchOutcome::Unsupported)
        }
        _ => Err(err),
    }
}

#[cfg(target_vendor = "apple")]
fn punch_hole(file: &fs::File, offset: u64, len: u64) -> std::io::Result<PunchOutcome> {
    use std::os::unix::io::AsRawFd;

    if len == 0 {
        return Ok(PunchOutcome::Punched);
    }
    let fd = file.as_raw_fd();
    let mut statfs_buf: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatfs(fd, &mut statfs_buf) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let block = u64::try_from(statfs_buf.f_bsize).unwrap_or(4096).max(4096);
    let start = offset.div_ceil(block).saturating_mul(block);
    let end = (offset.saturating_add(len) / block).saturating_mul(block);
    if end <= start {
        return Ok(PunchOutcome::Punched);
    }
    let (Ok(fp_off), Ok(fp_len)) = (i64::try_from(start), i64::try_from(end - start)) else {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "punch offset exceeds i64::MAX"));
    };
    let mut hole = libc::fpunchhole_t {
        fp_flags: 0,
        reserved: 0,
        fp_offset: fp_off,
        fp_length: fp_len,
    };
    if unsafe { libc::fcntl(fd, libc::F_PUNCHHOLE, &mut hole) } == 0 {
        return Ok(PunchOutcome::Punched);
    }
    let err = std::io::Error::last_os_error();
    match err.raw_os_error() {
        Some(e) if e == libc::EOPNOTSUPP || e == libc::ENOTSUP || e == libc::ENOSYS => {
            Ok(PunchOutcome::Unsupported)
        }
        _ => Err(err),
    }
}

#[cfg(not(any(windows, target_os = "linux", target_os = "android", target_vendor = "apple")))]
fn punch_hole(_file: &fs::File, _offset: u64, _len: u64) -> std::io::Result<PunchOutcome> {
    Ok(PunchOutcome::Unsupported)
}

#[cfg(windows)]
fn write_all_at(file: &fs::File, mut buf: &[u8], mut offset: u64) -> std::io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !buf.is_empty() {
        match file.seek_write(buf, offset) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "failed to write whole buffer",
                ))
            }
            Ok(n) => {
                buf = &buf[n..];
                offset += n as u64;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[cfg(windows)]
fn read_exact_at(file: &fs::File, mut buf: &mut [u8], mut offset: u64) -> std::io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !buf.is_empty() {
        match file.seek_read(buf, offset) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "failed to fill whole buffer",
                ))
            }
            Ok(n) => {
                buf = &mut buf[n..];
                offset += n as u64;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[cfg(unix)]
fn write_all_at(file: &fs::File, buf: &[u8], offset: u64) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;
    file.write_all_at(buf, offset)
}

#[cfg(unix)]
fn read_exact_at(file: &fs::File, buf: &mut [u8], offset: u64) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;
    file.read_exact_at(buf, offset)
}

#[derive(Debug)]
pub struct DiskStorage {
    cache_dir: PathBuf,
    torrent: Torrent,
    handles: RwLock<HashMap<usize, Arc<fs::File>>>,
}

impl DiskStorage {
    pub fn new<P: AsRef<Path>>(cache_dir: P, torrent: Torrent) -> Result<Self> {
        let path = cache_dir.as_ref().to_path_buf();
        fs::create_dir_all(&path)?;
        super::cache::touch(&path);
        Ok(Self {
            cache_dir: path,
            torrent,
            handles: RwLock::new(HashMap::new()),
        })
    }

    fn open_file(&self, file_idx: usize, create: bool) -> Result<Arc<fs::File>> {
        if let Some(file) = self.handles.read().get(&file_idx) {
            return Ok(Arc::clone(file));
        }

        let file_path = self.cache_dir.join(format!("{file_idx}"));
        if !create && !file_path.exists() {
            return Err(anyhow!("File chunk not found on disk: {:?}", file_path));
        }

        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(create)
            .truncate(false)
            .open(&file_path)?;
        let _ = mark_sparse(&file);
        let arc = Arc::new(file);

        let mut handles = self.handles.write();
        Ok(Arc::clone(handles.entry(file_idx).or_insert(arc)))
    }

    pub fn clear_handles(&self) {
        self.handles.write().clear();
    }

    pub fn write_virtual_piece(&self, mapper: &PieceMapper, v_idx: usize, data: &[u8]) -> Result<()> {
        let byte_start = (v_idx as u64) * (mapper.virtual_piece_len as u64);
        let byte_end = byte_start + data.len() as u64;

        for (file_idx, f) in self.torrent.files.iter().enumerate() {
            let f_start = f.offset;
            let f_end = f.offset + f.length;

            let span_start = byte_start.max(f_start);
            let span_end = byte_end.min(f_end);

            if span_start < span_end {
                let piece_offset = (span_start - byte_start) as usize;
                let write_len = (span_end - span_start) as usize;
                let file_offset = span_start - f_start;

                let file = self.open_file(file_idx, true)?;
                write_all_at(&file, &data[piece_offset..piece_offset + write_len], file_offset)?;
            }
        }
        Ok(())
    }

    /// Release allocated blocks on disk for a verified real piece by punching a sparse zero hole.
    pub fn punch_real_piece(&self, mapper: &PieceMapper, real_idx: usize) -> Result<PunchOutcome> {
        let byte_start = (real_idx as u64).saturating_mul(mapper.real_piece_len as u64);
        let byte_end = byte_start
            .saturating_add(mapper.real_piece_len as u64)
            .min(mapper.total_length);

        for (file_idx, f) in self.torrent.files.iter().enumerate() {
            let f_start = f.offset;
            let f_end = f.offset + f.length;
            let span_start = byte_start.max(f_start);
            let span_end = byte_end.min(f_end);

            if span_start < span_end {
                let file_offset = span_start - f_start;
                let punch_len = span_end - span_start;
                let file_path = self.cache_dir.join(format!("{file_idx}"));
                if !self.handles.read().contains_key(&file_idx) && !file_path.exists() {
                    continue;
                }
                let file = self.open_file(file_idx, false)?;
                if punch_hole(&file, file_offset, punch_len)? == PunchOutcome::Unsupported {
                    return Ok(PunchOutcome::Unsupported);
                }
            }
        }
        Ok(PunchOutcome::Punched)
    }

    pub fn has_file_coverage(&self, byte_start: u64, len: usize) -> bool {
        let end = byte_start.saturating_add(len as u64);
        for (file_idx, f) in self.torrent.files.iter().enumerate() {
            let f_start = f.offset;
            let f_end = f.offset + f.length;
            let span_start = byte_start.max(f_start);
            let span_end = end.min(f_end);
            if span_start < span_end {
                let needed_end = span_end - f_start;
                let file_len = if let Some(file) = self.handles.read().get(&file_idx) {
                    file.metadata().map(|m| m.len()).unwrap_or(0)
                } else {
                    std::fs::metadata(self.cache_dir.join(format!("{file_idx}")))
                        .map(|m| m.len())
                        .unwrap_or(0)
                };
                if file_len < needed_end {
                    return false;
                }
            }
        }
        true
    }

    pub fn read_range(&self, start: u64, len: usize) -> Result<Vec<u8>> {
        let mut out = vec![0u8; len];
        let mut bytes_read = 0;
        let end = start + len as u64;

        for (file_idx, f) in self.torrent.files.iter().enumerate() {
            let f_start = f.offset;
            let f_end = f.offset + f.length;

            let span_start = (start + bytes_read as u64).max(f_start);
            let span_end = end.min(f_end);

            if span_start < span_end {
                let read_len = (span_end - span_start) as usize;
                let file_offset = span_start - f_start;

                let file = self.open_file(file_idx, false)?;
                read_exact_at(&file, &mut out[bytes_read..bytes_read + read_len], file_offset)?;
                bytes_read += read_len;
            }
        }
        Ok(out)
    }
}

#[derive(Debug, Clone, Copy)]
pub struct StorageOptions {
    pub circular_max_bytes: usize,
    pub keep_committed_in_ram: bool,
}

impl StorageOptions {
    pub fn for_settings(cache_size: u64, circular_bytes: u64, memory_cache_bytes: u64) -> Self {
        if cache_size == 0 {
            let ring = if circular_bytes == 0 {
                DEFAULT_RAM_ONLY_CACHE_BYTES as u64
            } else {
                circular_bytes
            };
            Self {
                circular_max_bytes: (ring.min(usize::MAX as u64)) as usize,
                keep_committed_in_ram: true,
            }
        } else {
            let mem = (memory_cache_bytes.min(usize::MAX as u64)) as usize;
            Self {
                circular_max_bytes: mem.saturating_add(DEFAULT_INFLIGHT_CACHE_BYTES),
                keep_committed_in_ram: memory_cache_bytes > 0,
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct StorageManager {
    circular: Arc<RwLock<CircularStorage>>,
    disk: Option<Arc<DiskStorage>>,
    mapper: PieceMapper,
    expected_real_hashes: Vec<[u8; 20]>,
    pub committed_virtual_pieces: Arc<RwLock<BitVec<u8, Msb0>>>,
    options: StorageOptions,
    bitfield_path: Option<PathBuf>,
    last_bitfield_write: Arc<parking_lot::Mutex<Instant>>,
}

impl StorageManager {
    pub fn new(
        mapper: PieceMapper,
        expected_real_hashes: Vec<[u8; 20]>,
        options: StorageOptions,
        disk_cache_dir: Option<PathBuf>,
        torrent: Option<Torrent>,
    ) -> Self {
        let disk = if let (Some(dir), Some(tor)) = (disk_cache_dir, torrent) {
            DiskStorage::new(dir, tor).ok().map(Arc::new)
        } else {
            None
        };

        let num_virtual = mapper.num_virtual_pieces;
        let bitfield_path = disk.as_ref().map(|d| d.cache_dir.join("bitfield"));
        Self {
            circular: Arc::new(RwLock::new(CircularStorage::new(
                options.circular_max_bytes,
            ))),
            disk,
            mapper,
            expected_real_hashes,
            committed_virtual_pieces: Arc::new(RwLock::new(bitvec![u8, Msb0; 0; num_virtual])),
            options,
            bitfield_path,
            last_bitfield_write: Arc::new(parking_lot::Mutex::new(
                Instant::now() - std::time::Duration::from_secs(10),
            )),
        }
    }

    pub fn cache_dir(&self) -> Option<&Path> {
        self.disk.as_ref().map(|d| d.cache_dir.as_path())
    }

    pub fn load_bitfield(&self) -> Option<BitVec<u8, Msb0>> {
        let path = self.bitfield_path.as_ref()?;
        let bytes = fs::read(path).ok()?;
        let mut bits = BitVec::<u8, Msb0>::from_vec(bytes);
        let expected = self.expected_real_hashes.len();
        if bits.len() < expected {
            bits.resize(expected, false);
        }
        bits.truncate(expected);
        Some(bits)
    }

    pub fn persist_bitfield(&self, bits: &BitVec<u8, Msb0>, force: bool) {
        let Some(path) = self.bitfield_path.as_ref() else {
            return;
        };
        {
            let mut last = self.last_bitfield_write.lock();
            let now = Instant::now();
            if !force && now.duration_since(*last) < std::time::Duration::from_secs(2) {
                return;
            }
            *last = now;
        }

        let tmp = path.with_extension("tmp");
        if fs::write(&tmp, bits.as_raw_slice()).is_ok() {
            if let Err(err) = fs::rename(&tmp, path) {
                warn!("could not replace {}: {}", path.display(), err);
                let _ = fs::remove_file(&tmp);
            }
        }
    }

    pub fn mark_virtual_committed(&self, v_idx: usize) {
        let mut bits = self.committed_virtual_pieces.write();
        if v_idx < bits.len() {
            bits.set(v_idx, true);
        }
    }

    pub fn clear_cache(&self) {
        self.circular.write().clear();
        if let Some(ref d) = self.disk {
            d.clear_handles();
        }
    }

    pub fn cache_bytes(&self) -> usize {
        self.circular.read().len_bytes()
    }

    pub fn lock_piece(&self, v_idx: usize) {
        self.circular.write().lock_piece(v_idx);
    }

    pub fn unlock_piece(&self, v_idx: usize) {
        self.circular.write().unlock_piece(v_idx);
    }

    pub fn is_range_locked(&self, v_range: &std::ops::Range<usize>) -> bool {
        let circ = self.circular.read();
        v_range.clone().any(|v| circ.is_locked(v))
    }

    pub fn punch_real_piece(&self, real_idx: usize) -> Result<PunchOutcome> {
        let Some(ref d) = self.disk else {
            return Ok(PunchOutcome::Unsupported);
        };
        d.punch_real_piece(&self.mapper, real_idx)
    }

    pub fn get_virtual_piece(&self, v_idx: usize) -> Option<Bytes> {
        if let Some(buf) = self.circular.write().get(v_idx) {
            return Some(buf);
        }
        if self
            .committed_virtual_pieces
            .read()
            .get(v_idx)
            .as_deref()
            .copied()
            .unwrap_or(false)
        {
            if let Some(ref d) = self.disk {
                let start = (v_idx as u64) * (self.mapper.virtual_piece_len as u64);
                let len = self.mapper.virtual_piece_len_at(v_idx);
                if let Ok(bytes) = d.read_range(start, len) {
                    return Some(Bytes::from(bytes));
                }
            }
        }
        None
    }

    pub fn is_virtual_committed(&self, v_idx: usize) -> bool {
        self.committed_virtual_pieces
            .read()
            .get(v_idx)
            .as_deref()
            .copied()
            .unwrap_or(false)
    }

    pub fn has_disk(&self) -> bool {
        self.disk.is_some()
    }

    pub fn has_real_piece_on_disk(&self, real_idx: usize) -> bool {
        let Some(ref d) = self.disk else {
            return false;
        };
        let start = (real_idx as u64).saturating_mul(self.mapper.real_piece_len as u64);
        let len = self.mapper.real_piece_len_at(real_idx);
        d.has_file_coverage(start, len)
    }

    pub fn has_in_circular(&self, v_idx: usize) -> bool {
        self.circular.read().has(v_idx)
    }

    pub fn get_real_block(&self, real_idx: usize, begin: u32, length: u32) -> Option<Bytes> {
        let real_piece_len = self.mapper.real_piece_len as u64;
        let global_start = real_idx as u64 * real_piece_len + begin as u64;
        let length = length as usize;
        if length == 0 {
            return None;
        }

        let req_start = global_start;
        let req_end = global_start + length as u64;
        let v_range = self.mapper.real_to_virtual_range(real_idx);
        let mut out = Vec::with_capacity(length);
        let mut complete = true;
        {
            let mut circ = self.circular.write();
            for v in v_range {
                let v_start = (v as u64) * (self.mapper.virtual_piece_len as u64);
                let v_end = v_start + self.mapper.virtual_piece_len_at(v) as u64;
                if v_end <= req_start || v_start >= req_end {
                    continue;
                }
                let chunk = match circ.get(v) {
                    Some(c) => c,
                    None => {
                        complete = false;
                        break;
                    }
                };
                let s = (req_start.max(v_start) - v_start) as usize;
                let e = (req_end.min(v_end) - v_start) as usize;
                if s < e && e <= chunk.len() {
                    out.extend_from_slice(&chunk[s..e]);
                } else {
                    complete = false;
                    break;
                }
            }
        }
        if complete && out.len() == length {
            return Some(Bytes::from(out));
        }

        if let Some(ref d) = self.disk {
            let mut v_range = self.mapper.real_to_virtual_range(real_idx);
            let all_committed = {
                let committed = self.committed_virtual_pieces.read();
                v_range
                    .clone()
                    .all(|v| committed.get(v).as_deref().copied().unwrap_or(false))
            };
            if all_committed {
                if let Ok(bytes) = d.read_range(global_start, length) {
                    // Re-check after read so a concurrent punch cannot expose zeroed bytes to a peer.
                    let committed = self.committed_virtual_pieces.read();
                    if v_range.all(|v| committed.get(v).as_deref().copied().unwrap_or(false)) {
                        return Some(Bytes::from(bytes));
                    }
                }
            }
        }
        None
    }

    pub fn put_virtual_piece(
        &self,
        v_idx: usize,
        data: Bytes,
        selected_ranges: &[(usize, usize)],
    ) -> bool {
        self.circular.write().put(v_idx, data, selected_ranges)
    }

    pub fn put_virtual_piece_with_eviction(
        &self,
        v_idx: usize,
        data: Bytes,
        selected_ranges: &[(usize, usize)],
    ) -> (bool, Vec<usize>) {
        self.circular
            .write()
            .put_evicting_furthest(v_idx, data, selected_ranges)
    }

    pub fn cache_capacity(&self) -> usize {
        self.options.circular_max_bytes
    }

    pub fn reset_virtual_range(&self, v_range: &std::ops::Range<usize>) {
        {
            let mut circ = self.circular.write();
            for v in v_range.clone() {
                circ.drop_slot(v);
                circ.unlock_piece(v);
            }
        }
        {
            let mut committed = self.committed_virtual_pieces.write();
            for v in v_range.clone() {
                if v < committed.len() {
                    committed.set(v, false);
                }
            }
        }
    }

    pub fn verify_cluster(&self, v_idx: usize) -> Option<(usize, bool)> {
        let real_idx = self.mapper.virtual_to_real(v_idx);
        let v_range = self.mapper.real_to_virtual_range(real_idx);

        let mut chunks = Vec::with_capacity(self.mapper.ratio);
        {
            let mut circ = self.circular.write();
            for v in v_range.clone() {
                if let Some(buf) = circ.get(v) {
                    chunks.push(buf);
                } else {
                    return None;
                }
            }
        }

        let mut hasher = Sha1::new();
        for chunk in &chunks {
            hasher.update(chunk);
        }
        let hash: [u8; 20] = hasher.finalize().into();
        let success = hash == self.expected_real_hashes[real_idx];

        if success {
            let mut persisted = false;
            if let Some(ref d) = self.disk {
                persisted = true;
                for (offset, v) in v_range.clone().enumerate() {
                    if let Err(e) = d.write_virtual_piece(&self.mapper, v, &chunks[offset]) {
                        warn!(
                            "Disk commit failed for virtual piece {}: {}; keeping cluster in RAM",
                            v, e
                        );
                        persisted = false;
                        break;
                    }
                }
            }

            let mut circ = self.circular.write();
            let mut committed = self.committed_virtual_pieces.write();
            for v in v_range.clone() {
                committed.set(v, true);
                if persisted && !self.options.keep_committed_in_ram {
                    circ.drop_slot(v);
                } else {
                    circ.mark_committed(v);
                }
            }
        }

        Some((real_idx, success))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chunk(fill: u8) -> Bytes {
        Bytes::from(vec![fill; 512 * 1024])
    }

    #[test]
    fn put_refuses_instead_of_exceeding_the_cap() {
        let mut cache = CircularStorage::new(1024 * 1024);
        assert!(cache.put(0, chunk(1), &[]));
        assert!(cache.put(1, chunk(2), &[]));
        assert_eq!(cache.len_bytes(), 1024 * 1024);
        assert!(!cache.put(2, chunk(3), &[]));
        assert_eq!(cache.len_bytes(), 1024 * 1024);
        assert!(!cache.has(2));
    }

    #[test]
    fn committed_pieces_are_evictable_and_accounting_stays_exact() {
        let mut cache = CircularStorage::new(1024 * 1024);
        assert!(cache.put(0, chunk(1), &[]));
        assert!(cache.put(1, chunk(2), &[]));
        cache.mark_committed(0);
        assert!(cache.put(2, chunk(3), &[]));
        assert!(!cache.has(0));
        assert!(cache.has(1));
        assert!(cache.has(2));
        assert_eq!(cache.len_bytes(), 1024 * 1024);

        let mut evicted = Vec::new();
        cache.mark_committed(1);
        assert!(cache.put_collecting(3, chunk(4), &[], &mut evicted));
        assert_eq!(evicted, vec![1]);
    }

    #[test]
    fn verify_cluster_persists_then_drops_the_ram_slot() {
        let total = 1024 * 1024usize;
        let mapper = PieceMapper::new(total as u64, total, true);
        let chunk0 = Bytes::from(vec![0xABu8; 512 * 1024]);
        let chunk1 = Bytes::from(vec![0xCDu8; 512 * 1024]);
        let mut payload = Vec::with_capacity(total);
        payload.extend_from_slice(&chunk0);
        payload.extend_from_slice(&chunk1);
        let mut hasher = Sha1::new();
        hasher.update(&payload);
        let hash: [u8; 20] = hasher.finalize().into();

        let temp = tempfile::tempdir().unwrap();
        let torrent = super::super::metainfo::Torrent {
            info_hash: [0u8; 20],
            info_hash_hex: "00".repeat(20),
            name: "test.bin".into(),
            piece_length: total,
            pieces: vec![hash],
            total_length: total as u64,
            files: vec![super::super::metainfo::MetainfoFile {
                name: "test.bin".into(),
                path: "test.bin".into(),
                length: total as u64,
                offset: 0,
            }],
            announce: vec![],
            is_private: false,
            is_torrentbd: false,
            raw_info_bytes: None,
        };

        let storage = StorageManager::new(
            mapper,
            vec![hash],
            StorageOptions::for_settings(10 * 1024 * 1024, 0, 0),
            Some(temp.path().to_path_buf()),
            Some(torrent),
        );
        assert!(storage.put_virtual_piece(0, chunk0.clone(), &[]));
        assert!(storage.put_virtual_piece(1, chunk1.clone(), &[]));
        assert_eq!(storage.verify_cluster(0), Some((0, true)));
        assert_eq!(storage.cache_bytes(), 0);
        assert_eq!(storage.get_virtual_piece(0).unwrap(), chunk0);
        assert_eq!(storage.get_virtual_piece(1).unwrap(), chunk1);
    }

    #[test]
    fn put_evicting_furthest_unblocks_playhead_pieces() {
        let mut cache = CircularStorage::new(1024 * 1024);
        assert!(cache.put(10, chunk(1), &[]));
        assert!(cache.put(50, chunk(2), &[]));
        let (ok, evicted) = cache.put_evicting_furthest(11, chunk(3), &[(10, 20)]);
        assert!(ok);
        assert_eq!(evicted, vec![50]);
        assert!(cache.has(10));
        assert!(cache.has(11));
        assert!(!cache.has(50));
    }

    #[test]
    fn disk_punch_real_piece_releases_sparse_blocks() {
        use filesize::PathExt;

        let real_piece = 1024 * 1024usize;
        let total = 2 * real_piece;
        let mapper = PieceMapper::new(total as u64, real_piece, true);
        let p0 = vec![0x11u8; real_piece];
        let p1 = vec![0x22u8; real_piece];
        let mut h0 = Sha1::new();
        h0.update(&p0);
        let mut h1 = Sha1::new();
        h1.update(&p1);
        let hashes: Vec<[u8; 20]> = vec![h0.finalize().into(), h1.finalize().into()];

        let temp = tempfile::tempdir().unwrap();
        let torrent = super::super::metainfo::Torrent {
            info_hash: [0u8; 20],
            info_hash_hex: "00".repeat(20),
            name: "test.bin".into(),
            piece_length: real_piece,
            pieces: hashes.clone(),
            total_length: total as u64,
            files: vec![super::super::metainfo::MetainfoFile {
                name: "test.bin".into(),
                path: "test.bin".into(),
                length: total as u64,
                offset: 0,
            }],
            announce: vec![],
            is_private: false,
            is_torrentbd: false,
            raw_info_bytes: None,
        };
        let storage = StorageManager::new(
            mapper.clone(),
            hashes,
            StorageOptions::for_settings(10 * 1024 * 1024, 0, 0),
            Some(temp.path().to_path_buf()),
            Some(torrent),
        );
        for v in 0..4 {
            let fill = if v < 2 { 0x11 } else { 0x22 };
            assert!(storage.put_virtual_piece(v, chunk(fill), &[]));
        }
        assert_eq!(storage.verify_cluster(0), Some((0, true)));
        assert_eq!(storage.verify_cluster(2), Some((1, true)));

        let file_path = temp.path().join("0");
        let before_alloc = file_path.size_on_disk().unwrap();
        let outcome = storage.punch_real_piece(0).unwrap();
        if outcome == PunchOutcome::Punched {
            let after_alloc = file_path.size_on_disk().unwrap();
            assert!(
                after_alloc < before_alloc,
                "expected sparse punch to shrink allocated size ({before_alloc} -> {after_alloc})"
            );
            // Adjacent real piece 1 must remain intact on disk
            assert_eq!(storage.get_virtual_piece(2).unwrap(), chunk(0x22));
            assert_eq!(storage.get_virtual_piece(3).unwrap(), chunk(0x22));
        }
        // Resetting virtual range ensures get_virtual_piece and get_real_block refuse to read punched zeroes
        storage.reset_virtual_range(&mapper.real_to_virtual_range(0));
        assert!(storage.get_virtual_piece(0).is_none());
        assert!(storage.get_real_block(0, 0, 16 * 1024).is_none());
    }

    #[test]
    fn disk_handle_pool_closes_on_clear_cache() {
        let real_piece = 1024 * 1024usize;
        let mapper = PieceMapper::new(real_piece as u64, real_piece, true);
        let hashes = vec![[0u8; 20]];
        let temp = tempfile::tempdir().unwrap();
        let cache_dir = temp.path().join("torrent_dir");
        let torrent = super::super::metainfo::Torrent {
            info_hash: [0u8; 20],
            info_hash_hex: "00".repeat(20),
            name: "test.bin".into(),
            piece_length: real_piece,
            pieces: hashes.clone(),
            total_length: real_piece as u64,
            files: vec![super::super::metainfo::MetainfoFile {
                name: "test.bin".into(),
                path: "test.bin".into(),
                length: real_piece as u64,
                offset: 0,
            }],
            announce: vec![],
            is_private: false,
            is_torrentbd: false,
            raw_info_bytes: None,
        };
        let storage = StorageManager::new(
            mapper,
            hashes,
            StorageOptions::for_settings(10 * 1024 * 1024, 0, 0),
            Some(cache_dir.clone()),
            Some(torrent),
        );
        assert!(storage.put_virtual_piece(0, chunk(0xAA), &[]));
        assert!(storage.put_virtual_piece(1, chunk(0xBB), &[]));
        assert_eq!(storage.get_virtual_piece(0).unwrap(), chunk(0xAA));
        assert_eq!(storage.get_virtual_piece(1).unwrap(), chunk(0xBB));

        storage.clear_cache();
        fs::remove_dir_all(&cache_dir).expect("pooled file handles must close on clear_cache");
    }
}
