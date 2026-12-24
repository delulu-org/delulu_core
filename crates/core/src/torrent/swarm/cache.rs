use filesize::PathExt;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::{info, warn};

/// Sidecar used as the LRU key. Hidden from the payload numbering.
pub const LAST_ACCESS_FILE: &str = ".last_access";

#[derive(Debug, Clone)]
pub struct CacheEntry {
    pub dir: PathBuf,
    pub info_hash: String,
    pub bytes: u64,
    pub last_access_ms: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CacheReport {
    pub before: u64,
    pub after: u64,
    pub target: u64,
    pub deleted: usize,
    pub freed: u64,
}

/// Lockless real-time disk cache allocator shared across all active swarms.
#[derive(Debug, Default)]
pub struct DiskCacheBudget {
    allocated_bytes: AtomicU64,
    evicting: AtomicBool,
    last_noop_evict_ms: AtomicU64,
}

impl DiskCacheBudget {
    pub fn new(initial_bytes: u64) -> Self {
        Self {
            allocated_bytes: AtomicU64::new(initial_bytes),
            evicting: AtomicBool::new(false),
            last_noop_evict_ms: AtomicU64::new(0),
        }
    }

    #[inline]
    pub fn current_bytes(&self) -> u64 {
        self.allocated_bytes.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn set_bytes(&self, bytes: u64) {
        self.allocated_bytes.store(bytes, Ordering::Relaxed);
    }

    #[inline]
    pub fn add_bytes(&self, bytes: u64) -> u64 {
        self.allocated_bytes
            .fetch_add(bytes, Ordering::Relaxed)
            .saturating_add(bytes)
    }

    #[inline]
    pub fn sub_bytes(&self, bytes: u64) -> u64 {
        let mut prev = self.allocated_bytes.load(Ordering::Relaxed);
        loop {
            let next = prev.saturating_sub(bytes);
            match self.allocated_bytes.compare_exchange_weak(
                prev,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return next,
                Err(actual) => prev = actual,
            }
        }
    }

    /// Single-flight gate for background inactive-directory cleanup; backs off briefly after a 0-delete scan.
    pub fn try_begin_evict(&self, now: u64, cooldown_ms: u64) -> bool {
        let last_noop = self.last_noop_evict_ms.load(Ordering::Relaxed);
        if last_noop > 0 && now.saturating_sub(last_noop) < cooldown_ms {
            return false;
        }
        self.evicting
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
    }

    pub fn finish_evict(&self, report: &CacheReport) {
        self.set_bytes(report.after);
        if report.deleted == 0 {
            self.last_noop_evict_ms.store(now_ms(), Ordering::Relaxed);
        } else {
            self.last_noop_evict_ms.store(0, Ordering::Relaxed);
        }
        self.evicting.store(false, Ordering::Release);
    }
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn touch(dir: &Path) {
    if fs::create_dir_all(dir).is_err() {
        return;
    }
    let _ = fs::write(dir.join(LAST_ACCESS_FILE), now_ms().to_string());
}

fn read_last_access(dir: &Path) -> u64 {
    fs::read_to_string(dir.join(LAST_ACCESS_FILE))
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .or_else(|| {
            fs::metadata(dir)
                .ok()
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_millis() as u64)
        })
        .unwrap_or(0)
}

fn dir_size(dir: &Path) -> u64 {
    let mut total = 0u64;
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    for entry in entries.flatten() {
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_symlink() {
            continue;
        }
        if file_type.is_file() {
            if let Ok(meta) = entry.metadata() {
                let file_path = entry.path();
                let allocated = file_path
                    .size_on_disk_fast(&meta)
                    .unwrap_or_else(|_| meta.len());
                total = total.saturating_add(allocated);
            }
        } else if file_type.is_dir() {
            total = total.saturating_add(dir_size(&entry.path()));
        }
    }
    total
}

pub fn scan(root: &Path) -> Vec<CacheEntry> {
    let Ok(entries) = fs::read_dir(root) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if !file_type.is_dir() || file_type.is_symlink() {
            continue;
        }
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        out.push(CacheEntry {
            dir: path.clone(),
            info_hash: name.to_ascii_lowercase(),
            bytes: dir_size(&path),
            last_access_ms: read_last_access(&path),
        });
    }
    out
}

static ENFORCE_LOCK: Mutex<()> = Mutex::new(());

const NEW_DIR_GRACE_MS: u64 = 30_000;

#[derive(Clone, Copy, PartialEq, Eq)]
enum CleanupMode {
    RespectGrace,
    IgnoreGrace,
    ClearAll,
}

pub fn enforce(
    root: &Path,
    target: u64,
    active: &HashSet<String>,
    protect: Option<&str>,
) -> CacheReport {
    enforce_with_mode(root, target, CleanupMode::RespectGrace, active, protect)
}

/// Boot-time cleanup: ignores the 30s grace period because all prior sessions were terminated.
pub fn enforce_boot(root: &Path, target: u64) -> CacheReport {
    enforce_with_mode(root, target, CleanupMode::IgnoreGrace, &HashSet::new(), None)
}

/// Removes all inactive torrent cache directories immediately (used by explicit Clear Cache).
pub fn clear_inactive(root: &Path, active: &HashSet<String>) -> CacheReport {
    enforce_with_mode(root, 0, CleanupMode::ClearAll, active, None)
}

fn enforce_with_mode(
    root: &Path,
    target: u64,
    mode: CleanupMode,
    active: &HashSet<String>,
    protect: Option<&str>,
) -> CacheReport {
    let _guard = ENFORCE_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    let mut entries = scan(root);
    let before: u64 = entries.iter().map(|e| e.bytes).sum();
    let mut report = CacheReport {
        before,
        after: before,
        target,
        deleted: 0,
        freed: 0,
    };

    let force_clear = mode == CleanupMode::ClearAll;
    if !force_clear && (target == 0 || before <= target) {
        return report;
    }

    let is_protected = |ih: &str| {
        active.contains(ih) || protect.is_some_and(|p| p.eq_ignore_ascii_case(ih))
    };
    entries.retain(|e| !is_protected(&e.info_hash));
    if mode == CleanupMode::RespectGrace {
        let now = now_ms();
        entries.retain(|e| now.saturating_sub(e.last_access_ms) > NEW_DIR_GRACE_MS);
    }
    entries.sort_by_key(|e| e.last_access_ms);

    let mut total = before;
    for entry in entries {
        if !force_clear && total <= target {
            break;
        }
        match fs::remove_dir_all(&entry.dir) {
            Ok(()) => {
                total = total.saturating_sub(entry.bytes);
                report.deleted += 1;
                report.freed = report.freed.saturating_add(entry.bytes);
            }
            Err(err) => warn!(
                "[TorrentCache] cleanup could not remove {}: {}",
                entry.dir.display(),
                err
            ),
        }
    }

    report.after = total;
    if report.deleted > 0 {
        info!(
            "[TorrentCache] cleanup: {} dirs, {} bytes freed ({} -> {} / target {})",
            report.deleted, report.freed, report.before, report.after, report.target
        );
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn temp_root() -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "delulu-torrent-cache-test-{}-{}-{}",
            std::process::id(),
            now_ms(),
            n
        ))
    }

    fn make_dir(root: &Path, name: &str, bytes: usize, at_ms: u64) {
        let dir = root.join(name);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("0"), vec![0u8; bytes]).unwrap();
        fs::write(dir.join(LAST_ACCESS_FILE), at_ms.to_string()).unwrap();
    }

    #[test]
    fn oldest_inactive_directories_are_removed_first() {
        let root = temp_root();
        fs::create_dir_all(&root).unwrap();
        make_dir(&root, "aa", 400, 100);
        make_dir(&root, "bb", 400, 200);
        make_dir(&root, "cc", 400, 300);

        let report = enforce(&root, 900, &HashSet::new(), None);
        assert!(report.before >= 1200);
        assert!(report.after <= 900);
        assert_eq!(report.deleted, 1);
        assert!(!root.join("aa").exists());
        assert!(root.join("bb").exists());
        assert!(root.join("cc").exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn active_and_protected_directories_are_never_deleted() {
        let root = temp_root();
        fs::create_dir_all(&root).unwrap();
        make_dir(&root, "aa", 400, 100);
        make_dir(&root, "bb", 400, 200);
        make_dir(&root, "cc", 400, 300);

        let active: HashSet<String> = ["aa".to_string()].into_iter().collect();
        let report = enforce(&root, 100, &active, Some("bb"));
        assert_eq!(report.deleted, 1);
        assert!(root.join("aa").exists());
        assert!(root.join("bb").exists());
        assert!(!root.join("cc").exists());
        assert!(report.after > report.target);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn clear_inactive_removes_all_except_active() {
        let root = temp_root();
        fs::create_dir_all(&root).unwrap();
        make_dir(&root, "aa", 400, now_ms());
        make_dir(&root, "bb", 400, now_ms());

        let active: HashSet<String> = ["aa".to_string()].into_iter().collect();
        let report = clear_inactive(&root, &active);
        assert_eq!(report.deleted, 1);
        assert!(root.join("aa").exists());
        assert!(!root.join("bb").exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn enforce_boot_ignores_grace_and_budget_tracks_atomically() {
        let root = temp_root();
        fs::create_dir_all(&root).unwrap();
        make_dir(&root, "aa", 400, now_ms());
        make_dir(&root, "bb", 400, now_ms());

        let report = enforce_boot(&root, 500);
        assert_eq!(report.deleted, 1);
        assert!(report.after <= 500);

        let budget = DiskCacheBudget::new(report.after);
        assert_eq!(budget.add_bytes(200), report.after + 200);
        assert_eq!(budget.sub_bytes(999_999), 0);

        let _ = fs::remove_dir_all(&root);
    }
}
