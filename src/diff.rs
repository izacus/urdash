//! Backup snapshot diff engine, activity-to-log/snapshot correlation, and in-memory cache.
//!
//! UrBackup exposes every file backup (full and incremental) as a complete point-in-time tree
//! via `a=backups&sa=files`. To display added, removed, and modified files for a backup activity,
//! we walk the target snapshot and its immediately preceding baseline snapshot concurrently under
//! strict depth, directory-count, and wall-clock limits, rolling up dense/deep folders into
//! compact folder summaries (path + file count + total size) and truncating the rest.

use crate::api::v2_5::dto::format_bytes;
use crate::api::{ApiError, UrBackupApi};
use crate::mock::{encode_uri_component, MockStore};
use crate::models::{ActivityItem, BackupSnapshot, Client, FileEntry, LogSummary};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

/// Safety limits for recursive snapshot diffing so large backup trees stay fast and bounded.
#[derive(Debug, Clone, Copy)]
pub struct DiffLimits {
    /// Maximum number of directory nodes inspected across both snapshots.
    pub max_dirs: usize,
    /// Maximum directory depth to descend into (0 = root).
    pub max_depth: usize,
    /// Wall-clock time budget for live upstream RPC traversal.
    pub max_duration: Duration,
    /// Maximum concurrent `browse_backup` RPC requests.
    pub concurrency: usize,
    /// Roll up changes inside a folder into a single folder summary row when a folder has
    /// more than this many changed files (for a given change kind).
    pub rollup_threshold: usize,
    /// Depth at which changes in nested subdirectories are rolled up to this folder prefix.
    pub display_depth: usize,
    /// Maximum total rows returned in the rendered diff table.
    pub max_display_rows: usize,
}

impl Default for DiffLimits {
    fn default() -> Self {
        Self {
            max_dirs: 2_000,
            max_depth: 10,
            max_duration: Duration::from_secs(20),
            concurrency: 12,
            rollup_threshold: 15,
            display_depth: 4,
            max_display_rows: 300,
        }
    }
}

impl DiffLimits {
    /// Extended limits used when the user explicitly clicks "Scan deeper" on a truncated diff.
    pub fn deep() -> Self {
        Self {
            max_dirs: 10_000,
            max_depth: 20,
            max_duration: Duration::from_secs(60),
            concurrency: 16,
            rollup_threshold: 15,
            display_depth: 4,
            max_display_rows: 500,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum FileChangeKind {
    Added,
    Removed,
    Modified,
}

impl FileChangeKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            FileChangeKind::Added => "added",
            FileChangeKind::Removed => "removed",
            FileChangeKind::Modified => "modified",
        }
    }

    pub fn symbol(&self) -> &'static str {
        match self {
            FileChangeKind::Added => "+",
            FileChangeKind::Removed => "−",
            FileChangeKind::Modified => "~",
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            FileChangeKind::Added => "Added",
            FileChangeKind::Removed => "Removed",
            FileChangeKind::Modified => "Modified",
        }
    }
}

#[derive(Debug, Clone)]
pub struct DiffEntry {
    pub path: String,
    pub encoded_path: String,
    pub kind: FileChangeKind,
    pub is_folder_summary: bool,
    pub file_count: usize,
    pub size_bytes: i64,
    pub size_human: String,
    pub delta_bytes: i64,
    pub delta_human: String,
    /// True if nested subdirectories under this folder were not fully scanned due to limits.
    pub partial: bool,
}

#[derive(Debug, Clone)]
pub struct FolderChangeSummary {
    pub path: String,
    pub encoded_path: String,
    pub added_files: usize,
    pub removed_files: usize,
    pub modified_files: usize,
    pub net_delta_bytes: i64,
    pub net_delta_human: String,
    pub added_bytes_human: String,
    pub removed_bytes_human: String,
    /// True if nested added/removed subdirectories under this folder were not fully scanned.
    pub partial: bool,
}

#[derive(Debug, Clone)]
pub struct BackupDiffResult {
    pub client_id: u64,
    pub target_backup_id: u64,
    pub target_backup_time: String,
    pub base_backup_id: Option<u64>,
    pub base_backup_time: String,
    pub folder_summaries: Vec<FolderChangeSummary>,
    pub entries: Vec<DiffEntry>,
    pub added_files: usize,
    pub removed_files: usize,
    pub modified_files: usize,
    pub added_bytes: i64,
    pub removed_bytes: i64,
    pub net_delta_bytes: i64,
    pub added_bytes_human: String,
    pub removed_bytes_human: String,
    pub net_delta_human: String,
    pub dirs_scanned: usize,
    pub truncated: bool,
    pub truncated_dirs: usize,
    pub omitted_entries: usize,
    pub is_deep: bool,
    pub note: String,
}

impl BackupDiffResult {
    pub fn total_changes(&self) -> usize {
        self.added_files + self.removed_files + self.modified_files
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty() && self.folder_summaries.is_empty()
    }
}

/// Default maximum estimated memory footprint for `DiffCache` (32 MiB).
pub const DEFAULT_DIFF_CACHE_MAX_BYTES: usize = 32 * 1024 * 1024;

struct CachedDiffEntry {
    diff: BackupDiffResult,
    approx_bytes: usize,
    last_used_seq: u64,
}

struct DiffCacheState {
    map: HashMap<(u64, u64, Option<u64>), CachedDiffEntry>,
    total_bytes: usize,
    seq: u64,
}

impl BackupDiffResult {
    /// Conservative heap memory estimate for enforcing `DiffCache`'s byte budget.
    pub fn approx_heap_bytes(&self) -> usize {
        let mut bytes = std::mem::size_of::<Self>()
            + self.target_backup_time.capacity()
            + self.base_backup_time.capacity()
            + self.added_bytes_human.capacity()
            + self.removed_bytes_human.capacity()
            + self.net_delta_human.capacity()
            + self.note.capacity()
            + self.folder_summaries.capacity() * std::mem::size_of::<FolderChangeSummary>()
            + self.entries.capacity() * std::mem::size_of::<DiffEntry>();
        for f in &self.folder_summaries {
            bytes += f.path.capacity()
                + f.encoded_path.capacity()
                + f.net_delta_human.capacity()
                + f.added_bytes_human.capacity()
                + f.removed_bytes_human.capacity();
        }
        for e in &self.entries {
            bytes += e.path.capacity()
                + e.encoded_path.capacity()
                + e.size_human.capacity()
                + e.delta_human.capacity();
        }
        bytes
    }
}

/// Bounded in-memory LRU cache for immutable snapshot diffs, keyed by
/// `(client_id, target_backup_id, base_backup_id)`.
///
/// Enforces both a maximum entry count (`max_entries`) and a maximum estimated
/// memory budget (`max_bytes`).
pub struct DiffCache {
    inner: RwLock<DiffCacheState>,
    max_entries: usize,
    max_bytes: usize,
}

impl DiffCache {
    pub fn new(max_entries: usize) -> Self {
        Self::with_limits(max_entries, DEFAULT_DIFF_CACHE_MAX_BYTES)
    }

    pub fn with_limits(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            inner: RwLock::new(DiffCacheState {
                map: HashMap::new(),
                total_bytes: 0,
                seq: 0,
            }),
            max_entries: max_entries.max(1),
            max_bytes: max_bytes.max(1),
        }
    }

    pub fn len(&self) -> usize {
        self.inner.read().unwrap_or_else(|e| e.into_inner()).map.len()
    }

    pub fn approx_bytes(&self) -> usize {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .total_bytes
    }

    pub fn get(&self, key: (u64, u64, Option<u64>)) -> Option<BackupDiffResult> {
        let mut state = self.inner.write().unwrap_or_else(|e| e.into_inner());
        state.seq = state.seq.wrapping_add(1);
        let seq = state.seq;
        if let Some(entry) = state.map.get_mut(&key) {
            entry.last_used_seq = seq;
            return Some(entry.diff.clone());
        }
        None
    }

    pub fn insert(&self, key: (u64, u64, Option<u64>), mut val: BackupDiffResult) {
        val.entries.shrink_to_fit();
        val.folder_summaries.shrink_to_fit();
        let entry_bytes = val.approx_heap_bytes();
        let mut state = self.inner.write().unwrap_or_else(|e| e.into_inner());

        // Remove any previous value for this key first so accounting stays exact
        if let Some(old) = state.map.remove(&key) {
            state.total_bytes = state.total_bytes.saturating_sub(old.approx_bytes);
        }

        // Refuse to cache a single entry larger than the entire byte budget
        if entry_bytes > self.max_bytes {
            return;
        }

        // Evict least-recently-used entries until both entry count and byte budget have room
        while state.map.len() >= self.max_entries
            || state.total_bytes.saturating_add(entry_bytes) > self.max_bytes
        {
            let Some(evict_key) = state
                .map
                .iter()
                .min_by_key(|(_, e)| e.last_used_seq)
                .map(|(k, _)| *k)
            else {
                break;
            };
            if let Some(removed) = state.map.remove(&evict_key) {
                state.total_bytes = state.total_bytes.saturating_sub(removed.approx_bytes);
            }
        }

        state.seq = state.seq.wrapping_add(1);
        let seq = state.seq;
        state.total_bytes = state.total_bytes.saturating_add(entry_bytes);
        state.map.insert(
            key,
            CachedDiffEntry {
                diff: val,
                approx_bytes: entry_bytes,
                last_used_seq: seq,
            },
        );
    }
}

/// Correlates an `ActivityItem` to its matching `LogSummary` (best effort).
pub fn find_matching_log<'a>(
    activity: &ActivityItem,
    logs: &'a [LogSummary],
) -> Option<&'a LogSummary> {
    let candidates: Vec<&LogSummary> = logs
        .iter()
        .filter(|l| {
            let client_match = if activity.client_id > 0 && l.client_id > 0 {
                l.client_id == activity.client_id
            } else {
                l.client_name.eq_ignore_ascii_case(&activity.client_name)
            };
            if !client_match {
                return false;
            }
            let log_action_lower = l.action.to_ascii_lowercase();
            let log_is_restore = log_action_lower.contains("restore");
            let log_is_image = log_action_lower.contains("image");
            log_is_restore == activity.is_restore && log_is_image == activity.is_image
        })
        .collect();

    if candidates.is_empty() {
        return None;
    }

    if let Some(act_ts) = activity.started_ts {
        let end_ts = act_ts + activity.duration_secs.max(0);
        let best = candidates
            .iter()
            .filter_map(|l| {
                let lts = l.backup_ts?;
                let d_start = (lts - act_ts).abs();
                let d_end = (lts - end_ts).abs();
                let dist = d_start.min(d_end);
                (dist <= 3600).then_some((dist, *l))
            })
            .min_by_key(|(dist, _)| *dist);
        if let Some((_, log)) = best {
            return Some(log);
        }
    }

    // Fallback: exact formatted timestamp match
    candidates
        .into_iter()
        .find(|l| l.backup_time == activity.started_at)
}

/// Finds the file backup snapshot corresponding to `activity` and its immediately preceding
/// file snapshot (baseline) for the same client.
///
/// Returns `None` for non-file activities (image backups, deletions, restores) or when the
/// snapshot has already been pruned from the server.
pub fn find_target_and_base_snapshots(
    activity: &ActivityItem,
    snapshots: &[BackupSnapshot],
) -> Option<(BackupSnapshot, Option<BackupSnapshot>)> {
    if activity.is_deletion || activity.is_restore || activity.is_image {
        return None;
    }
    let mut file_snaps: Vec<BackupSnapshot> = snapshots
        .iter()
        .filter(|s| {
            s.kind == "file"
                && (activity.client_id == 0 || s.client_id == activity.client_id)
        })
        .cloned()
        .collect();
    if file_snaps.is_empty() {
        return None;
    }

    // Sort newest first by timestamp, breaking ties by ID descending
    file_snaps.sort_by(|a, b| {
        b.backup_ts
            .unwrap_or(0)
            .cmp(&a.backup_ts.unwrap_or(0))
            .then_with(|| b.id.cmp(&a.id))
    });

    // 1. Direct ID match (UrBackup often uses the backup ID as the activity ID for file backups)
    let target_idx = file_snaps
        .iter()
        .position(|s| s.id == activity.id)
        .or_else(|| {
            // 2. Closest timestamp within ±5 minutes
            let act_ts = activity.started_ts?;
            file_snaps
                .iter()
                .enumerate()
                .filter_map(|(idx, s)| {
                    let sts = s.backup_ts?;
                    let dist = (sts - act_ts).abs();
                    (dist <= 300).then_some((dist, idx))
                })
                .min_by_key(|(dist, _)| *dist)
                .map(|(_, idx)| idx)
        })
        .or_else(|| {
            // 3. Exact formatted time string match
            file_snaps
                .iter()
                .position(|s| s.backup_time == activity.started_at)
        })?;

    let target = file_snaps[target_idx].clone();
    let base = file_snaps.get(target_idx + 1).cloned();
    Some((target, base))
}

#[derive(Debug, Clone)]
struct RawFileChange {
    path: String,
    kind: FileChangeKind,
    size_bytes: i64,
    delta_bytes: i64,
}

#[derive(Debug, Clone)]
struct TruncatedDir {
    path: String,
    kind: FileChangeKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WalkMode {
    Both,
    TargetOnly,
    BaseOnly,
}

fn format_signed_bytes(delta: i64) -> String {
    if delta > 0 {
        format!("+{}", format_bytes(delta))
    } else {
        format_bytes(delta)
    }
}

fn parent_folder(path: &str) -> &str {
    match path.rfind('/') {
        Some(idx) => &path[..idx],
        None => "",
    }
}

fn prefix_at_depth(path: &str, max_segments: usize) -> String {
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if segs.len() <= max_segments {
        parent_folder(path).to_string()
    } else {
        segs[..max_segments].join("/")
    }
}

fn depth_of(path: &str) -> usize {
    if path.is_empty() {
        0
    } else {
        path.split('/').filter(|s| !s.is_empty()).count()
    }
}

fn compare_dir_entries(
    target_entries: &[FileEntry],
    base_entries: &[FileEntry],
    raw_changes: &mut Vec<RawFileChange>,
    next_dirs: &mut Vec<(String, WalkMode, bool)>,
) {
    let mut target_map: HashMap<&str, &FileEntry> = HashMap::with_capacity(target_entries.len());
    for e in target_entries {
        target_map.insert(e.name.as_str(), e);
    }
    let mut base_map: HashMap<&str, &FileEntry> = HashMap::with_capacity(base_entries.len());
    for e in base_entries {
        base_map.insert(e.name.as_str(), e);
    }

    for (name, t) in &target_map {
        match base_map.get(name) {
            None => {
                if t.is_dir {
                    next_dirs.push((t.path.clone(), WalkMode::TargetOnly, true));
                } else {
                    raw_changes.push(RawFileChange {
                        path: t.path.clone(),
                        kind: FileChangeKind::Added,
                        size_bytes: t.size_bytes,
                        delta_bytes: t.size_bytes,
                    });
                }
            }
            Some(b) => match (t.is_dir, b.is_dir) {
                (true, true) => {
                    let dir_mtime_changed = match (t.modified_ts, b.modified_ts) {
                        (Some(tm), Some(bm)) => tm != bm,
                        _ => t.modified != b.modified,
                    };
                    next_dirs.push((t.path.clone(), WalkMode::Both, dir_mtime_changed));
                }
                (true, false) => {
                    raw_changes.push(RawFileChange {
                        path: b.path.clone(),
                        kind: FileChangeKind::Removed,
                        size_bytes: b.size_bytes,
                        delta_bytes: -b.size_bytes,
                    });
                    next_dirs.push((t.path.clone(), WalkMode::TargetOnly, true));
                }
                (false, true) => {
                    next_dirs.push((b.path.clone(), WalkMode::BaseOnly, true));
                    raw_changes.push(RawFileChange {
                        path: t.path.clone(),
                        kind: FileChangeKind::Added,
                        size_bytes: t.size_bytes,
                        delta_bytes: t.size_bytes,
                    });
                }
                (false, false) => {
                    let size_changed = t.size_bytes != b.size_bytes;
                    let mtime_changed = match (t.modified_ts, b.modified_ts) {
                        (Some(tm), Some(bm)) => tm != bm,
                        _ => t.modified != b.modified,
                    };
                    if size_changed || mtime_changed {
                        raw_changes.push(RawFileChange {
                            path: t.path.clone(),
                            kind: FileChangeKind::Modified,
                            size_bytes: t.size_bytes,
                            delta_bytes: t.size_bytes - b.size_bytes,
                        });
                    }
                }
            },
        }
    }

    for (name, b) in &base_map {
        if !target_map.contains_key(name) {
            if b.is_dir {
                next_dirs.push((b.path.clone(), WalkMode::BaseOnly, true));
            } else {
                raw_changes.push(RawFileChange {
                    path: b.path.clone(),
                    kind: FileChangeKind::Removed,
                    size_bytes: b.size_bytes,
                    delta_bytes: -b.size_bytes,
                });
            }
        }
    }
}

#[derive(Debug, Default, Clone, Copy)]
struct TruncationStats {
    hit_depth_limit: bool,
    hit_dir_limit: bool,
    hit_time_limit: bool,
    skipped_shared_dirs: usize,
    is_deep: bool,
}

/// Collapses dense or deep folder changes into compact folder summary rows (path + file count + size),
/// computes per-folder net size changes sorted by largest impact, and enforces `limits.max_display_rows`.
fn finalize_diff(
    client_id: u64,
    target: &BackupSnapshot,
    base: Option<&BackupSnapshot>,
    raw_changes: Vec<RawFileChange>,
    truncated_dirs_list: Vec<TruncatedDir>,
    stats: TruncationStats,
    dirs_scanned: usize,
    limits: DiffLimits,
) -> BackupDiffResult {
    let mut added_files = 0usize;
    let mut removed_files = 0usize;
    let mut modified_files = 0usize;
    let mut added_bytes = 0i64;
    let mut removed_bytes = 0i64;
    let mut net_delta_bytes = 0i64;

    #[derive(Default)]
    struct FolderAcc {
        added_files: usize,
        removed_files: usize,
        modified_files: usize,
        added_bytes: i64,
        removed_bytes: i64,
        net_delta_bytes: i64,
        partial: bool,
    }
    let mut folder_acc: BTreeMap<String, FolderAcc> = BTreeMap::new();

    for c in &raw_changes {
        let segs = depth_of(&c.path);
        let folder_key = if segs > limits.display_depth + 1 {
            prefix_at_depth(&c.path, limits.display_depth)
        } else {
            parent_folder(&c.path).to_string()
        };
        let acc = folder_acc.entry(folder_key).or_default();
        acc.net_delta_bytes += c.delta_bytes;
        net_delta_bytes += c.delta_bytes;

        match c.kind {
            FileChangeKind::Added => {
                added_files += 1;
                added_bytes += c.size_bytes.max(0);
                acc.added_files += 1;
                acc.added_bytes += c.size_bytes.max(0);
            }
            FileChangeKind::Removed => {
                removed_files += 1;
                removed_bytes += c.size_bytes.max(0);
                acc.removed_files += 1;
                acc.removed_bytes += c.size_bytes.max(0);
            }
            FileChangeKind::Modified => {
                modified_files += 1;
                acc.modified_files += 1;
                if c.delta_bytes > 0 {
                    added_bytes += c.delta_bytes;
                    acc.added_bytes += c.delta_bytes;
                } else {
                    removed_bytes += c.delta_bytes.abs();
                    acc.removed_bytes += c.delta_bytes.abs();
                }
            }
        }
    }

    // Group changes by (rollup_folder, kind)
    // Files deeper than `display_depth` roll up to their `display_depth`-segment folder prefix;
    // shallower folders roll up if they contain more than `rollup_threshold` changes of that kind.
    let mut groups: BTreeMap<(String, FileChangeKind), Vec<RawFileChange>> = BTreeMap::new();
    for c in raw_changes {
        let segs = depth_of(&c.path);
        let group_folder = if segs > limits.display_depth + 1 {
            prefix_at_depth(&c.path, limits.display_depth)
        } else {
            parent_folder(&c.path).to_string()
        };
        groups.entry((group_folder, c.kind)).or_default().push(c);
    }

    let mut entries: Vec<DiffEntry> = Vec::new();
    for ((folder, kind), mut items) in groups {
        let force_rollup = !folder.is_empty()
            && (items.len() > limits.rollup_threshold
                || items.iter().any(|c| depth_of(&c.path) > limits.display_depth + 1));

        if force_rollup {
            let total_size: i64 = items.iter().map(|c| c.size_bytes.max(0)).sum();
            let total_delta: i64 = items.iter().map(|c| c.delta_bytes).sum();
            entries.push(DiffEntry {
                encoded_path: encode_uri_component(&folder),
                path: folder,
                kind,
                is_folder_summary: true,
                file_count: items.len(),
                size_bytes: total_size,
                size_human: format_bytes(total_size),
                delta_bytes: total_delta,
                delta_human: format_signed_bytes(total_delta),
                partial: false,
            });
        } else {
            items.sort_by(|a, b| a.path.cmp(&b.path));
            for c in items {
                entries.push(DiffEntry {
                    encoded_path: encode_uri_component(&c.path),
                    path: c.path,
                    kind: c.kind,
                    is_folder_summary: false,
                    file_count: 1,
                    size_bytes: c.size_bytes,
                    size_human: format_bytes(c.size_bytes),
                    delta_bytes: c.delta_bytes,
                    delta_human: format_signed_bytes(c.delta_bytes),
                    partial: false,
                });
            }
        }
    }

    // Attach genuinely added/removed unscanned folders (never fake-modified shared folders!)
    let truncated_changed_dirs = truncated_dirs_list.len();
    for td in truncated_dirs_list {
        let folder_key = if depth_of(&td.path) > limits.display_depth {
            prefix_at_depth(&td.path, limits.display_depth)
        } else {
            td.path.clone()
        };
        folder_acc.entry(folder_key).or_default().partial = true;

        if let Some(existing) = entries
            .iter_mut()
            .find(|e| e.is_folder_summary && e.path == td.path && e.kind == td.kind)
        {
            existing.partial = true;
        } else {
            entries.push(DiffEntry {
                encoded_path: encode_uri_component(&td.path),
                path: td.path,
                kind: td.kind,
                is_folder_summary: true,
                file_count: 0,
                size_bytes: 0,
                size_human: "—".into(),
                delta_bytes: 0,
                delta_human: "—".into(),
                partial: true,
            });
        }
    }

    let mut folder_summaries: Vec<FolderChangeSummary> = folder_acc
        .into_iter()
        .map(|(path, acc)| {
            let display_path = if path.is_empty() { "/".to_string() } else { path };
            let enc = if display_path == "/" {
                String::new()
            } else {
                encode_uri_component(&display_path)
            };
            FolderChangeSummary {
                path: display_path,
                encoded_path: enc,
                added_files: acc.added_files,
                removed_files: acc.removed_files,
                modified_files: acc.modified_files,
                net_delta_bytes: acc.net_delta_bytes,
                net_delta_human: format_signed_bytes(acc.net_delta_bytes),
                added_bytes_human: format_bytes(acc.added_bytes),
                removed_bytes_human: format_bytes(acc.removed_bytes),
                partial: acc.partial,
            }
        })
        .collect();

    // Sort folders by largest absolute size change first, then by total changed files
    folder_summaries.sort_by(|a, b| {
        b.net_delta_bytes
            .unsigned_abs()
            .cmp(&a.net_delta_bytes.unsigned_abs())
            .then_with(|| {
                (b.added_files + b.removed_files + b.modified_files)
                    .cmp(&(a.added_files + a.removed_files + a.modified_files))
            })
            .then_with(|| a.path.cmp(&b.path))
    });
    if folder_summaries.len() > 50 {
        folder_summaries.truncate(50);
    }

    // Sort file entries: Added, Removed, Modified, then by largest absolute size change
    entries.sort_by(|a, b| {
        a.kind
            .cmp(&b.kind)
            .then_with(|| b.delta_bytes.unsigned_abs().cmp(&a.delta_bytes.unsigned_abs()))
            .then_with(|| a.path.cmp(&b.path))
    });

    let mut omitted_entries = 0usize;
    if entries.len() > limits.max_display_rows {
        omitted_entries = entries.len() - limits.max_display_rows;
        entries.truncate(limits.max_display_rows);
    }

    let truncated_dirs = truncated_changed_dirs + stats.skipped_shared_dirs;
    let truncated = truncated_dirs > 0 || omitted_entries > 0;
    let note = if base.is_none() {
        "Initial baseline snapshot (no earlier file backup to compare against — showing files captured in this backup).".into()
    } else if truncated {
        let mut reasons: Vec<String> = Vec::new();
        if stats.hit_time_limit {
            reasons.push(format!("{}s time limit", limits.max_duration.as_secs()));
        }
        if stats.hit_dir_limit {
            reasons.push(format!("{} folder limit", limits.max_dirs));
        }
        if stats.hit_depth_limit {
            reasons.push(format!("depth {} limit", limits.max_depth));
        }
        let reason_str = if reasons.is_empty() {
            "safety limits".to_string()
        } else {
            reasons.join(", ")
        };
        format!(
            "Scanned {dirs_scanned} folders (stopped at {reason_str}); {truncated_dirs} deeper or remaining folder(s) were not scanned."
        )
    } else {
        String::new()
    };

    BackupDiffResult {
        client_id,
        target_backup_id: target.id,
        target_backup_time: target.backup_time.clone(),
        base_backup_id: base.map(|b| b.id),
        base_backup_time: base
            .map(|b| b.backup_time.clone())
            .unwrap_or_else(|| "None (initial backup)".into()),
        folder_summaries,
        entries,
        added_files,
        removed_files,
        modified_files,
        added_bytes,
        removed_bytes,
        net_delta_bytes,
        added_bytes_human: format_bytes(added_bytes),
        removed_bytes_human: format_bytes(removed_bytes),
        net_delta_human: format_signed_bytes(net_delta_bytes),
        dirs_scanned,
        truncated,
        truncated_dirs,
        omitted_entries,
        is_deep: stats.is_deep,
        note,
    }
}

/// Computes a bounded recursive diff against a live UrBackup Server using `browse_backup`.
pub async fn compute_snapshot_diff_live(
    api: Arc<dyn UrBackupApi>,
    ses: &str,
    client_id: u64,
    target: &BackupSnapshot,
    base: Option<&BackupSnapshot>,
    limits: DiffLimits,
) -> Result<BackupDiffResult, ApiError> {
    let start = Instant::now();
    let sem = Arc::new(Semaphore::new(limits.concurrency.max(1)));
    let mut priority_queue: VecDeque<(String, WalkMode)> = VecDeque::new();
    let mut normal_queue: VecDeque<(String, WalkMode)> = VecDeque::new();
    priority_queue.push_back((
        String::new(),
        if base.is_some() {
            WalkMode::Both
        } else {
            WalkMode::TargetOnly
        },
    ));

    let mut raw_changes: Vec<RawFileChange> = Vec::new();
    let mut truncated_dirs: Vec<TruncatedDir> = Vec::new();
    let mut stats = TruncationStats {
        is_deep: limits.max_dirs >= DiffLimits::deep().max_dirs,
        ..TruncationStats::default()
    };
    let mut dirs_scanned = 0usize;

    while !priority_queue.is_empty() || !normal_queue.is_empty() {
        let hit_dir = dirs_scanned >= limits.max_dirs;
        let hit_time = start.elapsed() >= limits.max_duration;
        if hit_dir || hit_time {
            stats.hit_dir_limit |= hit_dir;
            stats.hit_time_limit |= hit_time;
            for (path, mode) in priority_queue.drain(..).chain(normal_queue.drain(..)) {
                if !path.is_empty() {
                    match mode {
                        WalkMode::TargetOnly => truncated_dirs.push(TruncatedDir {
                            path,
                            kind: FileChangeKind::Added,
                        }),
                        WalkMode::BaseOnly => truncated_dirs.push(TruncatedDir {
                            path,
                            kind: FileChangeKind::Removed,
                        }),
                        WalkMode::Both => stats.skipped_shared_dirs += 1,
                    }
                }
            }
            break;
        }

        // Take a batch up to concurrency and remaining dir budget, draining priority folders first
        let remaining_budget = limits.max_dirs.saturating_sub(dirs_scanned);
        let total_queued = priority_queue.len() + normal_queue.len();
        let batch_size = total_queued.min(limits.concurrency.max(1)).min(remaining_budget);
        let mut batch = Vec::with_capacity(batch_size);
        for _ in 0..batch_size {
            if let Some(item) = priority_queue.pop_front().or_else(|| normal_queue.pop_front()) {
                batch.push(item);
            }
        }
        dirs_scanned += batch.len();

        let mut handles = Vec::with_capacity(batch.len());
        for (path, mode) in batch {
            let api_c = api.clone();
            let sem_c = sem.clone();
            let ses_owned = ses.to_string();
            let target_id = target.id;
            let base_id = base.map(|b| b.id);

            handles.push(tokio::spawn(async move {
                let _permit = sem_c.acquire().await.ok();
                let (t_res, b_res) = match mode {
                    WalkMode::Both => {
                        let bid = base_id.unwrap_or(0);
                        tokio::join!(
                            api_c.browse_backup(&ses_owned, client_id, target_id, &path),
                            api_c.browse_backup(&ses_owned, client_id, bid, &path)
                        )
                    }
                    WalkMode::TargetOnly => (
                        api_c.browse_backup(&ses_owned, client_id, target_id, &path).await,
                        Ok(Vec::new()),
                    ),
                    WalkMode::BaseOnly => {
                        let bid = base_id.unwrap_or(0);
                        (
                            Ok(Vec::new()),
                            api_c.browse_backup(&ses_owned, client_id, bid, &path).await,
                        )
                    }
                };
                (path, mode, t_res, b_res)
            }));
        }

        for handle in handles {
            let Ok((_path, _mode, t_res, b_res)) = handle.await else {
                continue;
            };
            let target_entries = match t_res {
                Ok(v) => v,
                Err(ApiError::SessionExpired) => return Err(ApiError::SessionExpired),
                Err(_) => Vec::new(),
            };
            let base_entries = match b_res {
                Ok(v) => v,
                Err(ApiError::SessionExpired) => return Err(ApiError::SessionExpired),
                Err(_) => Vec::new(),
            };

            let mut next_dirs = Vec::new();
            compare_dir_entries(&target_entries, &base_entries, &mut raw_changes, &mut next_dirs);

            for (sub_path, sub_mode, is_priority) in next_dirs {
                if depth_of(&sub_path) > limits.max_depth {
                    stats.hit_depth_limit = true;
                    match sub_mode {
                        WalkMode::TargetOnly => truncated_dirs.push(TruncatedDir {
                            path: sub_path,
                            kind: FileChangeKind::Added,
                        }),
                        WalkMode::BaseOnly => truncated_dirs.push(TruncatedDir {
                            path: sub_path,
                            kind: FileChangeKind::Removed,
                        }),
                        WalkMode::Both => stats.skipped_shared_dirs += 1,
                    }
                } else if is_priority {
                    priority_queue.push_back((sub_path, sub_mode));
                } else {
                    normal_queue.push_back((sub_path, sub_mode));
                }
            }
        }
    }

    Ok(finalize_diff(
        client_id,
        target,
        base,
        raw_changes,
        truncated_dirs,
        stats,
        dirs_scanned,
        limits,
    ))
}

/// Computes a bounded recursive diff against the in-memory `MockStore` demo dataset.
pub fn compute_snapshot_diff_mock(
    store: &MockStore,
    client: &Client,
    target: &BackupSnapshot,
    base: Option<&BackupSnapshot>,
    limits: DiffLimits,
) -> BackupDiffResult {
    let mut priority_queue: VecDeque<(String, WalkMode)> = VecDeque::new();
    let mut normal_queue: VecDeque<(String, WalkMode)> = VecDeque::new();
    priority_queue.push_back((
        String::new(),
        if base.is_some() {
            WalkMode::Both
        } else {
            WalkMode::TargetOnly
        },
    ));

    let mut raw_changes: Vec<RawFileChange> = Vec::new();
    let mut truncated_dirs: Vec<TruncatedDir> = Vec::new();
    let mut stats = TruncationStats {
        is_deep: limits.max_dirs >= DiffLimits::deep().max_dirs,
        ..TruncationStats::default()
    };
    let mut dirs_scanned = 0usize;

    while let Some((path, mode)) = priority_queue
        .pop_front()
        .or_else(|| normal_queue.pop_front())
    {
        if dirs_scanned >= limits.max_dirs {
            stats.hit_dir_limit = true;
            if !path.is_empty() {
                match mode {
                    WalkMode::TargetOnly => truncated_dirs.push(TruncatedDir {
                        path,
                        kind: FileChangeKind::Added,
                    }),
                    WalkMode::BaseOnly => truncated_dirs.push(TruncatedDir {
                        path,
                        kind: FileChangeKind::Removed,
                    }),
                    WalkMode::Both => stats.skipped_shared_dirs += 1,
                }
            }
            continue;
        }
        dirs_scanned += 1;

        let target_entries = match mode {
            WalkMode::Both | WalkMode::TargetOnly => {
                store.files_for_snapshot(client, target.id, &path)
            }
            WalkMode::BaseOnly => Vec::new(),
        };
        let base_entries = match (mode, base) {
            (WalkMode::Both | WalkMode::BaseOnly, Some(b)) => {
                store.files_for_snapshot(client, b.id, &path)
            }
            _ => Vec::new(),
        };

        let mut next_dirs = Vec::new();
        compare_dir_entries(&target_entries, &base_entries, &mut raw_changes, &mut next_dirs);

        for (sub_path, sub_mode, is_priority) in next_dirs {
            if depth_of(&sub_path) > limits.max_depth {
                stats.hit_depth_limit = true;
                match sub_mode {
                    WalkMode::TargetOnly => truncated_dirs.push(TruncatedDir {
                        path: sub_path,
                        kind: FileChangeKind::Added,
                    }),
                    WalkMode::BaseOnly => truncated_dirs.push(TruncatedDir {
                        path: sub_path,
                        kind: FileChangeKind::Removed,
                    }),
                    WalkMode::Both => stats.skipped_shared_dirs += 1,
                }
            } else if is_priority {
                priority_queue.push_back((sub_path, sub_mode));
            } else {
                normal_queue.push_back((sub_path, sub_mode));
            }
        }
    }

    finalize_diff(
        client.id,
        target,
        base,
        raw_changes,
        truncated_dirs,
        stats,
        dirs_scanned,
        limits,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_snap(id: u64, client_id: u64, ts: i64, kind: &str) -> BackupSnapshot {
        BackupSnapshot {
            id,
            client_id,
            backup_time: format!("ts-{ts}"),
            backup_ts: Some(ts),
            kind: kind.into(),
            volume: String::new(),
            incremental: true,
            size_human: "10 MB".into(),
            archived: false,
            can_delete: true,
        }
    }

    #[test]
    fn correlates_activity_to_target_and_base_snapshots() {
        let act = ActivityItem {
            id: 50,
            client_id: 3,
            client_name: "pi-home".into(),
            action: "Incremental file backup".into(),
            details: "—".into(),
            started_at: "ts-2000".into(),
            started_ts: Some(2000),
            duration: "1 min".into(),
            duration_secs: 60,
            storage_delta: "+10 MB".into(),
            is_deletion: false,
            is_restore: false,
            is_image: false,
            is_incremental: true,
        };
        let snaps = vec![
            mk_snap(43, 3, 1000, "file"),
            mk_snap(50, 3, 2000, "file"),
            mk_snap(60, 3, 3000, "image"),
        ];
        let (target, base) = find_target_and_base_snapshots(&act, &snaps).unwrap();
        assert_eq!(target.id, 50);
        assert_eq!(base.unwrap().id, 43);
    }

    #[test]
    fn skips_snapshot_correlation_for_deletions_and_restores() {
        let mut act = MockStore::demo_dataset().activities[1].clone(); // deletion
        assert!(act.is_deletion);
        assert!(find_target_and_base_snapshots(&act, &MockStore::demo_dataset().snapshots).is_none());

        act.is_deletion = false;
        act.is_restore = true;
        assert!(find_target_and_base_snapshots(&act, &MockStore::demo_dataset().snapshots).is_none());
    }

    #[test]
    fn correlates_activity_to_closest_matching_log() {
        let store = MockStore::demo_dataset();
        let act_pi = store.activities.iter().find(|a| a.id == 50).unwrap();
        let matched = find_matching_log(act_pi, &store.logs).unwrap();
        assert_eq!(matched.id, 108);

        let act_ws = store.activities.iter().find(|a| a.id == 56).unwrap();
        let matched_ws = find_matching_log(act_ws, &store.logs).unwrap();
        assert_eq!(matched_ws.id, 102);
    }

    #[test]
    fn computes_mock_diff_with_added_removed_modified() {
        let store = MockStore::demo_dataset();
        let client = store.client_by_id(1).unwrap();
        let target = store.snapshots.iter().find(|s| s.id == 41).unwrap();
        let base = store.snapshots.iter().find(|s| s.id == 38).unwrap();

        let diff = compute_snapshot_diff_mock(&store, client, target, Some(base), DiffLimits::default());
        assert!(diff.added_files >= 2); // report-2026.pdf, screenshot.png
        assert!(diff.removed_files >= 1); // draft-q3.docx
        assert!(diff.modified_files >= 2); // notes.md, todo.txt
        assert!(!diff.truncated);
    }

    #[test]
    fn rolls_up_dense_folder_into_single_summary_row() {
        let target = mk_snap(2, 1, 2000, "file");
        let base = mk_snap(1, 1, 1000, "file");
        let mut raw = Vec::new();
        for i in 0..25 {
            raw.push(RawFileChange {
                path: format!("Users/alex/Downloads/file_{i:02}.dat"),
                kind: FileChangeKind::Added,
                size_bytes: 1024,
                delta_bytes: 1024,
            });
        }
        let limits = DiffLimits {
            rollup_threshold: 15,
            ..DiffLimits::default()
        };
        let diff = finalize_diff(
            1,
            &target,
            Some(&base),
            raw,
            Vec::new(),
            TruncationStats::default(),
            5,
            limits,
        );
        assert_eq!(diff.added_files, 25);
        assert_eq!(diff.added_bytes, 25 * 1024);
        assert_eq!(diff.entries.len(), 1);
        assert!(diff.entries[0].is_folder_summary);
        assert_eq!(diff.entries[0].path, "Users/alex/Downloads");
        assert_eq!(diff.entries[0].file_count, 25);
        assert_eq!(diff.entries[0].size_bytes, 25 * 1024);
        assert_eq!(diff.folder_summaries.len(), 1);
        assert_eq!(diff.folder_summaries[0].path, "Users/alex/Downloads");
        assert_eq!(diff.folder_summaries[0].net_delta_bytes, 25 * 1024);
    }

    #[test]
    fn enforces_max_dirs_without_emitting_fake_modified_rows() {
        let store = MockStore::demo_dataset();
        let client = store.client_by_id(1).unwrap();
        let target = store.snapshots.iter().find(|s| s.id == 41).unwrap();
        let base = store.snapshots.iter().find(|s| s.id == 38).unwrap();

        let tight = DiffLimits {
            max_dirs: 2,
            ..DiffLimits::default()
        };
        let diff = compute_snapshot_diff_mock(&store, client, target, Some(base), tight);
        assert!(diff.truncated);
        assert!(diff.truncated_dirs > 0);
        // Unscanned shared folders should NOT be listed as fake Modified rows with "—" size
        assert!(!diff.entries.iter().any(|e| e.partial && e.kind == FileChangeKind::Modified));
    }

    #[test]
    fn diff_cache_enforces_entry_cap_and_lru_eviction() {
        let store = MockStore::demo_dataset();
        let client = store.client_by_id(1).unwrap();
        let target = store.snapshots.iter().find(|s| s.id == 41).unwrap();
        let base = store.snapshots.iter().find(|s| s.id == 38).unwrap();
        let sample = compute_snapshot_diff_mock(&store, client, target, Some(base), DiffLimits::default());

        let cache = DiffCache::with_limits(3, DEFAULT_DIFF_CACHE_MAX_BYTES);
        cache.insert((1, 1, None), sample.clone());
        cache.insert((1, 2, None), sample.clone());
        cache.insert((1, 3, None), sample.clone());
        assert_eq!(cache.len(), 3);

        // Touch key (1, 1, None) so (1, 2, None) becomes the least-recently-used entry
        assert!(cache.get((1, 1, None)).is_some());

        // Inserting a 4th key must evict (1, 2, None) and keep len() == 3
        cache.insert((1, 4, None), sample.clone());
        assert_eq!(cache.len(), 3);
        assert!(cache.get((1, 2, None)).is_none());
        assert!(cache.get((1, 1, None)).is_some());
        assert!(cache.get((1, 3, None)).is_some());
        assert!(cache.get((1, 4, None)).is_some());

        // Overwriting an existing key must not grow len() or leak approx_bytes()
        let bytes_before = cache.approx_bytes();
        cache.insert((1, 4, None), sample.clone());
        assert_eq!(cache.len(), 3);
        assert_eq!(cache.approx_bytes(), bytes_before);
    }

    #[test]
    fn diff_cache_enforces_byte_budget_and_skips_oversized_entries() {
        let store = MockStore::demo_dataset();
        let client = store.client_by_id(1).unwrap();
        let target = store.snapshots.iter().find(|s| s.id == 41).unwrap();
        let base = store.snapshots.iter().find(|s| s.id == 38).unwrap();
        let mut sample = compute_snapshot_diff_mock(&store, client, target, Some(base), DiffLimits::default());
        sample.entries.shrink_to_fit();
        sample.folder_summaries.shrink_to_fit();
        let one_size = sample.approx_heap_bytes();
        assert!(one_size > 0);

        // Budget allows at most 2 copies even though max_entries is 100
        let budget = one_size * 2 + 16;
        let cache = DiffCache::with_limits(100, budget);
        for id in 1..=10 {
            cache.insert((1, id, None), sample.clone());
            assert!(
                cache.approx_bytes() <= budget,
                "cache bytes {} exceeded budget {}",
                cache.approx_bytes(),
                budget
            );
            assert!(cache.len() <= 2);
        }
        assert_eq!(cache.len(), 2);
        // Only the 2 most recently inserted entries remain
        assert!(cache.get((1, 9, None)).is_some());
        assert!(cache.get((1, 10, None)).is_some());
        assert!(cache.get((1, 1, None)).is_none());

        // An entry larger than the entire budget is not cached at all
        let tiny_cache = DiffCache::with_limits(10, one_size.saturating_sub(1));
        tiny_cache.insert((1, 1, None), sample);
        assert_eq!(tiny_cache.len(), 0);
        assert_eq!(tiny_cache.approx_bytes(), 0);
    }
}
