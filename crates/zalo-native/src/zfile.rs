//! Linux-native Rust replacement for Zalo's `zfile`, `file-utils`, `file-utilities`, and `zwalker` addons.

use anyhow::{bail, Context, Result};
use chrono::Utc;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use md5::{Digest as Md5Digest, Md5};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::CString;
use std::fs::File;
use std::io::{BufReader, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::UNIX_EPOCH;
use walkdir::WalkDir;

use zalo_protocol::constants::limits;

use crate::zjxl;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileEntryInfo {
    pub path: PathBuf,
    pub size: u64,
    pub is_dir: bool,
    pub modified_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileStat {
    pub path: PathBuf,
    pub size: u64,
    pub is_file: bool,
    pub is_dir: bool,
    pub is_symlink: bool,
    pub readonly: bool,
    pub created_ms: i64,
    pub modified_ms: i64,
    pub accessed_ms: i64,
    pub nlink: u64,
    pub inode: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderStats {
    pub file_count: usize,
    pub folder_count: usize,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskUsage {
    pub total: u64,
    pub free: u64,
    pub available: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MountDiskInfo {
    pub device: String,
    pub mount_point: String,
    pub fs_type: String,
    pub total: u64,
    pub free: u64,
    pub available: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CopyFolderResult {
    pub copied_files: usize,
    pub copied_dirs: usize,
    pub copied_bytes: u64,
    pub cancelled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardlinkGroup {
    pub dev: u64,
    pub inode: u64,
    pub link_count: u64,
    pub file_size: u64,
    pub paths: Vec<PathBuf>,
}

fn system_time_to_ms(res: std::io::Result<std::time::SystemTime>) -> i64 {
    res.ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Stat a file or directory (replaces `zfile.stat`).
pub fn file_stat(path: &Path) -> Result<FileStat> {
    let sym_meta = std::fs::symlink_metadata(path)
        .with_context(|| format!("symlink_metadata {}", path.display()))?;
    let is_symlink = sym_meta.file_type().is_symlink();
    let meta = std::fs::metadata(path).unwrap_or(sym_meta);
    Ok(FileStat {
        path: path.to_path_buf(),
        size: meta.len(),
        is_file: meta.is_file(),
        is_dir: meta.is_dir(),
        is_symlink,
        readonly: meta.permissions().readonly(),
        created_ms: system_time_to_ms(meta.created()),
        modified_ms: system_time_to_ms(meta.modified()),
        accessed_ms: system_time_to_ms(meta.accessed()),
        nlink: meta.nlink(),
        inode: meta.ino(),
    })
}

/// Fast recursive folder stats (replaces `zfile.statFolder`).
pub fn stat_folder(path: &Path) -> Result<FolderStats> {
    if !path.exists() {
        bail!("folder does not exist: {}", path.display());
    }
    let mut file_count = 0usize;
    let mut folder_count = 0usize;
    let mut size_bytes = 0u64;

    for entry in WalkDir::new(path).min_depth(1).into_iter().filter_map(|e| e.ok()) {
        let ft = entry.file_type();
        if ft.is_dir() {
            folder_count += 1;
        } else if ft.is_file() {
            file_count += 1;
            if let Ok(m) = entry.metadata() {
                size_bytes = size_bytes.saturating_add(m.len());
            }
        }
    }

    Ok(FolderStats {
        file_count,
        folder_count,
        size_bytes,
    })
}

/// Query filesystem disk capacity via `libc::statvfs`.
pub fn get_disk_usage(path: &Path) -> Result<DiskUsage> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .with_context(|| format!("invalid path for statvfs: {}", path.display()))?;
    let mut vfs: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut vfs) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("statvfs failed for {}", path.display()));
    }
    let block_size = if vfs.f_frsize > 0 {
        vfs.f_frsize as u64
    } else {
        vfs.f_bsize as u64
    };
    Ok(DiskUsage {
        total: (vfs.f_blocks as u64).saturating_mul(block_size),
        free: (vfs.f_bfree as u64).saturating_mul(block_size),
        available: (vfs.f_bavail as u64).saturating_mul(block_size),
    })
}

fn unescape_proc_mount_path(s: &str) -> String {
    s.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

/// Enumerate mounted Linux filesystems and disk usage via `/proc/mounts` + `statvfs` (replaces `zfile.diskInfo`).
pub fn disk_info() -> Result<Vec<MountDiskInfo>> {
    const IGNORED_FS: &[&str] = &[
        "proc",
        "sysfs",
        "devpts",
        "devtmpfs",
        "cgroup",
        "cgroup2",
        "tracefs",
        "debugfs",
        "securityfs",
        "pstore",
        "mqueue",
        "hugetlbfs",
        "autofs",
        "rpc_pipefs",
        "configfs",
        "efivarfs",
        "bpf",
        "binfmt_misc",
        "fusectl",
        "nsfs",
        "ramfs",
        "fuse.portal",
    ];

    let mounts = std::fs::read_to_string("/proc/mounts").context("read /proc/mounts")?;
    let mut seen_mounts = HashSet::new();
    let mut out = Vec::new();

    for line in mounts.lines() {
        let mut cols = line.split_whitespace();
        let Some(dev) = cols.next() else { continue };
        let Some(mp_raw) = cols.next() else { continue };
        let Some(fs_type) = cols.next() else { continue };

        if IGNORED_FS.contains(&fs_type) {
            continue;
        }
        let mount_point = unescape_proc_mount_path(mp_raw);
        if !seen_mounts.insert(mount_point.clone()) {
            continue;
        }
        if let Ok(usage) = get_disk_usage(Path::new(&mount_point)) {
            if usage.total > 0 {
                out.push(MountDiskInfo {
                    device: unescape_proc_mount_path(dev),
                    mount_point,
                    fs_type: fs_type.to_string(),
                    total: usage.total,
                    free: usage.free,
                    available: usage.available,
                });
            }
        }
    }
    Ok(out)
}

/// Recursively copy `src` folder to `dest` with cooperative cancellation via `cancel_flag`
/// (replaces `zfile.copyFolder` + `zfile.cancelCopy`).
pub fn copy_folder(src: &Path, dest: &Path, cancel_flag: &AtomicBool) -> Result<CopyFolderResult> {
    if !src.is_dir() {
        bail!("source is not a directory: {}", src.display());
    }
    if cancel_flag.load(Ordering::Relaxed) {
        return Ok(CopyFolderResult {
            copied_files: 0,
            copied_dirs: 0,
            copied_bytes: 0,
            cancelled: true,
        });
    }

    std::fs::create_dir_all(dest).with_context(|| format!("create dest {}", dest.display()))?;
    let mut copied_files = 0usize;
    let mut copied_dirs = 0usize;
    let mut copied_bytes = 0u64;
    let mut buf = vec![0u8; 64 * 1024];

    for entry in WalkDir::new(src).min_depth(1).into_iter().filter_map(|e| e.ok()) {
        if cancel_flag.load(Ordering::Relaxed) {
            return Ok(CopyFolderResult {
                copied_files,
                copied_dirs,
                copied_bytes,
                cancelled: true,
            });
        }
        let rel = entry.path().strip_prefix(src)?;
        let target = dest.join(rel);
        if entry.file_type().is_dir() {
            std::fs::create_dir_all(&target)?;
            copied_dirs += 1;
        } else if entry.file_type().is_file() {
            if let Some(parent) = target.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let mut reader = File::open(entry.path())
                .with_context(|| format!("open source {}", entry.path().display()))?;
            let mut writer = File::create(&target)
                .with_context(|| format!("create target {}", target.display()))?;
            let mut file_bytes = 0u64;
            loop {
                if cancel_flag.load(Ordering::Relaxed) {
                    drop(writer);
                    let _ = std::fs::remove_file(&target);
                    return Ok(CopyFolderResult {
                        copied_files,
                        copied_dirs,
                        copied_bytes,
                        cancelled: true,
                    });
                }
                let n = reader.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                writer.write_all(&buf[..n])?;
                file_bytes += n as u64;
            }
            copied_files += 1;
            copied_bytes = copied_bytes.saturating_add(file_bytes);
        }
    }

    Ok(CopyFolderResult {
        copied_files,
        copied_dirs,
        copied_bytes,
        cancelled: false,
    })
}

fn check_access(path: &Path, mode: libc::c_int) -> bool {
    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    unsafe { libc::access(c_path.as_ptr(), mode) == 0 }
}

/// Check effective Linux read permission (replaces `zfile.canRead`).
pub fn can_read(path: &Path) -> bool {
    check_access(path, libc::R_OK)
}

/// Check effective Linux write permission (replaces `zfile.canWrite`).
pub fn can_write(path: &Path) -> bool {
    check_access(path, libc::W_OK)
}

/// Check effective Linux read+write permissions (replaces `zfile.canReadAndWrite`).
pub fn can_read_and_write(path: &Path) -> bool {
    check_access(path, libc::R_OK | libc::W_OK)
}

/// Detect the Linux filesystem type hosting `path` (replaces `file-utilities.detectFilesystemSync`).
pub fn detect_filesystem(path: &Path) -> Result<String> {
    let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if let Ok(mounts) = std::fs::read_to_string("/proc/mounts") {
        let mut best: Option<(usize, String)> = None;
        for line in mounts.lines() {
            let mut cols = line.split_whitespace();
            let Some(_dev) = cols.next() else { continue };
            let Some(mp_raw) = cols.next() else { continue };
            let Some(fs_type) = cols.next() else { continue };
            let mp = PathBuf::from(unescape_proc_mount_path(mp_raw));
            if canonical.starts_with(&mp) {
                let len = mp.as_os_str().len();
                if best.as_ref().map(|(b, _)| len > *b).unwrap_or(true) {
                    best = Some((len, fs_type.to_string()));
                }
            }
        }
        if let Some((_, fs_type)) = best {
            return Ok(fs_type);
        }
    }

    let c_path = CString::new(canonical.as_os_str().as_bytes())
        .with_context(|| format!("invalid path for statfs: {}", canonical.display()))?;
    let mut sfs: libc::statfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statfs(c_path.as_ptr(), &mut sfs) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("statfs failed for {}", canonical.display()));
    }
    let name = match sfs.f_type as u64 {
        0xEF53 => "ext4",
        0x9123683E => "btrfs",
        0x58465342 => "xfs",
        0x01021994 => "tmpfs",
        0x2FC12FC1 => "zfs",
        0x794C7630 => "overlay",
        0x65735546 => "fuse",
        0x7366746E => "ntfs3",
        0x4D44 => "vfat",
        0x6969 => "nfs",
        0xF2F52010 => "f2fs",
        _ => "unknown",
    };
    Ok(name.to_string())
}

/// Detect hardlinked file groups sharing `(st_dev, st_ino)` under `root`
/// (replaces `file-utilities.detectHardlinksSync`).
pub fn detect_hardlinks(root: &Path) -> Result<Vec<HardlinkGroup>> {
    if !root.exists() {
        bail!("directory does not exist: {}", root.display());
    }
    let mut map: HashMap<(u64, u64), (u64, u64, Vec<PathBuf>)> = HashMap::new();
    for entry in WalkDir::new(root).into_iter().filter_map(|e| e.ok()) {
        if entry.file_type().is_file() {
            if let Ok(meta) = entry.metadata() {
                if meta.nlink() > 1 {
                    let key = (meta.dev(), meta.ino());
                    let grp = map
                        .entry(key)
                        .or_insert_with(|| (meta.nlink(), meta.len(), Vec::new()));
                    grp.2.push(entry.into_path());
                }
            }
        }
    }
    let mut groups: Vec<HardlinkGroup> = map
        .into_iter()
        .filter(|(_, (_, _, paths))| paths.len() > 1)
        .map(|((dev, inode), (link_count, file_size, mut paths))| {
            paths.sort();
            HardlinkGroup {
                dev,
                inode,
                link_count,
                file_size,
                paths,
            }
        })
        .collect();
    groups.sort_by_key(|g| (g.dev, g.inode));
    Ok(groups)
}

/// Simple glob matcher supporting `*`, `?`, and `**`.
pub fn glob_matches(pattern: &str, text: &str) -> bool {
    let pat: Vec<char> = pattern.chars().collect();
    let txt: Vec<char> = text.chars().collect();
    glob_match_rec(&pat, &txt)
}

fn glob_match_rec(pat: &[char], txt: &[char]) -> bool {
    let (mut p, mut t) = (0usize, 0usize);
    let mut star_p: Option<usize> = None;
    let mut star_t: usize = 0;

    while t < txt.len() {
        if p < pat.len() && pat[p] == '*' {
            while p < pat.len() && pat[p] == '*' {
                p += 1;
            }
            star_p = Some(p);
            star_t = t;
        } else if p < pat.len() && (pat[p] == '?' || pat[p] == txt[t]) {
            p += 1;
            t += 1;
        } else if let Some(sp) = star_p {
            star_t += 1;
            t = star_t;
            p = sp;
        } else {
            return false;
        }
    }
    while p < pat.len() && pat[p] == '*' {
        p += 1;
    }
    p == pat.len()
}

fn matches_any_glob(rel_path: &str, file_name: &str, patterns: &[String]) -> bool {
    patterns
        .iter()
        .any(|pat| glob_matches(pat, rel_path) || glob_matches(pat, file_name))
}

/// Compute total size of files under `root` matching `glob_pattern`
/// (replaces `file-utilities.getDirectorySizeByGlobSync`).
pub fn get_directory_size_by_glob(root: &Path, glob_pattern: &str) -> u64 {
    let mut total = 0u64;
    for entry in WalkDir::new(root).into_iter().filter_map(|e| e.ok()) {
        if entry.file_type().is_file() {
            let rel = entry
                .path()
                .strip_prefix(root)
                .unwrap_or(entry.path())
                .to_string_lossy();
            let fname = entry.file_name().to_string_lossy();
            if glob_matches(glob_pattern, &rel) || glob_matches(glob_pattern, &fname) {
                if let Ok(m) = entry.metadata() {
                    total = total.saturating_add(m.len());
                }
            }
        }
    }
    total
}

/// Compute total size of files under `root` up to `max_depth`
/// (replaces `file-utilities.getDirectorySizeTreeSync` depth bound).
pub fn get_directory_size_depth(root: &Path, max_depth: usize) -> u64 {
    WalkDir::new(root)
        .max_depth(max_depth)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter_map(|e| e.metadata().ok())
        .filter(|m| m.is_file())
        .map(|m| m.len())
        .sum()
}

/// Compute total size of a directory tree (replaces `file-utilities.getDirectorySizeSync/Async`).
pub fn get_directory_size(root: &Path) -> u64 {
    WalkDir::new(root)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter_map(|e| e.metadata().ok())
        .filter(|m| m.is_file())
        .map(|m| m.len())
        .sum()
}

/// Walk directory and collect file metadata (replaces `zwalker.scanDirectory`).
pub fn scan_directory(root: &Path, max_depth: usize) -> Vec<FileEntryInfo> {
    WalkDir::new(root)
        .max_depth(max_depth)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            let meta = e.metadata().ok()?;
            let mod_ms = system_time_to_ms(meta.modified());
            Some(FileEntryInfo {
                path: e.into_path(),
                size: meta.len(),
                is_dir: meta.is_dir(),
                modified_ms: mod_ms,
            })
        })
        .collect()
}

/// Remove empty subdirectories and return removed paths (replaces `zwalker.deleteEmptyFolders`).
pub fn delete_empty_folders_detailed(root: &Path) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = WalkDir::new(root)
        .min_depth(1)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_dir())
        .map(|e| e.into_path())
        .collect();
    dirs.sort_by_key(|p| std::cmp::Reverse(p.components().count()));
    let mut removed = Vec::new();
    for d in dirs {
        if std::fs::remove_dir(&d).is_ok() {
            removed.push(d);
        }
    }
    removed
}

/// Remove empty subdirectories (replaces `zwalker.deleteEmptyFolders`).
pub fn delete_empty_folders(root: &Path) -> usize {
    delete_empty_folders_detailed(root).len()
}

/// Remove unreferenced cache files (replaces `zwalker.deleteHomelessFiles`).
pub fn delete_homeless_files(cache_dir: &Path, referenced_names: &HashSet<String>) -> (usize, u64) {
    let mut count = 0usize;
    let mut freed = 0u64;
    for entry in WalkDir::new(cache_dir).into_iter().filter_map(|e| e.ok()) {
        if entry.file_type().is_file() {
            let name = entry.file_name().to_string_lossy().to_string();
            if !referenced_names.contains(&name) {
                let sz = entry.metadata().map(|m| m.len()).unwrap_or(0);
                if std::fs::remove_file(entry.path()).is_ok() {
                    count += 1;
                    freed += sz;
                }
            }
        }
    }
    (count, freed)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrackedFileRecord {
    pub path: String,
    pub size: u64,
    pub atime_ms: i64,
    pub mtime_ms: i64,
    pub reference_message_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ZWalkerManifest {
    pub version: u32,
    pub scanned_at_ms: i64,
    pub tracking_paths: Vec<String>,
    pub files: BTreeMap<String, TrackedFileRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanTrackedResult {
    pub file_number: usize,
    pub size_bytes: u64,
    pub manifest_path: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnmarkedFilesStats {
    pub file_number: usize,
    pub size_bytes: u64,
    pub unmarked_paths: Vec<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HomelessDeleteResult {
    pub deleted_files: usize,
    pub freed_bytes: u64,
    pub failed_files: usize,
    pub failed_bytes: u64,
}

/// Stateful cache garbage collector matching Zalo's `zwalker` native module.
#[derive(Debug, Clone, Default)]
pub struct ZWalker;

impl ZWalker {
    pub const MANIFEST_FILENAME: &'static str = ".zwalker_manifest.json";

    pub fn new() -> Self {
        Self
    }

    pub fn manifest_path(dir: &Path) -> PathBuf {
        dir.join(Self::MANIFEST_FILENAME)
    }

    pub fn load_manifest(&self, dir: &Path) -> Result<ZWalkerManifest> {
        let mp = Self::manifest_path(dir);
        let raw = std::fs::read_to_string(&mp)
            .with_context(|| format!("read zwalker manifest {}", mp.display()))?;
        serde_json::from_str(&raw).context("parse zwalker manifest JSON")
    }

    fn save_manifest(&self, dir: &Path, manifest: &ZWalkerManifest) -> Result<PathBuf> {
        let mp = Self::manifest_path(dir);
        let json = serde_json::to_string_pretty(manifest)?;
        std::fs::write(&mp, json)
            .with_context(|| format!("write zwalker manifest {}", mp.display()))?;
        Ok(mp)
    }

    /// Scan `dir` and write `.zwalker_manifest.json`, preserving prior `reference_message_id` marks.
    pub fn scan_directory_tracked(
        &self,
        dir: &Path,
        tracking_paths: &[String],
    ) -> Result<ScanTrackedResult> {
        if !dir.is_dir() {
            bail!("scan directory does not exist: {}", dir.display());
        }
        let prior = self.load_manifest(dir).ok();
        let mut files = BTreeMap::new();
        let mut size_bytes = 0u64;

        for entry in WalkDir::new(dir).into_iter().filter_map(|e| e.ok()) {
            if !entry.file_type().is_file() {
                continue;
            }
            if entry.file_name().to_string_lossy() == Self::MANIFEST_FILENAME {
                continue;
            }
            let Ok(meta) = entry.metadata() else { continue };
            let rel = entry
                .path()
                .strip_prefix(dir)
                .unwrap_or(entry.path())
                .to_string_lossy()
                .replace('\\', "/");
            let prev_ref = prior
                .as_ref()
                .and_then(|m| m.files.get(&rel))
                .and_then(|r| r.reference_message_id.clone());
            size_bytes = size_bytes.saturating_add(meta.len());
            files.insert(
                rel.clone(),
                TrackedFileRecord {
                    path: rel,
                    size: meta.len(),
                    atime_ms: system_time_to_ms(meta.accessed()),
                    mtime_ms: system_time_to_ms(meta.modified()),
                    reference_message_id: prev_ref,
                },
            );
        }

        let file_number = files.len();
        let manifest = ZWalkerManifest {
            version: 1,
            scanned_at_ms: Utc::now().timestamp_millis(),
            tracking_paths: tracking_paths.to_vec(),
            files,
        };
        let manifest_path = self.save_manifest(dir, &manifest)?;
        Ok(ScanTrackedResult {
            file_number,
            size_bytes,
            manifest_path,
        })
    }

    /// Update `reference_message_id` for a batch of `(file_path, message_id)` records in `.zwalker_manifest.json`.
    pub fn update_reference_message_ids(
        &self,
        dir: &Path,
        updates: &[(String, String)],
    ) -> Result<usize> {
        let mut manifest = self.load_manifest(dir)?;
        let mut updated = 0usize;

        for (file_path, msg_id) in updates {
            let normalized = Path::new(file_path)
                .strip_prefix(dir)
                .map(|p| p.to_string_lossy().replace('\\', "/"))
                .unwrap_or_else(|_| file_path.replace('\\', "/"));
            if let Some(rec) = manifest.files.get_mut(&normalized) {
                rec.reference_message_id = Some(msg_id.clone());
                updated += 1;
            }
        }

        self.save_manifest(dir, &manifest)?;
        Ok(updated)
    }

    /// Count and sum files in `.zwalker_manifest.json` that have no `reference_message_id`
    /// and are not excluded by `ignore_patterns`.
    pub fn stat_unmarked_files(
        &self,
        dir: &Path,
        ignore_patterns: &[String],
    ) -> Result<UnmarkedFilesStats> {
        let manifest = self.load_manifest(dir)?;
        let mut file_number = 0usize;
        let mut size_bytes = 0u64;
        let mut unmarked_paths = Vec::new();

        for (rel, rec) in &manifest.files {
            if rec.reference_message_id.is_some() {
                continue;
            }
            let full = dir.join(rel);
            let fname = full
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_default();
            if matches_any_glob(rel, &fname, ignore_patterns) {
                continue;
            }
            if full.exists() {
                file_number += 1;
                size_bytes = size_bytes.saturating_add(rec.size);
                unmarked_paths.push(full);
            }
        }

        Ok(UnmarkedFilesStats {
            file_number,
            size_bytes,
            unmarked_paths,
        })
    }

    /// Delete unreferenced ("homeless") files under `dir`, skipping manifest-marked files,
    /// `tracked_refs` (relative path, full path, or filename), and glob `ignore_patterns`.
    pub fn delete_homeless_files_with_ignores(
        &self,
        dir: &Path,
        ignore_patterns: &[String],
        tracked_refs: &HashSet<String>,
    ) -> Result<HomelessDeleteResult> {
        if !dir.is_dir() {
            bail!("directory does not exist: {}", dir.display());
        }
        let mut manifest = self.load_manifest(dir).ok();
        let mut deleted_files = 0usize;
        let mut freed_bytes = 0u64;
        let mut failed_files = 0usize;
        let mut failed_bytes = 0u64;

        for entry in WalkDir::new(dir).into_iter().filter_map(|e| e.ok()) {
            if !entry.file_type().is_file() {
                continue;
            }
            let fname = entry.file_name().to_string_lossy().to_string();
            if fname == Self::MANIFEST_FILENAME {
                continue;
            }
            let rel = entry
                .path()
                .strip_prefix(dir)
                .unwrap_or(entry.path())
                .to_string_lossy()
                .replace('\\', "/");
            let full_str = entry.path().to_string_lossy().to_string();

            if matches_any_glob(&rel, &fname, ignore_patterns) {
                continue;
            }
            if tracked_refs.contains(&rel)
                || tracked_refs.contains(&fname)
                || tracked_refs.contains(&full_str)
            {
                continue;
            }
            if let Some(m) = &manifest {
                if m.files
                    .get(&rel)
                    .and_then(|r| r.reference_message_id.as_ref())
                    .is_some()
                {
                    continue;
                }
            }

            let sz = entry.metadata().map(|m| m.len()).unwrap_or(0);
            match std::fs::remove_file(entry.path()) {
                Ok(()) => {
                    deleted_files += 1;
                    freed_bytes = freed_bytes.saturating_add(sz);
                    if let Some(m) = &mut manifest {
                        m.files.remove(&rel);
                    }
                }
                Err(_) => {
                    failed_files += 1;
                    failed_bytes = failed_bytes.saturating_add(sz);
                }
            }
        }

        if let Some(m) = &manifest {
            let _ = self.save_manifest(dir, m);
        }

        Ok(HomelessDeleteResult {
            deleted_files,
            freed_bytes,
            failed_files,
            failed_bytes,
        })
    }

    /// Delete empty folders bottom-up and return every removed folder path.
    pub fn delete_empty_folders_detailed(&self, dir: &Path) -> Vec<PathBuf> {
        delete_empty_folders_detailed(dir)
    }
}

/// Streaming MD5 hash of a file (for Zalo chunked upload deduplication).
pub fn file_md5_hex(path: &Path) -> Result<String> {
    let file = File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let mut hasher = Md5::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Streaming SHA-256 hash of a file.
pub fn file_sha256_hex(path: &Path) -> Result<String> {
    let file = File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Detect MIME type from magic bytes + extension (including JPEG XL `image/jxl`).
pub fn detect_mime(path: &Path, head: &[u8]) -> &'static str {
    if zjxl::is_jxl_bytes(head) {
        return "image/jxl";
    }
    if head.starts_with(b"\x89PNG\r\n\x1a\n") {
        return "image/png";
    }
    if head.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return "image/jpeg";
    }
    if head.starts_with(b"GIF87a") || head.starts_with(b"GIF89a") {
        return "image/gif";
    }
    if head.len() >= 12 && &head[0..4] == b"RIFF" && &head[8..12] == b"WEBP" {
        return "image/webp";
    }
    if head.starts_with(b"%PDF") {
        return "application/pdf";
    }
    if head.starts_with(b"PK\x03\x04") {
        return "application/zip";
    }
    match path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
        .as_str()
    {
        "jxl" => "image/jxl",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "mp4" | "m4v" => "video/mp4",
        "webm" => "video/webm",
        "mp3" => "audio/mpeg",
        "ogg" | "opus" => "audio/ogg",
        "wav" => "audio/wav",
        "txt" | "md" | "rs" | "json" | "toml" => "text/plain",
        "pdf" => "application/pdf",
        "zip" | "tar" | "gz" | "zst" => "application/octet-stream",
        _ => "application/octet-stream",
    }
}

pub fn is_blocked_extension(path: &Path) -> bool {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    limits::UNSUPPORTED_FILES.contains(&ext.as_str())
}

pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

pub fn gzip_compress(data: &[u8]) -> Result<Vec<u8>> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
    enc.write_all(data)?;
    Ok(enc.finish()?)
}

pub fn gzip_decompress(data: &[u8]) -> Result<Vec<u8>> {
    let mut dec = GzDecoder::new(data);
    let mut out = Vec::new();
    dec.read_to_end(&mut out)?;
    Ok(out)
}

pub fn zstd_compress(data: &[u8]) -> Result<Vec<u8>> {
    Ok(zstd::encode_all(data, 3)?)
}

pub fn zstd_decompress(data: &[u8]) -> Result<Vec<u8>> {
    Ok(zstd::decode_all(data)?)
}

/// Open a file or URL using Linux `xdg-open`.
pub fn open_with_system(target: &str) -> Result<()> {
    Command::new("xdg-open")
        .arg(target)
        .spawn()
        .context("spawn xdg-open")?;
    Ok(())
}
