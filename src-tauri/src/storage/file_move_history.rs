//! Persistent history and recovery for ordinary-file moves initiated by Disk Scan.
//!
//! A move is recorded only after the destination copy has been verified, but
//! before the source is removed. This ordering leaves enough information to
//! recover if the application exits between those two operations.

use serde::{Deserialize, Serialize};
use sha1::{Digest, Sha1};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::storage::data_dir::ensure_data_dir;

static HISTORY_LOCK: Mutex<()> = Mutex::new(());
static NEXT_RECORD_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileMoveRecord {
    pub id: String,
    pub file_name: String,
    pub source_path: String,
    pub target_path: String,
    pub size: u64,
    pub sha1: String,
    /// Unix timestamp in milliseconds.
    pub moved_at: u64,
    /// pending_source_cleanup | active | cleanup_failed | restore_cleanup_failed | restored
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileMoveHistoryStorage {
    pub version: u32,
    pub records: Vec<FileMoveRecord>,
}

fn history_path() -> PathBuf {
    ensure_data_dir().join("disk_scan_file_moves.json")
}

fn load_unlocked() -> Result<FileMoveHistoryStorage, String> {
    let path = history_path();
    if !path.exists() {
        return Ok(FileMoveHistoryStorage { version: 1, records: Vec::new() });
    }
    let contents = fs::read_to_string(&path)
        .map_err(|e| format!("读取文件搬家记录失败：{e}"))?;
    serde_json::from_str(&contents)
        .map_err(|e| format!("文件搬家记录格式损坏：{e}"))
}

fn save_unlocked(storage: &FileMoveHistoryStorage) -> Result<(), String> {
    let path = history_path();
    let parent = path.parent().ok_or_else(|| "无法定位文件搬家记录目录".to_string())?;
    fs::create_dir_all(parent).map_err(|e| format!("创建文件搬家记录目录失败：{e}"))?;

    let temp_path = path.with_extension("json.tmp");
    let backup_path = path.with_extension("json.bak");
    let json = serde_json::to_vec_pretty(storage)
        .map_err(|e| format!("序列化文件搬家记录失败：{e}"))?;

    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&temp_path)
        .map_err(|e| format!("创建文件搬家记录临时文件失败：{e}"))?;
    file.write_all(&json).map_err(|e| format!("写入文件搬家记录失败：{e}"))?;
    file.sync_all().map_err(|e| format!("同步文件搬家记录失败：{e}"))?;
    drop(file);

    if path.exists() {
        let _ = fs::copy(&path, &backup_path);
    }
    fs::rename(&temp_path, &path).map_err(|e| format!("保存文件搬家记录失败：{e}"))?;
    crate::storage::mirror::mirror_file_moves(storage);
    Ok(())
}

pub fn load_storage() -> Result<FileMoveHistoryStorage, String> {
    let _guard = HISTORY_LOCK.lock().map_err(|_| "文件搬家记录锁定失败".to_string())?;
    load_unlocked()
}

pub fn list_records() -> Result<Vec<FileMoveRecord>, String> {
    let _guard = HISTORY_LOCK.lock().map_err(|_| "文件搬家记录锁定失败".to_string())?;
    let mut storage = load_unlocked()?;
    storage.records.sort_by(|a, b| b.moved_at.cmp(&a.moved_at));
    Ok(storage.records)
}

/// Merge recovery records from the independent Viap mirror without replacing
/// or downgrading records already present in the active data directory.
pub fn merge_records(incoming: Vec<FileMoveRecord>) -> Result<(u32, u32), String> {
    let _guard = HISTORY_LOCK.lock().map_err(|_| "文件搬家记录锁定失败".to_string())?;
    let mut storage = load_unlocked()?;
    let mut existing: std::collections::HashSet<String> =
        storage.records.iter().map(|record| record.id.clone()).collect();
    let mut added = 0u32;
    let mut skipped = 0u32;

    for record in incoming {
        if existing.insert(record.id.clone()) {
            storage.records.push(record);
            added += 1;
        } else {
            skipped += 1;
        }
    }

    if added > 0 {
        save_unlocked(&storage)?;
    }
    Ok((added, skipped))
}

pub fn get_record(record_id: &str) -> Result<FileMoveRecord, String> {
    let _guard = HISTORY_LOCK.lock().map_err(|_| "文件搬家记录锁定失败".to_string())?;
    let storage = load_unlocked()?;
    storage.records.into_iter().find(|record| record.id == record_id)
        .ok_or_else(|| "未找到该文件搬家记录".to_string())
}

/// Persist a recovery record before the caller removes the source file.
pub fn add_pending_move(
    source_path: &str,
    target_path: &str,
    size: u64,
    sha1: &str,
) -> Result<String, String> {
    let _guard = HISTORY_LOCK.lock().map_err(|_| "文件搬家记录锁定失败".to_string())?;
    let mut storage = load_unlocked()?;
    let moved_at = SystemTime::now().duration_since(UNIX_EPOCH)
        .unwrap_or_default().as_millis() as u64;
    let sequence = NEXT_RECORD_ID.fetch_add(1, Ordering::Relaxed);
    let id = format!("filemove_{moved_at}_{sequence}");
    let file_name = Path::new(source_path).file_name()
        .map(|name| name.to_string_lossy().to_string())
        .unwrap_or_else(|| "unknown".to_string());

    storage.records.push(FileMoveRecord {
        id: id.clone(),
        file_name,
        source_path: source_path.to_string(),
        target_path: target_path.to_string(),
        size,
        sha1: sha1.to_string(),
        moved_at,
        status: "pending_source_cleanup".to_string(),
    });
    save_unlocked(&storage)?;
    Ok(id)
}

pub fn update_status(record_id: &str, status: &str) -> Result<(), String> {
    let _guard = HISTORY_LOCK.lock().map_err(|_| "文件搬家记录锁定失败".to_string())?;
    let mut storage = load_unlocked()?;
    let record = storage.records.iter_mut().find(|record| record.id == record_id)
        .ok_or_else(|| "未找到该文件搬家记录".to_string())?;
    record.status = status.to_string();
    save_unlocked(&storage)
}

/// Copy a regular file without overwriting an existing destination, hash the
/// bytes while copying, then hash the destination again before reporting success.
/// Any partial destination created by this function is removed on failure.
pub fn copy_verified_file(source: &Path, destination: &Path) -> Result<(String, u64), String> {
    let mut created_destination = false;
    let result = (|| {
        let mut input = File::open(source).map_err(|e| format!("读取文件失败：{e}"))?;
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(destination)
            .map_err(|e| format!("创建目标文件失败：{e}"))?;
        created_destination = true;

        let mut hasher = Sha1::new();
        let mut copied_size = 0u64;
        let mut buffer = vec![0u8; 1024 * 1024];
        loop {
            let read = input.read(&mut buffer).map_err(|e| format!("读取文件失败：{e}"))?;
            if read == 0 { break; }
            hasher.update(&buffer[..read]);
            output.write_all(&buffer[..read]).map_err(|e| format!("写入目标文件失败：{e}"))?;
            copied_size = copied_size.saturating_add(read as u64);
        }
        output.sync_all().map_err(|e| format!("刷新目标文件失败：{e}"))?;
        drop(output);

        let source_hash = format!("{:x}", hasher.finalize());
        let (target_hash, target_size) = hash_file(destination)?;
        if source_hash != target_hash || copied_size != target_size {
            return Err("目标文件校验未通过".to_string());
        }
        Ok((source_hash, copied_size))
    })();

    if result.is_err() && created_destination {
        let _ = fs::remove_file(destination);
    }
    result
}

pub fn hash_file(path: &Path) -> Result<(String, u64), String> {
    let mut file = File::open(path).map_err(|e| format!("读取文件失败：{e}"))?;
    let mut hasher = Sha1::new();
    let mut size = 0u64;
    let mut buffer = vec![0u8; 1024 * 1024];
    loop {
        let read = file.read(&mut buffer).map_err(|e| format!("计算文件校验值失败：{e}"))?;
        if read == 0 { break; }
        hasher.update(&buffer[..read]);
        size = size.saturating_add(read as u64);
    }
    Ok((format!("{:x}", hasher.finalize()), size))
}

/// Restore a previously moved file. The destination copy is retained until a
/// verified source copy exists; a conflicting original file is never overwritten.
pub fn restore_record(record_id: &str) -> Result<String, String> {
    let record = get_record(record_id)?;
    if record.status == "restored" {
        return Err("该文件搬家记录已经恢复".to_string());
    }

    let source = PathBuf::from(&record.source_path);
    let destination = PathBuf::from(&record.target_path);
    let destination_meta = match fs::symlink_metadata(&destination) {
        Ok(meta) => Some(meta),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(format!("读取目标副本状态失败：{error}")),
    };
    let source_meta = match fs::symlink_metadata(&source) {
        Ok(meta) => Some(meta),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(format!("读取原路径状态失败：{error}")),
    };

    // A previous restore may have completed but failed to update its status.
    if destination_meta.is_none() {
        if let Some(meta) = source_meta {
            if !meta.is_file() || meta.file_type().is_symlink() {
                return Err("原路径已被其他类型的项目占用，拒绝覆盖。".to_string());
            }
            let (hash, size) = hash_file(&source)?;
            if hash == record.sha1 && size == record.size {
                update_status(record_id, "restored")?;
                return Ok("原路径文件已存在且校验一致，搬家记录已结清。".to_string());
            }
        }
        return Err("目标副本不存在，无法恢复原文件。".to_string());
    }

    let destination_meta = destination_meta.unwrap();
    if !destination_meta.is_file() || destination_meta.file_type().is_symlink() {
        return Err("目标副本不是普通文件，已拒绝恢复。".to_string());
    }
    let (destination_hash, destination_size) = hash_file(&destination)?;
    if destination_hash != record.sha1 || destination_size != record.size {
        return Err("目标副本与搬家记录中的校验值不一致，已拒绝恢复。".to_string());
    }

    if let Some(source_meta) = source_meta {
        if !source_meta.is_file() || source_meta.file_type().is_symlink() {
            return Err("原路径已被其他类型的项目占用，拒绝覆盖。".to_string());
        }
        let (source_hash, source_size) = hash_file(&source)?;
        if source_hash != record.sha1 || source_size != record.size {
            return Err("原路径已有不同内容的文件，拒绝覆盖；目标副本仍然保留。".to_string());
        }
        if let Err(error) = fs::remove_file(&destination) {
            let _ = update_status(record_id, "restore_cleanup_failed");
            return Err(format!("原文件已存在且校验一致，但清理目标副本失败：{error}"));
        }
        update_status(record_id, "restored")?;
        return Ok("原文件仍在且校验一致；已清理目标副本并撤销搬家。".to_string());
    }

    if let Some(parent) = source.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("无法重建原文件夹：{e}"))?;
    }
    let (restored_hash, restored_size) = copy_verified_file(&destination, &source)?;
    if restored_hash != record.sha1 || restored_size != record.size {
        let _ = fs::remove_file(&source);
        return Err("恢复后的文件与搬家记录不一致，已清理不完整恢复副本。".to_string());
    }

    if let Err(error) = fs::remove_file(&destination) {
        let _ = update_status(record_id, "restore_cleanup_failed");
        return Err(format!("原文件已恢复并校验通过，但目标副本清理失败；两份文件均保留。原因：{error}"));
    }
    update_status(record_id, "restored")?;
    Ok("文件已恢复到原路径，内容校验通过。".to_string())
}
