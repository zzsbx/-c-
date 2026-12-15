//! Full-disk scanning commands backed by the vendored RingScan engine.
//! Destructive operations are always revalidated in Rust; the UI is not a security boundary.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use ringscan_core::{SizeMode, flags};
use ringscan_engine::{DeleteMode, ScanJob, ScanOptions, Target};
use serde::Serialize;
use tauri::State;

static NEXT_SCAN_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Default)]
pub struct DiskScanState {
    jobs: Mutex<HashMap<String, Arc<ScanJob>>>,
}

#[derive(Serialize)]
pub struct StartScanResult {
    scan_id: String,
    target: String,
}

#[derive(Serialize)]
pub struct ScanProgressDto {
    phase: String,
    method: Option<String>,
    files: u64,
    directories: u64,
    allocated_bytes: u64,
    errors: u64,
    current_path: String,
    elapsed_ms: u128,
    cancelled: bool,
}

#[derive(Serialize)]
pub struct DiskScanNodeDto {
    id: u32,
    parent_id: Option<u32>,
    name: String,
    path: Option<String>,
    is_directory: bool,
    is_virtual: bool,
    flags: u16,
    logical_bytes: u64,
    allocated_bytes: u64,
    depth: usize,
    has_children: bool,
}

#[derive(Serialize)]
pub struct DeleteResult {
    requested: usize,
    deleted: usize,
    mode: String,
    note: String,
}

#[derive(Serialize)]
pub struct DiskScanNodePageDto {
    nodes: Vec<DiskScanNodeDto>,
    total_children: usize,
    has_more: bool,
}

fn get_job(state: &DiskScanState, scan_id: &str) -> Result<Arc<ScanJob>, String> {
    state.jobs.lock().map_err(|_| "扫描状态锁定失败".to_string())?
        .get(scan_id).cloned().ok_or_else(|| "扫描任务不存在或已失效".to_string())
}

#[tauri::command]
pub fn start_disk_scan(target: String, state: State<'_, DiskScanState>) -> Result<StartScanResult, String> {
    let target = Target::parse(&target);
    let normalized = target.to_string();
    let id = NEXT_SCAN_ID.fetch_add(1, Ordering::Relaxed).to_string();
    let job = Arc::new(ScanJob::start(target, ScanOptions::default()));
    let mut jobs = state.jobs.lock().map_err(|_| "扫描状态锁定失败".to_string())?;
    // Bound retained handles; finished scans are safe to evict.
    if jobs.len() >= 8 {
        let finished: Vec<String> = jobs.iter().filter(|(_, job)| job.is_done()).map(|(id, _)| id.clone()).collect();
        for old in finished { jobs.remove(&old); }
    }
    if jobs.len() >= 8 {
        return Err("已有 8 个扫描任务，请先完成或重启应用后再创建新任务".to_string());
    }
    jobs.insert(id.clone(), job);
    Ok(StartScanResult { scan_id: id, target: normalized })
}

#[tauri::command]
pub fn get_disk_scan_progress(scan_id: String, state: State<'_, DiskScanState>) -> Result<ScanProgressDto, String> {
    let job = get_job(&state, &scan_id)?;
    let p = job.progress();
    Ok(ScanProgressDto {
        phase: p.phase.name().to_string(),
        method: p.method.map(|m| m.name().to_string()),
        files: p.files,
        directories: p.dirs,
        allocated_bytes: p.bytes,
        errors: p.errors,
        current_path: p.current,
        elapsed_ms: p.elapsed.as_millis(),
        cancelled: p.cancelled,
    })
}

#[tauri::command]
pub fn get_disk_scan_nodes(
    scan_id: String,
    offset: Option<usize>,
    limit: Option<usize>,
    state: State<'_, DiskScanState>,
) -> Result<Vec<DiskScanNodeDto>, String> {
    let job = get_job(&state, &scan_id)?;
    let tree = job.tree().read();
    let start = offset.unwrap_or(0);
    let count = limit.unwrap_or(2000).clamp(1, 10000);
    let mut result = Vec::with_capacity(count.min(2000));
    let mut stack = vec![(tree.root(), None, 0usize)];
    let mut index = 0usize;
    while let Some((id, parent_id, depth)) = stack.pop() {
        let Some(node) = tree.get(id) else { continue };
        if !node.is_live() { continue; }
        if index >= start && result.len() < count {
            let path = job.node_path_in(&tree, id).map(|p| p.to_string_lossy().to_string());
            result.push(DiskScanNodeDto {
                id,
                parent_id,
                name: tree.name(id).to_string(),
                path,
                is_directory: node.is_dir(),
                is_virtual: node.is_virtual(),
                flags: node.flags(),
                logical_bytes: node.size(SizeMode::Logical),
                allocated_bytes: node.size(SizeMode::Allocated),
                depth,
                has_children: node.is_dir() && tree.has_children(id),
            });
        }
        index += 1;
        if result.len() >= count { break; }
        if node.is_dir() {
            let children: Vec<u32> = tree.children(id).collect();
            for child in children.into_iter().rev() {
                stack.push((child, Some(id), depth + 1));
            }
        }
    }
    Ok(result)
}

/// Return one page of direct children for a directory. The UI expands folders
/// on demand, so large drives never need to materialize the entire tree at once.
/// Return the largest ordinary files across the entire scanned volume.
/// A bounded min-heap keeps memory proportional to the requested result count,
/// even when the scan contains millions of filesystem entries.
#[tauri::command]
pub fn get_disk_scan_largest_files(
    scan_id: String,
    min_allocated_bytes: Option<u64>,
    limit: Option<usize>,
    state: State<'_, DiskScanState>,
) -> Result<Vec<DiskScanNodeDto>, String> {
    let job = get_job(&state, &scan_id)?;
    if !job.is_done() {
        return Err("请等待磁盘扫描完成后再查找大文件".to_string());
    }

    let tree = job.tree().read();
    let minimum = min_allocated_bytes.unwrap_or(100 * 1024 * 1024);
    let maximum = limit.unwrap_or(100).clamp(1, 500);
    let mut largest: BinaryHeap<Reverse<(u64, u32)>> = BinaryHeap::with_capacity(maximum);

    for raw_id in 0..tree.len() {
        let id = raw_id as u32;
        let Some(node) = tree.get(id) else { continue };
        if !node.is_live()
            || !node.is_file()
            || node.has(flags::METAFILE | flags::SYSTEM | flags::REPARSE)
        {
            continue;
        }

        let allocated = node.size(SizeMode::Allocated);
        if allocated < minimum {
            continue;
        }

        if largest.len() < maximum {
            largest.push(Reverse((allocated, id)));
        } else if largest.peek().is_some_and(|Reverse((smallest, _))| allocated > *smallest) {
            largest.pop();
            largest.push(Reverse((allocated, id)));
        }
    }

    let mut ranked: Vec<(u64, u32)> = largest.into_iter().map(|Reverse(entry)| entry).collect();
    ranked.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));

    let mut result = Vec::with_capacity(ranked.len());
    for (_, id) in ranked {
        let Some(node) = tree.get(id) else { continue };
        let path = job.node_path_in(&tree, id).map(|p| p.to_string_lossy().to_string());
        result.push(DiskScanNodeDto {
            id,
            parent_id: Some(node.parent()),
            name: tree.name(id).to_string(),
            path,
            is_directory: false,
            is_virtual: false,
            flags: node.flags(),
            logical_bytes: node.size(SizeMode::Logical),
            allocated_bytes: node.size(SizeMode::Allocated),
            depth: tree.depth(id),
            has_children: false,
        });
    }
    Ok(result)
}

#[tauri::command]
pub fn get_disk_scan_children(
    scan_id: String,
    parent_id: u32,
    offset: Option<usize>,
    limit: Option<usize>,
    state: State<'_, DiskScanState>,
) -> Result<DiskScanNodePageDto, String> {
    let job = get_job(&state, &scan_id)?;
    let tree = job.tree().read();
    let parent = tree.get(parent_id).ok_or_else(|| "目录已失效，请重新扫描".to_string())?;
    if !parent.is_live() || !parent.is_dir() {
        return Err("所选项目不是可展开的有效文件夹".to_string());
    }

    let start = offset.unwrap_or(0);
    let count = limit.unwrap_or(200).clamp(1, 1000);
    // Page over live children only. Tombstones must not skew the frontend's
    // offset (which is based on the number of rows actually returned).
    let total_children = tree.children(parent_id)
        .filter(|id| tree.get(*id).is_some_and(|node| node.is_live()))
        .count();
    let child_ids: Vec<u32> = tree.children(parent_id)
        .filter(|id| tree.get(*id).is_some_and(|node| node.is_live()))
        .skip(start)
        .take(count)
        .collect();
    let mut nodes = Vec::with_capacity(child_ids.len());

    for id in child_ids {
        let Some(node) = tree.get(id) else { continue };
        if !node.is_live() { continue; }
        nodes.push(DiskScanNodeDto {
            id,
            parent_id: Some(parent_id),
            name: tree.name(id).to_string(),
            path: job.node_path_in(&tree, id).map(|p| p.to_string_lossy().to_string()),
            is_directory: node.is_dir(),
            is_virtual: node.is_virtual(),
            flags: node.flags(),
            logical_bytes: node.size(SizeMode::Logical),
            allocated_bytes: node.size(SizeMode::Allocated),
            depth: tree.depth(id),
            has_children: node.is_dir() && tree.has_children(id),
        });
    }

    let has_more = start.saturating_add(nodes.len()) < total_children;
    Ok(DiskScanNodePageDto { nodes, total_children, has_more })
}

fn protected_path(path: &Path) -> bool {
    let Ok(canonical) = path.canonicalize() else { return true; };
    let mut protected = vec![
        PathBuf::from(r"C:\Windows"),
        PathBuf::from(r"C:\Program Files"),
        PathBuf::from(r"C:\Program Files (x86)"),
        PathBuf::from(r"C:\ProgramData"),
        PathBuf::from(r"C:\System Volume Information"),
        PathBuf::from(r"C:\$Recycle.Bin"),
        PathBuf::from(r"C:\Recovery"),
        PathBuf::from(r"C:\PerfLogs"),
    ];
    for key in ["WINDIR", "ProgramFiles", "ProgramFiles(x86)", "ProgramData", "APPDATA", "LOCALAPPDATA"] {
        if let Ok(value) = std::env::var(key) { protected.push(PathBuf::from(value)); }
    }
    protected.into_iter().filter_map(|p| p.canonicalize().ok())
        .any(|root| canonical == root || canonical.starts_with(root))
}

fn protected_path_with_missing_leaf(path: &Path) -> bool {
    let mut candidate = path;
    while !candidate.exists() {
        let Some(parent) = candidate.parent() else { return true; };
        if parent == candidate { return true; }
        candidate = parent;
    }
    protected_path(candidate)
}

#[tauri::command]
pub async fn delete_disk_scan_nodes(
    scan_id: String,
    node_ids: Vec<u32>,
    permanent: Option<bool>,
    state: State<'_, DiskScanState>,
) -> Result<DeleteResult, String> {
    if node_ids.is_empty() { return Err("请先选择要删除的文件或文件夹".to_string()); }
    if node_ids.len() > 500 { return Err("单次最多删除 500 项，请分批操作".to_string()); }
    let job = get_job(&state, &scan_id)?;
    // Keep the non-Send parking_lot read guard inside a lexical scope.
    // Explicit drop() is not sufficient for the async command future on all
    // supported Rust toolchains; the guard must be out of scope before await.
    {
        let tree = job.tree().read();
        let selected_ids: std::collections::HashSet<u32> = node_ids.iter().copied().collect();
        for id in &node_ids {
            let node = tree.get(*id).ok_or_else(|| "所选项目已失效，请重新扫描".to_string())?;
            if !node.is_live() || *id == tree.root() || node.is_virtual() || node.has(flags::METAFILE | flags::SYSTEM | flags::REPARSE) {
                return Err("所选项目包含不可删除的系统或虚拟节点".to_string());
            }
            if tree.ancestors(*id).any(|ancestor| selected_ids.contains(&ancestor)) {
                return Err("请勿同时选择父文件夹和其内部项目；请保留父文件夹或取消父级选择后再删除".to_string());
            }
            let path = job.node_path_in(&tree, *id).ok_or_else(|| "无法验证所选项目的真实路径，已拒绝删除".to_string())?;
            if protected_path(&path) {
                return Err(format!("系统或软件关键目录受到保护，已拒绝删除：{}", path.display()));
            }
        }
    }
    let mode = if permanent.unwrap_or(false) { DeleteMode::Permanent } else { DeleteMode::Recycle };
    let requested = node_ids.len();
    let job_for_worker = Arc::clone(&job);
    tauri::async_runtime::spawn_blocking(move || job_for_worker.delete(&node_ids, mode))
        .await.map_err(|e| format!("删除工作线程失败：{e}"))?
        .map_err(|e| format!("删除失败：{e}"))?;
    Ok(DeleteResult {
        requested,
        deleted: requested,
        mode: if permanent.unwrap_or(false) { "permanent" } else { "recycle" }.to_string(),
        note: if permanent.unwrap_or(false) { "已永久删除；该操作不可撤销".to_string() } else { "已移入回收站；实际可用空间以 Windows 磁盘统计刷新结果为准".to_string() },
    })
}

#[tauri::command]
pub fn cancel_disk_scan(scan_id: String, state: State<'_, DiskScanState>) -> Result<(), String> {
    get_job(&state, &scan_id)?.cancel();
    Ok(())
}

/// Re-scan the moved item's parent so the visible tree reflects a completed
/// folder/file move without restarting the entire drive scan.
#[tauri::command]
pub async fn refresh_disk_scan_parent(
    scan_id: String,
    node_id: u32,
    state: State<'_, DiskScanState>,
) -> Result<(), String> {
    let job = get_job(&state, &scan_id)?;
    let parent_id = {
        let tree = job.tree().read();
        let node = tree.get(node_id).ok_or_else(|| "所选项目已失效，请重新扫描".to_string())?;
        if !node.is_live() || node_id == tree.root() {
            return Err("无法刷新扫描根节点或已失效项目".to_string());
        }
        node.parent()
    };

    let job_for_worker = Arc::clone(&job);
    tauri::async_runtime::spawn_blocking(move || {
        let refreshed = job_for_worker.rescan(parent_id)
            .map_err(|e| format!("启动局部刷新失败：{e}"))?;
        refreshed.wait();
        Ok::<(), String>(())
    })
    .await
    .map_err(|e| format!("局部刷新线程失败：{e}"))?
}


/// Copy, verify, record, then remove the source for a single regular file.
/// Directory moves deliberately use Viap's existing migration and recovery engine.
#[tauri::command]
pub async fn move_disk_scan_file(
    scan_id: String,
    node_id: u32,
    target_directory: String,
    state: State<'_, DiskScanState>,
) -> Result<String, String> {
    let job = get_job(&state, &scan_id)?;
    // Resolve and validate the source while the tree is locked. Only owned,
    // Send-safe values leave this scope and cross the async worker boundary.
    let (source, expected_size, expected_modified) = {
        let tree = job.tree().read();
        let node = tree.get(node_id).ok_or_else(|| "所选项目已失效，请重新扫描".to_string())?;
        if !node.is_live() || node.is_dir() || node.is_virtual() || node.has(flags::METAFILE | flags::SYSTEM | flags::REPARSE) {
            return Err("此操作仅支持普通文件；文件夹请使用 Viap 原有迁移功能".to_string());
        }
        let source = job.node_path_in(&tree, node_id).ok_or_else(|| "无法解析源文件路径".to_string())?;
        if protected_path(&source) { return Err("系统或软件关键路径受到保护".to_string()); }
        let source_meta = std::fs::symlink_metadata(&source).map_err(|e| e.to_string())?;
        if !source_meta.is_file() || source_meta.file_type().is_symlink() {
            return Err("仅允许迁移普通文件，不处理符号链接或重解析点".to_string());
        }
        (source, source_meta.len(), source_meta.modified().ok())
    };

    let target_dir = PathBuf::from(&target_directory).canonicalize()
        .map_err(|e| format!("目标目录不可用：{e}"))?;
    if !target_dir.is_dir() { return Err("目标路径不是文件夹".to_string()); }
    if protected_path(&target_dir) {
        return Err("目标目录属于系统或软件关键路径，已拒绝搬家".to_string());
    }
    let file_name = source.file_name().ok_or_else(|| "源文件名无效".to_string())?;
    let destination = target_dir.join(file_name);
    if destination.starts_with(&source) || source.starts_with(&destination) {
        return Err("源路径和目标路径冲突".to_string());
    }

    let source_for_worker = source.clone();
    let destination_for_worker = destination.clone();
    tauri::async_runtime::spawn_blocking(move || -> Result<String, String> {
        // create_new prevents overwriting an existing file; the helper removes
        // any partial destination if copying or verification fails.
        let (source_hash, copied_size) =
            crate::storage::file_move_history::copy_verified_file(&source_for_worker, &destination_for_worker)?;

        // Hash the source again after copying; size/mtime checks alone can miss
        // same-size edits made while the copy was in progress.
        let (current_hash, current_size) =
            match crate::storage::file_move_history::hash_file(&source_for_worker) {
                Ok(value) => value,
                Err(error) => {
                    let _ = std::fs::remove_file(&destination_for_worker);
                    return Err(format!("复制完成后无法复核源文件：{error}"));
                }
            };
        if current_hash != source_hash || current_size != copied_size {
            let _ = std::fs::remove_file(&destination_for_worker);
            return Err("源文件内容在搬家过程中发生变化，已清理目标副本；源文件保持不变，请重试".to_string());
        }

        let current_meta = std::fs::symlink_metadata(&source_for_worker)
            .map_err(|e| {
                let _ = std::fs::remove_file(&destination_for_worker);
                format!("复制完成后无法复核源文件：{e}")
            })?;
        if !current_meta.is_file()
            || current_meta.file_type().is_symlink()
            || current_meta.len() != expected_size
            || copied_size != expected_size
            || current_meta.modified().ok() != expected_modified
        {
            let _ = std::fs::remove_file(&destination_for_worker);
            return Err("源文件在搬家过程中发生变化，已清理目标副本；源文件保持不变，请重试".to_string());
        }

        // Persist the recovery record before touching the source. If the app
        // exits immediately after this point, the record still describes both paths.
        let record_id = match crate::storage::file_move_history::add_pending_move(
            &source_for_worker.to_string_lossy(),
            &destination_for_worker.to_string_lossy(),
            copied_size,
            &source_hash,
        ) {
            Ok(id) => id,
            Err(error) => {
                let _ = std::fs::remove_file(&destination_for_worker);
                return Err(format!("搬家记录写入失败，源文件未处理：{error}"));
            }
        };

        if let Err(error) = std::fs::remove_file(&source_for_worker) {
            let _ = crate::storage::file_move_history::update_status(&record_id, "cleanup_failed");
            return Err(format!(
                "目标副本已校验，但源文件删除失败；两份文件均保留。恢复记录：{}。原因：{}",
                record_id, error
            ));
        }

        match crate::storage::file_move_history::update_status(&record_id, "active") {
            Ok(()) => Ok(format!(
                "文件已校验并搬家至：{}。移动记录：{}",
                destination_for_worker.display(), record_id
            )),
            Err(error) => Ok(format!(
                "文件已校验并搬家至：{}。恢复记录已写入（{}），但状态同步失败：{}",
                destination_for_worker.display(), record_id, error
            )),
        }
    })
    .await
    .map_err(|e| format!("搬家工作线程失败：{e}"))?
}

#[tauri::command]
pub fn get_disk_file_move_history() -> Result<Vec<crate::storage::file_move_history::FileMoveRecord>, String> {
    crate::storage::file_move_history::list_records()
}

#[tauri::command]
pub async fn restore_disk_file_move(record_id: String) -> Result<String, String> {
    let record = crate::storage::file_move_history::get_record(&record_id)?;
    let source = PathBuf::from(&record.source_path);
    let destination = PathBuf::from(&record.target_path);
    if protected_path_with_missing_leaf(&source) || protected_path_with_missing_leaf(&destination) {
        return Err("原路径或目标路径属于系统关键目录，已拒绝恢复操作".to_string());
    }

    tauri::async_runtime::spawn_blocking(move || {
        crate::storage::file_move_history::restore_record(&record_id)
    })
    .await
    .map_err(|e| format!("恢复工作线程失败：{e}"))?
}
