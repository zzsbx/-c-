//! Full-disk scanning commands backed by the vendored RingScan engine.
//! Destructive operations are always revalidated in Rust; the UI is not a security boundary.

use std::collections::HashMap;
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
    let total_children = tree.child_count(parent_id);
    let child_ids: Vec<u32> = tree.children(parent_id).skip(start).take(count).collect();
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


/// Copy-verify-remove move for a single regular file. Directory moves deliberately
/// use Viap's existing migration command and its junction/rollback/history engine.
#[tauri::command]
pub async fn move_disk_scan_file(
    scan_id: String,
    node_id: u32,
    target_directory: String,
    state: State<'_, DiskScanState>,
) -> Result<String, String> {
    use sha1::{Digest, Sha1};
    use std::fs::File;
    use std::io::{Read, Write};

    let job = get_job(&state, &scan_id)?;
    // Resolve and validate the source while the tree is locked, then leave the
    // guard's lexical scope before the async copy/verify worker is awaited.
    let source = {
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
        source
    };

    let target_dir = PathBuf::from(&target_directory).canonicalize().map_err(|e| format!("目标目录不可用：{e}"))?;
    if !target_dir.is_dir() { return Err("目标路径不是文件夹".to_string()); }
    let file_name = source.file_name().ok_or_else(|| "源文件名无效".to_string())?;
    let destination = target_dir.join(file_name);
    if destination.exists() { return Err(format!("目标文件已存在：{}", destination.display())); }
    if destination.starts_with(&source) || source.starts_with(&destination) {
        return Err("源路径和目标路径冲突".to_string());
    }

    let source_for_worker = source.clone();
    let destination_for_worker = destination.clone();
    tauri::async_runtime::spawn_blocking(move || -> Result<(), String> {
        let mut input = File::open(&source_for_worker).map_err(|e| format!("读取源文件失败：{e}"))?;
        let mut output = std::fs::OpenOptions::new().write(true).create_new(true)
            .open(&destination_for_worker).map_err(|e| format!("创建目标文件失败：{e}"))?;
        let mut source_hash = Sha1::new();
        let mut buffer = vec![0u8; 1024 * 1024];
        loop {
            let read = input.read(&mut buffer).map_err(|e| format!("读取源文件失败：{e}"))?;
            if read == 0 { break; }
            source_hash.update(&buffer[..read]);
            output.write_all(&buffer[..read]).map_err(|e| format!("写入目标文件失败：{e}"))?;
        }
        output.sync_all().map_err(|e| format!("刷新目标文件失败：{e}"))?;
        drop(output);

        let mut target = File::open(&destination_for_worker).map_err(|e| format!("重新读取目标文件失败：{e}"))?;
        let mut target_hash = Sha1::new();
        loop {
            let read = target.read(&mut buffer).map_err(|e| format!("校验目标文件失败：{e}"))?;
            if read == 0 { break; }
            target_hash.update(&buffer[..read]);
        }
        if source_hash.finalize() != target_hash.finalize() {
            let _ = std::fs::remove_file(&destination_for_worker);
            return Err("文件校验未通过，已清理不完整副本，源文件保持不变".to_string());
        }
        if let Err(e) = std::fs::remove_file(&source_for_worker) {
            return Err(format!("目标副本已校验，但源文件删除失败；两份文件均保留。原因：{e}"));
        }
        Ok(())
    }).await.map_err(|e| format!("迁移工作线程失败：{e}"))??;

    Ok(format!("文件已校验并迁移至：{}", destination.display()))
}
