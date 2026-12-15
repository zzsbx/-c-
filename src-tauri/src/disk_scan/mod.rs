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
}

#[derive(Serialize)]
pub struct DeleteResult {
    requested: usize,
    deleted: usize,
    mode: String,
    note: String,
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

fn protected_path(path: &Path) -> bool {
    let Ok(canonical) = path.canonicalize() else { return true; };
    let mut protected = vec![
        PathBuf::from(r"C:\\Windows"),
        PathBuf::from(r"C:\\Program Files"),
        PathBuf::from(r"C:\\Program Files (x86)"),
        PathBuf::from(r"C:\\ProgramData"),
        PathBuf::from(r"C:\\System Volume Information"),
        PathBuf::from(r"C:\\$Recycle.Bin"),
        PathBuf::from(r"C:\\Recovery"),
        PathBuf::from(r"C:\\PerfLogs"),
    ];
    for key in ["WINDIR", "ProgramFiles", "ProgramFiles(x86)", "ProgramData"] {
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
    let tree = job.tree().read();
    let mut paths = Vec::with_capacity(node_ids.len());
    for id in &node_ids {
        let node = tree.get(*id).ok_or_else(|| "所选项目已失效，请重新扫描".to_string())?;
        if !node.is_live() || *id == tree.root() || node.is_virtual() || node.has(flags::METAFILE) {
            return Err("所选项目包含不可删除的系统或虚拟节点".to_string());
        }
        let path = job.node_path_in(&tree, *id).ok_or_else(|| "无法验证所选项目的真实路径，已拒绝删除".to_string())?;
        if protected_path(&path) {
            return Err(format!("系统或软件关键目录受到保护，已拒绝删除：{}", path.display()));
        }
        paths.push(path);
    }
    drop(tree);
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
