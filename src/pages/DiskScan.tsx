import { useCallback, useEffect, useMemo, useState, type ReactNode } from 'react';
import { invoke } from '@tauri-apps/api/core';
import { open } from '@tauri-apps/plugin-dialog';
import {
  ScanSearch, Trash2, FolderInput, RefreshCw, Square, CheckSquare,
  AlertTriangle, ChevronRight, ChevronDown, Loader2,
} from 'lucide-react';

type ScanProgress = {
  phase: string; method: string | null; files: number; directories: number;
  allocated_bytes: number; errors: number; current_path: string;
  elapsed_ms: number; cancelled: boolean;
};
type ScanNode = {
  id: number; parent_id: number | null; name: string; path: string | null;
  is_directory: boolean; is_virtual: boolean; flags: number;
  logical_bytes: number; allocated_bytes: number; depth: number;
  has_children: boolean;
};
type ScanNodePage = { nodes: ScanNode[]; total_children: number; has_more: boolean };
type StartResult = { scan_id: string; target: string };
type DeleteResult = { requested: number; deleted: number; mode: string; note: string };
type FileMoveRecord = {
  id: string; file_name: string; source_path: string; target_path: string;
  size: number; sha1: string; moved_at: number; status: string;
};

const PAGE_SIZE = 200;

const formatBytes = (value: number) => {
  if (!Number.isFinite(value) || value <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let size = value, unit = 0;
  while (size >= 1024 && unit < units.length - 1) { size /= 1024; unit++; }
  return `${size.toFixed(unit >= 2 ? 2 : 0)} ${units[unit]}`;
};

export default function DiskScan() {
  const [target, setTarget] = useState('C');
  const [scanId, setScanId] = useState<string | null>(null);
  const [progress, setProgress] = useState<ScanProgress | null>(null);
  const [nodeMap, setNodeMap] = useState<Record<number, ScanNode>>({});
  const [childrenByParent, setChildrenByParent] = useState<Record<number, number[]>>({});
  const [pageInfo, setPageInfo] = useState<Record<number, { total: number; hasMore: boolean }>>({});
  const [expanded, setExpanded] = useState<number[]>([]);
  const [loadingParents, setLoadingParents] = useState<number[]>([]);
  const [selected, setSelected] = useState<number[]>([]);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState('');
  const [permanent, setPermanent] = useState(false);
  const [moveHistory, setMoveHistory] = useState<FileMoveRecord[]>([]);
  const [historyLoading, setHistoryLoading] = useState(false);
  const [restoringId, setRestoringId] = useState<string | null>(null);
  const [largestFiles, setLargestFiles] = useState<ScanNode[]>([]);
  const [largestMinBytes, setLargestMinBytes] = useState(100 * 1024 * 1024);
  const [largestLoaded, setLargestLoaded] = useState(false);
  const [largestLoading, setLargestLoading] = useState(false);

  const loadMoveHistory = useCallback(async () => {
    setHistoryLoading(true);
    try {
      setMoveHistory(await invoke<FileMoveRecord[]>('get_disk_file_move_history'));
    } catch (error) {
      setMessage(String(error));
    } finally {
      setHistoryLoading(false);
    }
  }, []);

  useEffect(() => { void loadMoveHistory(); }, [loadMoveHistory]);

  const loadChildren = useCallback(async (parentId: number, offset: number, replace = false) => {
    if (!scanId) return false;
    setLoadingParents(prev => prev.includes(parentId) ? prev : [...prev, parentId]);
    try {
      const page = await invoke<ScanNodePage>('get_disk_scan_children', {
        scanId, parentId, offset, limit: PAGE_SIZE,
      });
      const ids = page.nodes.map(node => node.id);
      setNodeMap(prev => {
        const next = replace ? {} : { ...prev };
        for (const node of page.nodes) next[node.id] = node;
        return next;
      });
      setChildrenByParent(prev => {
        const next = replace ? {} : { ...prev };
        const existing = offset === 0 ? [] : (next[parentId] ?? []);
        next[parentId] = [...existing, ...ids];
        return next;
      });
      setPageInfo(prev => {
        const next = replace ? {} : { ...prev };
        next[parentId] = { total: page.total_children, hasMore: page.has_more };
        return next;
      });
      return true;
    } catch (error) {
      setMessage(String(error));
      return false;
    } finally {
      setLoadingParents(prev => prev.filter(id => id !== parentId));
    }
  }, [scanId]);

  const resetTreeAndLoadRoot = async () => {
    setNodeMap({});
    setChildrenByParent({});
    setPageInfo({});
    setExpanded([]);
    setSelected([]);
    await loadChildren(0, 0, true);
  };

  const startScan = useCallback(async () => {
    setBusy(true);
    setMessage('');
    setScanId(null);
    setNodeMap({});
    setChildrenByParent({});
    setPageInfo({});
    setExpanded([]);
    setSelected([]);
    setLargestFiles([]);
    setLargestLoaded(false);
    setProgress(null);
    try {
      const result = await invoke<StartResult>('start_disk_scan', { target });
      setScanId(result.scan_id);
    } catch (error) {
      setMessage(String(error));
      setBusy(false);
    }
  }, [target]);

  useEffect(() => {
    if (!scanId) return;
    let alive = true;
    let finished = false;
    const refresh = async () => {
      if (finished) return;
      try {
        const p = await invoke<ScanProgress>('get_disk_scan_progress', { scanId });
        if (!alive) return;
        setProgress(p);
        if (p.phase === 'done') {
          finished = true;
          await loadChildren(0, 0, true);
          if (alive) setBusy(false);
        }
      } catch (error) {
        finished = true;
        if (alive) { setMessage(String(error)); setBusy(false); }
      }
    };
    void refresh();
    const timer = window.setInterval(() => { if (alive && !finished) void refresh(); }, 700);
    return () => { alive = false; window.clearInterval(timer); };
  }, [scanId, loadChildren]);

  const selectedNodes = useMemo(
    () => selected.map(id => nodeMap[id]).filter((node): node is ScanNode => Boolean(node)),
    [nodeMap, selected],
  );

  const visibleIds = useMemo(() => {
    const result: number[] = [];
    const expandedSet = new Set(expanded);
    const visit = (parentId: number) => {
      for (const id of childrenByParent[parentId] ?? []) {
        result.push(id);
        if (expandedSet.has(id)) visit(id);
      }
    };
    visit(0);
    return result;
  }, [childrenByParent, expanded]);

  const toggleSelect = (id: number) => {
    if (selected.includes(id)) {
      setSelected(prev => prev.filter(value => value !== id));
      return;
    }

    const hasSelectedAncestor = selected.some(selectedId => {
      let current = nodeMap[id];
      while (current?.parent_id != null) {
        if (current.parent_id === selectedId) return true;
        current = nodeMap[current.parent_id];
      }
      return false;
    });
    if (hasSelectedAncestor) {
      setMessage('该项目的父文件夹已被选中，请先取消父级选择。');
      return;
    }

    const hasSelectedDescendant = selected.some(selectedId => {
      let current = nodeMap[selectedId];
      while (current?.parent_id != null) {
        if (current.parent_id === id) return true;
        current = nodeMap[current.parent_id];
      }
      return false;
    });
    if (hasSelectedDescendant) {
      setMessage('该文件夹内已有项目被选中，请先取消内部项目。');
      return;
    }

    if (selected.length >= 500) {
      setMessage('单次最多选择 500 项，请先处理当前批次。');
      return;
    }
    setSelected(prev => [...prev, id]);
  };

  const toggleExpand = (node: ScanNode) => {
    if (!node.is_directory || !node.has_children) return;
    if (expanded.includes(node.id)) {
      setExpanded(prev => prev.filter(id => id !== node.id));
      return;
    }
    setExpanded(prev => [...prev, node.id]);
    if (pageInfo[node.id] === undefined) void loadChildren(node.id, 0);
  };

  const loadMore = (parentId: number) => {
    const offset = childrenByParent[parentId]?.length ?? 0;
    void loadChildren(parentId, offset);
  };

  const deleteSelected = async () => {
    if (!scanId || selected.length === 0) return;
    const prompt = permanent
      ? '永久删除不可恢复。确认删除所选项目吗？'
      : '所选项目将移入 Windows 回收站。确认继续吗？';
    if (!window.confirm(prompt)) return;
    setBusy(true);
    setMessage('');
    try {
      const result = await invoke<DeleteResult>('delete_disk_scan_nodes', {
        scanId, nodeIds: selected, permanent,
      });
      await resetTreeAndLoadRoot();
      setMessage(result.note);
    } catch (error) {
      setMessage(String(error));
    } finally {
      setBusy(false);
    }
  };

  const moveSelected = async () => {
    if (!scanId || selectedNodes.length !== 1) {
      setMessage('搬家目前一次选择一个项目。');
      return;
    }
    const node = selectedNodes[0];
    if (!node.path || node.is_virtual) {
      setMessage('该项目没有可操作的真实路径。');
      return;
    }
    const directory = await open({
      directory: true, multiple: false, title: '选择目标磁盘上的文件夹',
    });
    if (!directory || typeof directory !== 'string') return;

    setBusy(true);
    setMessage('搬家完成后正在刷新原目录……');
    try {
      let resultMessage = '';
      if (node.is_directory) {
        const result = await invoke<{ success: boolean; message: string }>('migrate_large_folder', {
          sourcePath: node.path, targetDir: directory,
          forceOverwrite: false, userConfirmedWarning: false,
        });
        if (!result.success) throw new Error(result.message);
        resultMessage = result.message;
      } else {
        resultMessage = await invoke<string>('move_disk_scan_file', {
          scanId, nodeId: node.id, targetDirectory: directory,
        });
        await loadMoveHistory();
      }
      await invoke('refresh_disk_scan_parent', { scanId, nodeId: node.id });
      await resetTreeAndLoadRoot();
      setMessage(`${resultMessage}；扫描结果已刷新。`);
    } catch (error) {
      setMessage(String(error));
    } finally {
      setBusy(false);
    }
  };

  const loadLargestFiles = async () => {
    if (!scanId) return;
    setLargestLoading(true);
    try {
      const result = await invoke<ScanNode[]>('get_disk_scan_largest_files', {
        scanId, minAllocatedBytes: largestMinBytes, limit: 100,
      });
      setLargestFiles(result);
      setLargestLoaded(true);
    } catch (error) {
      setMessage(String(error));
    } finally {
      setLargestLoading(false);
    }
  };

  const moveSingleFile = async (node: ScanNode) => {
    if (!scanId || !node.path) return;
    const directory = await open({
      directory: true, multiple: false, title: '选择目标磁盘上的文件夹',
    });
    if (!directory || typeof directory !== 'string') return;

    setBusy(true);
    setMessage('');
    try {
      const result = await invoke<string>('move_disk_scan_file', {
        scanId, nodeId: node.id, targetDirectory: directory,
      });
      await loadMoveHistory();
      await invoke('refresh_disk_scan_parent', { scanId, nodeId: node.id });
      await resetTreeAndLoadRoot();
      if (largestLoaded) await loadLargestFiles();
      setMessage(result);
    } catch (error) {
      setMessage(String(error));
    } finally {
      setBusy(false);
    }
  };

  const deleteSingleFile = async (node: ScanNode) => {
    if (!scanId) return;
    const prompt = permanent
      ? `永久删除“${node.name}”不可恢复。确认继续吗？`
      : `将“${node.name}”移入 Windows 回收站。确认继续吗？`;
    if (!window.confirm(prompt)) return;

    setBusy(true);
    setMessage('');
    try {
      const result = await invoke<DeleteResult>('delete_disk_scan_nodes', {
        scanId, nodeIds: [node.id], permanent,
      });
      // Deletion tombstones the node in the scan tree; refreshing by its id
      // would correctly reject it as stale. Reload the root from the updated tree.
      await resetTreeAndLoadRoot();
      if (largestLoaded) await loadLargestFiles();
      setMessage(result.note);
    } catch (error) {
      setMessage(String(error));
    } finally {
      setBusy(false);
    }
  };

  const restoreMove = async (recordId: string) => {
    setRestoringId(recordId);
    setMessage('');
    try {
      const result = await invoke<string>('restore_disk_file_move', { recordId });
      await loadMoveHistory();
      setMessage(`${result} 如需同步当前扫描列表，请重新扫描。`);
    } catch (error) {
      setMessage(String(error));
    } finally {
      setRestoringId(null);
    }
  };

  const cancel = async () => {
    if (!scanId) return;
    await invoke('cancel_disk_scan', { scanId }).catch(() => {});
    setMessage('已请求停止扫描；已扫描结果仍可查看。');
  };

  const renderNode = (id: number): ReactNode => {
    const node = nodeMap[id];
    if (!node) return null;
    const isExpanded = expanded.includes(id);
    const isSelected = selected.includes(id);
    const children = childrenByParent[id] ?? [];
    const page = pageInfo[id];

    return (
      <div key={id}>
        <div className="grid grid-cols-[minmax(0,1fr)_130px_130px_48px] gap-3 items-center px-4 py-2 border-t text-sm" style={{ borderColor: 'var(--border-color)' }}>
          <div className="min-w-0 flex items-center gap-1" style={{ paddingLeft: Math.min(node.depth, 10) * 14 }}>
            {node.is_directory && node.has_children ? (
              <button
                type="button"
                onClick={() => toggleExpand(node)}
                disabled={busy}
                className="w-5 h-6 flex items-center justify-center shrink-0"
                aria-label={isExpanded ? '折叠文件夹' : '展开文件夹'}
              >
                {loadingParents.includes(id)
                  ? <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  : isExpanded ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
              </button>
            ) : <span className="w-5 shrink-0" />}
            <button onClick={() => toggleSelect(id)} className="min-w-0 flex items-center gap-2 text-left">
              {isSelected ? <CheckSquare className="w-4 h-4 shrink-0" /> : <Square className="w-4 h-4 shrink-0" />}
              <span className="truncate">
                {node.is_virtual ? '💽' : node.is_directory ? '📁' : '📄'} {node.name}
              </span>
            </button>
          </div>
          <span className="text-xs tabular-nums">{formatBytes(node.logical_bytes)}</span>
          <span className="text-xs tabular-nums">{formatBytes(node.allocated_bytes)}</span>
          <span className="text-xs" style={{ color: 'var(--text-secondary)' }}>{node.is_virtual ? '系统' : ''}</span>
        </div>
        {isExpanded && (
          <div>
            {children.map(renderNode)}
            {loadingParents.includes(id) && children.length === 0 && (
              <div className="px-8 py-3 text-xs" style={{ color: 'var(--text-secondary)' }}>正在读取目录……</div>
            )}
            {page?.hasMore && (
              <div className="border-t px-8 py-2" style={{ borderColor: 'var(--border-color)' }}>
                <button
                  type="button"
                  onClick={() => loadMore(id)}
                  disabled={busy || loadingParents.includes(id)}
                  className="text-xs rounded-lg border px-3 py-1.5"
                  style={{ borderColor: 'var(--border-color)', color: 'var(--text-secondary)' }}
                >
                  {loadingParents.includes(id) ? '正在加载……' : `加载更多（${children.length.toLocaleString()} / ${page.total.toLocaleString()}）`}
                </button>
              </div>
            )}
          </div>
        )}
      </div>
    );
  };

  const visibleFiles = visibleIds
    .map(id => nodeMap[id])
    .filter((node): node is ScanNode => Boolean(node && !node.is_directory && !node.is_virtual && node.path));

  return (
    <div className="h-full overflow-auto p-6" style={{ color: 'var(--text-primary)' }}>
      <div className="mx-auto max-w-6xl space-y-5">
        <div className="flex items-center justify-between gap-4">
          <div>
            <h1 className="text-xl font-semibold flex items-center gap-2"><ScanSearch className="w-5 h-5" />磁盘扫描</h1>
            <p className="text-sm mt-1" style={{ color: 'var(--text-secondary)' }}>
              扫描文件与文件夹，分析空间占用，并执行受保护的删除或迁移操作。
            </p>
          </div>
          <div className="flex items-center gap-2">
            <select value={target} onChange={e => setTarget(e.target.value)} disabled={busy} className="rounded-lg border px-3 py-2 text-sm" style={{ background: 'var(--bg-card)', borderColor: 'var(--border-color)' }}>
              <option value="C">C 盘</option><option value="D">D 盘</option><option value="all">所有固定磁盘</option>
            </select>
            <button onClick={() => void startScan()} disabled={busy} className="rounded-lg px-4 py-2 text-sm font-medium flex items-center gap-2" style={{ background: 'var(--accent)', color: 'white', opacity: busy ? .55 : 1 }}>
              <RefreshCw className="w-4 h-4" />{scanId ? '重新扫描' : '开始扫描'}
            </button>
            {busy && <button onClick={() => void cancel()} className="rounded-lg border px-3 py-2 text-sm">停止</button>}
          </div>
        </div>

        {progress && (
          <div className="rounded-xl border p-4 space-y-2" style={{ borderColor: 'var(--border-color)', background: 'var(--bg-card)' }}>
            <div className="flex justify-between text-sm">
              <span>扫描状态：{progress.phase} {progress.method ? `· ${progress.method.toUpperCase()}` : ''}</span>
              <span>{progress.files.toLocaleString()} 个文件 · {progress.directories.toLocaleString()} 个文件夹</span>
            </div>
            <div className="text-xs" style={{ color: 'var(--text-secondary)' }}>
              已统计 {formatBytes(progress.allocated_bytes)} · 错误/未访问 {progress.errors} · 耗时 {(progress.elapsed_ms / 1000).toFixed(1)} 秒
            </div>
            {progress.current_path && <div className="text-xs truncate" style={{ color: 'var(--text-secondary)' }}>{progress.current_path}</div>}
          </div>
        )}

        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={() => {
              setSelected(visibleFiles.slice(0, 500).map(node => node.id));
              if (visibleFiles.length > 500) setMessage('已选择前 500 个已展开的普通文件；请分批处理剩余项目。');
            }}
            disabled={!visibleFiles.length || busy}
            className="text-sm rounded-lg border px-3 py-2"
          >
            选择已展开的普通文件（最多 500 / 共 {visibleFiles.length.toLocaleString()}）
          </button>
          <button onClick={() => setSelected([])} disabled={!selected.length || busy} className="text-sm rounded-lg border px-3 py-2">清空选择</button>
          <button onClick={() => void moveSelected()} disabled={selectedNodes.length !== 1 || busy} className="text-sm rounded-lg border px-3 py-2 flex items-center gap-1">
            <FolderInput className="w-4 h-4" />搬家
          </button>
          <button onClick={() => void deleteSelected()} disabled={!selected.length || busy} className="text-sm rounded-lg px-3 py-2 flex items-center gap-1" style={{ background: '#b42318', color: 'white' }}>
            <Trash2 className="w-4 h-4" />删除 ({selected.length})
          </button>
          <label className="text-xs flex items-center gap-2 ml-auto" style={{ color: 'var(--text-secondary)' }}>
            <input type="checkbox" checked={permanent} onChange={e => setPermanent(e.target.checked)} />永久删除（不可恢复）
          </label>
        </div>

        {message && (
          <div className="rounded-lg border p-3 text-sm flex gap-2" style={{ borderColor: 'var(--border-color)' }}>
            <AlertTriangle className="w-4 h-4 shrink-0" />{message}
          </div>
        )}

        <div className="rounded-xl border overflow-hidden" style={{ borderColor: 'var(--border-color)', background: 'var(--bg-card)' }}>
          <div className="grid grid-cols-[minmax(0,1fr)_130px_130px_48px] gap-3 px-4 py-3 text-xs font-medium" style={{ background: 'var(--bg-hover)', color: 'var(--text-secondary)' }}>
            <span>文件 / 文件夹</span><span>逻辑大小</span><span>磁盘占用</span><span></span>
          </div>
          {!scanId ? (
            <div className="p-12 text-center text-sm" style={{ color: 'var(--text-secondary)' }}>选择磁盘并开始扫描。</div>
          ) : progress?.phase !== 'done' ? (
            <div className="p-12 text-center text-sm" style={{ color: 'var(--text-secondary)' }}>扫描完成后，将按目录逐层加载结果。</div>
          ) : (childrenByParent[0] ?? []).length === 0 ? (
            <div className="p-12 text-center text-sm" style={{ color: 'var(--text-secondary)' }}>当前目录没有可显示的项目。</div>
          ) : (
            (childrenByParent[0] ?? []).map(renderNode)
          )}
          {pageInfo[0]?.hasMore && (
            <div className="border-t p-3 text-center" style={{ borderColor: 'var(--border-color)' }}>
              <button onClick={() => loadMore(0)} disabled={busy || loadingParents.includes(0)} className="text-sm rounded-lg border px-4 py-2" style={{ borderColor: 'var(--border-color)' }}>
                {loadingParents.includes(0) ? '正在加载……' : `加载更多根目录项目（${(childrenByParent[0] ?? []).length.toLocaleString()} / ${pageInfo[0].total.toLocaleString()}）`}
              </button>
            </div>
          )}
        </div>
        <section className="rounded-xl border p-4 space-y-3" style={{ borderColor: 'var(--border-color)', background: 'var(--bg-card)' }}>
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold">全盘大文件排行</h2>
              <p className="text-xs mt-1" style={{ color: 'var(--text-secondary)' }}>跨目录检索整个扫描结果，按实际磁盘占用从大到小排列；只列普通文件，不列系统、虚拟和重解析项目。</p>
            </div>
            <div className="flex items-center gap-2">
              <select
                value={largestMinBytes}
                onChange={e => { setLargestMinBytes(Number(e.target.value)); setLargestLoaded(false); }}
                disabled={busy || largestLoading}
                className="rounded-lg border px-3 py-2 text-xs"
                style={{ background: 'var(--bg-card)', borderColor: 'var(--border-color)' }}
              >
                <option value={100 * 1024 * 1024}>100 MB 以上</option>
                <option value={500 * 1024 * 1024}>500 MB 以上</option>
                <option value={1024 * 1024 * 1024}>1 GB 以上</option>
                <option value={5 * 1024 * 1024 * 1024}>5 GB 以上</option>
              </select>
              <button
                onClick={() => void loadLargestFiles()}
                disabled={!scanId || progress?.phase !== 'done' || busy || largestLoading}
                className="rounded-lg border px-3 py-2 text-xs"
                style={{ borderColor: 'var(--border-color)', opacity: (!scanId || progress?.phase !== 'done' || busy || largestLoading) ? .5 : 1 }}
              >
                {largestLoading ? '正在分析全盘文件……' : '查找大文件'}
              </button>
            </div>
          </div>
          {!largestLoaded ? (
            <div className="py-5 text-center text-xs" style={{ color: 'var(--text-secondary)' }}>
              扫描完成后，可以在这里跨整个磁盘查找大文件，不需要逐层打开每个文件夹。
            </div>
          ) : largestFiles.length === 0 ? (
            <div className="py-5 text-center text-xs" style={{ color: 'var(--text-secondary)' }}>
              没有找到达到所选大小门槛的普通文件。
            </div>
          ) : (
            <div className="max-h-[480px] overflow-y-auto divide-y" style={{ borderColor: 'var(--border-color)' }}>
              {largestFiles.map(node => (
                <div key={node.id} className="grid grid-cols-[minmax(0,1fr)_110px_auto] gap-3 items-center py-3">
                  <div className="min-w-0">
                    <p className="text-sm font-medium truncate" title={node.name}>📄 {node.name}</p>
                    <p className="text-xs truncate mt-1" title={node.path ?? ''} style={{ color: 'var(--text-secondary)' }}>{node.path}</p>
                  </div>
                  <div className="text-right">
                    <p className="text-sm font-semibold tabular-nums">{formatBytes(node.allocated_bytes)}</p>
                    <p className="text-[10px] tabular-nums" style={{ color: 'var(--text-secondary)' }}>逻辑 {formatBytes(node.logical_bytes)}</p>
                  </div>
                  <div className="flex items-center gap-1">
                    <button
                      onClick={() => void moveSingleFile(node)}
                      disabled={busy || !node.path}
                      className="rounded-lg border px-2.5 py-1.5 text-xs"
                      style={{ borderColor: 'var(--border-color)' }}
                    >
                      搬家
                    </button>
                    <button
                      onClick={() => void deleteSingleFile(node)}
                      disabled={busy || !node.path}
                      className="rounded-lg px-2.5 py-1.5 text-xs"
                      style={{ background: '#b42318', color: 'white' }}
                    >
                      删除
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}
          <p className="text-[10px]" style={{ color: 'var(--text-tertiary)' }}>最多展示前 100 个结果。搬家前请确认文件用途；删除默认进入回收站，勾选永久删除后不可撤销。</p>
        </section>

        <section className="rounded-xl border p-4 space-y-3" style={{ borderColor: 'var(--border-color)', background: 'var(--bg-card)' }}>
          <div className="flex items-center justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold">普通文件搬家记录</h2>
              <p className="text-xs mt-1" style={{ color: 'var(--text-secondary)' }}>保存原路径、目标路径和 SHA-1 校验值；支持将文件恢复到原位置。</p>
            </div>
            <button onClick={() => void loadMoveHistory()} disabled={historyLoading} className="text-xs rounded-lg border px-3 py-2" style={{ borderColor: 'var(--border-color)' }}>
              {historyLoading ? '刷新中……' : '刷新记录'}
            </button>
          </div>
          {moveHistory.length === 0 ? (
            <div className="py-5 text-center text-xs" style={{ color: 'var(--text-secondary)' }}>
              {historyLoading ? '正在读取搬家记录……' : '还没有普通文件搬家记录。'}
            </div>
          ) : (
            <div className="divide-y" style={{ borderColor: 'var(--border-color)' }}>
              {moveHistory.map(record => {
                const statusLabel: Record<string, string> = {
                  pending_source_cleanup: '待确认源文件处理',
                  active: '已完成',
                  cleanup_failed: '源文件处理失败 · 两份保留',
                  restore_cleanup_failed: '已恢复 · 目标副本待清理',
                  restored: '已恢复',
                };
                const canRestore = record.status !== 'restored';
                return (
                  <div key={record.id} className="py-3 space-y-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-sm font-medium">{record.file_name}</span>
                      <span className="text-xs tabular-nums" style={{ color: 'var(--text-secondary)' }}>{formatBytes(record.size)}</span>
                      <span className="text-xs" style={{ color: 'var(--text-secondary)' }}>{new Date(record.moved_at).toLocaleString()}</span>
                      <span className="text-xs rounded-md px-2 py-1" style={{ background: record.status === 'active' ? 'var(--color-success-light, rgba(22,163,74,.10))' : 'var(--bg-hover)', color: record.status === 'active' ? 'var(--color-success)' : 'var(--text-secondary)' }}>
                        {statusLabel[record.status] ?? record.status}
                      </span>
                      <span className="flex-1" />
                      {canRestore && (
                        <button
                          onClick={() => void restoreMove(record.id)}
                          disabled={busy || restoringId !== null}
                          className="text-xs rounded-lg border px-3 py-1.5"
                          style={{ borderColor: 'var(--border-color)', color: 'var(--text-primary)' }}
                        >
                          {restoringId === record.id ? '恢复中……' : '恢复到原路径'}
                        </button>
                      )}
                    </div>
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-xs">
                      <div className="min-w-0">
                        <span style={{ color: 'var(--text-secondary)' }}>原路径</span>
                        <p className="break-all mt-0.5" title={record.source_path}>{record.source_path}</p>
                      </div>
                      <div className="min-w-0">
                        <span style={{ color: 'var(--text-secondary)' }}>目标路径</span>
                        <p className="break-all mt-0.5" title={record.target_path}>{record.target_path}</p>
                      </div>
                    </div>
                    <p className="text-[10px] break-all" style={{ color: 'var(--text-tertiary)' }}>记录 ID：{record.id} · SHA-1：{record.sha1}</p>
                  </div>
                );
              })}
            </div>
          )}
        </section>

        <p className="text-xs" style={{ color: 'var(--text-secondary)' }}>
          目录按需展开，每个目录分批加载 200 项；不会再把整块磁盘限制在前 5,000 个节点。默认移入回收站，系统关键目录由后端再次拦截。文件夹搬家复用 Viap 原迁移流程；普通文件先复制并校验，再写入恢复记录，最后处理源文件。
        </p>
      </div>
    </div>
  );
}
