import { useCallback, useEffect, useMemo, useState } from 'react';
import { invoke } from '@tauri-apps/api/core';
import { open } from '@tauri-apps/plugin-dialog';
import { HardDrive, ScanSearch, Trash2, FolderInput, RefreshCw, Square, CheckSquare, AlertTriangle } from 'lucide-react';

type ScanProgress = {
  phase: string; method: string | null; files: number; directories: number;
  allocated_bytes: number; errors: number; current_path: string;
  elapsed_ms: number; cancelled: boolean;
};
type ScanNode = {
  id: number; parent_id: number | null; name: string; path: string | null;
  is_directory: boolean; is_virtual: boolean; flags: number;
  logical_bytes: number; allocated_bytes: number; depth: number;
};
type StartResult = { scan_id: string; target: string };
type DeleteResult = { requested: number; deleted: number; mode: string; note: string };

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
  const [nodes, setNodes] = useState<ScanNode[]>([]);
  const [selected, setSelected] = useState<number[]>([]);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState('');
  const [permanent, setPermanent] = useState(false);

  const startScan = useCallback(async () => {
    setBusy(true); setMessage(''); setNodes([]); setSelected([]); setProgress(null);
    try {
      const result = await invoke<StartResult>('start_disk_scan', { target });
      setScanId(result.scan_id);
    } catch (error) { setMessage(String(error)); setBusy(false); }
  }, [target]);

  useEffect(() => {
    if (!scanId) return;
    let alive = true;
    const refresh = async () => {
      try {
        const p = await invoke<ScanProgress>('get_disk_scan_progress', { scanId });
        if (!alive) return;
        setProgress(p);
        if (p.phase === 'done') {
          const list = await invoke<ScanNode[]>('get_disk_scan_nodes', { scanId, offset: 0, limit: 5000 });
          if (alive) { setNodes(list); setBusy(false); }
        }
      } catch (error) { if (alive) { setMessage(String(error)); setBusy(false); } }
    };
    void refresh();
    const timer = window.setInterval(() => { if (alive) void refresh(); }, 700);
    return () => { alive = false; window.clearInterval(timer); };
  }, [scanId]);

  const selectedNodes = useMemo(() => nodes.filter(n => selected.includes(n.id)), [nodes, selected]);
  const toggle = (id: number) => setSelected(prev => prev.includes(id) ? prev.filter(x => x !== id) : [...prev, id]);

  const deleteSelected = async () => {
    if (!scanId || selected.length === 0) return;
    const prompt = permanent
      ? '永久删除不可恢复。确认删除所选项目吗？'
      : '所选项目将移入 Windows 回收站。确认继续吗？';
    if (!window.confirm(prompt)) return;
    setBusy(true); setMessage('');
    try {
      const result = await invoke<DeleteResult>('delete_disk_scan_nodes', { scanId, nodeIds: selected, permanent });
      setMessage(result.note);
      setSelected([]);
      const list = await invoke<ScanNode[]>('get_disk_scan_nodes', { scanId, offset: 0, limit: 5000 });
      setNodes(list);
    } catch (error) { setMessage(String(error)); }
    finally { setBusy(false); }
  };

  const moveSelected = async () => {
    if (!scanId || selectedNodes.length !== 1) { setMessage('搬家目前一次选择一个项目。'); return; }
    const node = selectedNodes[0];
    if (!node.path) { setMessage('该项目没有可操作的真实路径。'); return; }
    const directory = await open({ directory: true, multiple: false, title: '选择目标磁盘上的文件夹' });
    if (!directory || typeof directory !== 'string') return;
    setBusy(true); setMessage('');
    try {
      if (node.is_directory) {
        const result = await invoke<{success:boolean;message:string}>('migrate_large_folder', {
          sourcePath: node.path, targetDir: directory, forceOverwrite: false, userConfirmedWarning: false
        });
        if (!result.success) throw new Error(result.message);
        setMessage(result.message);
      } else {
        setMessage(await invoke<string>('move_disk_scan_file', { scanId, nodeId: node.id, targetDirectory: directory }));
      }
      setSelected([]);
      const list = await invoke<ScanNode[]>('get_disk_scan_nodes', { scanId, offset: 0, limit: 5000 });
      setNodes(list);
    } catch (error) { setMessage(String(error)); }
    finally { setBusy(false); }
  };

  const cancel = async () => {
    if (!scanId) return;
    await invoke('cancel_disk_scan', { scanId }).catch(() => {});
    setMessage('已请求停止扫描；已扫描结果仍可查看。');
  };

  return (
    <div className="h-full overflow-auto p-6" style={{ color: 'var(--text-primary)' }}>
      <div className="mx-auto max-w-6xl space-y-5">
        <div className="flex items-center justify-between gap-4">
          <div>
            <h1 className="text-xl font-semibold flex items-center gap-2"><ScanSearch className="w-5 h-5"/>磁盘扫描</h1>
            <p className="text-sm mt-1" style={{ color: 'var(--text-secondary)' }}>扫描文件与文件夹，分析空间占用，并执行受保护的删除或迁移操作。</p>
          </div>
          <div className="flex items-center gap-2">
            <select value={target} onChange={e => setTarget(e.target.value)} disabled={busy} className="rounded-lg border px-3 py-2 text-sm" style={{ background: 'var(--bg-card)', borderColor: 'var(--border-color)' }}>
              <option value="C">C 盘</option><option value="D">D 盘</option><option value="all">所有固定磁盘</option>
            </select>
            <button onClick={() => void startScan()} disabled={busy} className="rounded-lg px-4 py-2 text-sm font-medium flex items-center gap-2" style={{ background: 'var(--accent)', color: 'white', opacity: busy ? .55 : 1 }}>
              <RefreshCw className="w-4 h-4"/>{scanId ? '重新扫描' : '开始扫描'}
            </button>
            {busy && <button onClick={() => void cancel()} className="rounded-lg border px-3 py-2 text-sm">停止</button>}
          </div>
        </div>

        {progress && (
          <div className="rounded-xl border p-4 space-y-2" style={{ borderColor: 'var(--border-color)', background: 'var(--bg-card)' }}>
            <div className="flex justify-between text-sm"><span>扫描状态：{progress.phase} {progress.method ? `· ${progress.method.toUpperCase()}` : ''}</span><span>{progress.files.toLocaleString()} 个文件 · {progress.directories.toLocaleString()} 个文件夹</span></div>
            <div className="text-xs" style={{ color: 'var(--text-secondary)' }}>已统计 {formatBytes(progress.allocated_bytes)} · 错误/未访问 {progress.errors} · 耗时 {(progress.elapsed_ms / 1000).toFixed(1)} 秒</div>
            {progress.current_path && <div className="text-xs truncate" style={{ color: 'var(--text-secondary)' }}>{progress.current_path}</div>}
          </div>
        )}

        <div className="flex flex-wrap items-center gap-2">
          <button onClick={() => setSelected(nodes.filter(n => n.id !== 0 && !n.is_virtual && !n.is_directory && n.path).map(n => n.id))} disabled={!nodes.length || busy} className="text-sm rounded-lg border px-3 py-2">选择当前结果中的普通文件</button>
          <button onClick={() => setSelected([])} disabled={!selected.length || busy} className="text-sm rounded-lg border px-3 py-2">清空选择</button>
          <button onClick={() => void moveSelected()} disabled={selected.length !== 1 || busy} className="text-sm rounded-lg border px-3 py-2 flex items-center gap-1"><FolderInput className="w-4 h-4"/>搬家</button>
          <button onClick={() => void deleteSelected()} disabled={!selected.length || busy} className="text-sm rounded-lg px-3 py-2 flex items-center gap-1" style={{ background: '#b42318', color: 'white' }}><Trash2 className="w-4 h-4"/>删除 ({selected.length})</button>
          <label className="text-xs flex items-center gap-2 ml-auto" style={{ color: 'var(--text-secondary)' }}>
            <input type="checkbox" checked={permanent} onChange={e => setPermanent(e.target.checked)}/>永久删除（不可恢复）
          </label>
        </div>

        {message && <div className="rounded-lg border p-3 text-sm flex gap-2" style={{ borderColor: 'var(--border-color)' }}><AlertTriangle className="w-4 h-4 shrink-0"/>{message}</div>}

        <div className="rounded-xl border overflow-hidden" style={{ borderColor: 'var(--border-color)', background: 'var(--bg-card)' }}>
          <div className="grid grid-cols-[minmax(0,1fr)_130px_130px_48px] gap-3 px-4 py-3 text-xs font-medium" style={{ background: 'var(--bg-hover)', color: 'var(--text-secondary)' }}>
            <span>文件 / 文件夹</span><span>逻辑大小</span><span>磁盘占用</span><span></span>
          </div>
          {nodes.length === 0 ? <div className="p-12 text-center text-sm" style={{ color: 'var(--text-secondary)' }}>选择磁盘并开始扫描。首版最多展示前 5,000 个节点。</div> :
            nodes.map(node => (
              <div key={node.id} className="grid grid-cols-[minmax(0,1fr)_130px_130px_48px] gap-3 items-center px-4 py-2 border-t text-sm" style={{ borderColor: 'var(--border-color)' }}>
                <button onClick={() => toggle(node.id)} className="min-w-0 flex items-center gap-2 text-left" style={{ paddingLeft: Math.min(node.depth, 8) * 14 }}>
                  {selected.includes(node.id) ? <CheckSquare className="w-4 h-4 shrink-0"/> : <Square className="w-4 h-4 shrink-0"/>}
                  <span className="truncate">{node.is_directory ? '📁' : '📄'} {node.name}</span>
                </button>
                <span className="text-xs tabular-nums">{formatBytes(node.logical_bytes)}</span>
                <span className="text-xs tabular-nums">{formatBytes(node.allocated_bytes)}</span>
                <span className="text-xs" style={{ color: 'var(--text-secondary)' }}>{node.is_virtual ? '系统' : ''}</span>
              </div>
            ))}
        </div>
        <p className="text-xs" style={{ color: 'var(--text-secondary)' }}>安全说明：默认移入回收站。系统关键目录由后端再次拦截。文件夹搬家复用 Viap 原迁移流程；普通文件采用复制、SHA-1 校验后再删除源文件。首版不扫描/展示完整分页之外的项目。</p>
      </div>
    </div>
  );
}
