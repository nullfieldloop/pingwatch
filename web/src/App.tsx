import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity, Bookmark, Columns3, Copy, Download, KeyRound, ListPlus, LogOut, Moon, Play, RotateCcw,
  Search, Settings, Shield, Square, Sun, Wifi, WifiOff,
} from 'lucide-react';
import { apiFetch } from './api/client';
import { AdminModal } from './components/AdminModal';
import { ChangePasswordModal } from './components/ChangePasswordModal';
import { DetailPane } from './components/DetailPane';
import { HostEditorModal } from './components/HostEditorModal';
import { ALL_COLUMNS, ColumnKey, HostTable } from './components/HostTable';
import { LoginPage } from './components/LoginPage';
import { PingOptionsModal } from './components/PingOptionsModal';
import { PresetsDrawer } from './components/PresetsDrawer';
import { AuthUser, Guardrails, HostItem, PingOptions, PingRecord } from './types';
import { copyTextToClipboard, downloadFile, historyRowsToMatrix, hostRowsToMatrix, toCSV, toHTML, toTSV, toTXT, toXML } from './utils/export';

const DEFAULT_OPTS: PingOptions = {
  interval_ms: 2000,
  timeout_ms: 2000,
  ip_version: 'auto',
  reverse_dns: true,
  history_buffer: 500,
  auto_group_cidr: true,
};

function newRandomId(): string {
  return crypto.randomUUID ? crypto.randomUUID() : `tab-${Date.now()}-${Math.random().toString(36).slice(2)}`;
}

// Acquire a tab-unique session ID: reloads keep the same ID via sessionStorage,
// while duplicated tabs detect an active peer on BroadcastChannel and mint a fresh ID.
function resolveUniqueTabSessionId(): Promise<string> {
  const existing = sessionStorage.getItem('piv_tab_session_id');
  if (!existing) {
    const fresh = newRandomId();
    sessionStorage.setItem('piv_tab_session_id', fresh);
    return Promise.resolve(fresh);
  }
  if (typeof BroadcastChannel === 'undefined') {
    return Promise.resolve(existing);
  }
  return new Promise((resolve) => {
    const ch = new BroadcastChannel('piv_tab_claim');
    let claimedByOther = false;
    const probeId = newRandomId();
    ch.onmessage = (ev) => {
      if (ev.data?.type === 'in_use' && ev.data?.sessionId === existing && ev.data?.probeId === probeId) {
        claimedByOther = true;
      }
    };
    ch.postMessage({ type: 'check', sessionId: existing, probeId });
    window.setTimeout(() => {
      ch.close();
      if (claimedByOther) {
        const fresh = newRandomId();
        sessionStorage.setItem('piv_tab_session_id', fresh);
        resolve(fresh);
      } else {
        resolve(existing);
      }
    }, 60);
  });
}

export default function App() {
  const [authLoading, setAuthLoading] = useState(true);
  const [user, setUser] = useState<AuthUser | null>(null);
  const [guardrails, setGuardrails] = useState<Guardrails>({
    max_hosts_per_session: 512,
    min_interval_ms: 1000,
    max_sessions_per_user: 5,
    disconnect_grace_seconds: 30,
    max_history_per_host: 1000,
    max_concurrent_probes_per_session: 64,
    allowed_cidrs: [],
    blocked_cidrs: ['169.254.0.0/16'],
    audit_retention_days: 90,
  });
  const [icmpMode, setIcmpMode] = useState('exec');

  const [dark, setDark] = useState(() => localStorage.getItem('piv_theme') !== 'light');
  const [splitPct, setSplitPct] = useState(() => Number(localStorage.getItem('piv_split') || '58'));
  const [visibleCols, setVisibleCols] = useState<ColumnKey[]>(() => {
    const validKeys = new Set<string>(ALL_COLUMNS.map((c) => c.key));
    try {
      const saved = localStorage.getItem('piv_cols');
      if (saved) {
        const parsed = JSON.parse(saved);
        if (Array.isArray(parsed)) {
          const valid = parsed.filter((k): k is ColumnKey => typeof k === 'string' && validKeys.has(k));
          if (valid.length > 0) {
            return valid.includes('host_name') ? valid : ['host_name', ...valid];
          }
        }
      }
    } catch { /* ignore */ }
    return ALL_COLUMNS.filter((c) => c.defaultVisible).map((c) => c.key);
  });

  const [rawHosts, setRawHosts] = useState(() => localStorage.getItem('piv_draft_hosts') || '');
  const [hosts, setHosts] = useState<HostItem[]>([]);
  const [selectedId, setSelectedId] = useState('');
  const [anchorId, setAnchorId] = useState('');
  const [multiSelected, setMultiSelected] = useState<Set<string>>(new Set());
  const [history, setHistory] = useState<PingRecord[]>([]);
  const [options, setOptions] = useState<PingOptions>(DEFAULT_OPTS);
  const [running, setRunning] = useState(false);
  const [wsConnected, setWsConnected] = useState(false);
  const [wsBanner, setWsBanner] = useState('');
  const [parseSummary, setParseSummary] = useState('');
  const [toast, setToast] = useState('');
  const [filterText, setFilterText] = useState('');
  const [statusFilter, setStatusFilter] = useState<'all' | 'up' | 'down'>('all');
  const [groupConsecutive, setGroupConsecutive] = useState(false);
  const [historyFilter, setHistoryFilter] = useState<'all' | 'succeeded' | 'failed'>('all');

  const [showHostsModal, setShowHostsModal] = useState(false);
  const [hostEditorError, setHostEditorError] = useState('');
  const [hostEditorApplying, setHostEditorApplying] = useState(false);
  const [showOptsModal, setShowOptsModal] = useState(false);
  const [showPresets, setShowPresets] = useState(false);
  const [showAdmin, setShowAdmin] = useState(false);
  const [showExport, setShowExport] = useState(false);
  const [showCols, setShowCols] = useState(false);
  const [showChangePwd, setShowChangePwd] = useState(false);
  const [showShortcuts, setShowShortcuts] = useState(false);

  const wsRef = useRef<WebSocket | null>(null);
  const selectedIdRef = useRef(selectedId);
  selectedIdRef.current = selectedId;
  const optionsRef = useRef(options);
  optionsRef.current = options;
  const rawHostsRef = useRef(rawHosts);
  rawHostsRef.current = rawHosts;
  const pendingHostApplyRef = useRef(false);
  const visibleOrderRef = useRef<string[]>([]);
  const colsMenuRef = useRef<HTMLDivElement | null>(null);
  const exportMenuRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!showCols && !showExport) return;
    const onMouseDown = (e: MouseEvent) => {
      const target = e.target as Node;
      if (showCols && colsMenuRef.current && !colsMenuRef.current.contains(target)) {
        setShowCols(false);
      }
      if (showExport && exportMenuRef.current && !exportMenuRef.current.contains(target)) {
        setShowExport(false);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setShowCols(false);
        setShowExport(false);
      }
    };
    document.addEventListener('mousedown', onMouseDown);
    window.addEventListener('keydown', onKeyDown);
    return () => {
      document.removeEventListener('mousedown', onMouseDown);
      window.removeEventListener('keydown', onKeyDown);
    };
  }, [showCols, showExport]);

  useEffect(() => {
    document.documentElement.classList.toggle('dark', dark);
    localStorage.setItem('piv_theme', dark ? 'dark' : 'light');
  }, [dark]);

  useEffect(() => {
    apiFetch<{ user: AuthUser; guardrails: Guardrails; icmp_mode: string }>('/api/auth/me')
      .then((res) => {
        setUser(res.user);
        setGuardrails(res.guardrails);
        setIcmpMode(res.icmp_mode);
      })
      .catch(() => setUser(null))
      .finally(() => setAuthLoading(false));
  }, []);

  const showToast = useCallback((m: string) => {
    setToast(m);
    window.setTimeout(() => setToast((cur) => (cur === m ? '' : cur)), 3500);
  }, []);

  const sendWS = useCallback((payload: Record<string, unknown>) => {
    if (wsRef.current && wsRef.current.readyState === WebSocket.OPEN) {
      wsRef.current.send(JSON.stringify(payload));
    }
  }, []);

  useEffect(() => {
    if (!user || user.must_change_password) return;
    let alive = true;
    let retryTimer: number | undefined;
    let claimChannel: BroadcastChannel | null = null;
    let activeSessionId = '';
    let everOpened = false;

    const connect = (sessionId: string) => {
      if (!alive) return;
      everOpened = false;
      const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
      const ws = new WebSocket(`${proto}//${location.host}/api/ws/session?sessionId=${encodeURIComponent(sessionId)}`);
      wsRef.current = ws;

      ws.onopen = () => {
        everOpened = true;
        setWsConnected(true);
        setWsBanner('');
      };
      ws.onclose = async () => {
        setWsConnected(false);
        if (!alive) return;
        // Check whether session expired (401) or concurrent tab limit (429) caused close.
        try {
          const r = await fetch('/api/auth/me', { credentials: 'same-origin' });
          if (r.status === 401) {
            setUser(null);
            return;
          }
          if (!everOpened) {
            setWsBanner(`Unable to open session — you may have reached the maximum concurrent tabs (${guardrails.max_sessions_per_user}). Close another tab to reconnect.`);
          }
        } catch {
          // network offline; retry normally
        }
        if (alive) retryTimer = window.setTimeout(() => connect(sessionId), 2500);
      };
      ws.onmessage = (ev) => {
        try {
          const msg = JSON.parse(ev.data);
          if (msg.type === 'state_snapshot') {
            setRunning(!!msg.running);
            if (msg.options) setOptions(msg.options);
            setHosts(msg.hosts || []);
            setSelectedId(msg.selected_host_id || '');
            setAnchorId(msg.selected_host_id || '');
            setMultiSelected(msg.selected_host_id ? new Set([msg.selected_host_id]) : new Set());
            setHistory(msg.selected_history || []);
            if (msg.icmp_mode) setIcmpMode(msg.icmp_mode);
            if (msg.parse_summary !== undefined) setParseSummary(msg.parse_summary);
            if (pendingHostApplyRef.current) {
              pendingHostApplyRef.current = false;
              setHostEditorApplying(false);
              setHostEditorError('');
              setShowHostsModal(false);
            } else if ((!msg.hosts || msg.hosts.length === 0) && rawHostsRef.current.trim()) {
              ws.send(JSON.stringify({
                type: 'set_hosts',
                raw_hosts: rawHostsRef.current,
                auto_group_cidr: optionsRef.current.auto_group_cidr,
              }));
            }
          } else if (msg.type === 'batch_update') {
            if (typeof msg.running === 'boolean') setRunning(msg.running);
            if (Array.isArray(msg.hosts) && msg.hosts.length > 0) {
              const updates = new Map<string, HostItem>(msg.hosts.map((h: HostItem) => [h.id, h]));
              setHosts((prev) => prev.map((h) => updates.get(h.id) || h));
            }
            if (msg.history_deltas && selectedIdRef.current && msg.history_deltas[selectedIdRef.current]) {
              const added: PingRecord[] = msg.history_deltas[selectedIdRef.current];
              const maxBuf = optionsRef.current.history_buffer || 500;
              setHistory((prev) => [...prev, ...added].slice(-maxBuf));
            }
          } else if (msg.type === 'host_history') {
            if (msg.host_id === selectedIdRef.current) {
              setHistory(msg.records || []);
            }
          } else if (msg.type === 'status') {
            if (typeof msg.running === 'boolean') setRunning(msg.running);
            if (msg.parse_summary !== undefined) setParseSummary(msg.parse_summary);
            if (msg.icmp_mode) setIcmpMode(msg.icmp_mode);
          } else if (msg.type === 'error') {
            if (pendingHostApplyRef.current && msg.code === 'parse_error') {
              pendingHostApplyRef.current = false;
              setHostEditorApplying(false);
              setHostEditorError(msg.message);
            } else {
              showToast(`Error: ${msg.message}`);
            }
          }
        } catch {
          // ignore malformed frame
        }
      };
    };

    resolveUniqueTabSessionId().then((sid) => {
      if (!alive) return;
      activeSessionId = sid;
      if (typeof BroadcastChannel !== 'undefined') {
        claimChannel = new BroadcastChannel('piv_tab_claim');
        claimChannel.onmessage = (ev) => {
          if (ev.data?.type === 'check' && ev.data?.sessionId === activeSessionId) {
            claimChannel?.postMessage({ type: 'in_use', sessionId: activeSessionId, probeId: ev.data.probeId });
          }
        };
      }
      connect(sid);
    });

    return () => {
      alive = false;
      if (retryTimer) clearTimeout(retryTimer);
      claimChannel?.close();
      wsRef.current?.close();
    };
  }, [user, guardrails.max_sessions_per_user, showToast]);

  const filteredHosts = useMemo(() => {
    const q = filterText.trim().toLowerCase();
    return hosts.filter((h) => {
      if (statusFilter === 'up' && h.last_succeeded !== true) return false;
      if (statusFilter === 'down' && h.last_succeeded !== false) return false;
      if (!q) return true;
      return (
        h.host_name.toLowerCase().includes(q) ||
        (h.resolved_hostname || '').toLowerCase().includes(q) ||
        h.ip_address.toLowerCase().includes(q) ||
        h.description.toLowerCase().includes(q) ||
        h.group.toLowerCase().includes(q)
      );
    });
  }, [hosts, filterText, statusFilter]);

  const selectedHost = useMemo(() => hosts.find((h) => h.id === selectedId) || null, [hosts, selectedId]);

  const handleSelect = useCallback((id: string, mods: { shift: boolean; ctrl: boolean }, visibleOrder: string[]) => {
    setSelectedId(id);
    if (mods.shift && anchorId && visibleOrder.includes(anchorId) && visibleOrder.includes(id)) {
      const a = visibleOrder.indexOf(anchorId);
      const b = visibleOrder.indexOf(id);
      const [start, end] = a < b ? [a, b] : [b, a];
      setMultiSelected(new Set(visibleOrder.slice(start, end + 1)));
    } else if (mods.ctrl) {
      setAnchorId(id);
      setMultiSelected((prev) => {
        const next = new Set(prev);
        if (next.has(id)) next.delete(id);
        else next.add(id);
        return next;
      });
    } else {
      setAnchorId(id);
      setMultiSelected(new Set([id]));
    }
    sendWS({ type: 'select_host', host_id: id });
  }, [anchorId, sendWS]);

  const handleVisibleOrderChange = useCallback((ids: string[]) => {
    visibleOrderRef.current = ids;
  }, []);

  // Keyboard navigation & shortcuts (Arrows, Ctrl+C, Space/F5, F9, Delete, ?)
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null;
      if (target && (target.tagName === 'INPUT' || target.tagName === 'TEXTAREA' || target.tagName === 'SELECT' || target.isContentEditable)) {
        return;
      }
      if (e.key === 'Escape' && showShortcuts) {
        setShowShortcuts(false);
        return;
      }
      if (showHostsModal || showOptsModal || showPresets || showAdmin || showChangePwd || showShortcuts) return;

      if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
        const order = visibleOrderRef.current;
        if (order.length === 0) return;
        e.preventDefault();
        const curIdx = order.indexOf(selectedIdRef.current);
        const nextIdx =
          e.key === 'ArrowDown'
            ? curIdx < 0 ? 0 : Math.min(order.length - 1, curIdx + 1)
            : curIdx < 0 ? order.length - 1 : Math.max(0, curIdx - 1);
        handleSelect(order[nextIdx], { shift: e.shiftKey, ctrl: false }, order);
      } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'c') {
        const sel = multiSelected.size > 0 ? hosts.filter((h) => multiSelected.has(h.id)) : selectedHost ? [selectedHost] : [];
        if (sel.length === 0) return;
        if (window.getSelection()?.toString()) return;
        e.preventDefault();
        const { headers, rows } = hostRowsToMatrix(sel);
        void copyTextToClipboard(toTSV(headers, rows)).then((ok) => {
          showToast(ok ? `Copied ${rows.length} row(s) to clipboard` : 'Copy failed — browser blocked clipboard access');
        });
      } else if (e.key === ' ' || e.key === 'F5') {
        if (hosts.length === 0 || !wsConnected) return;
        e.preventDefault();
        sendWS({ type: running ? 'stop' : 'start' });
      } else if (e.key === 'F9') {
        e.preventDefault();
        setHostEditorError('');
        setHostEditorApplying(false);
        setShowHostsModal(true);
      } else if (e.key === 'Delete' && selectedIdRef.current) {
        e.preventDefault();
        sendWS({ type: 'remove_host', host_id: selectedIdRef.current });
        showToast('Removed selected host');
      } else if (e.key === '?') {
        e.preventDefault();
        setShowShortcuts(true);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [hosts, multiSelected, selectedHost, running, wsConnected, handleSelect, sendWS, showToast, showHostsModal, showOptsModal, showPresets, showAdmin, showChangePwd, showShortcuts]);

  const applyHosts = (text: string, autoGroup: boolean, fromModal = false) => {
    setRawHosts(text);
    localStorage.setItem('piv_draft_hosts', text);
    if (fromModal) {
      setHostEditorError('');
      setHostEditorApplying(true);
      pendingHostApplyRef.current = true;
    }
    sendWS({ type: 'set_hosts', raw_hosts: text, auto_group_cidr: autoGroup });
  };

  const doExport = (target: 'hosts' | 'history', fmt: 'txt' | 'csv' | 'html' | 'xml' | 'copy') => {
    setShowExport(false);
    const { headers, rows } =
      target === 'hosts'
        ? hostRowsToMatrix(multiSelected.size > 1 ? hosts.filter((h) => multiSelected.has(h.id)) : filteredHosts)
        : historyRowsToMatrix(history, groupConsecutive, historyFilter);
    if (fmt === 'copy') {
      if (rows.length === 0) {
        showToast('No rows to copy');
        return;
      }
      void copyTextToClipboard(toTSV(headers, rows)).then((ok) => {
        showToast(ok ? `Copied ${rows.length} row(s) to clipboard` : 'Copy failed — browser blocked clipboard access');
      });
      return;
    }
    const base = target === 'hosts' ? 'pingwatch-hosts' : `pingwatch-${selectedHost?.host_name || 'history'}`;
    if (fmt === 'txt') downloadFile(`${base}.txt`, toTXT(headers, rows), 'text/plain');
    if (fmt === 'csv') downloadFile(`${base}.csv`, toCSV(headers, rows), 'text/csv');
    if (fmt === 'html') downloadFile(`${base}.html`, toHTML('PingWatch Report', headers, rows), 'text/html');
    if (fmt === 'xml') downloadFile(`${base}.xml`, toXML('pingwatch', 'item', headers, rows), 'application/xml');
  };

  const startDrag = (e: React.MouseEvent) => {
    e.preventDefault();
    const onMove = (ev: MouseEvent) => {
      const pct = Math.min(82, Math.max(20, ((ev.clientY - 44) / (window.innerHeight - 72)) * 100));
      setSplitPct(pct);
      localStorage.setItem('piv_split', String(Math.round(pct)));
    };
    const onUp = () => {
      window.removeEventListener('mousemove', onMove);
      window.removeEventListener('mouseup', onUp);
    };
    window.addEventListener('mousemove', onMove);
    window.addEventListener('mouseup', onUp);
  };

  const logout = async () => {
    await apiFetch('/api/auth/logout', { method: 'POST' });
    wsRef.current?.close();
    setUser(null);
  };

  if (authLoading) {
    return <div className="h-screen flex items-center justify-center text-sm text-slate-400">Loading PingWatch...</div>;
  }

  if (!user) {
    return (
      <LoginPage
        onSuccess={(d) => {
          setUser(d.user);
          setGuardrails(d.guardrails);
          setIcmpMode(d.icmp_mode);
        }}
      />
    );
  }

  const upTotal = hosts.filter((h) => h.last_succeeded === true).length;
  const downTotal = hosts.filter((h) => h.last_succeeded === false).length;

  return (
    <div className="h-screen flex flex-col bg-slate-100 dark:bg-slate-950 text-slate-900 dark:text-slate-100">
      {/* Top Toolbar */}
      <header className="h-11 px-3 flex items-center justify-between gap-2 border-b border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shrink-0">
        <div className="flex items-center gap-1.5">
          <div className="flex items-center gap-1.5 pr-2 mr-1 border-r border-slate-200 dark:border-slate-800">
            <Activity className="h-4 w-4 text-blue-500" />
            <span className="font-semibold text-xs hidden sm:inline">PingWatch</span>
          </div>

          <button
            onClick={() => {
              setHostEditorError('');
              setHostEditorApplying(false);
              setShowHostsModal(true);
            }}
            className="inline-flex items-center gap-1 px-2.5 py-1 rounded-sm text-xs font-medium bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700"
          >
            <ListPlus className="h-3.5 w-3.5" /> Hosts
          </button>

          {!running ? (
            <button
              onClick={() => sendWS({ type: 'start' })}
              disabled={hosts.length === 0 || !wsConnected}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-sm text-xs font-medium bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 text-white"
            >
              <Play className="h-3.5 w-3.5" /> Start
            </button>
          ) : (
            <button
              onClick={() => sendWS({ type: 'stop' })}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-sm text-xs font-medium bg-rose-600 hover:bg-rose-500 text-white"
            >
              <Square className="h-3.5 w-3.5" /> Stop
            </button>
          )}

          <button onClick={() => sendWS({ type: 'reset_stats' })} title="Reset counters" className="inline-flex items-center gap-1 px-2 py-1 rounded-sm text-xs hover:bg-slate-200 dark:hover:bg-slate-800">
            <RotateCcw className="h-3.5 w-3.5" /> <span className="hidden lg:inline">Reset</span>
          </button>

          <button onClick={() => setShowOptsModal(true)} className="inline-flex items-center gap-1 px-2 py-1 rounded-sm text-xs hover:bg-slate-200 dark:hover:bg-slate-800">
            <Settings className="h-3.5 w-3.5" /> <span className="hidden lg:inline">Options</span>
          </button>

          <button onClick={() => setShowPresets(true)} className="inline-flex items-center gap-1 px-2 py-1 rounded-sm text-xs hover:bg-slate-200 dark:hover:bg-slate-800">
            <Bookmark className="h-3.5 w-3.5" /> <span className="hidden lg:inline">Presets</span>
          </button>

          <div ref={colsMenuRef} className="relative">
            <button
              onClick={() => {
                setShowExport(false);
                setShowCols((v) => !v);
              }}
              aria-haspopup="menu"
              aria-expanded={showCols}
              title="Configure columns"
              className="inline-flex items-center gap-1 px-2 py-1 rounded-sm text-xs hover:bg-slate-200 dark:hover:bg-slate-800"
            >
              <Columns3 className="h-3.5 w-3.5" /> <span className="hidden lg:inline">Columns</span>
            </button>
            {showCols && (
              <div className="absolute left-0 mt-1 w-52 max-h-80 overflow-auto rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 shadow-xl p-2 space-y-1 z-40">
                {ALL_COLUMNS.map((c) => (
                  <label key={c.key} className="flex items-center gap-2 text-xs px-1.5 py-1 rounded-sm hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={visibleCols.includes(c.key)}
                      disabled={c.key === 'host_name'}
                      onChange={() => {
                        setVisibleCols((prev) => {
                          const next = prev.includes(c.key) ? prev.filter((k) => k !== c.key) : [...prev, c.key];
                          localStorage.setItem('piv_cols', JSON.stringify(next));
                          return next;
                        });
                      }}
                    />
                    <span>{c.label}</span>
                  </label>
                ))}
                <div className="pt-1 mt-1 border-t border-slate-200 dark:border-slate-800">
                  <button
                    type="button"
                    onClick={() => {
                      const defaults = ALL_COLUMNS.filter((c) => c.defaultVisible).map((c) => c.key);
                      setVisibleCols(defaults);
                      localStorage.setItem('piv_cols', JSON.stringify(defaults));
                    }}
                    className="w-full text-left px-1.5 py-1 rounded-sm text-[11px] text-blue-600 dark:text-blue-400 hover:bg-slate-100 dark:hover:bg-slate-800"
                  >
                    Reset to default columns
                  </button>
                </div>
              </div>
            )}
          </div>

          <div ref={exportMenuRef} className="relative">
            <button
              onClick={() => {
                setShowCols(false);
                setShowExport((v) => !v);
              }}
              aria-haspopup="menu"
              aria-expanded={showExport}
              className="inline-flex items-center gap-1 px-2 py-1 rounded-sm text-xs hover:bg-slate-200 dark:hover:bg-slate-800"
            >
              <Download className="h-3.5 w-3.5" /> <span className="hidden lg:inline">Export</span>
            </button>
            {showExport && (
              <div className="absolute left-0 mt-1 w-52 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 shadow-xl py-1 text-xs z-40">
                <div className="px-3 py-1 text-[10px] uppercase tracking-wider text-slate-400">Host Summary</div>
                {(['txt', 'csv', 'html', 'xml'] as const).map((f) => (
                  <button key={`h-${f}`} onClick={() => doExport('hosts', f)} className="w-full text-left px-3 py-1.5 hover:bg-slate-100 dark:hover:bg-slate-800">
                    Save as .{f.toUpperCase()}
                  </button>
                ))}
                <button onClick={() => doExport('hosts', 'copy')} className="w-full text-left px-3 py-1.5 hover:bg-slate-100 dark:hover:bg-slate-800 flex items-center gap-1.5">
                  <Copy className="h-3 w-3" /> Copy rows (TSV)
                </button>
                <div className="my-1 border-t border-slate-200 dark:border-slate-800" />
                <div className="px-3 py-1 text-[10px] uppercase tracking-wider text-slate-400">Selected Host History</div>
                {(['txt', 'csv', 'html', 'xml'] as const).map((f) => (
                  <button key={`r-${f}`} onClick={() => doExport('history', f)} className="w-full text-left px-3 py-1.5 hover:bg-slate-100 dark:hover:bg-slate-800">
                    Save history as .{f.toUpperCase()}
                  </button>
                ))}
                <button onClick={() => doExport('history', 'copy')} className="w-full text-left px-3 py-1.5 hover:bg-slate-100 dark:hover:bg-slate-800 flex items-center gap-1.5">
                  <Copy className="h-3 w-3" /> Copy history (TSV)
                </button>
              </div>
            )}
          </div>
        </div>

        <div className="flex items-center gap-2">
          <div className="relative hidden md:block">
            <Search className="h-3.5 w-3.5 text-slate-400 absolute left-2 top-1.5" />
            <input
              value={filterText}
              onChange={(e) => setFilterText(e.target.value)}
              placeholder="Filter hosts..."
              className="pl-7 pr-2 py-1 w-40 rounded-sm text-xs border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950"
            />
          </div>
          <div className="hidden sm:flex rounded-sm border border-slate-300 dark:border-slate-700 overflow-hidden text-[11px]">
            {(['all', 'up', 'down'] as const).map((st) => (
              <button
                key={st}
                onClick={() => setStatusFilter(st)}
                className={`px-2 py-0.5 capitalize ${statusFilter === st ? 'bg-blue-600 text-white' : ''}`}
              >
                {st}
              </button>
            ))}
          </div>
          <button onClick={() => setDark((d) => !d)} title="Toggle theme" className="p-1.5 rounded-sm hover:bg-slate-200 dark:hover:bg-slate-800">
            {dark ? <Sun className="h-3.5 w-3.5" /> : <Moon className="h-3.5 w-3.5" />}
          </button>
          {user.role === 'admin' && (
            <button onClick={() => setShowAdmin(true)} className="inline-flex items-center gap-1 px-2 py-1 rounded-sm text-xs bg-blue-600/15 text-blue-600 dark:text-blue-400 hover:bg-blue-600/25 font-medium">
              <Shield className="h-3.5 w-3.5" /> Admin
            </button>
          )}
          <span className="text-xs text-slate-500 hidden sm:inline">{user.username}</span>
          {user.auth_source === 'local' && (
            <button onClick={() => setShowChangePwd(true)} title="Change password" className="p-1.5 rounded-sm hover:bg-slate-200 dark:hover:bg-slate-800 text-slate-500">
              <KeyRound className="h-3.5 w-3.5" />
            </button>
          )}
          <button onClick={logout} title="Sign out" className="p-1.5 rounded-sm hover:bg-slate-200 dark:hover:bg-slate-800 text-slate-500">
            <LogOut className="h-3.5 w-3.5" />
          </button>
        </div>
      </header>

      {wsBanner && (
        <div className="px-3 py-1.5 text-xs bg-amber-500/15 text-amber-700 dark:text-amber-300 border-b border-amber-500/30">
          {wsBanner}
        </div>
      )}

      {toast && (
        <div className="fixed bottom-9 right-4 z-50 rounded-lg bg-slate-900 text-slate-100 border border-slate-700 px-3 py-2 text-xs shadow-xl">
          {toast}
        </div>
      )}

      {/* Split Pane Workspace */}
      <main className="flex-1 flex flex-col min-h-0">
        <div style={{ height: `${splitPct}%` }} className="min-h-0">
          <HostTable
            hosts={filteredHosts}
            selectedId={selectedId}
            multiSelected={multiSelected}
            visibleCols={visibleCols}
            onSelect={handleSelect}
            onVisibleOrderChange={handleVisibleOrderChange}
            onCopyText={(text, label) => {
              void copyTextToClipboard(text).then((ok) => {
                showToast(ok ? `Copied ${label} to clipboard` : 'Copy failed — browser blocked clipboard access');
              });
            }}
            onCopyRows={(rowsToCopy) => {
              const { headers, rows } = hostRowsToMatrix(rowsToCopy);
              void copyTextToClipboard(toTSV(headers, rows)).then((ok) => {
                showToast(ok ? `Copied ${rows.length === 1 ? 'row' : `${rows.length} rows`} to clipboard` : 'Copy failed — browser blocked clipboard access');
              });
            }}
            onResetHostStats={(hostIds) => {
              sendWS({ type: 'reset_host_stats', host_ids: hostIds });
              showToast(hostIds.length === 1 ? 'Reset host statistics' : `Reset statistics for ${hostIds.length} hosts`);
            }}
            onRemoveHosts={(hostIds) => {
              sendWS({ type: 'remove_host', host_ids: hostIds });
              setMultiSelected((prev) => {
                const next = new Set(prev);
                for (const id of hostIds) next.delete(id);
                return next;
              });
              showToast(hostIds.length === 1 ? 'Removed host' : `Removed ${hostIds.length} hosts`);
            }}
          />
        </div>

        <div
          onMouseDown={startDrag}
          onDoubleClick={() => {
            setSplitPct(58);
            localStorage.setItem('piv_split', '58');
          }}
          title="Drag to resize (double-click to reset)"
          className="h-1.5 bg-slate-200 dark:bg-slate-800 hover:bg-blue-500/60 cursor-row-resize shrink-0 transition-colors"
        />

        <div style={{ height: `${100 - splitPct}%` }} className="min-h-0">
          <DetailPane
            host={selectedHost}
            history={history}
            groupConsecutive={groupConsecutive}
            onChangeGroupConsecutive={setGroupConsecutive}
            filter={historyFilter}
            onChangeFilter={setHistoryFilter}
            onClearHistory={(hostId) => sendWS({ type: 'clear_history', host_id: hostId })}
          />
        </div>
      </main>

      {/* Bottom Status Bar */}
      <footer className="h-7 px-3 flex items-center justify-between text-[11px] border-t border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 text-slate-500 dark:text-slate-400 shrink-0">
        <div className="flex items-center gap-3">
          <span>{hosts.length} item(s), {multiSelected.size || (selectedId ? 1 : 0)} Selected</span>
          <span className="text-emerald-600 dark:text-emerald-400">{upTotal} Up</span>
          <span className="text-rose-500">{downTotal} Down</span>
          {parseSummary && <span className="hidden md:inline">· {parseSummary}</span>}
        </div>
        <div className="flex items-center gap-3">
          <span>{running ? `Running (${options.interval_ms / 1000}s)` : 'Stopped'}</span>
          <span className="hidden sm:inline">ICMP: {icmpMode}</span>
          <span className={`inline-flex items-center gap-1 ${wsConnected ? 'text-emerald-500' : 'text-amber-500'}`}>
            {wsConnected ? <Wifi className="h-3 w-3" /> : <WifiOff className="h-3 w-3" />}
            {wsConnected ? 'Connected' : 'Reconnecting'}
          </span>
        </div>
      </footer>

      {showHostsModal && (
        <HostEditorModal
          initialText={rawHosts}
          autoGroupCIDR={options.auto_group_cidr}
          maxHosts={guardrails.max_hosts_per_session}
          errorMessage={hostEditorError}
          applying={hostEditorApplying}
          onClose={() => {
            pendingHostApplyRef.current = false;
            setShowHostsModal(false);
          }}
          onApply={(txt, grp) => applyHosts(txt, grp, true)}
        />
      )}
      {showOptsModal && (
        <PingOptionsModal
          options={options}
          guardrails={guardrails}
          onClose={() => setShowOptsModal(false)}
          onSave={(o) => sendWS({ type: 'set_options', options: o })}
        />
      )}
      {showPresets && (
        <PresetsDrawer
          user={user}
          currentRawHosts={rawHosts}
          onClose={() => setShowPresets(false)}
          onLoadPreset={(raw) => applyHosts(raw, options.auto_group_cidr, false)}
        />
      )}
      {showAdmin && <AdminModal onClose={() => setShowAdmin(false)} />}
      {(showChangePwd || user.must_change_password) && (
        <ChangePasswordModal
          forced={Boolean(user.must_change_password)}
          onLogout={logout}
          onClose={() => {
            if (!user.must_change_password) setShowChangePwd(false);
          }}
          onSuccess={() => {
            setUser((prev) => (prev ? { ...prev, must_change_password: false } : prev));
            setShowChangePwd(false);
            showToast('Password updated successfully');
          }}
        />
      )}
      {showShortcuts && (
        <div
          className="fixed inset-0 z-50 bg-black/60 flex items-center justify-center p-4"
          onClick={() => setShowShortcuts(false)}
        >
          <div
            className="w-full max-w-sm rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 shadow-2xl p-4 text-xs"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between pb-2 mb-2 border-b border-slate-200 dark:border-slate-800">
              <h2 className="text-sm font-semibold">Keyboard Shortcuts</h2>
              <button onClick={() => setShowShortcuts(false)} className="text-slate-400 hover:text-slate-200">✕</button>
            </div>
            <div className="space-y-1.5">
              <div className="flex justify-between"><span>Start / Stop pinging</span><kbd className="px-1.5 py-0.5 rounded-sm bg-slate-100 dark:bg-slate-800 font-mono">Space / F5</kbd></div>
              <div className="flex justify-between"><span>Edit Hosts</span><kbd className="px-1.5 py-0.5 rounded-sm bg-slate-100 dark:bg-slate-800 font-mono">F9</kbd></div>
              <div className="flex justify-between"><span>Navigate rows</span><kbd className="px-1.5 py-0.5 rounded-sm bg-slate-100 dark:bg-slate-800 font-mono">↑ / ↓</kbd></div>
              <div className="flex justify-between"><span>Copy selected row(s)</span><kbd className="px-1.5 py-0.5 rounded-sm bg-slate-100 dark:bg-slate-800 font-mono">Ctrl + C</kbd></div>
              <div className="flex justify-between"><span>Remove selected host</span><kbd className="px-1.5 py-0.5 rounded-sm bg-slate-100 dark:bg-slate-800 font-mono">Delete</kbd></div>
              <div className="flex justify-between"><span>Show shortcuts</span><kbd className="px-1.5 py-0.5 rounded-sm bg-slate-100 dark:bg-slate-800 font-mono">?</kbd></div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
