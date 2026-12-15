import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useVirtualizer } from '@tanstack/react-virtual';
import { ChevronDown, ChevronRight } from 'lucide-react';
import { HostItem } from '../types';
import { fmtMs, fmtPct, fmtTime } from '../utils/format';

export type ColumnKey =
  | 'host_name'
  | 'ip_address'
  | 'reply_ip'
  | 'description'
  | 'succeed_count'
  | 'failed_count'
  | 'consecutive_failed'
  | 'max_consecutive_failed'
  | 'max_consecutive_failed_time'
  | 'failed_percent'
  | 'avg_ping_ms'
  | 'min_ping_ms'
  | 'max_ping_ms'
  | 'jitter_ms'
  | 'last_ping_ms'
  | 'last_ttl'
  | 'last_status'
  | 'last_succeed_on'
  | 'last_failed_on';

export interface ColumnDef {
  key: ColumnKey;
  label: string;
  align?: 'right';
  defaultVisible: boolean;
}

export const ALL_COLUMNS: ColumnDef[] = [
  { key: 'host_name', label: 'Host Name', defaultVisible: true },
  { key: 'ip_address', label: 'IP Address', defaultVisible: true },
  { key: 'description', label: 'Description', defaultVisible: true },
  { key: 'succeed_count', label: 'Succeed', align: 'right', defaultVisible: true },
  { key: 'failed_count', label: 'Failed', align: 'right', defaultVisible: true },
  { key: 'consecutive_failed', label: 'Consec. Failed', align: 'right', defaultVisible: true },
  { key: 'failed_percent', label: '% Failed', align: 'right', defaultVisible: true },
  { key: 'avg_ping_ms', label: 'Avg (ms)', align: 'right', defaultVisible: true },
  { key: 'last_ping_ms', label: 'Last (ms)', align: 'right', defaultVisible: true },
  { key: 'last_ttl', label: 'TTL', align: 'right', defaultVisible: true },
  { key: 'last_status', label: 'Last Status', defaultVisible: true },
  { key: 'reply_ip', label: 'Reply IP Address', defaultVisible: false },
  { key: 'max_consecutive_failed', label: 'Max Consec. Failed', align: 'right', defaultVisible: false },
  { key: 'min_ping_ms', label: 'Min Ping (ms)', align: 'right', defaultVisible: false },
  { key: 'max_ping_ms', label: 'Max Ping (ms)', align: 'right', defaultVisible: false },
  { key: 'jitter_ms', label: 'Jitter (ms)', align: 'right', defaultVisible: false },
  { key: 'max_consecutive_failed_time', label: 'Max Consec. Fail Time', defaultVisible: false },
  { key: 'last_succeed_on', label: 'Last Succeed On', defaultVisible: false },
  { key: 'last_failed_on', label: 'Last Failed On', defaultVisible: false },
];

export type VirtualRow =
  | {
      kind: 'group';
      groupName: string;
      count: number;
      upCount: number;
      downCount: number;
      isCollapsed: boolean;
    }
  | {
      kind: 'host';
      host: HostItem;
    };

export function buildFlatRows(
  grouped: [string, HostItem[]][],
  collapsed: Record<string, boolean>,
): VirtualRow[] {
  const rows: VirtualRow[] = [];
  for (const [groupName, items] of grouped) {
    const isCollapsed = !!collapsed[groupName];
    let upCount = 0;
    let downCount = 0;
    for (const item of items) {
      if (item.last_succeeded === true) upCount++;
      else if (item.last_succeeded === false) downCount++;
    }
    rows.push({
      kind: 'group',
      groupName,
      count: items.length,
      upCount,
      downCount,
      isCollapsed,
    });
    if (!isCollapsed) {
      for (const host of items) {
        rows.push({ kind: 'host', host });
      }
    }
  }
  return rows;
}

function renderCell(h: HostItem, key: ColumnKey, isSel: boolean, hasIpColumn: boolean) {
  switch (key) {
    case 'host_name': {
      const dot =
        h.last_succeeded === true
          ? isSel
            ? 'bg-emerald-300 ring-1 ring-white/70'
            : 'bg-emerald-500 shadow-[0_0_6px_rgba(16,185,129,0.7)]'
          : h.last_succeeded === false
            ? isSel
              ? 'bg-rose-300 ring-1 ring-white/70'
              : 'bg-rose-500 shadow-[0_0_6px_rgba(244,63,94,0.7)]'
            : isSel
              ? 'bg-slate-200'
              : 'bg-slate-400 dark:bg-slate-600';
      const resolved = h.resolved_hostname && h.resolved_hostname !== h.host_name ? h.resolved_hostname : '';
      const showInlineIP = Boolean(resolved) && !hasIpColumn;
      const displayName = resolved || h.host_name;
      const ipLabel = h.ip_address || h.host_name;
      const titleText = h.url
        ? `${h.url} (${ipLabel})`
        : resolved
          ? `${resolved} (${ipLabel})`
          : h.host_name;
      return (
        <div className="flex items-center gap-2 font-mono" title={titleText}>
          <span className={`inline-block h-2.5 w-2.5 rounded-full shrink-0 ${dot}`} />
          <span className="truncate">{displayName}</span>
          {showInlineIP && (
            <span className={isSel ? 'text-[11px] text-blue-100 shrink-0' : 'text-[11px] text-slate-400 shrink-0'}>
              ({ipLabel})
            </span>
          )}
          {h.protocol === 'tcp' && (
            <span
              className={`text-[10px] px-1.5 py-0.5 rounded font-semibold shrink-0 ${
                isSel
                  ? 'bg-white/20 text-white'
                  : 'bg-indigo-500/20 text-indigo-600 dark:text-indigo-300'
              }`}
            >
              TCP:{h.port}
            </span>
          )}
          {(h.protocol === 'http' || h.protocol === 'https') && (
            <span
              className={`text-[10px] px-1.5 py-0.5 rounded font-semibold uppercase shrink-0 ${
                isSel
                  ? 'bg-white/20 text-white'
                  : h.protocol === 'https'
                    ? 'bg-emerald-500/20 text-emerald-700 dark:text-emerald-300'
                    : 'bg-amber-500/20 text-amber-700 dark:text-amber-300'
              }`}
            >
              {h.protocol}
              {((h.protocol === 'http' && h.port !== 80) || (h.protocol === 'https' && h.port !== 443)) && h.port > 0
                ? `:${h.port}`
                : ''}
            </span>
          )}
        </div>
      );
    }
    case 'ip_address':
      return <span className="font-mono">{h.ip_address}</span>;
    case 'reply_ip':
      return <span className="font-mono">{h.reply_ip}</span>;
    case 'description':
      return <span className="truncate">{h.description}</span>;
    case 'succeed_count':
      return <span className="font-mono tabular-nums">{h.succeed_count}</span>;
    case 'failed_count':
      return (
        <span
          className={`font-mono tabular-nums ${
            h.failed_count > 0 ? (isSel ? 'text-rose-100 font-semibold' : 'text-rose-500 font-semibold') : ''
          }`}
        >
          {h.failed_count}
        </span>
      );
    case 'consecutive_failed':
      return (
        <span
          className={`font-mono tabular-nums ${
            h.consecutive_failed > 0 ? (isSel ? 'text-rose-100 font-semibold' : 'text-rose-500 font-semibold') : ''
          }`}
        >
          {h.consecutive_failed || ''}
        </span>
      );
    case 'max_consecutive_failed':
      return <span className="font-mono tabular-nums">{h.max_consecutive_failed || ''}</span>;
    case 'max_consecutive_failed_time':
      return <span className="font-mono text-[11px]">{fmtTime(h.max_consecutive_failed_time)}</span>;
    case 'failed_percent':
      return (
        <span
          className={`font-mono tabular-nums px-1.5 py-0.5 rounded text-[11px] ${
            h.failed_percent > 0
              ? isSel
                ? 'bg-white/20 text-white font-semibold'
                : 'bg-rose-500/15 text-rose-500 font-semibold'
              : ''
          }`}
        >
          {fmtPct(h.failed_percent)}
        </span>
      );
    case 'avg_ping_ms':
      return <span className="font-mono tabular-nums">{fmtMs(h.avg_ping_ms)}</span>;
    case 'min_ping_ms':
      return <span className="font-mono tabular-nums">{fmtMs(h.min_ping_ms)}</span>;
    case 'max_ping_ms':
      return <span className="font-mono tabular-nums">{fmtMs(h.max_ping_ms)}</span>;
    case 'jitter_ms':
      return <span className="font-mono tabular-nums">{fmtMs(h.jitter_ms ?? null)}</span>;
    case 'last_ping_ms':
      return <span className="font-mono tabular-nums">{fmtMs(h.last_ping_ms)}</span>;
    case 'last_ttl':
      return <span className="font-mono tabular-nums">{h.last_ttl ?? ''}</span>;
    case 'last_status':
      return (
        <span
          className={
            isSel
              ? 'text-white font-medium'
              : h.last_succeeded === false
                ? 'text-rose-500'
                : h.last_succeeded === true
                  ? 'text-emerald-600 dark:text-emerald-400'
                  : 'text-slate-400'
          }
        >
          {h.last_status}
        </span>
      );
    case 'last_succeed_on':
      return <span className="font-mono text-[11px]">{fmtTime(h.last_succeed_on)}</span>;
    case 'last_failed_on':
      return <span className="font-mono text-[11px]">{fmtTime(h.last_failed_on)}</span>;
  }
}

interface GroupRowProps {
  groupName: string;
  count: number;
  upCount: number;
  downCount: number;
  isCollapsed: boolean;
  colSpan: number;
  onToggle: (groupName: string) => void;
}

const GroupRow = React.memo<GroupRowProps>(
  ({ groupName, count, upCount, downCount, isCollapsed, colSpan, onToggle }) => (
    <tr
      onClick={() => onToggle(groupName)}
      className="h-7 cursor-pointer bg-slate-50/90 dark:bg-slate-900/60 border-y border-slate-200/70 dark:border-slate-800/80"
    >
      <td colSpan={colSpan} className="px-2.5 py-1">
        <div className="flex items-center gap-2">
          {isCollapsed ? (
            <ChevronRight className="h-3.5 w-3.5 text-blue-500" />
          ) : (
            <ChevronDown className="h-3.5 w-3.5 text-blue-500" />
          )}
          <span className="font-semibold text-blue-600 dark:text-blue-400">{groupName}</span>
          <span className="text-[11px] text-slate-400">({count})</span>
          {upCount > 0 && (
            <span className="text-[10px] px-1.5 py-0.5 rounded-sm bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 font-medium">
              {upCount} up
            </span>
          )}
          {downCount > 0 && (
            <span className="text-[10px] px-1.5 py-0.5 rounded-sm bg-rose-500/15 text-rose-600 dark:text-rose-400 font-medium">
              {downCount} down
            </span>
          )}
          <div className="h-px flex-1 bg-slate-200 dark:bg-slate-800" />
        </div>
      </td>
    </tr>
  ),
);

interface HostRowProps {
  host: HostItem;
  isSelected: boolean;
  activeCols: ColumnDef[];
  hasIpColumn: boolean;
  onRowClick: (id: string, shift: boolean, ctrl: boolean) => void;
  onRowContextMenu: (e: React.MouseEvent, host: HostItem) => void;
}

const HostRow = React.memo<HostRowProps>(({ host, isSelected, activeCols, hasIpColumn, onRowClick, onRowContextMenu }) => (
  <tr
    onClick={(e) => onRowClick(host.id, e.shiftKey, e.ctrlKey || e.metaKey)}
    onContextMenu={(e) => onRowContextMenu(e, host)}
    className={`h-7 border-b border-slate-100 dark:border-slate-900 cursor-pointer ${
      isSelected
        ? 'bg-blue-600 text-white'
        : 'hover:bg-slate-100/80 dark:hover:bg-slate-900/80 text-slate-800 dark:text-slate-200'
    }`}
  >
    {activeCols.map((c) => (
      <td
        key={c.key}
        className={`px-2 py-1 whitespace-nowrap max-w-[240px] truncate ${
          c.align === 'right' ? 'text-right' : 'text-left'
        }`}
      >
        {renderCell(host, c.key, isSelected, hasIpColumn)}
      </td>
    ))}
  </tr>
));

interface Props {
  hosts: HostItem[];
  selectedId: string;
  multiSelected: Set<string>;
  visibleCols: ColumnKey[];
  onSelect: (id: string, mods: { shift: boolean; ctrl: boolean }, visibleOrder: string[]) => void;
  onVisibleOrderChange?: (ids: string[]) => void;
  onCopyText?: (text: string, label: string) => void;
  onCopyRows?: (hosts: HostItem[]) => void;
  onResetHostStats?: (hostIds: string[]) => void;
  onRemoveHosts?: (hostIds: string[]) => void;
}

const ROW_HEIGHT = 28;
const OVERSCAN_ROWS = 12;

export const HostTable: React.FC<Props> = ({
  hosts,
  selectedId,
  multiSelected,
  visibleCols,
  onSelect,
  onVisibleOrderChange,
  onCopyText,
  onCopyRows,
  onResetHostStats,
  onRemoveHosts,
}) => {
  const [sortKey, setSortKey] = useState<ColumnKey>('host_name');
  const [sortAsc, setSortAsc] = useState(true);
  const [collapsed, setCollapsed] = useState<Record<string, boolean>>({});
  // `hosts` holds every host the menu acts on: just the clicked row, or the whole
  // multi-selection (in table order) when the clicked row is part of it.
  const [contextMenu, setContextMenu] = useState<{ x: number; y: number; host: HostItem; hosts: HostItem[] } | null>(null);
  const scrollContainerRef = useRef<HTMLDivElement | null>(null);

  const activeCols = useMemo(
    () => ALL_COLUMNS.filter((c) => visibleCols.includes(c.key)),
    [visibleCols],
  );
  const hasIpColumn = useMemo(() => visibleCols.includes('ip_address'), [visibleCols]);

  const grouped = useMemo(() => {
    const map = new Map<string, HostItem[]>();
    for (const h of hosts) {
      const grp = h.group || 'Ungrouped';
      if (!map.has(grp)) map.set(grp, []);
      map.get(grp)!.push(h);
    }
    const entries = Array.from(map.entries());
    for (const [, list] of entries) {
      list.sort((a, b) => {
        const av = sortKey === 'host_name' ? a.resolved_hostname || a.host_name : a[sortKey];
        const bv = sortKey === 'host_name' ? b.resolved_hostname || b.host_name : b[sortKey];
        if (typeof av === 'number' && typeof bv === 'number') {
          return sortAsc ? av - bv : bv - av;
        }
        const aStr = av === null || av === undefined ? '' : String(av);
        const bStr = bv === null || bv === undefined ? '' : String(bv);
        return sortAsc
          ? aStr.localeCompare(bStr, undefined, { numeric: true })
          : bStr.localeCompare(aStr, undefined, { numeric: true });
      });
    }
    return entries;
  }, [hosts, sortKey, sortAsc]);

  const flatRows = useMemo(() => buildFlatRows(grouped, collapsed), [grouped, collapsed]);

  const visibleOrder = useMemo(() => {
    const ids: string[] = [];
    for (const row of flatRows) {
      if (row.kind === 'host') ids.push(row.host.id);
    }
    return ids;
  }, [flatRows]);

  const visibleOrderRef = useRef(visibleOrder);
  visibleOrderRef.current = visibleOrder;

  useEffect(() => {
    onVisibleOrderChange?.(visibleOrder);
  }, [visibleOrder, onVisibleOrderChange]);

  const rowVirtualizer = useVirtualizer({
    count: flatRows.length,
    getScrollElement: () => scrollContainerRef.current,
    estimateSize: () => ROW_HEIGHT,
    overscan: OVERSCAN_ROWS,
    initialRect: { width: 1280, height: 600 },
  });

  // Scroll newly selected host into view (e.g. during keyboard navigation)
  const prevSelectedIdRef = useRef(selectedId);
  useEffect(() => {
    if (!selectedId || selectedId === prevSelectedIdRef.current) {
      prevSelectedIdRef.current = selectedId;
      return;
    }
    prevSelectedIdRef.current = selectedId;
    const idx = flatRows.findIndex((r) => r.kind === 'host' && r.host.id === selectedId);
    if (idx >= 0) {
      rowVirtualizer.scrollToIndex(idx, { align: 'auto' });
    }
  }, [selectedId, flatRows, rowVirtualizer]);

  const toggleSort = useCallback((k: ColumnKey) => {
    setSortKey((prev) => {
      if (prev === k) {
        setSortAsc((asc) => !asc);
        return prev;
      }
      setSortAsc(true);
      return k;
    });
  }, []);

  const handleToggleGroup = useCallback((groupName: string) => {
    setCollapsed((prev) => ({ ...prev, [groupName]: !prev[groupName] }));
  }, []);

  const handleRowClick = useCallback(
    (id: string, shift: boolean, ctrl: boolean) => {
      onSelect(id, { shift, ctrl }, visibleOrderRef.current);
    },
    [onSelect],
  );

  const hostsById = useMemo(() => new Map(hosts.map((h) => [h.id, h])), [hosts]);

  const handleRowContextMenu = useCallback(
    (e: React.MouseEvent, host: HostItem) => {
      e.preventDefault();
      let targets = [host];
      if (multiSelected.size > 1 && multiSelected.has(host.id)) {
        // Keep the selection and act on all selected rows that are currently shown.
        targets = visibleOrderRef.current
          .filter((id) => multiSelected.has(id))
          .map((id) => hostsById.get(id))
          .filter((h): h is HostItem => Boolean(h));
      } else {
        onSelect(host.id, { shift: false, ctrl: false }, visibleOrderRef.current);
      }
      const x = Math.min(e.clientX, window.innerWidth - 200);
      const y = Math.min(e.clientY, window.innerHeight - 210);
      setContextMenu({ x: Math.max(8, x), y: Math.max(8, y), host, hosts: targets });
    },
    [onSelect, multiSelected, hostsById],
  );

  useEffect(() => {
    if (!contextMenu) return;
    const close = () => setContextMenu(null);
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') close();
    };
    window.addEventListener('click', close);
    window.addEventListener('keydown', onKey);
    window.addEventListener('scroll', close, true);
    return () => {
      window.removeEventListener('click', close);
      window.removeEventListener('keydown', onKey);
      window.removeEventListener('scroll', close, true);
    };
  }, [contextMenu]);

  const virtualItems = rowVirtualizer.getVirtualItems();
  const totalSize = rowVirtualizer.getTotalSize();
  const paddingTop = virtualItems.length > 0 ? virtualItems[0].start : 0;
  const paddingBottom =
    virtualItems.length > 0 ? Math.max(0, totalSize - virtualItems[virtualItems.length - 1].end) : 0;

  return (
    <div ref={scrollContainerRef} className="relative h-full w-full overflow-auto bg-white dark:bg-slate-950 select-none">
      <table className="w-full border-collapse text-xs">
        <thead className="sticky top-0 z-10 bg-slate-100 dark:bg-slate-900 border-b border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-300">
          <tr>
            {activeCols.map((c) => (
              <th
                key={c.key}
                onClick={() => toggleSort(c.key)}
                className={`px-2 py-1.5 font-medium whitespace-nowrap cursor-pointer hover:bg-slate-200/70 dark:hover:bg-slate-800/70 ${
                  c.align === 'right' ? 'text-right' : 'text-left'
                }`}
              >
                {c.label} {sortKey === c.key ? (sortAsc ? '↑' : '↓') : ''}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {hosts.length === 0 ? (
            <tr>
              <td colSpan={activeCols.length} className="py-12 text-center text-slate-500 dark:text-slate-400">
                No hosts configured yet. Click <strong>Hosts</strong> in the toolbar to add IP addresses, hostnames, TCP ports, or CIDR subnets.
              </td>
            </tr>
          ) : (
            <>
              {paddingTop > 0 && (
                <tr aria-hidden="true" style={{ height: `${paddingTop}px` }}>
                  <td colSpan={activeCols.length} className="p-0 border-0" />
                </tr>
              )}
              {virtualItems.map((vRow) => {
                const row = flatRows[vRow.index];
                if (!row) return null;
                if (row.kind === 'group') {
                  return (
                    <GroupRow
                      key={`grp-${row.groupName}`}
                      groupName={row.groupName}
                      count={row.count}
                      upCount={row.upCount}
                      downCount={row.downCount}
                      isCollapsed={row.isCollapsed}
                      colSpan={activeCols.length}
                      onToggle={handleToggleGroup}
                    />
                  );
                }
                const h = row.host;
                const isSel = h.id === selectedId || multiSelected.has(h.id);
                return (
                  <HostRow
                    key={h.id}
                    host={h}
                    isSelected={isSel}
                    activeCols={activeCols}
                    hasIpColumn={hasIpColumn}
                    onRowClick={handleRowClick}
                    onRowContextMenu={handleRowContextMenu}
                  />
                );
              })}
              {paddingBottom > 0 && (
                <tr aria-hidden="true" style={{ height: `${paddingBottom}px` }}>
                  <td colSpan={activeCols.length} className="p-0 border-0" />
                </tr>
              )}
            </>
          )}
        </tbody>
      </table>
      {contextMenu && (() => {
        const targets = contextMenu.hosts;
        const n = targets.length;
        const batch = n > 1;
        const ids = targets.map((h) => h.id);
        const itemCls = 'w-full text-left px-3 py-1.5 hover:bg-slate-100 dark:hover:bg-slate-800';
        const run = (fn: () => void) => () => {
          fn();
          setContextMenu(null);
        };
        return (
          <div
            role="menu"
            style={{ left: contextMenu.x, top: contextMenu.y }}
            className="fixed z-50 w-48 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 shadow-xl py-1 text-xs text-slate-800 dark:text-slate-100"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="px-3 py-1 text-[10px] font-mono text-slate-400 truncate border-b border-slate-100 dark:border-slate-800">
              {batch ? `${n} hosts selected` : contextMenu.host.url || contextMenu.host.host_name}
            </div>
            {!batch && (
              <button
                role="menuitem"
                onClick={run(() => onCopyText?.(contextMenu.host.url || contextMenu.host.host_name, 'host'))}
                className={itemCls}
              >
                Copy Hostname / URL
              </button>
            )}
            {!batch && contextMenu.host.ip_address && (
              <button role="menuitem" onClick={run(() => onCopyText?.(contextMenu.host.ip_address, 'IP address'))} className={itemCls}>
                Copy IP Address
              </button>
            )}
            <button role="menuitem" onClick={run(() => onCopyRows?.(targets))} className={itemCls}>
              {batch ? `Copy ${n} Rows (TSV)` : 'Copy Row (TSV)'}
            </button>
            <div className="my-1 border-t border-slate-100 dark:border-slate-800" />
            <button role="menuitem" onClick={run(() => onResetHostStats?.(ids))} className={itemCls}>
              {batch ? `Reset Stats for ${n} Hosts` : 'Reset Host Stats'}
            </button>
            <button
              role="menuitem"
              onClick={run(() => onRemoveHosts?.(ids))}
              className="w-full text-left px-3 py-1.5 text-rose-600 dark:text-rose-400 hover:bg-rose-50 dark:hover:bg-rose-950/40"
            >
              {batch ? `Remove ${n} Hosts` : 'Remove Host'}
            </button>
          </div>
        );
      })()}
    </div>
  );
};
