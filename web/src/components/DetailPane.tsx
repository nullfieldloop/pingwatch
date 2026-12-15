import React, { useMemo, useRef } from 'react';
import { useVirtualizer } from '@tanstack/react-virtual';
import { Trash2 } from 'lucide-react';
import { HostItem, PingRecord } from '../types';
import { buildHistoryDisplayRows } from '../utils/export';
import { fmtMs, fmtPct, fmtTime } from '../utils/format';
import { LatencySparkline } from './LatencySparkline';

const ROW_HEIGHT = 28;
const OVERSCAN_ROWS = 15;

interface Props {
  host: HostItem | null;
  history: PingRecord[];
  groupConsecutive: boolean;
  onChangeGroupConsecutive: (v: boolean) => void;
  filter: 'all' | 'succeeded' | 'failed';
  onChangeFilter: (f: 'all' | 'succeeded' | 'failed') => void;
  onClearHistory: (hostId: string) => void;
}

export const DetailPane: React.FC<Props> = ({
  host,
  history,
  groupConsecutive,
  onChangeGroupConsecutive,
  filter,
  onChangeFilter,
  onClearHistory,
}) => {
  const rows = useMemo(
    () => buildHistoryDisplayRows(history, groupConsecutive, filter),
    [history, groupConsecutive, filter],
  );
  const scrollRef = useRef<HTMLDivElement | null>(null);
  const rowVirtualizer = useVirtualizer({
    count: rows.length,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => ROW_HEIGHT,
    overscan: OVERSCAN_ROWS,
    initialRect: { width: 1280, height: 300 },
  });

  if (!host) {
    return (
      <div className="h-full flex items-center justify-center text-xs text-slate-500 dark:text-slate-400 bg-white dark:bg-slate-950">
        Select a host in the top table to inspect its live latency chart and ping log.
      </div>
    );
  }

  const displayName =
    host.resolved_hostname && host.resolved_hostname !== host.host_name ? host.resolved_hostname : host.host_name;
  const displayIP = host.ip_address || host.host_name;
  const isWeb = (host.protocol === 'http' || host.protocol === 'https') && Boolean(host.url);
  const headerLabel = isWeb ? host.url! : host.protocol === 'tcp' ? `${displayName}:${host.port}` : displayName;

  const virtualItems = rowVirtualizer.getVirtualItems();
  const totalSize = rowVirtualizer.getTotalSize();
  const paddingTop = virtualItems.length > 0 ? virtualItems[0].start : 0;
  const paddingBottom =
    virtualItems.length > 0 ? Math.max(0, totalSize - virtualItems[virtualItems.length - 1].end) : 0;

  return (
    <div className="h-full flex flex-col bg-white dark:bg-slate-950">
      <div className="flex flex-wrap items-center justify-between gap-2 px-3 py-1.5 border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900/70">
        <div className="flex items-center gap-3 min-w-0">
          <div
            className="font-mono text-xs font-semibold text-slate-900 dark:text-slate-100 truncate max-w-[28rem]"
            title={headerLabel}
          >
            {headerLabel}
          </div>
          {displayIP && displayIP !== displayName && (
            <span className="font-mono text-[11px] text-slate-500">({displayIP})</span>
          )}
          <div className="hidden md:flex items-center gap-3 text-[11px] font-mono tabular-nums text-slate-600 dark:text-slate-300">
            <span>Avg: <strong>{fmtMs(host.avg_ping_ms) || '-'} ms</strong></span>
            <span>Min: <strong>{fmtMs(host.min_ping_ms) || '-'}</strong></span>
            <span>Max: <strong>{fmtMs(host.max_ping_ms) || '-'}</strong></span>
            <span>Jitter: <strong>{fmtMs(host.jitter_ms) || '-'} ms</strong></span>
            <span>Loss: <strong>{fmtPct(host.failed_percent)}</strong></span>
          </div>
        </div>

        <div className="flex items-center gap-3">
          <LatencySparkline records={history} avgMs={host.avg_ping_ms} />
          <label className="flex items-center gap-1.5 text-[11px] text-slate-600 dark:text-slate-300 cursor-pointer whitespace-nowrap">
            <input type="checkbox" checked={groupConsecutive} onChange={(e) => onChangeGroupConsecutive(e.target.checked)} />
            Group consecutive
          </label>
          <div className="flex rounded-sm border border-slate-300 dark:border-slate-700 overflow-hidden text-[11px]">
            {(['all', 'succeeded', 'failed'] as const).map((f) => (
              <button
                key={f}
                onClick={() => onChangeFilter(f)}
                className={`px-2 py-0.5 capitalize ${
                  filter === f ? 'bg-blue-600 text-white' : 'bg-white dark:bg-slate-900 text-slate-600 dark:text-slate-300'
                }`}
              >
                {f}
              </button>
            ))}
          </div>
          <button
            onClick={() => onClearHistory(host.id)}
            title="Clear host history"
            className="p-1 rounded-sm hover:bg-slate-200 dark:hover:bg-slate-800 text-slate-500"
          >
            <Trash2 className="h-3.5 w-3.5" />
          </button>
        </div>
      </div>

      <div ref={scrollRef} className="flex-1 overflow-auto" data-testid="detail-history">
        <table className="w-full border-collapse text-xs">
          <thead className="sticky top-0 bg-slate-100 dark:bg-slate-900 border-b border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-300">
            <tr>
              <th className="px-2.5 py-1 text-left font-medium">Sent On</th>
              <th className="px-2.5 py-1 text-left font-medium">Reply IP Address</th>
              <th className="px-2.5 py-1 text-right font-medium">Ping Time</th>
              <th className="px-2.5 py-1 text-right font-medium">Ping TTL</th>
              <th className="px-2.5 py-1 text-left font-medium">Ping Status</th>
              <th className="px-2.5 py-1 text-right font-medium">Pings Count</th>
            </tr>
          </thead>
          <tbody>
            {rows.length === 0 ? (
              <tr>
                <td colSpan={6} className="py-6 text-center text-slate-400">
                  No ping records yet. Press Start to begin pinging.
                </td>
              </tr>
            ) : (
              <>
                {paddingTop > 0 && (
                  <tr aria-hidden="true" style={{ height: `${paddingTop}px` }}>
                    <td colSpan={6} className="p-0 border-0" />
                  </tr>
                )}
                {virtualItems.map((vRow) => {
                  const r = rows[vRow.index];
                  if (!r) return null;
                  return (
                    <tr key={r.key} className="h-7 border-b border-slate-100 dark:border-slate-900 hover:bg-slate-50 dark:hover:bg-slate-900/60">
                      <td className="px-2.5 py-1 font-mono whitespace-nowrap">
                        <span className={`inline-block h-2 w-2 rounded-full mr-2 ${r.succeeded ? 'bg-emerald-500' : 'bg-rose-500'}`} />
                        {fmtTime(r.sent_on)}
                      </td>
                      <td className="px-2.5 py-1 font-mono">{r.reply_ip}</td>
                      <td className="px-2.5 py-1 font-mono tabular-nums text-right">{fmtMs(r.ping_ms)}</td>
                      <td className="px-2.5 py-1 font-mono tabular-nums text-right">{r.ttl ?? ''}</td>
                      <td className={`px-2.5 py-1 ${r.succeeded ? 'text-emerald-600 dark:text-emerald-400' : 'text-rose-500'}`}>{r.status}</td>
                      <td className="px-2.5 py-1 font-mono tabular-nums text-right">{r.pings_count}</td>
                    </tr>
                  );
                })}
                {paddingBottom > 0 && (
                  <tr aria-hidden="true" style={{ height: `${paddingBottom}px` }}>
                    <td colSpan={6} className="p-0 border-0" />
                  </tr>
                )}
              </>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
};
