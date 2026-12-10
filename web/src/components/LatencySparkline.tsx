import React, { useMemo, useState } from 'react';
import { PingRecord } from '../types';
import { fmtMs, fmtTime } from '../utils/format';

interface Props {
  records: PingRecord[];
  avgMs: number | null;
}

export const LatencySparkline = React.memo<Props>(({ records, avgMs }) => {
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);
  const recent = useMemo(() => records.slice(-80), [records]);

  const width = 340;
  const height = 44;
  const pad = 4;

  const { maxVal, points } = useMemo(() => {
    const vals = recent.map((r) => (r.succeeded && r.ping_ms !== null ? r.ping_ms : 0));
    const maxV = Math.max(10, ...vals, avgMs ?? 0);
    const step = recent.length > 1 ? (width - pad * 2) / (recent.length - 1) : 0;
    const pts = recent.map((r, i) => {
      const x = pad + i * step;
      const y = r.succeeded && r.ping_ms !== null
        ? height - pad - (r.ping_ms / maxV) * (height - pad * 2)
        : height - pad;
      return { x, y, r };
    });
    return { maxVal: maxV, points: pts };
  }, [recent, avgMs]);

  const polyPoints = points
    .filter((p) => p.r.succeeded && p.r.ping_ms !== null)
    .map((p) => `${p.x.toFixed(1)},${p.y.toFixed(1)}`)
    .join(' ');

  const avgY = avgMs !== null ? height - pad - (avgMs / maxVal) * (height - pad * 2) : null;
  const hovered = hoverIdx !== null ? points[hoverIdx] : null;

  return (
    <div className="relative flex items-center">
      <svg
        width={width}
        height={height}
        className="rounded-sm border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/70"
        onMouseLeave={() => setHoverIdx(null)}
      >
        {avgY !== null && (
          <line x1={pad} y1={avgY} x2={width - pad} y2={avgY} stroke="#3b82f6" strokeOpacity="0.45" strokeDasharray="3 3" />
        )}
        {polyPoints && (
          <polyline fill="none" stroke="#10b981" strokeWidth="1.6" points={polyPoints} />
        )}
        {points.map((p, idx) =>
          !p.r.succeeded ? (
            <line key={p.r.id} x1={p.x} y1={pad} x2={p.x} y2={height - pad} stroke="#f43f5e" strokeWidth="1.5" strokeOpacity="0.8" />
          ) : (
            <circle key={p.r.id} cx={p.x} cy={p.y} r={hoverIdx === idx ? 3 : 1.5} fill="#10b981" />
          ),
        )}
        {points.map((p, idx) => (
          <rect
            key={`hit-${p.r.id}`}
            x={p.x - 4}
            y={0}
            width={8}
            height={height}
            fill="transparent"
            onMouseEnter={() => setHoverIdx(idx)}
          />
        ))}
      </svg>
      {hovered && (
        <div className="absolute right-0 -top-11 z-20 whitespace-nowrap rounded-sm bg-slate-900 text-slate-100 text-[11px] px-2 py-1 shadow-lg border border-slate-700 pointer-events-none">
          {fmtTime(hovered.r.sent_on)} · {hovered.r.succeeded ? `${fmtMs(hovered.r.ping_ms)} ms` : hovered.r.status}
          {hovered.r.ttl !== null ? ` · TTL ${hovered.r.ttl}` : ''}
        </div>
      )}
    </div>
  );
});
