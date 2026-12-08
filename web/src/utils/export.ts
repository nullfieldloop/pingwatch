import { HostItem, PingRecord } from '../types';
import { fmtMs, fmtPct, fmtTime } from './format';

export interface HistoryDisplayRow {
  key: string;
  sent_on: string;
  reply_ip: string;
  ping_ms: number | null;
  ttl: number | null;
  status: string;
  succeeded: boolean;
  pings_count: number;
}

export function buildHistoryDisplayRows(
  records: PingRecord[],
  groupConsecutive = false,
  filter: 'all' | 'succeeded' | 'failed' = 'all',
): HistoryDisplayRow[] {
  const filtered = records.filter((r) =>
    filter === 'all' ? true : filter === 'succeeded' ? r.succeeded : !r.succeeded,
  );
  const rev = [...filtered].reverse();
  if (!groupConsecutive) {
    return rev.map((r) => ({
      key: String(r.id),
      sent_on: r.sent_on,
      reply_ip: r.reply_ip,
      ping_ms: r.ping_ms,
      ttl: r.ttl,
      status: r.status,
      succeeded: r.succeeded,
      pings_count: 1,
    }));
  }
  const grouped: HistoryDisplayRow[] = [];
  for (const r of rev) {
    const last = grouped[grouped.length - 1];
    if (last && last.succeeded === r.succeeded && last.status === r.status && last.reply_ip === r.reply_ip) {
      last.pings_count += 1;
    } else {
      grouped.push({
        key: String(r.id),
        sent_on: r.sent_on,
        reply_ip: r.reply_ip,
        ping_ms: r.ping_ms,
        ttl: r.ttl,
        status: r.status,
        succeeded: r.succeeded,
        pings_count: 1,
      });
    }
  }
  return grouped;
}

export function sanitizeCSVCell(v: string): string {
  if (!v) return v;
  const first = v[0];
  if (first === '=' || first === '+' || first === '-' || first === '@' || first === '\t' || first === '\r') {
    return `'${v}`;
  }
  return v;
}

function escCSV(v: string): string {
  const safe = sanitizeCSVCell(v);
  if (/[",\n\r]/.test(safe)) return `"${safe.replace(/"/g, '""')}"`;
  return safe;
}

function escHTML(v: string): string {
  return v
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function escXML(v: string): string {
  return escHTML(v).replace(/'/g, '&apos;');
}

export function hostRowsToMatrix(hosts: HostItem[]): { headers: string[]; rows: string[][] } {
  const headers = [
    'Host Name', 'Resolved Hostname', 'IP Address', 'Reply IP Address', 'Group', 'Protocol', 'Description',
    'Succeed Count', 'Failed Count', 'Consecutive Failed', 'Max Consec. Failed',
    '% Failed', 'Average Ping Time', 'Min Ping Time', 'Max Ping Time', 'Jitter (ms)',
    'Last Ping Time', 'Last Ping TTL', 'Last Ping Status', 'Last Succeed On', 'Last Failed On',
  ];
  const rows = hosts.map((h) => [
    h.protocol === 'tcp' ? `${h.host_name}:${h.port}` : (h.url || h.host_name),
    h.resolved_hostname || '',
    h.ip_address || '',
    h.reply_ip || '',
    h.group || '',
    h.protocol.toUpperCase(),
    h.description || '',
    String(h.succeed_count),
    String(h.failed_count),
    String(h.consecutive_failed),
    String(h.max_consecutive_failed),
    fmtPct(h.failed_percent),
    fmtMs(h.avg_ping_ms),
    fmtMs(h.min_ping_ms),
    fmtMs(h.max_ping_ms),
    fmtMs(h.jitter_ms ?? null),
    fmtMs(h.last_ping_ms),
    h.last_ttl !== null ? String(h.last_ttl) : '',
    h.last_status || '',
    fmtTime(h.last_succeed_on),
    fmtTime(h.last_failed_on),
  ]);
  return { headers, rows };
}

export function historyRowsToMatrix(
  records: PingRecord[],
  groupConsecutive = false,
  filter: 'all' | 'succeeded' | 'failed' = 'all',
): { headers: string[]; rows: string[][] } {
  const headers = ['Sent On', 'Reply IP Address', 'Ping Time', 'Ping TTL', 'Ping Status', 'Pings Count'];
  const displayRows = buildHistoryDisplayRows(records, groupConsecutive, filter);
  const rows = displayRows.map((r) => [
    fmtTime(r.sent_on),
    r.reply_ip || '',
    fmtMs(r.ping_ms),
    r.ttl !== null ? String(r.ttl) : '',
    r.status,
    String(r.pings_count),
  ]);
  return { headers, rows };
}

function cleanTSVCell(v: string): string {
  return (v || '').replace(/[\t\r\n]+/g, ' ');
}

export function toTSV(headers: string[], rows: string[][]): string {
  return [
    headers.map(cleanTSVCell).join('\t'),
    ...rows.map((r) => r.map(cleanTSVCell).join('\t')),
  ].join('\n');
}

export async function copyTextToClipboard(text: string): Promise<boolean> {
  const canUseAsyncClipboard =
    typeof window !== 'undefined' &&
    window.isSecureContext !== false &&
    typeof navigator !== 'undefined' &&
    Boolean(navigator.clipboard) &&
    typeof navigator.clipboard.writeText === 'function';

  if (canUseAsyncClipboard) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // Fall through to execCommand fallback
    }
  }

  if (typeof document === 'undefined' || !document.body) {
    return false;
  }

  const textarea = document.createElement('textarea');
  textarea.value = text;
  textarea.setAttribute('readonly', '');
  textarea.style.position = 'fixed';
  textarea.style.top = '-9999px';
  textarea.style.left = '-9999px';
  textarea.style.opacity = '0';
  document.body.appendChild(textarea);

  const selection = document.getSelection?.() ?? null;
  const savedRange = selection && selection.rangeCount > 0 ? selection.getRangeAt(0) : null;

  textarea.focus();
  textarea.select();
  if (typeof textarea.setSelectionRange === 'function') {
    textarea.setSelectionRange(0, text.length);
  }

  let ok = false;
  try {
    ok = typeof document.execCommand === 'function' && document.execCommand('copy');
  } catch {
    ok = false;
  } finally {
    document.body.removeChild(textarea);
    if (selection) {
      selection.removeAllRanges();
      if (savedRange) selection.addRange(savedRange);
    }
  }
  return ok;
}

export function toTXT(headers: string[], rows: string[][]): string {
  const widths = headers.map((h, i) => Math.max(h.length, ...rows.map((r) => (r[i] || '').length)));
  const fmtRow = (r: string[]) => r.map((c, i) => (c || '').padEnd(widths[i])).join('  ');
  const sep = widths.map((w) => '-'.repeat(w)).join('  ');
  return [fmtRow(headers), sep, ...rows.map(fmtRow)].join('\n');
}

export function toCSV(headers: string[], rows: string[][]): string {
  return [headers.map(escCSV).join(','), ...rows.map((r) => r.map(escCSV).join(','))].join('\r\n');
}

export function toHTML(title: string, headers: string[], rows: string[][]): string {
  const ths = headers.map((h) => `<th>${escHTML(h)}</th>`).join('');
  const trs = rows
    .map((r) => `<tr>${r.map((c) => `<td>${escHTML(c)}</td>`).join('')}</tr>`)
    .join('\n');
  return `<!doctype html><html><head><meta charset="utf-8"><title>${escHTML(title)}</title>` +
    `<style>body{font-family:system-ui,sans-serif;padding:16px}table{border-collapse:collapse;width:100%;font-size:13px}` +
    `th,td{border:1px solid #cbd5e1;padding:6px 8px;text-align:left}th{background:#f1f5f9}</style></head>` +
    `<body><h2>${escHTML(title)}</h2><table><thead><tr>${ths}</tr></thead><tbody>\n${trs}\n</tbody></table></body></html>`;
}

export function toXML(rootTag: string, itemTag: string, headers: string[], rows: string[][]): string {
  const tags = headers.map((h) => h.toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_|_$/g, '') || 'col');
  const items = rows
    .map((r) => {
      const fields = r.map((c, i) => `    <${tags[i]}>${escXML(c)}</${tags[i]}>`).join('\n');
      return `  <${itemTag}>\n${fields}\n  </${itemTag}>`;
    })
    .join('\n');
  return `<?xml version="1.0" encoding="UTF-8"?>\n<${rootTag}>\n${items}\n</${rootTag}>\n`;
}

export function downloadFile(filename: string, content: string, mime: string) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}
