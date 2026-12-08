import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  buildHistoryDisplayRows,
  copyTextToClipboard,
  historyRowsToMatrix,
  hostRowsToMatrix,
  toCSV,
  toHTML,
  toTSV,
  toTXT,
  toXML,
} from '../utils/export';
import { fmtMs, fmtPct, fmtTime } from '../utils/format';
import { HostItem, PingRecord } from '../types';

const sampleHost: HostItem = {
  id: 'h1',
  host_name: '192.168.1.203',
  ip_address: '192.168.1.203',
  reply_ip: '192.168.1.203',
  description: 'IoT "Sensor" & <Hub>',
  group: 'IoT',
  protocol: 'icmp',
  port: 0,
  succeed_count: 7,
  failed_count: 0,
  consecutive_failed: 0,
  max_consecutive_failed: 0,
  max_consecutive_failed_time: null,
  failed_percent: 0,
  avg_ping_ms: 2.5,
  min_ping_ms: 2,
  max_ping_ms: 4,
  last_ping_ms: 3,
  last_ttl: 255,
  last_status: 'Succeeded',
  last_succeeded: true,
  last_succeed_on: '2026-11-22T12:00:00Z',
  last_failed_on: null,
};

const sampleHistory: PingRecord[] = [
  { id: 1, host_id: 'h1', sent_on: '2026-11-22T12:00:01Z', reply_ip: '192.168.1.203', ping_ms: 2.1, ttl: 64, status: 'Succeeded', succeeded: true },
  { id: 2, host_id: 'h1', sent_on: '2026-11-22T12:00:02Z', reply_ip: '192.168.1.203', ping_ms: 2.4, ttl: 64, status: 'Succeeded', succeeded: true },
  { id: 3, host_id: 'h1', sent_on: '2026-11-22T12:00:03Z', reply_ip: '', ping_ms: null, ttl: null, status: 'Timed out', succeeded: false },
  { id: 4, host_id: 'h1', sent_on: '2026-11-22T12:00:04Z', reply_ip: '192.168.1.203', ping_ms: 1.9, ttl: 64, status: 'Succeeded', succeeded: true },
  { id: 5, host_id: 'h1', sent_on: '2026-11-22T12:00:05Z', reply_ip: '192.168.1.203', ping_ms: 2.0, ttl: 64, status: 'Succeeded', succeeded: true },
  { id: 6, host_id: 'h1', sent_on: '2026-11-22T12:00:06Z', reply_ip: '192.168.1.203', ping_ms: 2.2, ttl: 64, status: 'Succeeded', succeeded: true },
];

describe('export & formatting utilities', () => {
  it('generates TXT, CSV, HTML, XML, and TSV with proper escaping', () => {
    const { headers, rows } = hostRowsToMatrix([sampleHost]);
    expect(toTXT(headers, rows)).toContain('192.168.1.203');
    expect(toTSV(headers, rows)).toContain('\t');
    expect(toCSV(headers, rows)).toContain('"IoT ""Sensor"" & <Hub>"');
    expect(toHTML('Ping Report', headers, rows)).toContain('IoT &quot;Sensor&quot; &amp; &lt;Hub&gt;');
    expect(toXML('ping_list', 'item', headers, rows)).toContain('<?xml version="1.0" encoding="UTF-8"?>');
    expect(toXML('ping_list', 'item', headers, rows)).toContain('&lt;Hub&gt;');
  });

  it('formats TCP host:port and resolved_hostname in hostRowsToMatrix', () => {
    const tcpHost: HostItem = {
      ...sampleHost,
      resolved_hostname: 'sensor-01.lan',
      protocol: 'tcp',
      port: 443,
    };
    const { headers, rows } = hostRowsToMatrix([tcpHost, sampleHost]);
    expect(headers[1]).toBe('Resolved Hostname');
    expect(rows[0][0]).toBe('192.168.1.203:443');
    expect(rows[0][1]).toBe('sensor-01.lan');
    expect(rows[0][5]).toBe('TCP');
    expect(rows[1][1]).toBe('');
  });

  it('groups consecutive identical ping history rows and respects status filters', () => {
    // Ungrouped: 6 rows newest-first, each with pings_count = 1
    const ungrouped = buildHistoryDisplayRows(sampleHistory, false, 'all');
    expect(ungrouped).toHaveLength(6);
    expect(ungrouped.every((r) => r.pings_count === 1)).toBe(true);

    // Grouped: [3x Succeeded (id 6,5,4), 1x Timed out (id 3), 2x Succeeded (id 2,1)]
    const grouped = buildHistoryDisplayRows(sampleHistory, true, 'all');
    expect(grouped).toHaveLength(3);
    expect(grouped.map((r) => r.pings_count)).toEqual([3, 1, 2]);

    // Matrix export with groupConsecutive=true preserves Pings Count column
    const { rows } = historyRowsToMatrix(sampleHistory, true, 'all');
    expect(rows).toHaveLength(3);
    expect(rows.map((r) => r[5])).toEqual(['3', '1', '2']);

    // Filter = 'failed' returns only the failed probe
    const failedOnly = buildHistoryDisplayRows(sampleHistory, false, 'failed');
    expect(failedOnly).toHaveLength(1);
    expect(failedOnly[0].status).toBe('Timed out');
  });

  it('formats ms, percentages, and timestamps cleanly', () => {
    expect(fmtMs(null)).toBe('');
    expect(fmtMs(4)).toBe('4');
    expect(fmtMs(2.34)).toBe('2.3');
    expect(fmtPct(0)).toBe('0%');
    expect(fmtPct(12.5)).toBe('12.5%');
    expect(fmtTime(null)).toBe('');
    expect(fmtTime('not-a-date')).toBe('not-a-date');
  });

  it('sanitizes tabs and newlines in toTSV cells', () => {
    const tsv = toTSV(['Host', 'Description'], [['10.0.0.1', 'Line1\nLine2\tTab']]);
    expect(tsv).toBe('Host\tDescription\n10.0.0.1\tLine1 Line2 Tab');
  });

  it('neutralizes formula-injection prefixes in CSV exports', () => {
    const csv = toCSV(
      ['User', 'Note'],
      [
        ['alice', '=cmd|"/C calc"!A0'],
        ['bob', '+1+1'],
        ['carol', '-2+3'],
        ['dave', '@SUM(1,2)'],
        ['eve', 'Normal text'],
      ],
    );
    expect(csv).toContain(`alice,"'=cmd|""/C calc""!A0"`);
    expect(csv).toContain("bob,'+1+1");
    expect(csv).toContain("carol,'-2+3");
    expect(csv).toContain(`dave,"'@SUM(1,2)"`);
    expect(csv).toContain('eve,Normal text');
  });
});

describe('copyTextToClipboard', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('uses navigator.clipboard.writeText in secure contexts', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    vi.stubGlobal('window', { isSecureContext: true });
    vi.stubGlobal('navigator', { clipboard: { writeText } });

    const ok = await copyTextToClipboard('Host\tIP\n127.0.0.1\t127.0.0.1');
    expect(ok).toBe(true);
    expect(writeText).toHaveBeenCalledWith('Host\tIP\n127.0.0.1\t127.0.0.1');
  });

  it('falls back to textarea + execCommand(copy) on HTTP LAN origins without navigator.clipboard', async () => {
    let appended: Record<string, unknown> | null = null;
    let removed = false;
    const execCommand = vi.fn().mockReturnValue(true);
    const fakeTextarea = {
      value: '',
      style: {} as Record<string, string>,
      setAttribute: vi.fn(),
      focus: vi.fn(),
      select: vi.fn(),
      setSelectionRange: vi.fn(),
    };

    vi.stubGlobal('window', { isSecureContext: false });
    vi.stubGlobal('navigator', {});
    vi.stubGlobal('document', {
      body: {
        appendChild: (el: Record<string, unknown>) => { appended = el; },
        removeChild: () => { removed = true; },
      },
      createElement: () => fakeTextarea,
      getSelection: () => null,
      execCommand,
    });

    const ok = await copyTextToClipboard('Host\tIP\n192.168.1.1\t192.168.1.1');
    expect(ok).toBe(true);
    expect(appended).toBe(fakeTextarea);
    expect(fakeTextarea.value).toBe('Host\tIP\n192.168.1.1\t192.168.1.1');
    expect(fakeTextarea.select).toHaveBeenCalled();
    expect(execCommand).toHaveBeenCalledWith('copy');
    expect(removed).toBe(true);
  });

  it('falls back to execCommand when navigator.clipboard.writeText rejects', async () => {
    const writeText = vi.fn().mockRejectedValue(new Error('Permission denied'));
    const execCommand = vi.fn().mockReturnValue(true);
    const fakeTextarea = {
      value: '',
      style: {} as Record<string, string>,
      setAttribute: vi.fn(),
      focus: vi.fn(),
      select: vi.fn(),
      setSelectionRange: vi.fn(),
    };

    vi.stubGlobal('window', { isSecureContext: true });
    vi.stubGlobal('navigator', { clipboard: { writeText } });
    vi.stubGlobal('document', {
      body: { appendChild: vi.fn(), removeChild: vi.fn() },
      createElement: () => fakeTextarea,
      getSelection: () => null,
      execCommand,
    });

    const ok = await copyTextToClipboard('a\tb');
    expect(ok).toBe(true);
    expect(writeText).toHaveBeenCalledWith('a\tb');
    expect(execCommand).toHaveBeenCalledWith('copy');
  });
});
