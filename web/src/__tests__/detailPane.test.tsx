import { describe, expect, it } from 'vitest';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { DetailPane } from '../components/DetailPane';
import { HostItem, PingRecord } from '../types';

function makeHost(overrides: Partial<HostItem> = {}): HostItem {
  return {
    id: 'h1',
    group: '',
    host_name: 'example.internal',
    resolved_hostname: '',
    ip_address: '10.0.0.5',
    reply_ip: '10.0.0.5',
    description: '',
    protocol: 'icmp',
    port: 0,
    succeed_count: 3,
    failed_count: 0,
    consecutive_failed: 0,
    max_consecutive_failed: 0,
    max_consecutive_failed_time: null,
    failed_percent: 0,
    avg_ping_ms: 12,
    min_ping_ms: 10,
    max_ping_ms: 14,
    jitter_ms: 3,
    last_ping_ms: 12,
    last_ttl: 64,
    last_status: 'Succeeded',
    last_succeeded: true,
    last_succeed_on: null,
    last_failed_on: null,
    ...overrides,
  };
}

function makeHistory(n: number): PingRecord[] {
  return Array.from({ length: n }, (_, i) => ({
    id: i + 1,
    host_id: 'h1',
    sent_on: new Date(Date.UTC(2026, 11, 15, 0, 0, i)).toISOString(),
    reply_ip: '10.0.0.5',
    ping_ms: 10 + (i % 5),
    ttl: 64,
    status: i % 2 ? 'Succeeded' : 'Succeeded (alt)',
    succeeded: true,
  }));
}

function render(host: HostItem, history: PingRecord[]): string {
  return renderToStaticMarkup(
    createElement(DetailPane, {
      host,
      history,
      groupConsecutive: false,
      onChangeGroupConsecutive: () => {},
      filter: 'all',
      onChangeFilter: () => {},
      onClearHistory: () => {},
    }),
  );
}

const countDataRows = (html: string) => (html.match(/<tr class="h-7/g) || []).length;

describe('DetailPane', () => {
  it('shows jitter alongside avg/min/max/loss', () => {
    const html = render(makeHost(), makeHistory(3));
    expect(html).toContain('Jitter: <strong>3 ms</strong>');
    expect(render(makeHost({ jitter_ms: null }), [])).toContain('Jitter: <strong>- ms</strong>');
  });

  it('shows the full URL in the header for HTTP(S) hosts', () => {
    const url = 'https://status.example.internal:8443/health?probe=1';
    const html = render(makeHost({ protocol: 'https', url, port: 8443 }), []);
    expect(html).toContain(`title="${url.replace(/&/g, '&amp;')}"`);
    expect(html).toContain('/health?probe=1');
  });

  it('keeps the host:port header for TCP hosts', () => {
    const html = render(makeHost({ protocol: 'tcp', port: 22 }), []);
    expect(html).toContain('example.internal:22');
  });

  it('renders only a window of rows for long histories', () => {
    const html = render(makeHost(), makeHistory(1000));
    const n = countDataRows(html);
    expect(n).toBeGreaterThan(0);
    expect(n).toBeLessThan(100);
    expect(html).toMatch(/aria-hidden="true" style="height:\d+px"/);
  });
});
