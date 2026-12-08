import { describe, expect, it } from 'vitest';
import { buildFlatRows } from '../components/HostTable';
import { HostItem } from '../types';

function makeHost(id: string, group: string, lastSucceeded: boolean | null): HostItem {
  return {
    id,
    group,
    host_name: `host-${id}`,
    resolved_hostname: '',
    ip_address: `10.0.0.${id}`,
    reply_ip: '',
    description: '',
    protocol: 'icmp',
    port: 0,
    succeed_count: lastSucceeded === true ? 1 : 0,
    failed_count: lastSucceeded === false ? 1 : 0,
    consecutive_failed: lastSucceeded === false ? 1 : 0,
    max_consecutive_failed: lastSucceeded === false ? 1 : 0,
    max_consecutive_failed_time: null,
    failed_percent: lastSucceeded === false ? 100 : 0,
    avg_ping_ms: lastSucceeded === true ? 1.5 : null,
    min_ping_ms: lastSucceeded === true ? 1.5 : null,
    max_ping_ms: lastSucceeded === true ? 1.5 : null,
    last_ping_ms: lastSucceeded === true ? 1.5 : null,
    last_ttl: lastSucceeded === true ? 64 : null,
    last_status: lastSucceeded === true ? 'Succeeded' : lastSucceeded === false ? 'Timed Out' : 'Ready',
    last_succeeded: lastSucceeded,
    last_succeed_on: null,
    last_failed_on: null,
  };
}

describe('buildFlatRows (HostTable virtualization)', () => {
  it('flattens groups and hosts with accurate up/down counts', () => {
    const grouped: [string, HostItem[]][] = [
      ['Core', [makeHost('1', 'Core', true), makeHost('2', 'Core', false)]],
      ['Edge', [makeHost('3', 'Edge', null)]],
    ];
    const rows = buildFlatRows(grouped, {});
    expect(rows).toHaveLength(5);
    expect(rows[0]).toEqual({
      kind: 'group',
      groupName: 'Core',
      count: 2,
      upCount: 1,
      downCount: 1,
      isCollapsed: false,
    });
    expect(rows[1].kind).toBe('host');
    expect(rows[3]).toEqual({
      kind: 'group',
      groupName: 'Edge',
      count: 1,
      upCount: 0,
      downCount: 0,
      isCollapsed: false,
    });
  });

  it('omits host rows for collapsed groups while keeping the group header', () => {
    const hosts = Array.from({ length: 600 }, (_, i) => makeHost(String(i + 1), 'LargeSubnet', i % 2 === 0));
    const grouped: [string, HostItem[]][] = [['LargeSubnet', hosts]];

    const expanded = buildFlatRows(grouped, {});
    expect(expanded).toHaveLength(601);

    const collapsed = buildFlatRows(grouped, { LargeSubnet: true });
    expect(collapsed).toHaveLength(1);
    expect(collapsed[0]).toEqual({
      kind: 'group',
      groupName: 'LargeSubnet',
      count: 600,
      upCount: 300,
      downCount: 300,
      isCollapsed: true,
    });
  });
});
