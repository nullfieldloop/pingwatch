import { describe, expect, it } from 'vitest';
import { ALL_COLUMNS } from '../components/HostTable';

describe('HostTable default column configuration', () => {
  it('defines unique column keys and keeps essential status columns visible by default', () => {
    const keys = ALL_COLUMNS.map((c) => c.key);
    expect(new Set(keys).size).toBe(keys.length);

    const defaults = ALL_COLUMNS.filter((c) => c.defaultVisible).map((c) => c.key);
    expect(defaults).toContain('host_name');
    expect(defaults).toContain('ip_address');
    expect(defaults).toContain('last_ttl');
    expect(defaults).toContain('last_status');

    // Secondary columns remain available in the Columns picker but off by default so 1280px viewports fit without horizontal scroll
    expect(defaults).not.toContain('reply_ip');
    expect(defaults).not.toContain('max_consecutive_failed');
    expect(keys).toContain('reply_ip');
    expect(keys).toContain('max_consecutive_failed');
  });
});
