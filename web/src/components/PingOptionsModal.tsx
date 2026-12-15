import React, { useState } from 'react';
import { X } from 'lucide-react';
import { Guardrails, PingOptions } from '../types';

interface Props {
  options: PingOptions;
  guardrails: Guardrails;
  onClose: () => void;
  onSave: (opts: PingOptions) => void;
}

export const PingOptionsModal: React.FC<Props> = ({ options, guardrails, onClose, onSave }) => {
  const [form, setForm] = useState<PingOptions>(options);

  return (
    <div className="fixed inset-0 z-50 bg-black/60 flex items-center justify-center p-4">
      <div className="w-full max-w-md rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 shadow-2xl overflow-hidden">
        <div className="flex items-center justify-between px-4 py-3 border-b border-slate-200 dark:border-slate-800">
          <h2 className="text-sm font-semibold">Ping Options</h2>
          <button onClick={onClose} className="p-1 rounded-sm hover:bg-slate-200 dark:hover:bg-slate-800"><X className="h-4 w-4" /></button>
        </div>
        <div className="p-4 space-y-3 text-xs">
          <div className="grid grid-cols-2 gap-3">
            <label className="block">
              <span className="text-slate-500">Ping Every (seconds, min {guardrails.min_interval_ms / 1000}s)</span>
              <input
                type="number"
                step="0.5"
                min={guardrails.min_interval_ms / 1000}
                value={form.interval_ms / 1000}
                onChange={(e) => {
                  const sec = Number(e.target.value);
                  if (!Number.isNaN(sec)) {
                    setForm({ ...form, interval_ms: Math.max(guardrails.min_interval_ms, Math.round(sec * 1000)) });
                  }
                }}
                className="mt-1 w-full rounded-sm border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-2.5 py-1.5"
              />
            </label>
            <label className="block">
              <span className="text-slate-500">Timeout (ms)</span>
              <input
                type="number"
                min={200}
                max={30000}
                value={form.timeout_ms}
                onChange={(e) => setForm({ ...form, timeout_ms: Number(e.target.value) })}
                className="mt-1 w-full rounded-sm border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-2.5 py-1.5"
              />
            </label>
          </div>
          <div className="grid grid-cols-2 gap-3">
            <label className="block">
              <span className="text-slate-500">IP Version</span>
              <select
                value={form.ip_version}
                onChange={(e) => setForm({ ...form, ip_version: e.target.value as PingOptions['ip_version'] })}
                className="mt-1 w-full rounded-sm border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-2.5 py-1.5"
              >
                <option value="auto">Auto (Prefer IPv4)</option>
                <option value="ipv4">IPv4 Only</option>
                <option value="ipv6">IPv6 Only</option>
              </select>
            </label>
            <label className="block">
              <span className="text-slate-500">History Buffer / Host (max {guardrails.max_history_per_host})</span>
              <input
                type="number"
                min={10}
                max={guardrails.max_history_per_host}
                value={form.history_buffer}
                onChange={(e) => setForm({ ...form, history_buffer: Number(e.target.value) })}
                className="mt-1 w-full rounded-sm border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-2.5 py-1.5"
              />
            </label>
          </div>
          <div className="grid grid-cols-2 gap-3">
            <label className="block">
              <span className="text-slate-500">ICMP Payload Size (bytes, 8–1472)</span>
              <input
                type="number"
                min={8}
                max={1472}
                value={form.payload_size ?? 32}
                onChange={(e) => {
                  const v = Number(e.target.value);
                  if (!Number.isNaN(v)) {
                    setForm({ ...form, payload_size: Math.min(1472, Math.max(8, Math.round(v))) });
                  }
                }}
                className="mt-1 w-full rounded-sm border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-2.5 py-1.5"
              />
            </label>
          </div>
          <label className="flex items-center gap-2 pt-1 cursor-pointer">
            <input type="checkbox" checked={form.auto_group_cidr} onChange={(e) => setForm({ ...form, auto_group_cidr: e.target.checked })} />
            <span>Automatically group ungrouped CIDR subnets</span>
          </label>
          <label className="flex items-center gap-2 cursor-pointer">
            <input type="checkbox" checked={form.reverse_dns} onChange={(e) => setForm({ ...form, reverse_dns: e.target.checked })} />
            <span>Reverse DNS (PTR) lookup for scanned subnets and IP addresses</span>
          </label>
          <label className="flex items-start gap-2 cursor-pointer">
            <input
              type="checkbox"
              className="mt-0.5"
              checked={Boolean(form.http_skip_tls_verify)}
              onChange={(e) => setForm({ ...form, http_skip_tls_verify: e.target.checked })}
            />
            <span>
              Skip TLS certificate verification for HTTPS probes
              <span className="block text-[11px] text-slate-500">
                For internal hosts with self-signed certificates only. Expired or mismatched certificates will no longer be reported.
              </span>
            </span>
          </label>
          <div className="flex justify-end gap-2 pt-3 border-t border-slate-200 dark:border-slate-800">
            <button onClick={onClose} className="px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700">Cancel</button>
            <button
              onClick={() => {
                onSave(form);
                onClose();
              }}
              className="px-4 py-1.5 rounded-lg bg-blue-600 hover:bg-blue-500 text-white font-medium"
            >
              Save Options
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
