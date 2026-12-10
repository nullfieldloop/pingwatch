import React, { useState } from 'react';
import { Plus, Upload, X } from 'lucide-react';

interface Props {
  initialText: string;
  autoGroupCIDR: boolean;
  maxHosts: number;
  errorMessage?: string;
  applying?: boolean;
  onClose: () => void;
  onApply: (rawHosts: string, autoGroupCIDR: boolean) => void;
}

const SAMPLE_HOSTS = `#Local
127.0.0.1 Local Loopback

#Public DNS
1.1.1.1 Cloudflare DNS
8.8.8.8 Google DNS

#TCP Services
1.1.1.1:443 Cloudflare HTTPS
8.8.8.8:53 Google DNS TCP`;

export const HostEditorModal: React.FC<Props> = ({
  initialText,
  autoGroupCIDR,
  maxHosts,
  errorMessage,
  applying,
  onClose,
  onApply,
}) => {
  const [text, setText] = useState(initialText);
  const [autoGroup, setAutoGroup] = useState(autoGroupCIDR);
  const [quickMode, setQuickMode] = useState<'cidr' | 'range' | 'tcp' | 'http'>('cidr');
  const [quickTarget, setQuickTarget] = useState('');
  const [quickPort, setQuickPort] = useState('443');
  const [quickDesc, setQuickDesc] = useState('');

  const handleFile = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    file.text().then((content) => setText((prev) => (prev.trim() ? `${prev.trim()}\n${content}` : content)));
  };

  const appendQuick = () => {
    const t = quickTarget.trim();
    if (!t) return;
    let line = t;
    if (quickMode === 'tcp') {
      const p = quickPort.trim() || '443';
      line = t.includes(':') && !t.startsWith('[') ? `[${t}]:${p}` : `${t}:${p}`;
    } else if (quickMode === 'http') {
      line = /^https?:\/\//i.test(t) ? t : `https://${t}`;
    }
    if (quickDesc.trim()) line += ` ${quickDesc.trim()}`;
    setText((prev) => (prev.trim() ? `${prev.trimEnd()}\n${line}` : line));
    setQuickTarget('');
    setQuickDesc('');
  };

  return (
    <div className="fixed inset-0 z-50 bg-black/60 flex items-center justify-center p-4">
      <div className="w-full max-w-2xl rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 shadow-2xl overflow-hidden">
        <div className="flex items-center justify-between px-4 py-3 border-b border-slate-200 dark:border-slate-800">
          <h2 className="text-sm font-semibold">Edit Hosts & Subnets (PingWatch Syntax)</h2>
          <button onClick={onClose} className="p-1 rounded-sm hover:bg-slate-200 dark:hover:bg-slate-800">
            <X className="h-4 w-4" />
          </button>
        </div>
        <div className="p-4 space-y-3">
          {/* Quick-Add Builder */}
          <div className="flex flex-wrap items-center gap-2 p-2.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 text-xs">
            <select
              value={quickMode}
              onChange={(e) => setQuickMode(e.target.value as 'cidr' | 'range' | 'tcp' | 'http')}
              className="rounded-sm border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2 py-1"
            >
              <option value="cidr">CIDR Subnet</option>
              <option value="range">IPv4 Range</option>
              <option value="tcp">TCP Host:Port</option>
              <option value="http">HTTP / HTTPS URL</option>
            </select>
            <input
              value={quickTarget}
              onChange={(e) => setQuickTarget(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') {
                  e.preventDefault();
                  appendQuick();
                }
              }}
              placeholder={
                quickMode === 'cidr'
                  ? '192.168.1.0/24'
                  : quickMode === 'range'
                    ? '192.168.1.10-50'
                    : quickMode === 'http'
                      ? 'https://example.com/health'
                      : 'server.local'
              }
              className="flex-1 min-w-[140px] rounded-sm border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2 py-1 font-mono"
            />
            {quickMode === 'tcp' && (
              <input
                value={quickPort}
                onChange={(e) => setQuickPort(e.target.value)}
                placeholder="443"
                className="w-16 rounded-sm border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2 py-1 font-mono"
              />
            )}
            <input
              value={quickDesc}
              onChange={(e) => setQuickDesc(e.target.value)}
              placeholder="Optional description"
              className="w-36 rounded-sm border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2 py-1"
            />
            <button
              type="button"
              onClick={appendQuick}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-sm bg-slate-200 dark:bg-slate-800 hover:bg-slate-300 dark:hover:bg-slate-700 font-medium"
            >
              <Plus className="h-3.5 w-3.5" /> Add
            </button>
          </div>

          <div className="text-xs text-slate-500 dark:text-slate-400">
            Supports <code className="font-mono">#GroupName</code>, descriptions (<code className="font-mono">host description</code>), TCP (<code className="font-mono">host:port</code>), HTTP/HTTPS (<code className="font-mono">https://host/path</code>), CIDR (<code className="font-mono">192.168.1.0/24</code>), IP ranges (<code className="font-mono">192.168.1.10-50</code>), and <code className="font-mono">//</code> comments. Max {maxHosts} hosts/session.
          </div>

          {errorMessage && (
            <div className="text-xs text-rose-500 bg-rose-500/10 border border-rose-500/30 rounded-lg px-3 py-2 font-mono">
              {errorMessage}
            </div>
          )}

          <textarea
            value={text}
            onChange={(e) => setText(e.target.value)}
            rows={12}
            placeholder={SAMPLE_HOSTS}
            className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 p-3 font-mono text-xs focus:outline-hidden focus:ring-2 focus:ring-blue-500"
          />

          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-3">
              <label className="flex items-center gap-1.5 text-xs cursor-pointer">
                <input type="checkbox" checked={autoGroup} onChange={(e) => setAutoGroup(e.target.checked)} />
                Auto-group ungrouped CIDR subnets
              </label>
              <label className="inline-flex items-center gap-1.5 text-xs px-2.5 py-1 rounded-sm border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer">
                <Upload className="h-3.5 w-3.5" /> Import .txt
                <input type="file" accept=".txt,text/plain" onChange={handleFile} className="hidden" />
              </label>
              <button
                type="button"
                onClick={() => setText(SAMPLE_HOSTS)}
                className="text-xs text-blue-600 dark:text-blue-400 hover:underline"
              >
                Load sample
              </button>
            </div>
            <div className="flex items-center gap-2">
              <button onClick={onClose} className="px-3 py-1.5 rounded-lg text-xs border border-slate-300 dark:border-slate-700">
                Cancel
              </button>
              <button
                disabled={applying}
                onClick={() => onApply(text, autoGroup)}
                className="px-4 py-1.5 rounded-lg text-xs font-medium bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white"
              >
                {applying ? 'Applying...' : 'Apply Hosts'}
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
