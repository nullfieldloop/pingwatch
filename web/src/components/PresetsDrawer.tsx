import React, { useEffect, useState } from 'react';
import { Bookmark, Globe, Lock, Trash2, X } from 'lucide-react';
import { apiFetch } from '../api/client';
import { AuthUser, Preset } from '../types';

interface Props {
  user: AuthUser;
  currentRawHosts: string;
  onClose: () => void;
  onLoadPreset: (rawHosts: string) => void;
}

export const PresetsDrawer: React.FC<Props> = ({ user, currentRawHosts, onClose, onLoadPreset }) => {
  const [presets, setPresets] = useState<Preset[]>([]);
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [scope, setScope] = useState<'personal' | 'shared'>('personal');
  const [error, setError] = useState('');

  const load = async () => {
    try {
      const res = await apiFetch<{ presets: Preset[] }>('/api/presets');
      setPresets(res.presets);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load presets');
    }
  };

  useEffect(() => {
    load();
  }, []);

  const saveCurrent = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    try {
      await apiFetch('/api/presets', {
        method: 'POST',
        body: JSON.stringify({ name, description, raw_hosts: currentRawHosts, scope }),
      });
      setName('');
      setDescription('');
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Save failed');
    }
  };

  const del = async (id: string) => {
    await apiFetch(`/api/presets/${id}`, { method: 'DELETE' });
    await load();
  };

  return (
    <div className="fixed inset-0 z-50 bg-black/50 flex justify-end">
      <div className="w-full max-w-md h-full bg-white dark:bg-slate-900 border-l border-slate-200 dark:border-slate-800 flex flex-col shadow-2xl">
        <div className="flex items-center justify-between px-4 py-3 border-b border-slate-200 dark:border-slate-800">
          <div className="flex items-center gap-2 font-semibold text-sm">
            <Bookmark className="h-4 w-4 text-blue-500" /> Host Presets
          </div>
          <button onClick={onClose} className="p-1 rounded-sm hover:bg-slate-200 dark:hover:bg-slate-800"><X className="h-4 w-4" /></button>
        </div>

        <form onSubmit={saveCurrent} className="p-4 border-b border-slate-200 dark:border-slate-800 space-y-2 text-xs">
          <div className="font-medium text-slate-600 dark:text-slate-300">Save current host list as preset</div>
          <input
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="Preset name (e.g. Core Routers)"
            required
            className="w-full rounded-sm border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-2.5 py-1.5"
          />
          <input
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            placeholder="Optional description"
            className="w-full rounded-sm border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-2.5 py-1.5"
          />
          <div className="flex items-center justify-between">
            {user.role === 'admin' ? (
              <select
                value={scope}
                onChange={(e) => setScope(e.target.value as 'personal' | 'shared')}
                className="rounded-sm border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-2 py-1"
              >
                <option value="personal">Personal</option>
                <option value="shared">Shared (Team)</option>
              </select>
            ) : (
              <span className="text-slate-400">Scope: Personal</span>
            )}
            <button type="submit" className="px-3 py-1.5 rounded-sm bg-blue-600 hover:bg-blue-500 text-white font-medium">
              Save Preset
            </button>
          </div>
          {error && <div className="text-rose-500">{error}</div>}
        </form>

        <div className="flex-1 overflow-auto p-4 space-y-2">
          {presets.length === 0 && <div className="text-xs text-slate-400 text-center py-8">No saved presets yet.</div>}
          {presets.map((p) => (
            <div key={p.id} className="rounded-lg border border-slate-200 dark:border-slate-800 p-3 flex items-start justify-between gap-2">
              <div className="min-w-0">
                <div className="flex items-center gap-1.5 text-xs font-semibold">
                  {p.scope === 'shared' ? <Globe className="h-3.5 w-3.5 text-blue-500" /> : <Lock className="h-3.5 w-3.5 text-slate-400" />}
                  <span className="truncate">{p.name}</span>
                </div>
                {p.description && <div className="text-[11px] text-slate-500 mt-0.5">{p.description}</div>}
              </div>
              <div className="flex items-center gap-1.5 shrink-0">
                <button
                  onClick={() => {
                    onLoadPreset(p.raw_hosts);
                    onClose();
                  }}
                  className="px-2.5 py-1 rounded-sm text-xs bg-blue-600/15 text-blue-600 dark:text-blue-400 hover:bg-blue-600/25 font-medium"
                >
                  Load
                </button>
                {(p.owner_user_id === user.id || user.role === 'admin') && (
                  <button onClick={() => del(p.id)} className="p-1 rounded-sm text-slate-400 hover:text-rose-500">
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                )}
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
