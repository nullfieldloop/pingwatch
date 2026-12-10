import React, { useState } from 'react';
import { KeyRound, X } from 'lucide-react';
import { apiFetch } from '../api/client';

interface Props {
  forced?: boolean;
  onLogout?: () => void;
  onClose: () => void;
  onSuccess: () => void;
}

export const ChangePasswordModal: React.FC<Props> = ({ forced = false, onLogout, onClose, onSuccess }) => {
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    if (newPassword.length < 8) {
      setError('New password must be at least 8 characters.');
      return;
    }
    if (newPassword !== confirmPassword) {
      setError('New password and confirmation do not match.');
      return;
    }
    setBusy(true);
    try {
      await apiFetch('/api/auth/change-password', {
        method: 'POST',
        body: JSON.stringify({ current_password: currentPassword, new_password: newPassword }),
      });
      onSuccess();
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Password change failed');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 bg-black/60 flex items-center justify-center p-4">
      <div className="w-full max-w-sm rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 shadow-2xl overflow-hidden">
        <div className="flex items-center justify-between px-4 py-3 border-b border-slate-200 dark:border-slate-800">
          <div className="flex items-center gap-2 text-sm font-semibold">
            <KeyRound className="h-4 w-4 text-blue-500" /> {forced ? 'Password Change Required' : 'Change Password'}
          </div>
          {!forced && (
            <button onClick={onClose} className="p-1 rounded-sm hover:bg-slate-200 dark:hover:bg-slate-800">
              <X className="h-4 w-4" />
            </button>
          )}
        </div>
        <form onSubmit={submit} className="p-4 space-y-3 text-xs">
          {forced && (
            <div className="text-amber-700 dark:text-amber-300 bg-amber-500/10 border border-amber-500/30 rounded-sm px-2.5 py-2">
              You must change your initial password before accessing the dashboard.
            </div>
          )}
          <label className="block">
            <span className="text-slate-500">Current Password</span>
            <input
              type="password"
              required
              autoFocus
              value={currentPassword}
              onChange={(e) => setCurrentPassword(e.target.value)}
              className="mt-1 w-full rounded-sm border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-2.5 py-1.5"
            />
          </label>
          <label className="block">
            <span className="text-slate-500">New Password (min 8 characters)</span>
            <input
              type="password"
              required
              minLength={8}
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              className="mt-1 w-full rounded-sm border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-2.5 py-1.5"
            />
          </label>
          <label className="block">
            <span className="text-slate-500">Confirm New Password</span>
            <input
              type="password"
              required
              minLength={8}
              value={confirmPassword}
              onChange={(e) => setConfirmPassword(e.target.value)}
              className="mt-1 w-full rounded-sm border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-2.5 py-1.5"
            />
          </label>
          {error && <div className="text-rose-500 bg-rose-500/10 border border-rose-500/30 rounded-sm px-2.5 py-1.5">{error}</div>}
          <div className="flex justify-end gap-2 pt-2 border-t border-slate-200 dark:border-slate-800">
            {forced ? (
              onLogout && (
                <button type="button" onClick={onLogout} className="px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700">
                  Sign Out
                </button>
              )
            ) : (
              <button type="button" onClick={onClose} className="px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700">
                Cancel
              </button>
            )}
            <button type="submit" disabled={busy} className="px-4 py-1.5 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white font-medium">
              {busy ? 'Saving...' : 'Update Password'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};
