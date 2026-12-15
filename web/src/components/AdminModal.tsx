import React, { useEffect, useState } from 'react';
import { ChevronLeft, ChevronRight, KeyRound, Shield, Trash2, X } from 'lucide-react';
import { apiDownload, apiFetch } from '../api/client';
import { ActiveSession, AuditLog, AuthConfigMasked, AuthUser, Guardrails } from '../types';
import { fmtTime } from '../utils/format';

interface Props {
  onClose: () => void;
}

const AUDIT_ACTIONS = [
  '',
  'login_success',
  'login_failed',
  'logout',
  'password_change',
  'ping_hosts_set',
  'ping_start',
  'ping_stop',
  'preset_save',
  'preset_delete',
  'user_create',
  'user_update',
  'user_delete',
  'settings_update',
  'ldap_test',
  'session_revoke',
];

export const AdminModal: React.FC<Props> = ({ onClose }) => {
  const [tab, setTab] = useState<'users' | 'sessions' | 'settings' | 'audit'>('users');
  const [users, setUsers] = useState<AuthUser[]>([]);
  const [sessions, setSessions] = useState<ActiveSession[]>([]);
  const emptyNewUser = { username: '', display_name: '', password: '', role: 'user', must_change_password: true };
  const [newUser, setNewUser] = useState(emptyNewUser);
  const [resetTarget, setResetTarget] = useState<AuthUser | null>(null);
  const [resetPwd, setResetPwd] = useState('');
  const [resetMustChange, setResetMustChange] = useState(true);

  const [authCfg, setAuthCfg] = useState<AuthConfigMasked | null>(null);
  const [guardrails, setGuardrails] = useState<Guardrails | null>(null);
  const [ldapLocked, setLdapLocked] = useState(false);
  const [ldapTestUser, setLdapTestUser] = useState('');
  const [ldapTestResult, setLdapTestResult] = useState<{ ok: boolean; steps: { step: string; ok: boolean; detail: string }[] } | null>(null);

  const [auditItems, setAuditItems] = useState<AuditLog[]>([]);
  const [auditTotal, setAuditTotal] = useState(0);
  const [auditPage, setAuditPage] = useState(1);
  const auditLimit = 50;
  const [auditQuery, setAuditQuery] = useState('');
  const [auditUser, setAuditUser] = useState('');
  const [auditAction, setAuditAction] = useState('');
  const [auditFrom, setAuditFrom] = useState('');
  const [auditTo, setAuditTo] = useState('');
  const [msg, setMsg] = useState('');

  const loadUsers = async () => {
    const r = await apiFetch<{ users: AuthUser[] }>('/api/admin/users');
    setUsers(r.users);
  };
  const loadSessions = async () => {
    const r = await apiFetch<{ sessions: ActiveSession[] }>('/api/admin/sessions');
    setSessions(r.sessions);
  };
  const exportAudit = async (format: 'csv' | 'json') => {
    setMsg('');
    try {
      await apiDownload(`/api/admin/audit/export?format=${format}&${buildAuditParams(1)}`, `audit_logs.${format}`);
    } catch (err) {
      setMsg(err instanceof Error ? err.message : 'Export failed');
    }
  };
  const revokeSession = async (s: ActiveSession) => {
    setMsg('');
    try {
      await apiFetch(`/api/admin/sessions/${encodeURIComponent(s.id)}`, { method: 'DELETE' });
      await loadSessions();
      setMsg(`Revoked session for ${s.username}.`);
    } catch (err) {
      setMsg(err instanceof Error ? err.message : 'Revoke failed');
    }
  };
  const loadSettings = async () => {
    const r = await apiFetch<{ auth_config: AuthConfigMasked; guardrails: Guardrails; ldap_config_locked: boolean }>('/api/admin/settings');
    setAuthCfg(r.auth_config);
    setGuardrails(r.guardrails);
    setLdapLocked(r.ldap_config_locked);
  };
  const buildAuditParams = (pageNum: number) => {
    const p = new URLSearchParams();
    p.set('limit', String(auditLimit));
    p.set('page', String(pageNum));
    if (auditQuery.trim()) p.set('q', auditQuery.trim());
    if (auditUser.trim()) p.set('username', auditUser.trim());
    if (auditAction) p.set('action', auditAction);
    if (auditFrom) p.set('from', `${auditFrom}T00:00:00Z`);
    if (auditTo) p.set('to', `${auditTo}T23:59:59Z`);
    return p.toString();
  };
  const loadAudit = async (pageNum = auditPage) => {
    const r = await apiFetch<{ items: AuditLog[]; total: number; page: number }>(`/api/admin/audit?${buildAuditParams(pageNum)}`);
    setAuditItems(r.items);
    setAuditTotal(r.total);
    setAuditPage(r.page);
  };

  useEffect(() => {
    setMsg('');
    if (tab === 'users') loadUsers();
    if (tab === 'sessions') loadSessions();
    if (tab === 'settings') loadSettings();
    if (tab === 'audit') loadAudit(1);
  }, [tab]);

  const createUser = async (e: React.FormEvent) => {
    e.preventDefault();
    setMsg('');
    try {
      await apiFetch('/api/admin/users', { method: 'POST', body: JSON.stringify(newUser) });
      setNewUser(emptyNewUser);
      await loadUsers();
      setMsg('User created.');
    } catch (err) {
      setMsg(err instanceof Error ? err.message : 'Error');
    }
  };

  const toggleUser = async (u: AuthUser) => {
    setMsg('');
    try {
      await apiFetch(`/api/admin/users/${u.id}`, { method: 'PATCH', body: JSON.stringify({ enabled: !u.enabled }) });
      await loadUsers();
    } catch (err) {
      setMsg(err instanceof Error ? err.message : 'Update failed');
    }
  };

  const changeRole = async (u: AuthUser, role: 'admin' | 'user') => {
    setMsg('');
    try {
      await apiFetch(`/api/admin/users/${u.id}`, { method: 'PATCH', body: JSON.stringify({ role }) });
      await loadUsers();
      setMsg(`Updated role for ${u.username} to ${role}.`);
    } catch (err) {
      setMsg(err instanceof Error ? err.message : 'Role update failed');
    }
  };

  const submitResetPassword = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!resetTarget || resetPwd.length < 8) return;
    setMsg('');
    try {
      await apiFetch(`/api/admin/users/${resetTarget.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ password: resetPwd, must_change_password: resetMustChange }),
      });
      await loadUsers();
      setMsg(
        resetMustChange
          ? `Password updated for ${resetTarget.username}. They must change it at next login.`
          : `Password updated for ${resetTarget.username}.`,
      );
      setResetTarget(null);
      setResetPwd('');
    } catch (err) {
      setMsg(err instanceof Error ? err.message : 'Password reset failed');
    }
  };

  const deleteUser = async (u: AuthUser) => {
    if (!window.confirm(`Delete user "${u.username}" permanently?`)) return;
    setMsg('');
    try {
      await apiFetch(`/api/admin/users/${u.id}`, { method: 'DELETE' });
      await loadUsers();
      setMsg(`Deleted user ${u.username}.`);
    } catch (err) {
      setMsg(err instanceof Error ? err.message : 'Delete failed');
    }
  };

  const saveSettings = async () => {
    if (!authCfg || !guardrails) return;
    setMsg('');
    try {
      await apiFetch('/api/admin/settings', { method: 'PUT', body: JSON.stringify({ auth_config: authCfg, guardrails }) });
      setMsg('Settings saved.');
      await loadSettings();
    } catch (err) {
      setMsg(err instanceof Error ? err.message : 'Save failed');
    }
  };

  const testLDAP = async () => {
    setLdapTestResult(null);
    const res = await apiFetch<{ ok: boolean; steps: { step: string; ok: boolean; detail: string }[] }>('/api/admin/ldap/test', {
      method: 'POST',
      body: JSON.stringify({ test_username: ldapTestUser }),
    });
    setLdapTestResult(res);
  };

  const totalPages = Math.max(1, Math.ceil(auditTotal / auditLimit));

  return (
    <div className="fixed inset-0 z-50 bg-black/60 flex items-center justify-center p-4">
      <div className="w-full max-w-5xl h-[84vh] flex flex-col rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 shadow-2xl overflow-hidden">
        <div className="flex items-center justify-between px-4 py-3 border-b border-slate-200 dark:border-slate-800">
          <div className="flex items-center gap-2 text-sm font-semibold">
            <Shield className="h-4 w-4 text-blue-500" /> Admin Console
          </div>
          <div className="flex items-center gap-2">
            {(['users', 'sessions', 'settings', 'audit'] as const).map((t) => (
              <button
                key={t}
                onClick={() => setTab(t)}
                className={`px-3 py-1 rounded text-xs font-medium capitalize ${
                  tab === t ? 'bg-blue-600 text-white' : 'hover:bg-slate-200 dark:hover:bg-slate-800'
                }`}
              >
                {t === 'settings' ? 'LDAP & Limits' : t === 'audit' ? 'Audit Logs' : t === 'sessions' ? 'Active Sessions' : 'Users'}
              </button>
            ))}
            <button onClick={onClose} className="p-1 ml-2 rounded-sm hover:bg-slate-200 dark:hover:bg-slate-800">
              <X className="h-4 w-4" />
            </button>
          </div>
        </div>

        <div className="flex-1 overflow-auto p-4 text-xs">
          {msg && <div className="mb-3 px-3 py-2 rounded-sm bg-blue-500/10 text-blue-600 dark:text-blue-400">{msg}</div>}

          {tab === 'sessions' && (
            <div className="space-y-3">
              <div className="flex items-center justify-between">
                <span className="text-slate-500">Active authenticated user sessions ({sessions.length})</span>
                <button
                  onClick={loadSessions}
                  className="px-2.5 py-1 rounded-sm border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800"
                >
                  Refresh
                </button>
              </div>
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                    <th className="py-1.5">Session</th>
                    <th>User</th>
                    <th>Role / Source</th>
                    <th>IP Address</th>
                    <th>Created</th>
                    <th>Expires</th>
                    <th className="text-right">Action</th>
                  </tr>
                </thead>
                <tbody>
                  {sessions.length === 0 ? (
                    <tr>
                      <td colSpan={7} className="py-6 text-center text-slate-500">No active sessions.</td>
                    </tr>
                  ) : (
                    sessions.map((s) => (
                      <tr key={s.id} className="border-b border-slate-100 dark:border-slate-800/60">
                        <td className="py-1.5 font-mono text-[11px]">
                          {s.id.slice(0, 10)}…
                          {s.is_current && (
                            <span className="ml-1.5 px-1.5 py-0.5 rounded-sm bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 text-[10px] font-semibold">
                              Current
                            </span>
                          )}
                        </td>
                        <td className="font-mono">{s.username}</td>
                        <td className="capitalize">{s.role} · {s.auth_source}</td>
                        <td className="font-mono">{s.ip_address || '-'}</td>
                        <td className="font-mono text-[11px]">{fmtTime(s.created_at)}</td>
                        <td className="font-mono text-[11px]">{fmtTime(s.expires_at)}</td>
                        <td className="text-right">
                          <button
                            onClick={() => revokeSession(s)}
                            className="px-2 py-0.5 rounded-sm text-rose-500 border border-rose-500/40 hover:bg-rose-500/10"
                          >
                            Revoke
                          </button>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          )}

          {tab === 'users' && (
            <div className="space-y-4">
              <form onSubmit={createUser} className="grid grid-cols-6 gap-2 items-center p-3 rounded-lg border border-slate-200 dark:border-slate-800">
                <input placeholder="Username" required value={newUser.username} onChange={(e) => setNewUser({ ...newUser, username: e.target.value })} className="rounded-sm border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-2 py-1.5" />
                <input placeholder="Display Name" value={newUser.display_name} onChange={(e) => setNewUser({ ...newUser, display_name: e.target.value })} className="rounded-sm border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-2 py-1.5" />
                <input type="password" placeholder="Password (min 8)" required minLength={8} value={newUser.password} onChange={(e) => setNewUser({ ...newUser, password: e.target.value })} className="rounded-sm border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-2 py-1.5" />
                <select value={newUser.role} onChange={(e) => setNewUser({ ...newUser, role: e.target.value })} className="rounded-sm border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-2 py-1.5">
                  <option value="user">User</option>
                  <option value="admin">Admin</option>
                </select>
                <label className="flex items-center gap-1.5 text-xs" title="The user must choose a new password before using PingWatch">
                  <input type="checkbox" checked={newUser.must_change_password} onChange={(e) => setNewUser({ ...newUser, must_change_password: e.target.checked })} />
                  Require password change on next login
                </label>
                <button type="submit" className="px-3 py-1.5 rounded-sm bg-blue-600 hover:bg-blue-500 text-white font-medium">Add Local User</button>
              </form>

              {resetTarget && (
                <form onSubmit={submitResetPassword} className="flex items-center gap-2 p-3 rounded-lg border border-blue-500/40 bg-blue-500/10">
                  <span>Reset password for <strong className="font-mono">{resetTarget.username}</strong>:</span>
                  <input
                    type="password"
                    required
                    minLength={8}
                    placeholder="New password (min 8 chars)"
                    value={resetPwd}
                    onChange={(e) => setResetPwd(e.target.value)}
                    className="rounded-sm border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-2 py-1"
                  />
                  <label className="flex items-center gap-1.5 text-xs">
                    <input type="checkbox" checked={resetMustChange} onChange={(e) => setResetMustChange(e.target.checked)} />
                    Require password change on next login
                  </label>
                  <button type="submit" className="px-3 py-1 rounded-sm bg-blue-600 text-white font-medium">Save</button>
                  <button type="button" onClick={() => { setResetTarget(null); setResetPwd(''); }} className="px-2 py-1 rounded-sm border border-slate-300 dark:border-slate-700">Cancel</button>
                </form>
              )}

              <table className="w-full border-collapse">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-left text-slate-500">
                    <th className="py-2">Username</th>
                    <th>Display Name</th>
                    <th>Source</th>
                    <th>Role</th>
                    <th>Status</th>
                    <th>Last Login</th>
                    <th className="text-right">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {users.map((u) => (
                    <tr key={u.id} className="border-b border-slate-100 dark:border-slate-800/60">
                      <td className="py-2 font-mono font-medium">{u.username}</td>
                      <td>{u.display_name}</td>
                      <td className="uppercase text-[10px]">{u.auth_source}</td>
                      <td>
                        <select
                          value={u.role}
                          onChange={(e) => changeRole(u, e.target.value as 'admin' | 'user')}
                          className="rounded-sm border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-1.5 py-0.5 text-xs"
                        >
                          <option value="user">user</option>
                          <option value="admin">admin</option>
                        </select>
                      </td>
                      <td>
                        <span className={u.enabled ? 'text-emerald-600 dark:text-emerald-400' : 'text-rose-500'}>
                          {u.enabled ? 'Enabled' : 'Disabled'}
                        </span>
                        {u.must_change_password && (
                          <span className="block text-[10px] text-amber-600 dark:text-amber-400">Password change pending</span>
                        )}
                      </td>
                      <td className="font-mono text-[11px]">{fmtTime(u.last_login_at)}</td>
                      <td className="text-right">
                        <div className="inline-flex items-center gap-1.5">
                          <button onClick={() => toggleUser(u)} className="px-2 py-0.5 rounded-sm border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800">
                            {u.enabled ? 'Disable' : 'Enable'}
                          </button>
                          {u.auth_source === 'local' && (
                            <button onClick={() => { setResetTarget(u); setResetPwd(''); setResetMustChange(true); }} title="Reset password" className="p-1 rounded-sm border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800">
                              <KeyRound className="h-3.5 w-3.5" />
                            </button>
                          )}
                          <button onClick={() => deleteUser(u)} title="Delete user" className="p-1 rounded-sm border border-slate-300 dark:border-slate-700 text-rose-500 hover:bg-rose-500/10">
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {tab === 'settings' && authCfg && guardrails && (
            <div className="space-y-5">
              <div className="grid grid-cols-3 gap-3 p-3 rounded-lg border border-slate-200 dark:border-slate-800">
                <div className="col-span-3 font-semibold text-sm">Session Guardrails</div>
                <label>Max Hosts / Session<input type="number" value={guardrails.max_hosts_per_session} onChange={(e) => setGuardrails({ ...guardrails, max_hosts_per_session: Number(e.target.value) })} className="mt-1 w-full rounded-sm border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-2 py-1" /></label>
                <label>Min Interval (ms)<input type="number" value={guardrails.min_interval_ms} onChange={(e) => setGuardrails({ ...guardrails, min_interval_ms: Number(e.target.value) })} className="mt-1 w-full rounded-sm border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-2 py-1" /></label>
                <label>Max Sessions / User<input type="number" value={guardrails.max_sessions_per_user} onChange={(e) => setGuardrails({ ...guardrails, max_sessions_per_user: Number(e.target.value) })} className="mt-1 w-full rounded-sm border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-2 py-1" /></label>
                <label>Disconnect Grace (s)<input type="number" value={guardrails.disconnect_grace_seconds} onChange={(e) => setGuardrails({ ...guardrails, disconnect_grace_seconds: Number(e.target.value) })} className="mt-1 w-full rounded-sm border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-2 py-1" /></label>
                <label>Max History / Host<input type="number" value={guardrails.max_history_per_host} onChange={(e) => setGuardrails({ ...guardrails, max_history_per_host: Number(e.target.value) })} className="mt-1 w-full rounded-sm border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-2 py-1" /></label>
                <label>Max Concurrent Probes<input type="number" value={guardrails.max_concurrent_probes_per_session} onChange={(e) => setGuardrails({ ...guardrails, max_concurrent_probes_per_session: Number(e.target.value) })} className="mt-1 w-full rounded-sm border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-2 py-1" /></label>
                <label>Audit Retention (days, 0=keep all)<input type="number" min={0} value={guardrails.audit_retention_days} onChange={(e) => setGuardrails({ ...guardrails, audit_retention_days: Number(e.target.value) })} className="mt-1 w-full rounded-sm border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-2 py-1" /></label>
                <label className="col-span-2">Allowed Target CIDRs (CSV, blank=allow all)<input placeholder="e.g. 10.0.0.0/8, 192.168.0.0/16" value={(guardrails.allowed_cidrs || []).join(', ')} onChange={(e) => setGuardrails({ ...guardrails, allowed_cidrs: e.target.value.split(',').map((s) => s.trim()).filter(Boolean) })} className="mt-1 w-full rounded-sm border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-2 py-1 font-mono" /></label>
                <label className="col-span-3">Blocked Target CIDRs (CSV, evaluated before allowlist)<input placeholder="e.g. 169.254.0.0/16" value={(guardrails.blocked_cidrs || []).join(', ')} onChange={(e) => setGuardrails({ ...guardrails, blocked_cidrs: e.target.value.split(',').map((s) => s.trim()).filter(Boolean) })} className="mt-1 w-full rounded-sm border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-2 py-1 font-mono" /></label>
              </div>

              <div className="grid grid-cols-2 gap-3 p-3 rounded-lg border border-slate-200 dark:border-slate-800">
                <div className="col-span-2 font-semibold text-sm">Authentication & LDAP / Active Directory {ldapLocked && '(Locked by env)'}</div>
                <label>Auth Mode
                  <select disabled={ldapLocked} value={authCfg.auth_mode} onChange={(e) => setAuthCfg({ ...authCfg, auth_mode: e.target.value as AuthConfigMasked['auth_mode'] })} className="mt-1 w-full rounded-sm border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-2 py-1">
                    <option value="local">Local Only</option>
                    <option value="ldap">LDAP Only</option>
                    <option value="both">Local + LDAP</option>
                  </select>
                </label>
                <label>LDAP URL<input disabled={ldapLocked} placeholder="ldaps://dc.corp.local:636" value={authCfg.ldap_url} onChange={(e) => setAuthCfg({ ...authCfg, ldap_url: e.target.value })} className="mt-1 w-full rounded-sm border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-2 py-1" /></label>
                <label>Bind DN<input disabled={ldapLocked} value={authCfg.bind_dn} onChange={(e) => setAuthCfg({ ...authCfg, bind_dn: e.target.value })} className="mt-1 w-full rounded-sm border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-2 py-1" /></label>
                <label>Bind Password {authCfg.has_bind_password ? '(stored)' : ''}<input disabled={ldapLocked} type="password" placeholder="Leave blank to keep existing" value={authCfg.bind_password || ''} onChange={(e) => setAuthCfg({ ...authCfg, bind_password: e.target.value })} className="mt-1 w-full rounded-sm border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-2 py-1" /></label>
                <label>User Base DN<input disabled={ldapLocked} value={authCfg.user_base_dn} onChange={(e) => setAuthCfg({ ...authCfg, user_base_dn: e.target.value })} className="mt-1 w-full rounded-sm border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-2 py-1" /></label>
                <label>User Filter<input disabled={ldapLocked} value={authCfg.user_filter} onChange={(e) => setAuthCfg({ ...authCfg, user_filter: e.target.value })} className="mt-1 w-full rounded-sm border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-2 py-1" /></label>
                <label>Display Name Attr<input disabled={ldapLocked} value={authCfg.display_name_attr} onChange={(e) => setAuthCfg({ ...authCfg, display_name_attr: e.target.value })} className="mt-1 w-full rounded-sm border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-2 py-1" /></label>
                <label>Group Attribute<input disabled={ldapLocked} value={authCfg.group_attr} onChange={(e) => setAuthCfg({ ...authCfg, group_attr: e.target.value })} className="mt-1 w-full rounded-sm border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-2 py-1" /></label>
                <label>Group Base DN<input disabled={ldapLocked} placeholder="Optional (for OpenLDAP posixGroup)" value={authCfg.group_base_dn} onChange={(e) => setAuthCfg({ ...authCfg, group_base_dn: e.target.value })} className="mt-1 w-full rounded-sm border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-2 py-1" /></label>
                <label>Group Filter<input disabled={ldapLocked} value={authCfg.group_filter} onChange={(e) => setAuthCfg({ ...authCfg, group_filter: e.target.value })} className="mt-1 w-full rounded-sm border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-2 py-1" /></label>
                <label>Admin Groups (CSV)<input disabled={ldapLocked} value={authCfg.admin_groups.join(', ')} onChange={(e) => setAuthCfg({ ...authCfg, admin_groups: e.target.value.split(',').map((s) => s.trim()).filter(Boolean) })} className="mt-1 w-full rounded-sm border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-2 py-1" /></label>
                <label>Allowed User Groups (CSV)<input disabled={ldapLocked} value={authCfg.user_groups.join(', ')} onChange={(e) => setAuthCfg({ ...authCfg, user_groups: e.target.value.split(',').map((s) => s.trim()).filter(Boolean) })} className="mt-1 w-full rounded-sm border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-2 py-1" /></label>
                <label>Default LDAP Role (when Allowed Groups empty)
                  <select disabled={ldapLocked} value={authCfg.default_ldap_role} onChange={(e) => setAuthCfg({ ...authCfg, default_ldap_role: e.target.value })} className="mt-1 w-full rounded-sm border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-2 py-1">
                    <option value="user">user</option>
                    <option value="admin">admin</option>
                  </select>
                </label>
                <label>Custom CA Cert Path<input disabled={ldapLocked} placeholder="/certs/corp-ca.crt" value={authCfg.ca_cert_file} onChange={(e) => setAuthCfg({ ...authCfg, ca_cert_file: e.target.value })} className="mt-1 w-full rounded-sm border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-2 py-1" /></label>
                <div className="col-span-2 flex items-center gap-4 pt-1">
                  <label className="flex items-center gap-1.5"><input disabled={ldapLocked} type="checkbox" checked={authCfg.start_tls} onChange={(e) => setAuthCfg({ ...authCfg, start_tls: e.target.checked })} /> StartTLS</label>
                  <label className="flex items-center gap-1.5"><input disabled={ldapLocked} type="checkbox" checked={authCfg.skip_tls_verify} onChange={(e) => setAuthCfg({ ...authCfg, skip_tls_verify: e.target.checked })} /> Skip TLS Verify</label>
                </div>
              </div>

              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <input placeholder="Optional test username" value={ldapTestUser} onChange={(e) => setLdapTestUser(e.target.value)} className="rounded-sm border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-2.5 py-1.5" />
                  <button type="button" onClick={testLDAP} className="px-3 py-1.5 rounded-sm border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800">Test LDAP Connection</button>
                </div>
                <button type="button" onClick={saveSettings} className="px-4 py-1.5 rounded-sm bg-blue-600 hover:bg-blue-500 text-white font-medium">Save Settings</button>
              </div>

              {ldapTestResult && (
                <div className="p-3 rounded-sm border border-slate-200 dark:border-slate-800 space-y-1 font-mono text-[11px]">
                  {ldapTestResult.steps.map((s, i) => (
                    <div key={i} className={s.ok ? 'text-emerald-500' : 'text-rose-500'}>
                      [{s.ok ? 'OK' : 'FAIL'}] {s.step}: {s.detail}
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {tab === 'audit' && (
            <div className="space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  <input value={auditQuery} onChange={(e) => setAuditQuery(e.target.value)} placeholder="Search summary / IP..." className="w-44 rounded-sm border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-2 py-1" />
                  <input value={auditUser} onChange={(e) => setAuditUser(e.target.value)} placeholder="Username" className="w-28 rounded-sm border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-2 py-1" />
                  <select value={auditAction} onChange={(e) => setAuditAction(e.target.value)} className="rounded-sm border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-2 py-1">
                    {AUDIT_ACTIONS.map((a) => (
                      <option key={a || 'all'} value={a}>{a || 'All actions'}</option>
                    ))}
                  </select>
                  <input type="date" value={auditFrom} onChange={(e) => setAuditFrom(e.target.value)} title="From date" className="rounded-sm border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-2 py-1" />
                  <input type="date" value={auditTo} onChange={(e) => setAuditTo(e.target.value)} title="To date" className="rounded-sm border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-2 py-1" />
                  <button onClick={() => loadAudit(1)} className="px-3 py-1 rounded-sm bg-blue-600 text-white">Filter</button>
                </div>
                <div className="flex gap-2">
                  <button type="button" onClick={() => exportAudit('csv')} className="px-2.5 py-1 rounded-sm border border-slate-300 dark:border-slate-700">Export CSV</button>
                  <button type="button" onClick={() => exportAudit('json')} className="px-2.5 py-1 rounded-sm border border-slate-300 dark:border-slate-700">Export JSON</button>
                </div>
              </div>
              <table className="w-full border-collapse">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-left text-slate-500">
                    <th className="py-1.5">Time</th>
                    <th>User</th>
                    <th>IP</th>
                    <th>Action</th>
                    <th>Summary</th>
                  </tr>
                </thead>
                <tbody>
                  {auditItems.map((a) => (
                    <tr key={a.id} className="border-b border-slate-100 dark:border-slate-800/60">
                      <td className="py-1.5 font-mono text-[11px] whitespace-nowrap">{fmtTime(a.timestamp)}</td>
                      <td className="font-mono">{a.username}</td>
                      <td className="font-mono">{a.client_ip}</td>
                      <td className="font-mono text-blue-500">{a.action}</td>
                      <td className="truncate max-w-md" title={a.details_json}>{a.summary}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              <div className="flex items-center justify-between pt-2 text-slate-500">
                <span>Showing {auditItems.length} of {auditTotal} entries (page {auditPage} of {totalPages})</span>
                <div className="flex items-center gap-1.5">
                  <button disabled={auditPage <= 1} onClick={() => loadAudit(auditPage - 1)} className="inline-flex items-center gap-1 px-2 py-1 rounded-sm border border-slate-300 dark:border-slate-700 disabled:opacity-40">
                    <ChevronLeft className="h-3.5 w-3.5" /> Prev
                  </button>
                  <button disabled={auditPage >= totalPages} onClick={() => loadAudit(auditPage + 1)} className="inline-flex items-center gap-1 px-2 py-1 rounded-sm border border-slate-300 dark:border-slate-700 disabled:opacity-40">
                    Next <ChevronRight className="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
