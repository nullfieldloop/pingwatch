export interface AuthUser {
  id: string;
  username: string;
  display_name: string;
  role: 'admin' | 'user';
  auth_source: 'local' | 'ldap';
  enabled: boolean;
  must_change_password?: boolean;
  created_at: string;
  last_login_at: string | null;
}

export interface Guardrails {
  max_hosts_per_session: number;
  min_interval_ms: number;
  max_sessions_per_user: number;
  disconnect_grace_seconds: number;
  max_history_per_host: number;
  max_concurrent_probes_per_session: number;
  allowed_cidrs: string[];
  blocked_cidrs: string[];
  audit_retention_days: number;
}

export interface PingOptions {
  interval_ms: number;
  timeout_ms: number;
  ip_version: 'auto' | 'ipv4' | 'ipv6';
  reverse_dns: boolean;
  history_buffer: number;
  auto_group_cidr: boolean;
  payload_size?: number;
  http_skip_tls_verify?: boolean;
}

export interface HostItem {
  id: string;
  host_name: string;
  resolved_hostname?: string;
  ip_address: string;
  reply_ip: string;
  description: string;
  group: string;
  protocol: 'icmp' | 'tcp' | 'http' | 'https';
  port: number;
  url?: string;
  succeed_count: number;
  failed_count: number;
  consecutive_failed: number;
  max_consecutive_failed: number;
  max_consecutive_failed_time: string | null;
  failed_percent: number;
  avg_ping_ms: number | null;
  min_ping_ms: number | null;
  max_ping_ms: number | null;
  jitter_ms?: number | null;
  last_ping_ms: number | null;
  last_ttl: number | null;
  last_status: string;
  last_succeeded: boolean | null;
  last_succeed_on: string | null;
  last_failed_on: string | null;
}

export interface PingRecord {
  id: number;
  host_id: string;
  sent_on: string;
  reply_ip: string;
  ping_ms: number | null;
  ttl: number | null;
  status: string;
  succeeded: boolean;
}

export interface Preset {
  id: string;
  name: string;
  description: string;
  raw_hosts: string;
  options_json: string;
  scope: 'personal' | 'shared';
  owner_user_id: string;
  created_at: string;
  updated_at: string;
}

export interface AuditLog {
  id: number;
  timestamp: string;
  user_id: string;
  username: string;
  role: string;
  client_ip: string;
  action: string;
  session_id: string;
  summary: string;
  details_json: string;
}

export interface ActiveSession {
  id: string;
  user_id: string;
  username: string;
  role: string;
  auth_source: string;
  ip_address: string;
  user_agent: string;
  created_at: string;
  expires_at: string;
  is_current: boolean;
}

export interface AuthConfigMasked {
  auth_mode: 'local' | 'ldap' | 'both';
  ldap_url: string;
  start_tls: boolean;
  skip_tls_verify: boolean;
  ca_cert_file: string;
  bind_dn: string;
  has_bind_password: boolean;
  bind_password?: string;
  user_base_dn: string;
  user_filter: string;
  display_name_attr: string;
  group_attr: string;
  group_base_dn: string;
  group_filter: string;
  admin_groups: string[];
  user_groups: string[];
  default_ldap_role: string;
}
