# PingWatch

A self-hosted, multi-user, Dockerized web application for continuous multi-host ping and latency monitoring.

## Features
- **PingWatch Split-Pane UI**: Dark/light theme, collapsible host groups, status LEDs, dense sortable/configurable host table on top (with keyboard ↑/↓ navigation, Shift-click range select, Ctrl+C TSV copy), draggable split divider, selected-host KPIs + interactive live SVG latency sparkline + ping history table (individual or consecutive-grouped `Pings Count`) on bottom.
- **Multi-User Per-Tab Sessions**: Each browser tab (including duplicated tabs) runs an independent server-side ping session over WebSockets with keepalive ping/pong, configurable guardrails, and a 30s disconnect grace timer.
- **ICMP & TCP Engine**: Shared Go ICMPv4/ICMPv6 multiplexer (Reply IP + TTL extraction) plus TCP connect (`host:port`) probes and optional Reverse DNS (PTR) lookups.
- **PingWatch Host & Subnet Syntax**: `#Group` headers, inline descriptions, `//`/`;` comments (full-line and inline), IPv4/IPv6 hosts, TCP `host:port`, CIDR subnets (`192.168.1.0/24`), and IPv4 ranges (`192.168.1.10-50`), plus a Quick-Add CIDR/Range/TCP builder.
- **Auth, RBAC, Presets & Audit**: Local SQLite users (`bcrypt`), login rate limiting, LDAP/Active Directory (`LDAPS`/`StartTLS` + custom CA + group-to-role mapping), Admin & User roles, personal & shared presets, and filterable/paginated/exportable audit logs.
- **Exports & Clipboard**: Save host summaries or selected-host history as **TXT, CSV, HTML, or XML**, or copy rows to clipboard as TSV.

## Quickstart (Docker Compose)
```bash
cp .env.example .env
# Edit .env to set BOOTSTRAP_ADMIN_PASSWORD and APP_SECRET_KEY
docker compose up --build -d
```
Open `https://<docker-host>` (`http://<docker-host>` redirects automatically to HTTPS—Docker maps host `80:8080` and `443:8443` while keeping the container non-root without `CAP_NET_BIND_SERVICE`). Set `HTTP_PORT=8080` and `HTTPS_PORT=8443` in `.env` if ports 80/443 are already in use on your host.

## ICMP Permission Modes & Docker Notes
The container runs as non-root `appuser` (`uid 1000`) and automatically selects the best available ICMP mode at startup (shown in the bottom status bar):
1. **`raw`** — Enabled in Docker via `setcap cap_net_raw+ep /usr/local/bin/pingwatch` combined with `cap_add: [NET_RAW]` in `docker-compose.yml`.
2. **`udp`** — Unprivileged datagram ICMP via `sysctls: net.ipv4.ping_group_range=0 2147483647` if file capabilities are restricted by the container runtime.
3. **`exec`** — Automatic fallback to system `ping` (useful for unprivileged local development).

## Native HTTP & HTTPS Configuration (`.env`)
PingWatch automatically loads `.env` from the working directory (or `ENV_FILE=/path/to/.env`; existing OS environment variables always take precedence). **HTTPS with HTTP → HTTPS `308` redirect is enabled by default** (auto-generating an ECDSA P-256 self-signed cert in `<DATA_DIR>/tls/` if no custom cert is provided, while keeping `/healthz` responsive on HTTP):

```dotenv
# Default mode: HTTPS on :8443 + HTTP :8080 -> HTTPS 308 redirect
LISTEN_ADDR=:8080
TLS_ENABLED=true
TLS_LISTEN_ADDR=:8443
TLS_AUTO_SELF_SIGNED=true
TLS_HOSTS=192.168.1.50,ping.lan
TLS_REDIRECT_HTTP=true

# Use your own certificate (Let's Encrypt / internal PKI / mkcert):
# TLS_CERT_FILE=/certs/fullchain.pem
# TLS_KEY_FILE=/certs/privkey.pem

# Optional modes:
# TLS_REDIRECT_HTTP=false   # Serve both HTTP and HTTPS simultaneously
# LISTEN_ADDR=off           # HTTPS-only (disable HTTP listener)
# TLS_ENABLED=false         # HTTP-only (e.g. behind an external TLS reverse proxy)
```

## Production Security Notes
- Set `APP_SECRET_KEY` in `.env` (otherwise one is generated and persisted to `<DATA_DIR>/.secret.key`; startup fails if it cannot be written). Leave `BOOTSTRAP_ADMIN_PASSWORD` blank to have a random password logged once to stdout, or set a strong one; blank, short (< 8 chars) or known example passwords force a password change on first login.
- Local passwords enforce 8–72 characters, are hashed with `bcrypt` (cost 12), use constant-time dummy hashing on unknown usernames to reduce enumeration, and revoke existing sessions on password reset or self-service change (`POST /api/auth/change-password`).
- `<DATA_DIR>` is locked to `0700` and `pingwatch.db` / TLS private keys to `0600`.
- `docker-compose.yml` publishes host ports `80`/`443` on `${BIND_ADDR:-0.0.0.0}` by default (set `BIND_ADDR=127.0.0.1` to restrict to localhost) with `read_only: true`, `no-new-privileges:true`, `cap_drop: [ALL]`, `cap_add: [NET_RAW]`, and memory/CPU limits. Either enable native TLS (`TLS_ENABLED=true` + expose `8443:8443`) or place Nginx/Traefik/Caddy in front with `TRUST_PROXY_HEADERS=true`.
- `TRUST_PROXY_HEADERS` defaults to `false`. Enable it only behind a trusted reverse proxy that is the sole route to PingWatch; the client IP is then taken from the right-most `X-Forwarded-For` entry (the address your proxy appends), so client-supplied entries cannot bypass login rate limiting or forge audit IPs.
- LDAP logins never take over an existing local account with the same username, and internal LDAP/database errors are logged server-side rather than returned to the login form.
- Standard security headers (`Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, `Cache-Control: no-store` on `/api/*`, and `Strict-Transport-Security` over HTTPS) are enabled automatically, with a 1 MiB JSON request body cap.
- Target CIDR allowlists and blocklists (defaulting to blocking `169.254.0.0/16` cloud metadata) are enforced after DNS resolution and configurable in **Admin → LDAP & Limits**.
- Built-in two-tier login rate limiting (10 failures / 5 min per IP+username, 30 failures / 5 min per IP), automatic purging of expired sessions and audit logs (default 90-day retention), and structured JSON logs (`LOG_FORMAT=json|text`). The container `HEALTHCHECK` runs `pingwatch healthcheck`, which probes `/healthz` on HTTP or, with `LISTEN_ADDR=off`, on HTTPS.

## Prebuilt Images & Releases
Tagged releases publish a multi-arch (`linux/amd64`, `linux/arm64`) image to GHCR: `ghcr.io/nullfieldloop/pingwatch:<version>`, plus `:latest` for stable releases and `:beta` for beta releases. To use it instead of building locally, set `image: ghcr.io/nullfieldloop/pingwatch:latest` in `docker-compose.yml` and drop the `build: .` line. Each [GitHub Release](https://github.com/nullfieldloop/pingwatch/releases) attaches SPDX SBOMs for the image and the source tree.

## Local Development
```bash
cd web && npm install && npm run build && cd ..
make run
```

## Repositories & Issues
- **Primary Repository (GitHub):** https://github.com/nullfieldloop/pingwatch
- **Mirror (GitLab):** https://gitlab.com/nullfieldloop/pingwatch *(automatically mirrored from GitHub)*

Please raise all bug reports, feature requests, and pull requests on **GitHub only**: https://github.com/nullfieldloop/pingwatch/issues
