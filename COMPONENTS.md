# Component & Version Inventory

This document tracks every runtime, direct dependency, container base image, OS package, and CI/CD action used by **PingWatch** so components can be rapidly audited for CVEs and supply-chain advisories.

Freshness is enforced in CI by [`scripts/check_components.py`](scripts/check_components.py), which verifies this inventory against `go.mod`, `web/package.json`, `Dockerfile`, and `.github/workflows/*.yml`.

---

## Toolchains & Runtimes

| Component | Version | Source | Purpose |
| :--- | :--- | :--- | :--- |
| `go` | `1.26.0` | `go.mod` | Go module toolchain version |
| `go (ci)` | `1.26` | `.gitlab-ci.yml` | GitLab CI Go toolchain |
| `node (ci)` | `22` | `.gitlab-ci.yml` | GitLab CI Node.js runtime |

---

## Backend Direct Go Modules (`go.mod`)

| Module | Version | Purpose |
| :--- | :--- | :--- |
| `github.com/go-asn1-ber/asn1-ber` | `v1.5.5` | ASN.1 BER encoding for LDAP |
| `github.com/go-chi/chi/v5` | `v5.5.0` | HTTP router and middleware |
| `github.com/go-ldap/ldap/v3` | `v3.4.8` | LDAP / Active Directory authentication |
| `github.com/google/uuid` | `v1.6.0` | UUID generation for sessions and entities |
| `github.com/gorilla/websocket` | `v1.5.3` | WebSocket transport for live ping streaming |
| `golang.org/x/crypto` | `v0.60.0` | Cryptographic primitives and password hashing |
| `golang.org/x/net` | `v0.64.0` | ICMP and low-level network primitives |
| `modernc.org/sqlite` | `v1.34.1` | Pure-Go embedded SQLite database driver |

> Indirect Go dependencies are pinned with cryptographic checksums in `go.sum` and verified by `govulncheck ./...`.

---

## Frontend Runtime Dependencies (`web/package.json`)

| Package | Version | Purpose |
| :--- | :--- | :--- |
| `@tanstack/react-virtual` | `^3.14.28` | Virtualized scrolling for host and history tables |
| `lucide-react` | `^0.460.0` | UI icon library |
| `react` | `^18.3.1` | Frontend UI library |
| `react-dom` | `^18.3.1` | React DOM renderer |

---

## Frontend Build & Test Dev Dependencies (`web/package.json`)

| Package | Version | Purpose |
| :--- | :--- | :--- |
| `@playwright/test` | `^1.65.1` | End-to-end browser testing |
| `@types/react` | `^18.3.12` | TypeScript definitions for React |
| `@types/react-dom` | `^18.3.1` | TypeScript definitions for React DOM |
| `@vitejs/plugin-react` | `^4.3.3` | Vite React JSX & Fast Refresh plugin |
| `autoprefixer` | `^10.4.20` | PostCSS vendor prefixing |
| `postcss` | `^8.4.49` | CSS processing pipeline |
| `tailwindcss` | `^3.4.15` | Utility-first CSS framework |
| `typescript` | `^5.6.3` | TypeScript compiler and typechecker |
| `vite` | `^5.4.11` | Frontend bundler and dev server |
| `vitest` | `^2.1.8` | Frontend unit test runner |

> Transitive npm packages are locked in `web/package-lock.json` and audited via `npm audit`.

---

## Container Base Images (`Dockerfile`)

| Stage | Image | Purpose |
| :--- | :--- | :--- |
| `web-builder` | `node:22-alpine` | Builds static React/Vite frontend assets |
| `go-builder` | `golang:1.26-alpine` | Compiles static Go binary with embedded UI |
| `runtime` | `alpine:3.21` | Minimal non-root production runtime image |

## Alpine Runtime Packages (`Dockerfile`)

| Package | Purpose |
| :--- | :--- |
| `ca-certificates` | Root TLS certificates for HTTPS & LDAPS probes |
| `iputils-ping` | System ICMP ping binary fallback |
| `libcap` | `setcap cap_net_raw+ep` for non-root ICMP sockets |
| `tzdata` | IANA timezone database |

---

## GitHub Actions (`.github/workflows/`)

| Action | Workflow(s) | Purpose |
| :--- | :--- | :--- |
| `actions/checkout@v7` | `ci.yml`, `release.yml` | Repository checkout |
| `actions/setup-node@v7` | `ci.yml` | Node.js toolchain setup and npm cache |
| `actions/setup-go@v7` | `ci.yml` | Go toolchain setup |
| `docker/setup-qemu-action@v3` | `release.yml` | Multi-arch QEMU emulation (`amd64`, `arm64`) |
| `docker/setup-buildx-action@v3` | `release.yml` | Docker Buildx setup |
| `docker/login-action@v3` | `release.yml` | GHCR container registry authentication |
| `docker/build-push-action@v6` | `release.yml` | Multi-arch image build and push |

---

## Vulnerability & Drift Verification Commands

Run these checks locally or in CI to audit components for known vulnerabilities and verify inventory accuracy:

```bash
# 1. Verify COMPONENTS.md matches go.mod, web/package.json, Dockerfile, and workflows
python3 scripts/check_components.py

# 2. Scan Go code & modules for reachable vulnerabilities
govulncheck ./...

# 3. Audit frontend npm dependencies (runtime + dev)
cd web && npm audit

# 4. Scan repository filesystem and built container image with Trivy
trivy fs .
docker build -t pingwatch:audit .
trivy image pingwatch:audit
```
