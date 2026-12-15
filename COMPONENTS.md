# Component & Version Inventory

This document tracks every runtime, direct dependency, container base image, OS package, and CI/CD action used by **PingWatch** so components can be rapidly audited for CVEs and supply-chain advisories.

Freshness is enforced in CI by [`scripts/check_components.py`](scripts/check_components.py), which verifies this inventory against `go.mod`, `web/package.json`, `Dockerfile`, `.github/workflows/*.yml`, and `.gitlab-ci.yml`. Run `python3 scripts/check_components.py --write` to update versions in place; new components get a placeholder purpose to fill in.

---

## Toolchains & Runtimes

| Component | Version | Source | Purpose |
| :--- | :--- | :--- | :--- |
| `go` | `1.26.0` | `go.mod` | Go module toolchain version |
| `go (ci)` | `1.26` | `.github/workflows/ci.yml` | GitHub Actions Go toolchain |
| `node (ci)` | `26` | `.github/workflows/ci.yml`, `.github/workflows/security.yml` | GitHub Actions Node.js runtime |

---

## Backend Direct Go Modules (`go.mod`)

| Module | Version | Purpose |
| :--- | :--- | :--- |
| `github.com/go-asn1-ber/asn1-ber` | `v1.5.8` | ASN.1 BER encoding for LDAP |
| `github.com/go-chi/chi/v5` | `v5.5.0` | HTTP router and middleware |
| `github.com/go-ldap/ldap/v3` | `v3.4.15` | LDAP / Active Directory authentication |
| `github.com/google/uuid` | `v1.6.0` | UUID generation for sessions and entities |
| `github.com/gorilla/websocket` | `v1.5.4-0.20250319132907-e064f32e3674` | WebSocket transport for live ping streaming |
| `golang.org/x/crypto` | `v0.60.0` | Cryptographic primitives and password hashing |
| `golang.org/x/net` | `v0.64.0` | ICMP and low-level network primitives |
| `modernc.org/sqlite` | `v1.64.0` | Pure-Go embedded SQLite database driver |

> Indirect Go dependencies are pinned with cryptographic checksums in `go.sum` and verified by `govulncheck ./...`.

---

## Frontend Runtime Dependencies (`web/package.json`)

| Package | Version | Purpose |
| :--- | :--- | :--- |
| `@tanstack/react-virtual` | `^3.14.32` | Virtualized scrolling for host and history tables |
| `lucide-react` | `^0.460.0` | UI icon library |
| `react` | `^19.3.1` | Frontend UI library |
| `react-dom` | `^19.3.1` | React DOM renderer |

---

## Frontend Build & Test Dev Dependencies (`web/package.json`)

| Package | Version | Purpose |
| :--- | :--- | :--- |
| `@playwright/test` | `^1.65.2` | End-to-end browser testing |
| `@tailwindcss/vite` | `^4.3.5` | Tailwind CSS v4 Vite plugin (replaces PostCSS + autoprefixer) |
| `@types/react` | `^19.3.3` | TypeScript definitions for React |
| `@types/react-dom` | `^19.3.0` | TypeScript definitions for React DOM |
| `@vitejs/plugin-react` | `^6.3.1` | Vite React JSX & Fast Refresh plugin |
| `tailwindcss` | `^4.3.5` | Utility-first CSS framework |
| `typescript` | `^7.0.2` | TypeScript compiler and typechecker |
| `vite` | `^8.4.2` | Frontend bundler and dev server |
| `vitest` | `^5.1.2` | Frontend unit test runner |

> Transitive npm packages are locked in `web/package-lock.json` and audited via `npm audit`.

---

## Container Base Images (`Dockerfile`)

| Stage | Image | Purpose |
| :--- | :--- | :--- |
| `web-builder` | `node:26-alpine` | Builds static React/Vite frontend assets |
| `go-builder` | `golang:1.26-alpine` | Compiles static Go binary with embedded UI |
| `runtime` | `alpine:3.25` | Minimal non-root production runtime image |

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
| `actions/checkout@v7` | `ci.yml`, `dependabot-pr.yml`, `release.yml`, `security.yml` | Repository checkout |
| `actions/setup-go@v7` | `ci.yml` | Go toolchain setup |
| `actions/setup-node@v7` | `ci.yml`, `security.yml` | Node.js toolchain setup and npm cache |
| `actions/upload-artifact@v7` | `ci.yml` | Keep Playwright traces from failed UI test runs |
| `anchore/sbom-action@v0` | `release.yml` | SPDX SBOMs (image and source) attached to each GitHub Release |
| `docker/build-push-action@v7` | `release.yml` | Multi-arch image build and push |
| `docker/login-action@v4` | `release.yml` | GHCR container registry authentication |
| `docker/metadata-action@v6` | `release.yml` | OCI image labels and index annotations (version, revision, source) |
| `docker/setup-buildx-action@v4` | `release.yml` | Docker Buildx setup |
| `docker/setup-qemu-action@v4` | `release.yml` | Multi-arch QEMU emulation (`amd64`, `arm64`) |
| `github/codeql-action/upload-sarif@v4` | `security.yml` | Upload Trivy image results to GitHub code scanning |
| `golang/govulncheck-action@v1` | `security.yml` | Reachable Go vulnerability scan (`govulncheck`) |

## CI Container Images

| Image | Used by | Purpose |
| :--- | :--- | :--- |
| `aquasec/trivy:latest` | `.github/workflows/ci.yml`, `.gitlab-ci.yml` | Filesystem vulnerability scan |
| `docker:27` | `.gitlab-ci.yml` | GitLab mirror image release client |
| `docker:27-dind` | `.gitlab-ci.yml` | GitLab mirror Docker-in-Docker build service |
| `golang:1.26-alpine` | `.gitlab-ci.yml` | GitLab mirror Go test and build |
| `node:26-alpine` | `.gitlab-ci.yml` | GitLab mirror frontend build |
| `python:3.12-alpine` | `.gitlab-ci.yml` | GitLab mirror `COMPONENTS.md` freshness check |
| `registry.gitlab.com/gitlab-org/release-cli:latest` | `.gitlab-ci.yml` | GitLab mirror release creation |

---

## Dependency Updates

- **Dependabot** ([`.github/dependabot.yml`](.github/dependabot.yml)) opens weekly, grouped update PRs for npm (`web/`), Go modules, GitHub Actions and the Dockerfile, plus grouped security-update PRs.
- **Dependabot PR housekeeping** ([`.github/workflows/dependabot-pr.yml`](.github/workflows/dependabot-pr.yml)) runs on Dependabot PRs. It rewrites the title and description in a developer's voice (what changed, how big the bump is, how it's tested), keeping Dependabot's release notes in a collapsed section, via [`scripts/dependabot_pr_summary.py`](scripts/dependabot_pr_summary.py). It also runs `check_components.py --write`, commits any `COMPONENTS.md` change to the PR branch, then approves the PR's CI run for that commit (the repo requires approval for runs started by bots) so the required checks report.

---

## Vulnerability & Drift Verification Commands

`.github/workflows/security.yml` runs `govulncheck`, `npm audit` (failing on high/critical runtime issues) and a Trivy image scan (failing on fixable high/critical issues, with SARIF results in the Security tab) on every PR, on `main`, and weekly. Run the same checks locally:

```bash
# 1. Verify COMPONENTS.md matches go.mod, web/package.json, Dockerfile, and CI definitions
python3 scripts/check_components.py
#    ...or update it in place
python3 scripts/check_components.py --write

# 2. Scan Go code & modules for reachable vulnerabilities
govulncheck ./...

# 3. Audit frontend npm dependencies (runtime + dev)
cd web && npm audit

# 4. Scan repository filesystem and built container image with Trivy
trivy fs .
docker build -t pingwatch:audit .
trivy image pingwatch:audit
```
