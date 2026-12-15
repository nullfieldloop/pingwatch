# PingWatch — Agent & Engineering Rules

> **Repository Topology:** [GitHub (`nullfieldloop/pingwatch`)](https://github.com/nullfieldloop/pingwatch) is the primary repository. [GitLab (`nullfieldloop/pingwatch`)](https://gitlab.com/nullfieldloop/pingwatch) is an automated mirror. All issues, pull requests, and primary development happen on **GitHub only**.

## 1. GitHub Issue Workflow
1. **Pre-Work Report**: Before writing code for any GitHub issue, post a concise plan/assessment report comment on the issue outlining the scope, affected files, and verification approach.
2. **Pre-Push Report**: Before pushing a branch or opening a pull request, post an implementation & verification report comment on every addressed issue.
3. **Issue & Epic Standards**:
   - Use descriptive titles for epics and issues (avoid prefixes or labels like "Quick Wins", `P1`, `P2`, `P3`).
   - Apply area/type labels only (`epic`, `enhancement`, `security`, `backend`, `frontend`, `testing`).

## 2. Scope & Security Guardrails
1. **No Public / External API**: Do not expose external/programmatic APIs or Prometheus `/metrics` endpoints. Internal admin endpoints must remain restricted to the authenticated browser web UI (`HttpOnly` session cookie + `X-Requested-With: PingWatch` + same-origin `Sec-Fetch-Site`).
2. **Out-of-Scope Features**: Do not add browser/audio alerts or always-on server-side background monitors unless explicitly requested.

## 3. Release & Tagging Discipline
- Use SemVer tags:
  - Minor bump (`vX.Y.0-beta.N`) for new features; patch bump (`vX.Y.Z-beta.N`) for bugfix-only releases (the current line is `v1.x`, e.g. `v1.2.0-beta.1`).
  - Beta tags (`-beta*`) publish the versioned and `:beta` images to GHCR and a GitHub pre-release with SBOMs, without moving `:latest`.
  - Promote to a stable tag (`vX.Y.Z`, moving `:latest`) only after beta CI and verification pass, and only when the maintainer asks for it.
  - Tags are mirrored to GitLab, where the tag pipeline publishes the GitLab image and Release.
- Keep Go code `gofmt`-clean; CI fails on unformatted files.
