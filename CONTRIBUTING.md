# Contributing to PingWatch

> **Note:** [GitHub (`nullfieldloop/pingwatch`)](https://github.com/nullfieldloop/pingwatch) is the primary repository; [GitLab (`nullfieldloop/pingwatch`)](https://gitlab.com/nullfieldloop/pingwatch) is an automated mirror. Please open all issues and pull requests on **GitHub only**.

## Issue Workflow
1. **Before starting work**: Post a brief plan/assessment comment on the GitHub issue outlining the proposed approach, affected files, and test plan.
2. **Before pushing / opening a PR**: Post an implementation & verification report comment on every addressed issue summarizing the changes and test results.
3. **Labeling**: Use descriptive issue/epic titles and area/type labels (`epic`, `enhancement`, `security`, `backend`, `frontend`, `testing`) rather than priority labels (`P1`/`P2`/`P3`).

## Testing & Verification
Run all applicable checks before opening a PR:
- **Frontend** (`web/`): `npm run typecheck && npm test && npm run build`
- **Backend**: `go vet ./... && go test -race -v ./...`
- **End-to-End**: `python3 scripts/e2e_test.py` and `cd web && npm run test:e2e` (Playwright Chromium)

## Security & Scope Guidelines
- Internal admin endpoints are restricted to the authenticated browser web UI (`HttpOnly` session cookie + `X-Requested-With: PingWatch` + same-origin `Sec-Fetch-Site`). Do not expose external/public APIs or unauthenticated `/metrics` endpoints.

## Release Tagging
Releases are automated via [.github/workflows/release.yml](.github/workflows/release.yml) on `v*` git tags:
- **Beta pre-releases** (`v0.X.0-beta.N` for features, `v0.X.Y-beta.N` for fixes): publishes `:v0.X.0-beta.N`, `:0.X.0-beta.N`, and `:beta` + a GitHub Pre-release without changing `:latest`.
- **Stable releases** (`v0.X.0`): cut only after beta CI/testing passes; publishes `:v0.X.0`, `:0.X.0`, and `:latest` + a GitHub Latest release.
