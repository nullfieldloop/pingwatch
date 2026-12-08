#!/usr/bin/env python3
"""Verify that COMPONENTS.md stays in sync with project manifests and workflows.

Checks:
  - go.mod (Go version + all direct require modules)
  - web/package.json (dependencies + devDependencies)
  - Dockerfile (FROM base images + apk add runtime packages)
  - .github/workflows/*.yml (uses: actions + node-version / go-version)

Exits 0 when every component and version is documented in COMPONENTS.md,
or 1 with a detailed list of missing/drifted items.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
COMPONENTS_PATH = ROOT / "COMPONENTS.md"
GO_MOD_PATH = ROOT / "go.mod"
PACKAGE_JSON_PATH = ROOT / "web" / "package.json"
DOCKERFILE_PATH = ROOT / "Dockerfile"
WORKFLOWS_DIR = ROOT / ".github" / "workflows"


def parse_go_mod(path: Path) -> tuple[str | None, list[tuple[str, str]]]:
    go_version: str | None = None
    direct_mods: list[tuple[str, str]] = []
    in_require_block = False

    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("//"):
            continue
        if line.startswith("go "):
            go_version = line.split()[1]
            continue
        if line.startswith("require ("):
            in_require_block = True
            continue
        if in_require_block and line == ")":
            in_require_block = False
            continue
        if line.startswith("require ") and "(" not in line:
            if "// indirect" in line:
                continue
            parts = line.split()
            if len(parts) >= 3:
                direct_mods.append((parts[1], parts[2]))
            continue
        if in_require_block:
            if "// indirect" in line:
                continue
            parts = line.split()
            if len(parts) >= 2:
                direct_mods.append((parts[0], parts[1]))

    return go_version, direct_mods


def parse_package_json(path: Path) -> list[tuple[str, str]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    deps: list[tuple[str, str]] = []
    for section in ("dependencies", "devDependencies"):
        for name, version in sorted(data.get(section, {}).items()):
            deps.append((name, version))
    return deps


def parse_dockerfile(path: Path) -> tuple[list[str], list[str]]:
    images: list[str] = []
    apk_packages: list[str] = []
    text = path.read_text(encoding="utf-8")

    for match in re.finditer(r"^\s*FROM\s+([^\s]+)", text, re.MULTILINE):
        images.append(match.group(1))

    # Join line continuations to parse apk add cleanly.
    joined = re.sub(r"\\\n\s*", " ", text)
    for match in re.finditer(r"apk\s+add\s+(?:--[^\s]+\s+)*([^&\n;|]+)", joined):
        tokens = match.group(1).strip().split()
        for token in tokens:
            if token.startswith("-"):
                continue
            apk_packages.append(token)

    return images, apk_packages


def parse_workflows(workflows_dir: Path) -> tuple[list[str], list[tuple[str, str]]]:
    actions: set[str] = set()
    runtimes: set[tuple[str, str]] = set()

    for wf in sorted(workflows_dir.glob("*.yml")) + sorted(workflows_dir.glob("*.yaml")):
        text = wf.read_text(encoding="utf-8")
        for match in re.finditer(r"uses:\s*([A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[^\s#]+)", text):
            actions.add(match.group(1).strip())
        for match in re.finditer(r"node-version:\s*[\"']?([^\"'\s#]+)[\"']?", text):
            runtimes.add(("node (ci)", match.group(1).strip()))
        for match in re.finditer(r"go-version:\s*[\"']?([^\"'\s#]+)[\"']?", text):
            runtimes.add(("go (ci)", match.group(1).strip()))

    return sorted(actions), sorted(runtimes)


def has_row_pair(doc: str, name: str, version: str) -> bool:
    pattern = re.compile(
        r"\|\s*`" + re.escape(name) + r"`\s*\|\s*`" + re.escape(version) + r"`\s*\|"
    )
    return bool(pattern.search(doc))


def has_token(doc: str, token: str) -> bool:
    return f"`{token}`" in doc


def main() -> int:
    if not COMPONENTS_PATH.exists():
        print(f"ERROR: {COMPONENTS_PATH} not found.", file=sys.stderr)
        return 1

    doc = COMPONENTS_PATH.read_text(encoding="utf-8")
    errors: list[str] = []

    go_ver, go_mods = parse_go_mod(GO_MOD_PATH)
    if go_ver and not has_row_pair(doc, "go", go_ver):
        errors.append(f"go.mod toolchain version missing/drifted: go {go_ver}")
    for mod, ver in go_mods:
        if not has_row_pair(doc, mod, ver):
            errors.append(f"go.mod direct module missing/drifted: {mod} {ver}")

    npm_deps = parse_package_json(PACKAGE_JSON_PATH)
    for pkg, ver in npm_deps:
        if not has_row_pair(doc, pkg, ver):
            errors.append(f"web/package.json dependency missing/drifted: {pkg} {ver}")

    images, apk_pkgs = parse_dockerfile(DOCKERFILE_PATH)
    for image in images:
        if not has_token(doc, image):
            errors.append(f"Dockerfile base image missing/drifted: {image}")
    for pkg in apk_pkgs:
        if not has_token(doc, pkg):
            errors.append(f"Dockerfile Alpine package missing: {pkg}")

    actions, ci_runtimes = parse_workflows(WORKFLOWS_DIR)
    for action in actions:
        if not has_token(doc, action):
            errors.append(f"GitHub Actions workflow action missing/drifted: {action}")
    for name, ver in ci_runtimes:
        if not has_row_pair(doc, name, ver):
            errors.append(f"CI workflow runtime version missing/drifted: {name} {ver}")

    if errors:
        print("COMPONENTS.md drift detected:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        print("\nPlease update COMPONENTS.md to match project manifests and workflows.", file=sys.stderr)
        return 1

    print(
        "COMPONENTS.md is in sync "
        f"(go={go_ver}, {len(go_mods)} Go modules, {len(npm_deps)} npm deps, "
        f"{len(images)} Docker images, {len(apk_pkgs)} Alpine pkgs, {len(actions)} GitHub Actions)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
