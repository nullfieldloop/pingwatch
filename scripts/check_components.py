#!/usr/bin/env python3
"""Verify (or update) COMPONENTS.md against project manifests and CI definitions.

Sources:
  - go.mod                      Go version + all direct require modules
  - web/package.json            dependencies + devDependencies
  - Dockerfile                  FROM base images (per stage) + apk add runtime packages
  - .github/workflows/*.yml     uses: actions, node-version / go-version, `docker run` images
  - .gitlab-ci.yml              job images and services (GitLab mirror pipeline)

Usage:
  check_components.py            exit 0 when in sync, 1 with a list of drifted items
  check_components.py --write    rewrite version cells in place, add rows for new
                                 components and drop rows for removed ones, then re-check
  --root PATH                    operate on another checkout (used by tests)
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

NEW_PURPOSE = "_New component; describe its purpose_"


@dataclass
class Paths:
    root: Path

    @property
    def components(self) -> Path:
        return self.root / "COMPONENTS.md"

    @property
    def go_mod(self) -> Path:
        return self.root / "go.mod"

    @property
    def package_json(self) -> Path:
        return self.root / "web" / "package.json"

    @property
    def dockerfile(self) -> Path:
        return self.root / "Dockerfile"

    @property
    def workflows(self) -> Path:
        return self.root / ".github" / "workflows"

    @property
    def gitlab_ci(self) -> Path:
        return self.root / ".gitlab-ci.yml"


@dataclass
class Inventory:
    go_version: str | None = None
    go_mods: list[tuple[str, str]] = field(default_factory=list)
    npm_runtime: list[tuple[str, str]] = field(default_factory=list)
    npm_dev: list[tuple[str, str]] = field(default_factory=list)
    docker_stages: list[tuple[str, str]] = field(default_factory=list)  # (stage, image)
    apk_packages: list[str] = field(default_factory=list)
    actions: dict[str, list[str]] = field(default_factory=dict)  # action@ver -> workflows
    ci_runtimes: list[tuple[str, str, str]] = field(default_factory=list)  # (name, ver, source)
    ci_images: dict[str, list[str]] = field(default_factory=dict)  # image -> sources


# ---------------------------------------------------------------- parsing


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


def parse_package_json(path: Path) -> tuple[list[tuple[str, str]], list[tuple[str, str]]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    runtime = sorted(data.get("dependencies", {}).items())
    dev = sorted(data.get("devDependencies", {}).items())
    return runtime, dev


def parse_dockerfile(path: Path) -> tuple[list[tuple[str, str]], list[str]]:
    stages: list[tuple[str, str]] = []
    apk_packages: list[str] = []
    text = path.read_text(encoding="utf-8")

    for match in re.finditer(
        r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?", text, re.MULTILINE | re.IGNORECASE
    ):
        stages.append((match.group(2) or "runtime", match.group(1)))

    # Join line continuations to parse apk add cleanly.
    joined = re.sub(r"\\\n\s*", " ", text)
    for match in re.finditer(r"apk\s+add\s+(?:--[^\s]+\s+)*([^&\n;|]+)", joined):
        for token in match.group(1).strip().split():
            if not token.startswith("-"):
                apk_packages.append(token)

    return stages, apk_packages


def parse_workflows(workflows_dir: Path, inv: Inventory) -> None:
    files = sorted(workflows_dir.glob("*.yml")) + sorted(workflows_dir.glob("*.yaml"))
    runtimes: set[tuple[str, str, str]] = set()
    for wf in files:
        text = wf.read_text(encoding="utf-8")
        for match in re.finditer(r"uses:\s*([A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[^\s#]+)", text):
            inv.actions.setdefault(match.group(1).strip(), [])
            if wf.name not in inv.actions[match.group(1).strip()]:
                inv.actions[match.group(1).strip()].append(wf.name)
        for match in re.finditer(r"node-version:\s*[\"']?([^\"'\s#]+)[\"']?", text):
            runtimes.add(("node (ci)", match.group(1).strip(), f".github/workflows/{wf.name}"))
        for match in re.finditer(r"go-version:\s*[\"']?([^\"'\s#]+)[\"']?", text):
            runtimes.add(("go (ci)", match.group(1).strip(), f".github/workflows/{wf.name}"))
        for match in re.finditer(r"docker\s+run\b[^\n]*?\s([a-z0-9][a-z0-9._/-]*:[A-Za-z0-9._-]+)", text):
            inv.ci_images.setdefault(match.group(1), []).append(f".github/workflows/{wf.name}")
    # One row per runtime name; multiple workflows pinning the same version share a row.
    merged: dict[tuple[str, str], list[str]] = {}
    for name, ver, src in sorted(runtimes):
        merged.setdefault((name, ver), []).append(src)
    inv.ci_runtimes = [(n, v, ", ".join(f"`{s}`" for s in srcs)) for (n, v), srcs in merged.items()]


def parse_gitlab_ci(path: Path, inv: Inventory) -> None:
    if not path.exists():
        return
    text = path.read_text(encoding="utf-8")
    patterns = [
        r"^[ \t]*image:[ \t]*[\"']?([^\s\"'#]+)",  # image: foo:tag
        r"^[ \t]*image:[ \t]*\n[ \t]*name:[ \t]*[\"']?([^\s\"'#]+)",  # image:\n  name: foo:tag
        r"^[ \t]*services:[ \t]*\n[ \t]*-[ \t]*[\"']?([^\s\"'#]+)",  # services:\n  - foo:tag
    ]
    for pat in patterns:
        for match in re.finditer(pat, text, re.MULTILINE):
            image = match.group(1)
            if ":" in image or "/" in image:
                srcs = inv.ci_images.setdefault(image, [])
                if ".gitlab-ci.yml" not in srcs:
                    srcs.append(".gitlab-ci.yml")


def collect(paths: Paths) -> Inventory:
    inv = Inventory()
    inv.go_version, inv.go_mods = parse_go_mod(paths.go_mod)
    inv.npm_runtime, inv.npm_dev = parse_package_json(paths.package_json)
    inv.docker_stages, inv.apk_packages = parse_dockerfile(paths.dockerfile)
    parse_workflows(paths.workflows, inv)
    parse_gitlab_ci(paths.gitlab_ci, inv)
    return inv


# ---------------------------------------------------------------- checking


def has_row_pair(doc: str, name: str, version: str) -> bool:
    pattern = re.compile(r"\|\s*`" + re.escape(name) + r"`\s*\|\s*`" + re.escape(version) + r"`\s*\|")
    return bool(pattern.search(doc))


def has_token(doc: str, token: str) -> bool:
    return f"`{token}`" in doc


def check(doc: str, inv: Inventory) -> list[str]:
    errors: list[str] = []
    if inv.go_version and not has_row_pair(doc, "go", inv.go_version):
        errors.append(f"go.mod toolchain version missing/drifted: go {inv.go_version}")
    for mod, ver in inv.go_mods:
        if not has_row_pair(doc, mod, ver):
            errors.append(f"go.mod direct module missing/drifted: {mod} {ver}")
    for pkg, ver in inv.npm_runtime + inv.npm_dev:
        if not has_row_pair(doc, pkg, ver):
            errors.append(f"web/package.json dependency missing/drifted: {pkg} {ver}")
    for stage, image in inv.docker_stages:
        if not has_row_pair(doc, stage, image):
            errors.append(f"Dockerfile base image missing/drifted: {stage} {image}")
    for pkg in inv.apk_packages:
        if not has_token(doc, pkg):
            errors.append(f"Dockerfile Alpine package missing: {pkg}")
    for action in inv.actions:
        if not has_token(doc, action):
            errors.append(f"GitHub Actions workflow action missing/drifted: {action}")
    for name, ver, _ in inv.ci_runtimes:
        if not has_row_pair(doc, name, ver):
            errors.append(f"CI workflow runtime version missing/drifted: {name} {ver}")
    for image in inv.ci_images:
        if not has_token(doc, image):
            errors.append(f"CI container image missing/drifted: {image}")
    return errors


# ---------------------------------------------------------------- writing


def _section_bounds(lines: list[str], heading: str) -> tuple[int, int]:
    """Return [start, end) line indexes of the first markdown table under `heading`."""
    try:
        h = next(i for i, ln in enumerate(lines) if ln.strip() == heading)
    except StopIteration:
        raise SystemExit(f"COMPONENTS.md is missing the section heading: {heading}")
    start = next(i for i in range(h + 1, len(lines)) if lines[i].startswith("|"))
    end = start
    while end < len(lines) and lines[end].startswith("|"):
        end += 1
    return start + 2, end  # skip header + separator rows


def _cells(line: str) -> list[str]:
    return [c.strip() for c in line.strip().strip("|").split("|")]


def _row(cells: list[str]) -> str:
    return "| " + " | ".join(cells) + " |"


def _strip_ticks(cell: str) -> str:
    return cell.strip().strip("`")


def image_key(image: str) -> str:
    """Stable key for an image across version bumps: `node:22-alpine` -> `node:N-alpine`."""
    repo, _, tag = image.rpartition(":") if ":" in image.split("/")[-1] else (image, "", "")
    return f"{repo}:{re.sub(r'v?[0-9]+(?:\.[0-9]+)*', 'N', tag)}"


def sync_table(
    lines: list[str],
    heading: str,
    wanted: list[tuple[str, list[str]]],
    key_of=lambda cells: _strip_ticks(cells[0]),
    purpose_index: int = -1,
) -> list[str]:
    """Make the table under `heading` contain exactly the `wanted` rows.

    `wanted` is a list of (key, cells-without-purpose). Existing rows keep their purpose text;
    new rows get a placeholder purpose; rows whose key is no longer wanted are dropped.
    """
    start, end = _section_bounds(lines, heading)
    existing = {key_of(_cells(ln)): _cells(ln) for ln in lines[start:end]}
    rows: list[str] = []
    for key, cells in wanted:
        purpose = existing[key][purpose_index] if key in existing else NEW_PURPOSE
        rows.append(_row(cells + [purpose]))
    return lines[:start] + rows + lines[end:]


def write(doc: str, inv: Inventory) -> str:
    lines = doc.split("\n")
    tick = lambda s: f"`{s}`"  # noqa: E731

    # Toolchains & runtimes: go (go.mod) + CI runtimes from GitHub Actions.
    runtimes: list[tuple[str, list[str]]] = []
    if inv.go_version:
        runtimes.append(("go", [tick("go"), tick(inv.go_version), "`go.mod`"]))
    for name, ver, src in inv.ci_runtimes:
        runtimes.append((name, [tick(name), tick(ver), src]))
    lines = sync_table(lines, "## Toolchains & Runtimes", runtimes)

    lines = sync_table(
        lines,
        "## Backend Direct Go Modules (`go.mod`)",
        [(m, [tick(m), tick(v)]) for m, v in inv.go_mods],
    )
    lines = sync_table(
        lines,
        "## Frontend Runtime Dependencies (`web/package.json`)",
        [(p, [tick(p), tick(v)]) for p, v in inv.npm_runtime],
    )
    lines = sync_table(
        lines,
        "## Frontend Build & Test Dev Dependencies (`web/package.json`)",
        [(p, [tick(p), tick(v)]) for p, v in inv.npm_dev],
    )
    lines = sync_table(
        lines,
        "## Container Base Images (`Dockerfile`)",
        [(s, [tick(s), tick(img)]) for s, img in inv.docker_stages],
    )
    lines = sync_table(
        lines,
        "## Alpine Runtime Packages (`Dockerfile`)",
        [(p, [tick(p)]) for p in inv.apk_packages],
    )
    # Actions are keyed by owner/repo (without @version) so a bump keeps its purpose text.
    lines = sync_table(
        lines,
        "## GitHub Actions (`.github/workflows/`)",
        [
            (a.split("@")[0], [tick(a), ", ".join(tick(w) for w in wfs)])
            for a, wfs in sorted(inv.actions.items())
        ],
        key_of=lambda cells: _strip_ticks(cells[0]).split("@")[0],
    )
    # CI images are keyed by repository (without :tag) for the same reason.
    lines = sync_table(
        lines,
        "## CI Container Images",
        [
            (image_key(img), [tick(img), ", ".join(tick(s) for s in srcs)])
            for img, srcs in sorted(inv.ci_images.items())
        ],
        key_of=lambda cells: image_key(_strip_ticks(cells[0])),
    )
    return "\n".join(lines)


# ---------------------------------------------------------------- main


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--write", action="store_true", help="update COMPONENTS.md in place")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
    args = parser.parse_args(argv)
    paths = Paths(args.root.resolve())

    if not paths.components.exists():
        print(f"ERROR: {paths.components} not found.", file=sys.stderr)
        return 1

    inv = collect(paths)
    doc = paths.components.read_text(encoding="utf-8")

    if args.write:
        updated = write(doc, inv)
        if updated != doc:
            paths.components.write_text(updated, encoding="utf-8")
            print("COMPONENTS.md updated.")
        doc = updated

    errors = check(doc, inv)
    if errors:
        print("COMPONENTS.md drift detected:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        print(
            "\nRun `python3 scripts/check_components.py --write` to update COMPONENTS.md.",
            file=sys.stderr,
        )
        return 1

    print(
        "COMPONENTS.md is in sync "
        f"(go={inv.go_version}, {len(inv.go_mods)} Go modules, "
        f"{len(inv.npm_runtime) + len(inv.npm_dev)} npm deps, {len(inv.docker_stages)} Docker images, "
        f"{len(inv.apk_packages)} Alpine pkgs, {len(inv.actions)} GitHub Actions, "
        f"{len(inv.ci_images)} CI images)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
