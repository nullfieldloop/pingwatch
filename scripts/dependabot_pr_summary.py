#!/usr/bin/env python3
"""Write a developer-style title and description for a Dependabot PR.

Compares the dependency inventory (see check_components.py) of two checkouts and prints JSON
with `title` and `body`. Dependabot's original description (release notes, changelog, commits)
is kept in a collapsed section at the end.

Usage:
  dependabot_pr_summary.py --base BASE_DIR --head HEAD_DIR --branch BRANCH [--body-file FILE]
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_components as cc  # noqa: E402

MARKER = "<!-- pingwatch:dev-summary -->"
ORIGINAL_START = "<!-- pingwatch:dependabot-original -->"

AREAS = {
    "npm_and_yarn": "frontend",
    "go_modules": "Go",
    "github_actions": "GitHub Actions",
    "docker": "Docker image",
}


@dataclass(frozen=True)
class Change:
    kind: str  # "npm", "npm (dev)", "go", "action", "image", "ci image", "toolchain"
    name: str
    old: str | None
    new: str | None

    @property
    def bump(self) -> str:
        if self.old is None:
            return "added"
        if self.new is None:
            return "removed"
        a, b = _numbers(self.old), _numbers(self.new)
        if not a or not b:
            return "changed"
        if a[0] != b[0]:
            return "major"
        if len(a) > 1 and len(b) > 1 and a[1] != b[1]:
            return "minor"
        return "patch"


def _numbers(version: str) -> list[int]:
    m = re.search(r"\d+(?:\.\d+)*", version)
    return [int(x) for x in m.group(0).split(".")] if m else []


def _plain(version: str | None) -> str:
    return (version or "").lstrip("^~=v") or "-"


def show(change: Change, version: str | None) -> str:
    """Version as a developer would write it: `v4` for actions (that's the tag), `8.4.5` for packages."""
    if change.kind == "action" and version:
        return version
    return _plain(version)


def _split_image(image: str) -> tuple[str, str]:
    """`registry/org/name:tag` -> (`registry/org/name`, `tag`); untagged images get `latest`."""
    if ":" in image.split("/")[-1]:
        repo, _, tag = image.rpartition(":")
        return repo, tag
    return image, "latest"


def inventory_map(inv: cc.Inventory) -> dict[tuple[str, str], str]:
    out: dict[tuple[str, str], str] = {}
    if inv.go_version:
        out[("toolchain", "Go")] = inv.go_version
    for mod, ver in inv.go_mods:
        out[("go", mod)] = ver
    for pkg, ver in inv.npm_runtime:
        out[("npm", pkg)] = ver
    for pkg, ver in inv.npm_dev:
        out[("npm (dev)", pkg)] = ver
    for stage, image in inv.docker_stages:
        repo, tag = _split_image(image)
        out[("image", f"{repo} ({stage} stage)")] = tag
    for action in inv.actions:
        name, _, ref = action.partition("@")
        out[("action", name)] = ref
    for image in inv.ci_images:
        repo, tag = _split_image(image)
        variant = re.sub(r"v?\d+(?:\.\d+)*", "", tag).strip("-.")
        name = f"{repo} ({variant})" if variant and variant != tag else repo
        out[("ci image", name)] = tag
    for name, ver, _ in inv.ci_runtimes:
        out[("toolchain", name)] = ver
    return out


def diff(base: cc.Inventory, head: cc.Inventory) -> list[Change]:
    a, b = inventory_map(base), inventory_map(head)
    return [Change(k[0], k[1], a.get(k), b.get(k)) for k in sorted(set(a) | set(b)) if a.get(k) != b.get(k)]


def area_for(branch: str) -> str:
    parts = branch.split("/")
    eco = parts[1] if len(parts) > 1 else ""
    return AREAS.get(eco, "dependency")


def is_security(branch: str, original_body: str) -> bool:
    return "security" in branch.lower() or bool(
        re.search(r"\b(CVE-\d{4}-\d+|GHSA-[\w-]+|security advisor)", original_body, re.I)
    )


def short_name(change: Change) -> str:
    """Name a developer would use: `sqlite` not `modernc.org/sqlite`, `alpine` not `alpine (runtime stage)`."""
    name = change.name.split(" (")[0]
    if change.kind == "go":
        parts = [x for x in name.split("/") if not re.fullmatch(r"v\d+", x)]
        if parts[0] == "golang.org" and len(parts) > 2:
            return "x/" + "/".join(parts[2:])
        return parts[2] if parts[0] == "github.com" and len(parts) > 2 else parts[-1]
    if change.kind in ("image", "ci image"):
        return name.split("/")[-1]
    return name


def title_for(changes: list[Change], area: str, security: bool) -> str:
    prefix = "Security: " if security else ""
    if not changes:
        return f"{prefix}Update {area} dependencies"
    if len(changes) <= 3:
        parts = [f"{short_name(c)} to {show(c, c.new)}" for c in changes if c.new]
        parts += [f"remove {short_name(c)}" for c in changes if not c.new]
        if len(parts) == 1:
            text = parts[0]
        else:
            text = ", ".join(parts[:-1]) + " and " + parts[-1]
        return f"{prefix}Update {text}"
    owners = {c.name.split("/")[0] for c in changes}
    if all(c.kind == "action" for c in changes) and len(owners) == 1:
        owner = owners.pop()
        listed = ", ".join(f"{c.name.split('/', 1)[1]} {show(c, c.new) if c.new else '(removed)'}" for c in changes)
        return f"{prefix}Update {owner}/* actions: {listed}"
    names = ", ".join(short_name(c) for c in changes[:3])
    return f"{prefix}Update {names} and {len(changes) - 3} more {area} dependencies"


def summary_line(changes: list[Change], area: str, security: bool) -> str:
    majors = [short_name(c) for c in changes if c.bump == "major"]
    kinds = {c.kind for c in changes}
    lines = []
    if security:
        lines.append("Pulls in a fix for a published security advisory, so this one is worth merging soon.")
    if majors:
        lines.append(
            f"Major version bump for {', '.join(majors)}: check the release notes below for breaking changes."
        )
    elif kinds <= {"image", "ci image"}:
        lines.append("Base image refresh: newer OS packages and security patches, no app changes.")
    elif {c.bump for c in changes} <= {"patch"}:
        lines.append("Patch releases only, so bug fixes with no API changes expected.")
    else:
        lines.append("Minor and patch releases, so these should be drop-in.")
    return " ".join(lines)


def risk_line(changes: list[Change], area: str) -> str:
    kinds = {c.kind for c in changes}
    notes = []
    if kinds & {"npm", "npm (dev)"}:
        notes.append("PR CI runs the frontend typecheck, unit tests and build.")
    if kinds & {"go", "toolchain"}:
        notes.append("PR CI runs `go vet`, the Go tests (with `-race`) and the build.")
    if "action" in kinds:
        notes.append("These actions are used by `release.yml`, which only runs on tags, so the next release is the real test.")
    if "image" in kinds:
        notes.append("PR CI doesn't build the Docker image; run `docker build .` locally or check the next release build.")
    if "ci image" in kinds:
        notes.append("Used by the GitLab mirror pipeline; check it after merge.")
    return " ".join(notes) or "Covered by the normal CI checks."


def strip_previous(body: str) -> str:
    """Return Dependabot's original description from a body we may already have rewritten."""
    if MARKER not in body:
        return body
    if ORIGINAL_START in body:
        inner = body.split(ORIGINAL_START, 1)[1]
        inner = re.sub(r"^\s*</summary>\s*", "", inner)
        return re.sub(r"\s*</details>\s*$", "", inner).strip()
    return ""


def render(changes: list[Change], branch: str, original_body: str) -> dict[str, str]:
    original = strip_previous(original_body)
    if len(original) > 50_000:  # GitHub caps PR descriptions at 65,536 characters
        original = original[:50_000] + "\n\n_Release notes truncated._"
    area = area_for(branch)
    security = is_security(branch, original)
    rows = "\n".join(
        f"| `{c.name}` | {show(c, c.old)} | {show(c, c.new)} | {c.bump} |" for c in changes
    ) or "| _no manifest changes detected_ | | | |"
    body = f"""{MARKER}
{summary_line(changes, area, security)}

| Dependency | From | To | Change |
| :--- | :--- | :--- | :--- |
{rows}

**Testing:** {risk_line(changes, area)}
`COMPONENTS.md` is updated automatically on this branch.

<details><summary>Release notes and changelog (from Dependabot)</summary>
{ORIGINAL_START}

{original}
</details>
"""
    return {"title": title_for(changes, area, security), "body": body}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--base", type=Path, required=True)
    p.add_argument("--head", type=Path, required=True)
    p.add_argument("--branch", required=True)
    p.add_argument("--body-file", type=Path, help="current PR description")
    args = p.parse_args(argv)

    changes = diff(cc.collect(cc.Paths(args.base.resolve())), cc.collect(cc.Paths(args.head.resolve())))
    original = args.body_file.read_text(encoding="utf-8") if args.body_file else ""
    print(json.dumps(render(changes, args.branch, original)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
