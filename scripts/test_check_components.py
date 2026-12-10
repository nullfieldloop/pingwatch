#!/usr/bin/env python3
"""Tests for check_components.py --write, simulating Dependabot-style bumps on a temp copy."""

from __future__ import annotations

import json
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_components as cc  # noqa: E402

REPO = Path(__file__).resolve().parent.parent
FILES = ["COMPONENTS.md", "go.mod", "web/package.json", "Dockerfile", ".gitlab-ci.yml"]


class WriteModeTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="components-"))
        for rel in FILES:
            (self.tmp / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(REPO / rel, self.tmp / rel)
        shutil.copytree(REPO / ".github" / "workflows", self.tmp / ".github" / "workflows")

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp)

    def run_cli(self, *args: str) -> int:
        return cc.main(["--root", str(self.tmp), *args])

    def sub(self, rel: str, pattern: str, repl: str) -> None:
        path = self.tmp / rel
        text, n = re.subn(pattern, repl, path.read_text(), count=1, flags=re.MULTILINE)
        self.assertEqual(n, 1, f"{pattern!r} not found in {rel}")
        path.write_text(text)

    def test_repo_is_in_sync(self) -> None:
        self.assertEqual(self.run_cli(), 0)

    def test_write_is_idempotent(self) -> None:
        before = (self.tmp / "COMPONENTS.md").read_text()
        self.assertEqual(self.run_cli("--write"), 0)
        self.assertEqual((self.tmp / "COMPONENTS.md").read_text(), before)

    def test_bumps_are_written_and_purposes_kept(self) -> None:
        pkg = json.loads((self.tmp / "web/package.json").read_text())
        pkg["devDependencies"]["vite"] = "^9.0.0"
        pkg["devDependencies"]["left-pad"] = "^1.3.0"  # new dependency
        removed = sorted(pkg["devDependencies"])[0]  # any existing dev dependency
        del pkg["devDependencies"][removed]
        (self.tmp / "web/package.json").write_text(json.dumps(pkg, indent=2))

        go_mod = (self.tmp / "go.mod").read_text()
        go_mod = re.sub(r"(github.com/google/uuid) v\S+", r"\1 v1.7.0", go_mod)
        (self.tmp / "go.mod").write_text(go_mod)

        self.sub("Dockerfile", r"^FROM alpine:\S+", "FROM alpine:9.99")
        self.sub(".github/workflows/release.yml", r"docker/login-action@\S+", "docker/login-action@v99")
        self.sub(".gitlab-ci.yml", r"(?m)^(\s*image: )docker:\d+$", r"\1docker:99")

        self.assertEqual(self.run_cli(), 1, "check should flag the drift")
        self.assertEqual(self.run_cli("--write"), 0)
        doc = (self.tmp / "COMPONENTS.md").read_text()

        self.assertIn("| `vite` | `^9.0.0` | Frontend bundler and dev server |", doc)
        self.assertIn("| `github.com/google/uuid` | `v1.7.0` | UUID generation for sessions and entities |", doc)
        self.assertIn("| `runtime` | `alpine:9.99` | Minimal non-root production runtime image |", doc)
        self.assertIn("| `docker/login-action@v99` | `release.yml` | GHCR container registry authentication |", doc)
        self.assertIn("| `docker:99` | `.gitlab-ci.yml` | GitLab mirror image release client |", doc)
        self.assertIn("| `docker:27-dind` | `.gitlab-ci.yml` | GitLab mirror Docker-in-Docker build service |", doc)
        self.assertIn(f"| `left-pad` | `^1.3.0` | {cc.NEW_PURPOSE} |", doc)
        self.assertNotIn(f"| `{removed}` |", doc)
        self.assertEqual(doc.count("docker/login-action@"), 1)


if __name__ == "__main__":
    unittest.main()
