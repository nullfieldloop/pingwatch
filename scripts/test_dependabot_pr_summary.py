#!/usr/bin/env python3
"""Tests for dependabot_pr_summary.py."""

from __future__ import annotations

import json
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import dependabot_pr_summary as ds  # noqa: E402

REPO = Path(__file__).resolve().parent.parent
FILES = ["COMPONENTS.md", "go.mod", "web/package.json", "Dockerfile", ".gitlab-ci.yml"]
ORIGINAL = "Bumps [vite](https://github.com/vitejs/vite) from 8.4.2 to 8.4.5.\n<details><summary>Release notes</summary>notes</details>"


class SummaryTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="dpr-"))
        for side in ("base", "head"):
            for rel in FILES:
                (self.tmp / side / rel).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy(REPO / rel, self.tmp / side / rel)
            shutil.copytree(REPO / ".github" / "workflows", self.tmp / side / ".github" / "workflows")

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp)

    def sub(self, rel: str, pattern: str, repl: str) -> None:
        path = self.tmp / "head" / rel
        text, n = re.subn(pattern, repl, path.read_text(), count=1, flags=re.MULTILINE)
        self.assertEqual(n, 1, f"{pattern!r} not found in {rel}")
        path.write_text(text)

    def summarize(self, branch: str, body: str = ORIGINAL) -> dict[str, str]:
        (self.tmp / "body.md").write_text(body)
        out = self.tmp / "out.json"
        import contextlib, io

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            ds.main(["--base", str(self.tmp / "base"), "--head", str(self.tmp / "head"),
                     "--branch", branch, "--body-file", str(self.tmp / "body.md")])
        out.write_text(buf.getvalue())
        return json.loads(buf.getvalue())

    def test_npm_patch_bump(self) -> None:
        self.sub("web/package.json", r'"vite": "[^"]+"', '"vite": "^99.0.1"')
        self.sub("web/package.json", r'"vitest": "\^(\d+)\.(\d+)\.(\d+)"', r'"vitest": "^\1.\2.999"')
        d = self.summarize("dependabot/npm_and_yarn/web/frontend-minor-patch-abc")
        self.assertRegex(d["title"], r"^Update vite to 99\.0\.1 and vitest to [\d.]+999$")
        self.assertIn("Major version bump for vite", d["body"])
        self.assertIn("| `vite` |", d["body"])
        self.assertIn("frontend typecheck", d["body"])
        self.assertIn("notes</details>", d["body"])  # original kept

    def test_go_names_are_short(self) -> None:
        self.sub("go.mod", r"(modernc.org/sqlite) v(\d+)\.(\d+)\.\d+", r"\1 v\2.\3.999")
        d = self.summarize("dependabot/go_modules/go-minor-patch-abc")
        self.assertRegex(d["title"], r"^Update sqlite to [\d.]+999$")
        self.assertIn("Patch releases only", d["body"])

    def test_actions_group_title(self) -> None:
        for name in ("login-action", "setup-buildx-action", "setup-qemu-action", "build-push-action"):
            self.sub(".github/workflows/release.yml", rf"docker/{name}@\S+", f"docker/{name}@v99")
        d = self.summarize("dependabot/github_actions/actions-abc")
        self.assertTrue(d["title"].startswith("Update docker/* actions: build-push-action v99"), d["title"])
        self.assertIn("release.yml", d["body"])

    def test_base_image_and_security(self) -> None:
        self.sub("Dockerfile", r"^FROM alpine:\S+", "FROM alpine:9.99")
        d = self.summarize("dependabot/docker/alpine-9.99", ORIGINAL + "\nFixes CVE-2026-12345.")
        self.assertEqual(d["title"], "Security: Update alpine to 9.99")
        self.assertIn("security advisory", d["body"])
        self.assertIn("docker build", d["body"])

    def test_rerun_does_not_nest(self) -> None:
        self.sub("Dockerfile", r"^FROM alpine:\S+", "FROM alpine:9.99")
        first = self.summarize("dependabot/docker/alpine-9.99")
        second = self.summarize("dependabot/docker/alpine-9.99", first["body"])
        self.assertEqual(first, second)
        self.assertEqual(second["body"].count(ds.MARKER), 1)
        self.assertEqual(second["body"].count("<summary>Release notes and changelog"), 1)


if __name__ == "__main__":
    unittest.main()
