"""Berkas hasil jalan, kunci, dan konfigurasi nyata tidak boleh masuk repo (issue #10)."""
from __future__ import annotations

import shutil
import subprocess

import pytest
from conftest import PROJECT_ROOT

pytestmark = pytest.mark.skipif(
    shutil.which("git") is None or not (PROJECT_ROOT / ".git").exists(),
    reason="bukan salinan kerja git",
)


def _git(*args: str) -> subprocess.CompletedProcess:
    # core.excludesFile kosong: gitignore pribadi pengembang tidak ikut dinilai.
    return subprocess.run(["git", "-c", "core.excludesFile=", *args], cwd=PROJECT_ROOT,
                          capture_output=True, text=True, encoding="utf-8")


def test_no_tracked_file_is_ignored():
    """Menangkap `git add -f` dan berkas yang ter-commit sebelum aturannya ada."""
    res = _git("ls-files", "--cached", "--ignored", "--exclude-standard")
    assert res.returncode == 0, res.stderr
    assert res.stdout.splitlines() == []


@pytest.mark.parametrize("path", [
    "src/artex_id/__pycache__/audit.cpython-313.pyc",
    "audit.pyc",
    "workdir/ENG-1/audit.jsonl",
    "purple_feed.cef",
    "audit.key",
    "roe_private.pem",
    "console.crt",
    ".env.production",
    "config/engagement.yaml",
    "config/engagement.yaml.sig",
    "config/bank-klien.yaml",
    "config/console_users.yaml",
    "config/console_sso.yaml",
    "deploy/oauth2-proxy.cfg",
    "deploy/systemd/artex-console.service",
])
def test_sensitive_or_generated_path_is_ignored(path):
    # --no-index: nilai aturannya saja, walau berkasnya terlanjur dilacak.
    assert _git("check-ignore", "--no-index", "-q", path).returncode == 0


@pytest.mark.parametrize("path", [
    "config/baru.example.yaml",
    "config/demo-baru.yaml",
    "config/profiles/baru.yaml",
    "deploy/baru.conf.example",
])
def test_examples_can_still_be_added(path):
    assert _git("check-ignore", "--no-index", "-q", path).returncode == 1
