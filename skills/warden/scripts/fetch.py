#!/usr/bin/env python3
"""
warden fetch — download a repo into the private quarantine folder WITHOUT running anything.
Same command on Windows, macOS and Linux (no shell syntax needed).

  python3 -I fetch.py <https-git-url | owner/repo> [--ref BRANCH_OR_TAG] [--name NAME]
  python3 -I fetch.py --clean            # delete everything in the quarantine folder

Safety:
  * only https:// URLs (or GitHub owner/repo shorthand); no file://, ext::, ssh, or option-looking values
  * git runs with hooks pointed at an empty folder, no submodules, no LFS smudge, no prompts,
    file/ext protocols disabled, and the URL is passed after `--` so it can't be read as an option
  * no shell is used; nothing from the repo is executed
Prints the quarantine path of the fetched repo. Exit 0 ok, 3 error.
"""
from __future__ import annotations

import argparse
import importlib.util
import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True
_spec = importlib.util.spec_from_file_location("warden_scan", Path(__file__).resolve().parent / "scan.py")
scan = importlib.util.module_from_spec(_spec)
sys.modules["warden_scan"] = scan
_spec.loader.exec_module(scan)

SHORTHAND = re.compile(r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$")
HTTPS = re.compile(r"^https://[A-Za-z0-9.-]+(:\d+)?/[A-Za-z0-9_./~%+-]+$")
REF = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_./-]{0,200}$")


def normalise_url(src: str) -> str:
    src = src.strip()
    if SHORTHAND.match(src) and not src.startswith(("-", ".")):
        return f"https://github.com/{src}"
    if not HTTPS.match(src) or "@" in src.split("/")[2]:
        raise ValueError("hanya URL https:// (tanpa kredensial di URL) atau shorthand GitHub owner/repo yang diterima")
    return src


def _rm(path: Path) -> None:
    def onerr(func, p, _exc):  # read-only git objects on Windows
        os.chmod(p, stat.S_IWRITE)
        func(p)
    shutil.rmtree(path, onerror=onerr)


def fetch(src: str, ref: str | None, name: str | None) -> Path:
    url = normalise_url(src)
    if ref is not None and not REF.match(ref):
        raise ValueError("ref tidak valid")
    q = scan.quarantine_dir()
    base = re.sub(r"[^A-Za-z0-9_.-]", "_", name or url.rstrip("/").split("/")[-1].removesuffix(".git"))[:80]
    if not base or base.startswith((".", "-")) or base == "_nohooks":
        base = "repo"
    dest = q / base
    if dest.is_symlink():
        raise RuntimeError(f"{dest} adalah symlink; menolak menimpa")
    if dest.exists():
        _rm(dest)
    nohooks = q / "_nohooks"
    nohooks.mkdir(exist_ok=True)
    git = shutil.which("git")
    if not git:
        raise RuntimeError("git tidak ditemukan di PATH")
    cmd = [git,
           "-c", f"core.hooksPath={nohooks}", "-c", "protocol.file.allow=never", "-c", "protocol.ext.allow=never",
           "-c", "core.fsmonitor=false", "-c", "submodule.recurse=false", "-c", "core.symlinks=true",
           "clone", "--depth", "1", "--no-recurse-submodules", "--no-tags", "--single-branch", "--quiet"]
    if ref:
        cmd += ["--branch", ref]
    cmd += ["--", url, str(dest)]
    env = {**os.environ, "GIT_LFS_SKIP_SMUDGE": "1", "GIT_TERMINAL_PROMPT": "0", "GCM_INTERACTIVE": "never"}
    r = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=300)
    if r.returncode != 0:
        raise RuntimeError(f"git clone gagal: {scan.redact(r.stderr.strip())[-400:]}")
    return dest


def clean() -> Path:
    q = scan.quarantine_dir()
    for child in q.iterdir():
        if child.is_symlink() or child.is_file():
            child.unlink()
        else:
            _rm(child)
    return q


def main() -> int:
    ap = argparse.ArgumentParser(description="warden: fetch a repo into quarantine without running it")
    ap.add_argument("source", nargs="?", help="https git URL or GitHub owner/repo")
    ap.add_argument("--ref")
    ap.add_argument("--name")
    ap.add_argument("--clean", action="store_true", help="empty the quarantine folder")
    a = ap.parse_args()
    try:
        if a.clean:
            print(f"cleaned {clean()}")
            return 0
        if not a.source:
            ap.error("source wajib diisi")
        print(fetch(a.source, a.ref, a.name))
        return 0
    except (ValueError, RuntimeError, OSError, subprocess.TimeoutExpired) as e:
        print(f"error: {e}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
