"""T2 corpus runner: fetch pinned open-source apps into a cache and run L0/L1.

Building a third-party app executes its build scripts (CocoaPods, npm, Flutter,
Xcode run-script phases). The runner therefore refuses to fetch or build
anything unless the caller passes `--allow-third-party-code` (or sets
XCLOOM_E2E_CORPUS_CONSENT=1). `--self-test` swaps the manifest for one built
from the local fixtures (served from file:// git repos), which exercises the
fetch -> pin -> setup -> ladder logic without touching the network.
"""

from __future__ import annotations

import json
import os
import subprocess

import e2e_fixtures
from e2e_ladder import App

SCHEMA = 1


def load_manifest(path: str) -> dict:
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    if data.get("schema") != SCHEMA:
        raise ValueError(f"{path}: unsupported schema {data.get('schema')}")
    seen = set()
    for a in data["apps"]:
        for key in ("id", "repo", "commit", "container", "scheme"):
            if not a.get(key):
                raise ValueError(f"{path}: app {a.get('id')} lacks {key}")
        if len(a["commit"]) != 40 or any(ch not in "0123456789abcdef" for ch in a["commit"]):
            raise ValueError(f"{path}: app {a['id']} commit must be a full 40-hex SHA")
        if a["container"]["kind"] not in ("project", "workspace"):
            raise ValueError(f"{path}: app {a['id']} container.kind must be project|workspace")
        if a["id"] in seen:
            raise ValueError(f"{path}: duplicate id {a['id']}")
        seen.add(a["id"])
    return data


def _git(args, cwd=None, log=None):
    p = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True)
    if log:
        log(f"$ git {' '.join(args)} -> {p.returncode}\n{p.stdout}{p.stderr}")
    return p


def fetch_pinned(entry: dict, cache: str, log) -> str:
    """Materialize `entry` at its pinned commit in `cache/<id>`; return the checkout path."""
    dest = os.path.join(cache, entry["id"])
    os.makedirs(dest, exist_ok=True)
    if not os.path.isdir(os.path.join(dest, ".git")):
        _git(["init", "-q", dest], log=log)
    _git(["remote", "remove", "origin"], cwd=dest)
    _git(["remote", "add", "origin", entry["repo"]], cwd=dest, log=log)
    have = _git(["cat-file", "-e", entry["commit"] + "^{commit}"], cwd=dest).returncode == 0
    if not have:
        p = _git(["fetch", "--depth", "1", "--no-tags", "origin", entry["commit"]], cwd=dest, log=log)
        if p.returncode != 0:
            raise RuntimeError(f"git fetch {entry['repo']} {entry['commit'][:12]} failed: {p.stderr.strip()[-200:]}")
    p = _git(["checkout", "-q", "--force", "--detach", entry["commit"]], cwd=dest, log=log)
    if p.returncode != 0:
        raise RuntimeError(f"checkout {entry['commit'][:12]} failed: {p.stderr.strip()[-200:]}")
    _git(["clean", "-q", "-ffdx"], cwd=dest, log=log)  # pristine tree: setup outputs are rebuilt each night
    head = _git(["rev-parse", "HEAD"], cwd=dest).stdout.strip()
    if head != entry["commit"]:
        raise RuntimeError(f"pinned commit mismatch: HEAD={head} manifest={entry['commit']}")
    return dest


def run_setup(entry: dict, root: str, log) -> None:
    for step in entry.get("setup", []):
        cwd = os.path.normpath(os.path.join(root, step.get("cwd", ".")))
        if not cwd.startswith(root):
            raise RuntimeError(f"setup cwd escapes the checkout: {step}")
        p = subprocess.run(step["run"], cwd=cwd, capture_output=True, text=True)
        log(f"$ {' '.join(step['run'])} (cwd={cwd}) -> {p.returncode}\n{p.stdout[-4000:]}{p.stderr[-4000:]}")
        if p.returncode != 0:
            raise RuntimeError(f"setup `{' '.join(step['run'])}` failed: {(p.stderr or p.stdout).strip().splitlines()[-1:]}")


def to_app(entry: dict, root: str, cache: str) -> App:
    kind = "-project" if entry["container"]["kind"] == "project" else "-workspace"
    cfg = {
        "name": entry["id"],
        ("project" if kind == "-project" else "workspace"): entry["container"]["path"],
        "scheme": entry["scheme"],
        "platform": entry.get("platform", "ios"),
    }
    fallback = os.path.join(cache, f"{entry['id']}.fallback.xcloom.json")
    with open(fallback, "w") as fh:
        json.dump(cfg, fh, indent=2)
    return App(
        id=entry["id"],
        root=root,
        container=[kind, entry["container"]["path"]],
        scheme=entry["scheme"],
        app_name=entry.get("app_name"),
        expect=entry.get("expect", {}),
        kind="corpus",
        fallback_config=fallback,
    )


def self_test_manifest(work: str) -> str:
    """Publish each fixture as a local git repo and return a manifest pinned to it."""
    src_root = os.path.join(work, "selftest-origins")
    apps = []
    for fx in e2e_fixtures.all_fixtures():
        origin = os.path.join(src_root, fx.name)
        uses_gen = fx.generator == "xcodegen"
        e2e_fixtures.materialize(fx, origin, use_xcodegen=False)
        if uses_gen:  # publish like an XcodeGen repo: project.yml only, project generated by setup
            subprocess.run(["rm", "-rf", os.path.join(origin, f"{fx.project_name}.xcodeproj")], check=True)
        os.remove(os.path.join(origin, ".xcloom.json"))
        if not os.path.isdir(os.path.join(origin, ".git")):
            _git(["init", "-q", "-b", "main", origin])
        _git(["add", "-A"], cwd=origin)
        _git(["-c", "user.name=xcloom-e2e", "-c", "user.email=e2e@invalid", "commit", "-q", "--allow-empty", "-m", "fixture snapshot"], cwd=origin)
        sha = _git(["rev-parse", "HEAD"], cwd=origin).stdout.strip()
        apps.append({
            "id": f"selftest-{fx.name}",
            "repo": "file://" + origin,
            "commit": sha,
            "default_branch": "main",
            "license": "MIT OR Apache-2.0",
            "archived": False,
            "shapes": fx.tags,
            "container": {"kind": "project", "path": f"{fx.project_name}.xcodeproj"},
            "scheme": fx.scheme,
            "scheme_verified": True,
            "platform": "ios",
            "setup": [{"cwd": ".", "run": ["xcodegen", "generate", "--quiet"]}] if uses_gen else [],
            "setup_verified": True,
            "levels": ["L0", "L1"],
            "app_name": fx.app_name,
            "expect": {k: v for k, v in fx.expect.items() if k not in ("incremental_file", "dry_run_check")},
            "notes": "self-test entry generated from scripts/e2e fixtures",
        })
    path = os.path.join(work, "selftest-corpus.json")
    with open(path, "w") as fh:
        json.dump({"schema": SCHEMA, "description": "self-test", "apps": apps}, fh, indent=2)
    return path
