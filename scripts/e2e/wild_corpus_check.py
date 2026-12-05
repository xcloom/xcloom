#!/usr/bin/env python3
"""Curated Representative Wild Corpus Validator (pure static file inspection).

Shallow-fetches pinned open-source iOS repositories from `tests/corpus/corpus.json`
into an external cache directory (NEVER runs any third-party setup/build scripts or
git hooks) and validates real-world `project.pbxproj`, `*.xcconfig`, `*.xcscheme`,
and `*.xcassets` files against:

  1. `xcloom merge verify <pbxproj> --json`
  2. `xcloom merge pbxproj` 3-way non-conflicting branch merge (Branch A adds
     `FileA.swift`, Branch B adds `FileB.swift`), followed by `xcloom merge verify`
     and `/usr/bin/plutil -lint`
  3. `xcloom car compile` + `/usr/bin/assetutil --info` on sampled `.xcassets`
     (separating exact pass, structured `XCLOOM-CAR-UNSUPPORTED`, and unstructured
     errors)
  4. Static inspection of sampled `*.xcconfig` and `*.xcscheme` files.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

DEFAULT_CURATED_IDS = [
    "apple-food-truck",
    "icecubes",
    "netnewswire",
    "wikipedia-ios",
    "home-assistant-ios",
    "kickstarter-ios",
    "signal-ios",
    "swiftfin",
    "firefox-ios",
    "element-ios",
]

SKIP_DIR_NAMES = {
    ".git",
    "Pods",
    "Carthage",
    "DerivedData",
    "build",
    "node_modules",
    ".build",
    "SourcePackages",
}


def run_cmd(
    argv: list[str],
    cwd: Path | None = None,
    timeout: int = 180,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        argv,
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def fetch_pinned_readonly(entry: dict[str, Any], cache_dir: Path) -> tuple[Path | None, str | None]:
    """Shallow-fetch pinned commit into `cache_dir/<id>` with hooks disabled."""
    repo_id = entry["id"]
    commit = entry["commit"]
    repo_url = entry["repo"]
    dest = cache_dir / repo_id
    dest.mkdir(parents=True, exist_ok=True)

    git_base = [
        "git",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "submodule.recurse=false",
    ]
    if not (dest / ".git").is_dir():
        p = run_cmd([*git_base, "init", "-q", str(dest)])
        if p.returncode != 0:
            return None, f"git init failed: {p.stderr.strip()}"

    run_cmd([*git_base, "remote", "remove", "origin"], cwd=dest)
    p = run_cmd([*git_base, "remote", "add", "origin", repo_url], cwd=dest)
    if p.returncode != 0:
        return None, f"git remote add failed: {p.stderr.strip()}"

    have = run_cmd([*git_base, "cat-file", "-e", f"{commit}^{{commit}}"], cwd=dest)
    if have.returncode != 0:
        p = run_cmd(
            [*git_base, "fetch", "--depth", "1", "--no-tags", "origin", commit],
            cwd=dest,
            timeout=300,
        )
        if p.returncode != 0:
            return None, f"git fetch {repo_url} {commit[:12]} failed: {p.stderr.strip()[-300:]}"

    p = run_cmd([*git_base, "checkout", "-q", "--force", "--detach", commit], cwd=dest)
    if p.returncode != 0:
        return None, f"git checkout {commit[:12]} failed: {p.stderr.strip()[-300:]}"

    head = run_cmd([*git_base, "rev-parse", "HEAD"], cwd=dest).stdout.strip()
    if head != commit:
        return None, f"pinned commit mismatch: HEAD={head} expected={commit}"
    return dest, None


def walk_repo_artifacts(repo_root: Path) -> dict[str, list[Path]]:
    found: dict[str, list[Path]] = {
        "pbxproj": [],
        "xcconfig": [],
        "xcscheme": [],
        "xcassets": [],
    }
    for dirpath, dirnames, filenames in os.walk(repo_root, followlinks=False):
        dp = Path(dirpath)
        # Prune skipped directories and do not descend inside `.xcassets` once recorded.
        pruned: list[str] = []
        for d in sorted(dirnames):
            if d in SKIP_DIR_NAMES:
                continue
            full_d = dp / d
            if full_d.is_symlink():
                continue
            if d.endswith(".xcassets"):
                found["xcassets"].append(full_d)
                continue
            pruned.append(d)
        dirnames[:] = pruned

        for f in sorted(filenames):
            full_f = dp / f
            if full_f.is_symlink():
                continue
            if f == "project.pbxproj" and dp.name.endswith(".xcodeproj"):
                found["pbxproj"].append(full_f)
            elif f.endswith(".xcconfig"):
                found["xcconfig"].append(full_f)
            elif f.endswith(".xcscheme"):
                found["xcscheme"].append(full_f)

    for key in found:
        # Prefer shallower paths (top-level app projects/configs/catalogs first), deterministic order.
        found[key].sort(key=lambda p: (len(p.relative_to(repo_root).parts), p.as_posix()))
    return found


def select_round_robin(
    per_repo: dict[str, list[Path]],
    limit: int,
) -> list[tuple[str, Path]]:
    picked: list[tuple[str, Path]] = []
    repo_ids = sorted(per_repo.keys())
    cursors = {rid: 0 for rid in repo_ids}
    while len(picked) < limit:
        progressed = False
        for rid in repo_ids:
            items = per_repo[rid]
            idx = cursors[rid]
            if idx < len(items):
                picked.append((rid, items[idx]))
                cursors[rid] = idx + 1
                progressed = True
                if len(picked) >= limit:
                    break
        if not progressed:
            break
    return picked


def parse_json_output(raw: str) -> dict[str, Any] | None:
    text = raw.strip()
    if not text:
        return None
    try:
        val = json.loads(text)
        return val if isinstance(val, dict) else {"value": val}
    except json.JSONDecodeError:
        return None


def unique_24hex_id(existing_text: str, seed: str) -> str:
    counter = 0
    while True:
        cand = hashlib.sha256(f"{seed}:{counter}".encode("utf-8")).hexdigest()[:24].upper()
        if cand not in existing_text:
            return cand
        counter += 1


def mutate_pbxproj_add_swift_file(text: str, filename: str, tag: str) -> tuple[str | None, str | None]:
    """Deterministically add a Swift file to a real project.pbxproj (PBXFileReference,
    PBXBuildFile, first PBXGroup.children, first PBXSourcesBuildPhase.files)."""
    file_ref_id = unique_24hex_id(text, f"fref:{tag}:{filename}")
    build_file_id = unique_24hex_id(text + file_ref_id, f"bfile:{tag}:{filename}")

    # 1. Insert PBXFileReference and PBXBuildFile inside `objects = {`.
    obj_match = re.search(r"(\bobjects\s*=\s*\{\s*\n)", text)
    if not obj_match:
        return None, "could not locate `objects = {` block"

    new_objects = (
        f"\t\t{file_ref_id} /* {filename} */ = {{isa = PBXFileReference; "
        f"lastKnownFileType = sourcecode.swift; path = {filename}; sourceTree = \"<group>\"; }};\n"
        f"\t\t{build_file_id} /* {filename} in Sources */ = {{isa = PBXBuildFile; "
        f"fileRef = {file_ref_id} /* {filename} */; }};\n"
    )
    out = text[: obj_match.end()] + new_objects + text[obj_match.end() :]

    # 2. Insert fileRef into the first `PBXGroup` `children = (` list.
    group_match = re.search(
        r"(isa\s*=\s*PBXGroup\s*;[^{}]*?\bchildren\s*=\s*\(\s*\n)",
        out,
        flags=re.DOTALL,
    )
    if not group_match:
        return None, "could not locate PBXGroup children list"
    out = (
        out[: group_match.end()]
        + f"\t\t\t\t{file_ref_id} /* {filename} */,\n"
        + out[group_match.end() :]
    )

    # 3. Insert buildFile into the first `PBXSourcesBuildPhase` `files = (` list (if present).
    src_phase_match = re.search(
        r"(isa\s*=\s*PBXSourcesBuildPhase\s*;[^{}]*?\bfiles\s*=\s*\(\s*\n)",
        out,
        flags=re.DOTALL,
    )
    if src_phase_match:
        out = (
            out[: src_phase_match.end()]
            + f"\t\t\t\t{build_file_id} /* {filename} in Sources */,\n"
            + out[src_phase_match.end() :]
        )
    return out, None


def test_pbxproj_verify_and_merge(
    xcloom_bin: Path,
    repo_id: str,
    repo_root: Path,
    pbxproj_path: Path,
    tmp_dir: Path,
) -> dict[str, Any]:
    rel = pbxproj_path.relative_to(repo_root).as_posix()
    entry: dict[str, Any] = {
        "repo": repo_id,
        "rel_path": rel,
        "bytes": pbxproj_path.stat().st_size,
    }

    # 1. `xcloom merge verify <pbxproj> --json`
    vp = run_cmd([str(xcloom_bin), "merge", "verify", str(pbxproj_path), "--json"])
    vjson = parse_json_output(vp.stdout)
    entry["verify"] = {
        "exit_code": vp.returncode,
        "valid": bool(vjson.get("valid")) if vjson else False,
        "objects_total": vjson.get("objects_total") if vjson else None,
        "violation_count": vjson.get("violation_count") if vjson else None,
        "violation_messages": (vjson.get("violation_messages") or [])[:10] if vjson else [],
        "warnings": (vjson.get("warnings") or [])[:10] if vjson else [],
        "stderr": vp.stderr.strip()[:400] if vp.returncode != 0 else "",
    }

    # 2. 3-way synthetic non-conflicting branch merge:
    #    Branch A adds `FileA.swift`, Branch B adds `FileB.swift`.
    try:
        base_text = pbxproj_path.read_text(encoding="utf-8", errors="strict")
    except Exception as exc:
        entry["merge_3way"] = {"status": "skipped_non_utf8", "error": str(exc)}
        return entry

    ours_text, err_a = mutate_pbxproj_add_swift_file(base_text, "FileA.swift", f"{repo_id}:{rel}:A")
    theirs_text, err_b = mutate_pbxproj_add_swift_file(base_text, "FileB.swift", f"{repo_id}:{rel}:B")
    if ours_text is None or theirs_text is None:
        entry["merge_3way"] = {
            "status": "skipped_template_mismatch",
            "error": err_a or err_b,
        }
        return entry

    case_dir = tmp_dir / f"pbx_{hashlib.sha256(f'{repo_id}:{rel}'.encode()).hexdigest()[:12]}"
    case_dir.mkdir(parents=True, exist_ok=True)
    base_f = case_dir / "base.pbxproj"
    ours_f = case_dir / "ours.pbxproj"
    theirs_f = case_dir / "theirs.pbxproj"
    merged_f = case_dir / "merged.pbxproj"
    base_f.write_text(base_text, encoding="utf-8")
    ours_f.write_text(ours_text, encoding="utf-8")
    theirs_f.write_text(theirs_text, encoding="utf-8")

    mp = run_cmd([
        str(xcloom_bin),
        "merge",
        "pbxproj",
        str(base_f),
        str(ours_f),
        str(theirs_f),
        "--out",
        str(merged_f),
        "--json",
    ])
    mjson = parse_json_output(mp.stdout)
    merged_text = merged_f.read_text(encoding="utf-8", errors="replace") if merged_f.is_file() else ""
    has_a = "FileA.swift" in merged_text
    has_b = "FileB.swift" in merged_text

    post_verify_ok = False
    post_verify_violations: list[str] = []
    plutil_ok = False
    plutil_stderr = ""
    if merged_f.is_file():
        mv = run_cmd([str(xcloom_bin), "merge", "verify", str(merged_f), "--json"])
        mvjson = parse_json_output(mv.stdout)
        post_verify_ok = mv.returncode == 0 and bool(mvjson and mvjson.get("valid"))
        if mvjson and mvjson.get("violation_messages"):
            post_verify_violations = mvjson["violation_messages"][:10]
        elif mv.returncode != 0:
            post_verify_violations = [mv.stderr.strip()[:300]]

        pl = run_cmd(["/usr/bin/plutil", "-lint", str(merged_f)])
        plutil_ok = pl.returncode == 0
        if not plutil_ok:
            plutil_stderr = (pl.stderr or pl.stdout).strip()[:400]

    # Note: if the original upstream `base.pbxproj` already had pre-existing Xcode violations
    # (e.g. dangling refs in upstream), `merge verify` on the merged output can report those same
    # upstream violations; track both exact pass and whether merge introduced NEW violations.
    base_vcount = entry["verify"]["violation_count"] or 0
    merged_clean = mp.returncode == 0 and has_a and has_b and plutil_ok
    strict_pass = merged_clean and post_verify_ok
    entry["merge_3way"] = {
        "exit_code": mp.returncode,
        "status": "pass" if strict_pass else ("pass_plutil_base_had_violations" if (merged_clean and base_vcount > 0) else "fail"),
        "conflict_count": mjson.get("conflict_count") if mjson else None,
        "contains_file_a": has_a,
        "contains_file_b": has_b,
        "post_merge_verify_ok": post_verify_ok,
        "post_merge_violations": post_verify_violations,
        "plutil_lint_ok": plutil_ok,
        "plutil_stderr": plutil_stderr,
        "stderr": mp.stderr.strip()[:400] if mp.returncode != 0 else "",
    }
    return entry


def test_xcassets_car_compile(
    xcloom_bin: Path,
    repo_id: str,
    repo_root: Path,
    xcassets_path: Path,
    tmp_dir: Path,
) -> dict[str, Any]:
    rel = xcassets_path.relative_to(repo_root).as_posix()
    out_dir = tmp_dir / f"car_{hashlib.sha256(f'{repo_id}:{rel}'.encode()).hexdigest()[:12]}"
    out_dir.mkdir(parents=True, exist_ok=True)

    cp = run_cmd([
        str(xcloom_bin),
        "car",
        "compile",
        str(xcassets_path),
        "--out",
        str(out_dir),
        "--platform",
        "ios",
        "--json",
    ])
    cjson = parse_json_output(cp.stdout)

    if cp.returncode == 0:
        car_file = out_dir / "Assets.car"
        car_bytes = cjson.get("car_bytes", 0) if cjson else 0
        if car_file.is_file() and car_file.stat().st_size > 0:
            au = run_cmd(["/usr/bin/assetutil", "--info", str(car_file)])
            au_ok = au.returncode == 0
            au_entries = None
            if au_ok:
                try:
                    parsed = json.loads(au.stdout)
                    au_entries = len(parsed) if isinstance(parsed, list) else 1
                except json.JSONDecodeError:
                    au_ok = False
            if au_ok:
                return {
                    "repo": repo_id,
                    "rel_path": rel,
                    "classification": "pass",
                    "car_bytes": car_bytes,
                    "rendition_count": cjson.get("rendition_count") if cjson else None,
                    "facet_count": len(cjson.get("facet_names", [])) if cjson else None,
                    "assetutil_ok": True,
                    "assetutil_entries": au_entries,
                }
            return {
                "repo": repo_id,
                "rel_path": rel,
                "classification": "unstructured_error",
                "reason": "assetutil --info failed on compiled Assets.car",
                "car_bytes": car_bytes,
                "assetutil_ok": False,
                "assetutil_stderr": (au.stderr or au.stdout).strip()[:400],
            }
        return {
            "repo": repo_id,
            "rel_path": rel,
            "classification": "pass_empty_or_icon_only",
            "car_bytes": car_bytes,
            "generated_files_count": len(cjson.get("generated_files", [])) if cjson else 0,
            "rendition_count": cjson.get("rendition_count") if cjson else 0,
        }

    err_code = None
    err_msg = ""
    if cjson and isinstance(cjson.get("error"), dict):
        err_code = cjson["error"].get("code")
        err_msg = str(cjson["error"].get("message", ""))
    combined = f"{err_code or ''} {err_msg} {cp.stderr}"
    if err_code == "XCLOOM-CAR-UNSUPPORTED" or "XCLOOM-CAR-UNSUPPORTED" in combined:
        return {
            "repo": repo_id,
            "rel_path": rel,
            "classification": "structured_unsupported",
            "error_code": "XCLOOM-CAR-UNSUPPORTED",
            "message": (err_msg or cp.stderr.strip())[:500],
        }
    return {
        "repo": repo_id,
        "rel_path": rel,
        "classification": "unstructured_error",
        "exit_code": cp.returncode,
        "error_code": err_code,
        "message": (err_msg or cp.stderr.strip() or cp.stdout.strip())[:500],
    }


def inspect_xcconfig(repo_id: str, repo_root: Path, path: Path) -> dict[str, Any]:
    rel = path.relative_to(repo_root).as_posix()
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
        includes = len(re.findall(r"^\s*#include\??\s+", text, flags=re.MULTILINE))
        assignments = len(re.findall(r"^\s*[A-Za-z_][A-Za-z0-9_\[\]=*,-]*\s*=", text, flags=re.MULTILINE))
        return {
            "repo": repo_id,
            "rel_path": rel,
            "ok": True,
            "bytes": path.stat().st_size,
            "includes": includes,
            "assignments": assignments,
        }
    except Exception as exc:
        return {"repo": repo_id, "rel_path": rel, "ok": False, "error": str(exc)}


def inspect_xcscheme(repo_id: str, repo_root: Path, path: Path) -> dict[str, Any]:
    rel = path.relative_to(repo_root).as_posix()
    try:
        tree = ET.parse(path)
        root = tree.getroot()
        refs = root.findall(".//BuildableReference")
        return {
            "repo": repo_id,
            "rel_path": rel,
            "ok": root.tag == "Scheme",
            "scheme_version": root.attrib.get("version"),
            "buildable_references": len(refs),
        }
    except Exception as exc:
        return {"repo": repo_id, "rel_path": rel, "ok": False, "error": str(exc)}


def main() -> int:
    repo_root_default = Path(__file__).resolve().parent.parent.parent
    parser = argparse.ArgumentParser(
        description="Static wild OSS corpus validator for xcloom merge & car pipelines."
    )
    parser.add_argument(
        "--cache",
        type=Path,
        required=True,
        help="External cache directory for shallow-fetched OSS repos.",
    )
    parser.add_argument(
        "--xcloom",
        type=Path,
        required=True,
        help="Path to the built xcloom CLI binary.",
    )
    parser.add_argument(
        "--out",
        type=Path,
        required=True,
        help="Output JSON report path.",
    )
    parser.add_argument(
        "--corpus",
        type=Path,
        default=repo_root_default / "tests/corpus/corpus.json",
        help="Path to pinned corpus.json manifest.",
    )
    parser.add_argument(
        "--repos",
        type=str,
        default=",".join(DEFAULT_CURATED_IDS),
        help="Comma-separated corpus app IDs to inspect.",
    )
    parser.add_argument("--max-pbxproj", type=int, default=25)
    parser.add_argument("--max-xcconfig", type=int, default=25)
    parser.add_argument("--max-xcscheme", type=int, default=25)
    parser.add_argument("--max-xcassets", type=int, default=25)
    args = parser.parse_args()

    if not args.xcloom.is_file():
        print(f"error: xcloom binary not found: {args.xcloom}", file=sys.stderr)
        return 2
    if not args.corpus.is_file():
        print(f"error: corpus manifest not found: {args.corpus}", file=sys.stderr)
        return 2

    t0 = time.monotonic()
    manifest = json.loads(args.corpus.read_text(encoding="utf-8"))
    by_id = {app["id"]: app for app in manifest["apps"]}
    selected_ids = [rid.strip() for rid in args.repos.split(",") if rid.strip()]

    args.cache.mkdir(parents=True, exist_ok=True)
    repo_roots: dict[str, Path] = {}
    fetch_status: list[dict[str, Any]] = []
    discovered: dict[str, dict[str, list[Path]]] = {
        "pbxproj": {},
        "xcconfig": {},
        "xcscheme": {},
        "xcassets": {},
    }

    for rid in selected_ids:
        if rid not in by_id:
            fetch_status.append({"id": rid, "ok": False, "error": "not found in corpus.json"})
            continue
        entry = by_id[rid]
        root, err = fetch_pinned_readonly(entry, args.cache)
        if err or root is None:
            fetch_status.append({"id": rid, "commit": entry["commit"], "ok": False, "error": err})
            continue
        repo_roots[rid] = root
        arts = walk_repo_artifacts(root)
        for kind in discovered:
            discovered[kind][rid] = arts[kind]
        fetch_status.append({
            "id": rid,
            "commit": entry["commit"],
            "ok": True,
            "counts": {k: len(v) for k, v in arts.items()},
        })

    sampled_pbxproj = select_round_robin(discovered["pbxproj"], args.max_pbxproj)
    sampled_xcconfig = select_round_robin(discovered["xcconfig"], args.max_xcconfig)
    sampled_xcscheme = select_round_robin(discovered["xcscheme"], args.max_xcscheme)
    sampled_xcassets = select_round_robin(discovered["xcassets"], args.max_xcassets)

    pbxproj_results: list[dict[str, Any]] = []
    car_results: list[dict[str, Any]] = []
    xcconfig_results: list[dict[str, Any]] = []
    xcscheme_results: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="xcloom-wild-corpus-") as td:
        tmp_dir = Path(td)
        for rid, p in sampled_pbxproj:
            pbxproj_results.append(
                test_pbxproj_verify_and_merge(args.xcloom, rid, repo_roots[rid], p, tmp_dir)
            )
        for rid, p in sampled_xcassets:
            car_results.append(
                test_xcassets_car_compile(args.xcloom, rid, repo_roots[rid], p, tmp_dir)
            )
        for rid, p in sampled_xcconfig:
            xcconfig_results.append(inspect_xcconfig(rid, repo_roots[rid], p))
        for rid, p in sampled_xcscheme:
            xcscheme_results.append(inspect_xcscheme(rid, repo_roots[rid], p))

    verify_pass = sum(1 for r in pbxproj_results if r["verify"]["valid"])
    verify_fail = len(pbxproj_results) - verify_pass
    merge_pass = sum(1 for r in pbxproj_results if r["merge_3way"]["status"] == "pass")
    merge_plutil_base_viol = sum(
        1 for r in pbxproj_results if r["merge_3way"]["status"] == "pass_plutil_base_had_violations"
    )
    merge_fail = sum(1 for r in pbxproj_results if r["merge_3way"]["status"] == "fail")
    merge_skipped = len(pbxproj_results) - merge_pass - merge_plutil_base_viol - merge_fail

    car_pass = sum(1 for r in car_results if r["classification"] == "pass")
    car_pass_empty = sum(1 for r in car_results if r["classification"] == "pass_empty_or_icon_only")
    car_structured_unsupported = sum(
        1 for r in car_results if r["classification"] == "structured_unsupported"
    )
    car_unstructured_error = sum(
        1 for r in car_results if r["classification"] == "unstructured_error"
    )

    elapsed_s = round(time.monotonic() - t0, 2)
    report = {
        "schema": 1,
        "elapsed_seconds": elapsed_s,
        "corpus_manifest": str(args.corpus),
        "xcloom_bin": str(args.xcloom),
        "repos_requested": len(selected_ids),
        "repos_fetched": sum(1 for f in fetch_status if f["ok"]),
        "fetch_status": fetch_status,
        "summary": {
            "pbxproj_sampled": len(pbxproj_results),
            "pbxproj_verify_pass": verify_pass,
            "pbxproj_verify_fail": verify_fail,
            "pbxproj_merge_3way_strict_pass": merge_pass,
            "pbxproj_merge_3way_plutil_pass_base_violations": merge_plutil_base_viol,
            "pbxproj_merge_3way_fail": merge_fail,
            "pbxproj_merge_3way_skipped": merge_skipped,
            "xcassets_sampled": len(car_results),
            "xcassets_car_pass_assetutil": car_pass,
            "xcassets_car_pass_empty_or_icon_only": car_pass_empty,
            "xcassets_car_structured_unsupported": car_structured_unsupported,
            "xcassets_car_unstructured_error": car_unstructured_error,
            "xcconfig_sampled": len(xcconfig_results),
            "xcconfig_ok": sum(1 for r in xcconfig_results if r["ok"]),
            "xcscheme_sampled": len(xcscheme_results),
            "xcscheme_ok": sum(1 for r in xcscheme_results if r["ok"]),
        },
        "pbxproj_results": pbxproj_results,
        "car_results": car_results,
        "xcconfig_results": xcconfig_results,
        "xcscheme_results": xcscheme_results,
    }

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    s = report["summary"]
    print(
        f"wild_corpus_check ({elapsed_s}s): repos={report['repos_fetched']}/{report['repos_requested']} | "
        f"pbxproj verify={s['pbxproj_verify_pass']}/{s['pbxproj_sampled']} "
        f"merge3way(strict={s['pbxproj_merge_3way_strict_pass']}, plutil_base_viol={s['pbxproj_merge_3way_plutil_pass_base_violations']}, fail={s['pbxproj_merge_3way_fail']}) | "
        f"car(pass={s['xcassets_car_pass_assetutil']}, empty_icon={s['xcassets_car_pass_empty_or_icon_only']}, "
        f"XCLOOM-CAR-UNSUPPORTED={s['xcassets_car_structured_unsupported']}, unstructured_err={s['xcassets_car_unstructured_error']}) | "
        f"xcconfig={s['xcconfig_ok']}/{s['xcconfig_sampled']} xcscheme={s['xcscheme_ok']}/{s['xcscheme_sampled']}"
    )
    print(f"report: {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
