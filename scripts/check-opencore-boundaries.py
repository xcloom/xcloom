#!/usr/bin/env python3
"""Enforce XCLoom Open-Core crate dependency and three-tier license boundaries.

    python3 -I scripts/check-opencore-boundaries.py [--root DIR]

Checks:
1. Under `--no-default-features`, none of the 20 open-core crates (or dev-only
   `xcloom-test-support`) transitively depend on closed-source crates
   (`xcloom-server`, `xcloom-linux`, `xcloom-license`, `xcloom-cluster`), including
   dev-dependencies. The only declared edge from an open crate to `xcloom-cluster` is the
   optional dependency behind `xcloom-cli`'s `cluster-worker = ["dep:xcloom-cluster"]`.
2. `xcloom-edge-relay` does not transitively depend on `rusqlite`, `xcloom-cas`, or `xcloom-server`.
3. `xcloom-direct` does not transitively depend on `lzma-rs`, `xcloom-linux`, or `xcloom-server`.
4. Every closed-source crate (`xcloom-server`, `xcloom-linux`, `xcloom-license`,
   `xcloom-cluster`) sets `publish = false`
   and proprietary license metadata (never MIT, Apache-2.0, or FSL).
5. `crates/xcloom-canvas/src/web_ui.rs` gates `include_str!("../ui/` behind
   `#[cfg(feature = "studio-ui")]`.
6. Closed-source features remain disabled under `--no-default-features`.
7. Three-tier license files and Cargo metadata:
   - Tier 1 (`Apache-2.0`): root `LICENSE-APACHE` and `skills/LICENSE-APACHE` exist.
   - Tier 2 (`FSL-1.1-ALv2`): root `LICENSE` (and `LICENSE-FSL-1.1-ALv2`) contain the
     FSL-1.1-ALv2 text, `LICENSE-MIT` is absent, and every open-core crate uses
     `license-file` pointing to root `LICENSE` (never permissive `MIT`).
   - Tier 3 (Proprietary): `xcloom-server`, `xcloom-linux`, `xcloom-license`, and
     `xcloom-cluster` stay `publish = false` with proprietary license metadata.
"""

from __future__ import annotations

import argparse
from collections import deque
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

CLOSED_SOURCE_CRATES = frozenset({
    "xcloom-cluster",
    "xcloom-license",
    "xcloom-server",
    "xcloom-linux",
})

# The one open-crate feature allowed to link the closed cluster crate, and its exact value.
CLUSTER_CRATE = "xcloom-cluster"
CLUSTER_FEATURE_OWNER = "xcloom-cli"
CLUSTER_FEATURE = ("cluster-worker", ["dep:xcloom-cluster"])

CLOSED_SOURCE_FEATURES = frozenset({
    "cloud-server",
    "embedded-server",
    "cluster-worker",
    "linux-cross",
    "studio-ui",
})

DEV_ONLY_OPEN_CORE_CRATES = frozenset({
    "xcloom-test-support",
})

OPEN_CORE_CRATES = (
    "xcloom-core",
    "xcloom-cas",
    "xcloom-asc",
    "xcloom-sign",
    "xcloom-pack",
    "xcloom-car",
    "xcloom-direct",
    "xcloom-edge-relay",
    "xcloom-xray",
    "xcloom-sym",
    "xcloom-sim",
    "xcloom-canvas",
    "xcloom-worker",
    "xcloom-merge",
    "xcloom-feel",
    "xcloom-repro",
    "xcloom-branches",
    "xcloom-sandbox",
    "xcloom-frameworks",
    "xcloom-cli",
)

ALL_OPEN_CORE_CRATES = OPEN_CORE_CRATES + tuple(sorted(DEV_ONLY_OPEN_CORE_CRATES))

FSL_REQUIRED_MARKERS = (
    "Functional Source License, Version 1.1, ALv2 Future License",
    "FSL-1.1-ALv2",
    "## Grant of Future License",
    "Apache License, Version 2.0",
)

# Canonical official Apache-2.0 text (https://www.apache.org/licenses/LICENSE-2.0.txt, 11,358 bytes).
APACHE_2_0_SHA256 = "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30"
# Canonical FSL-1.1-ALv2 template with Copyright 2026 Jin Li (3,738 bytes).
FSL_1_1_ALV2_SHA256 = "d5deb9f08b9a4d95ef881e22ff9843454771c86334ef58e7c613ec78484867da"

APACHE_REQUIRED_MARKERS = (
    "Apache License",
    "Version 2.0, January 2004",
    "9. Accepting Warranty or Additional Liability.",
)


def find_path_to_forbidden(
    start_id: str,
    adj: dict[str, list[str]],
    id_to_name: dict[str, str],
    forbidden: frozenset[str],
) -> list[str] | None:
    """BFS from `start_id` over resolved dependencies; return first path hitting `forbidden`."""
    visited = {start_id}
    queue: deque[tuple[str, list[str]]] = deque([(start_id, [id_to_name[start_id]])])
    while queue:
        cur, path = queue.popleft()
        for nxt in adj.get(cur, ()):
            nxt_name = id_to_name.get(nxt, nxt)
            if nxt_name in forbidden:
                return path + [nxt_name]
            if nxt not in visited:
                visited.add(nxt)
                queue.append((nxt, path + [nxt_name]))
    return None


def private_tool_dirs_in_oss_tree(root: Path) -> list[str]:
    """Every entry under `tools/` is private (hosted-cluster tools); an OSS tree has none."""
    tools = root / "tools"
    if not (tools.exists() or tools.is_symlink()):
        return []
    entries = sorted(p.name for p in tools.iterdir()) if tools.is_dir() else ["tools"]
    return [
        f"ERROR BOUNDARY014: private directory 'tools/{name}' must be absent in --oss-tree"
        for name in (entries or ["(empty)"])
    ]


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Verify open-core crates cannot pull closed-source crates under --no-default-features."
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Repository root directory (defaults to parent of scripts/).",
    )
    parser.add_argument(
        "--oss-tree",
        action="store_true",
        help="Validate a staged public OSS tree where closed-source crates and Studio UI must be absent.",
    )
    args = parser.parse_args()
    root = args.root.resolve()
    oss_tree = args.oss_tree

    proc = subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--no-default-features"],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        print(
            f"ERROR BOUNDARY000: `cargo metadata --format-version 1 --no-default-features` failed:\n{proc.stderr}",
            file=sys.stderr,
        )
        return 1

    meta = json.loads(proc.stdout)
    packages = meta.get("packages", [])
    resolve = meta.get("resolve") or {}
    nodes = resolve.get("nodes", [])

    id_to_name: dict[str, str] = {}
    workspace_by_name: dict[str, dict] = {}
    workspace_ids = set(meta.get("workspace_members", []))

    for pkg in packages:
        pkg_id = pkg["id"]
        pkg_name = pkg["name"]
        id_to_name[pkg_id] = pkg_name
        if pkg_id in workspace_ids:
            workspace_by_name[pkg_name] = pkg

    # Build adjacency maps:
    # - all_adj: every resolved edge (normal, build, dev) under --no-default-features
    # - runtime_adj: non-dev edges (normal + build)
    all_adj: dict[str, list[str]] = {}
    runtime_adj: dict[str, list[str]] = {}
    for node in nodes:
        nid = node["id"]
        all_edges: list[str] = []
        rt_edges: list[str] = []
        deps = node.get("deps")
        if deps is not None:
            for dep in deps:
                dep_id = dep["pkg"]
                all_edges.append(dep_id)
                dep_kinds = dep.get("dep_kinds") or []
                is_runtime = (not dep_kinds) or any(
                    dk.get("kind") != "dev" for dk in dep_kinds
                )
                if is_runtime:
                    rt_edges.append(dep_id)
        else:
            for dep_id in node.get("dependencies", []):
                all_edges.append(dep_id)
                rt_edges.append(dep_id)
        all_adj[nid] = all_edges
        runtime_adj[nid] = rt_edges

    errors: list[str] = []

    # 1. Verify expected workspace crates exist and every workspace crate is classified
    for name in ALL_OPEN_CORE_CRATES:
        if name not in workspace_by_name:
            errors.append(f"ERROR BOUNDARY001: expected open-core workspace crate '{name}' not found")
    if oss_tree:
        for name in sorted(CLOSED_SOURCE_CRATES):
            if name in workspace_by_name or (root / "crates" / name).exists():
                errors.append(
                    f"ERROR BOUNDARY001: closed-source crate '{name}' must be absent in --oss-tree"
                )
        if (root / "crates/xcloom-canvas/ui").exists():
            errors.append(
                "ERROR BOUNDARY001: proprietary Studio UI directory 'crates/xcloom-canvas/ui' must be absent in --oss-tree"
            )
        errors.extend(private_tool_dirs_in_oss_tree(root))
    else:
        for name in sorted(CLOSED_SOURCE_CRATES):
            if name not in workspace_by_name:
                errors.append(f"ERROR BOUNDARY001: expected closed-source workspace crate '{name}' not found")
    known_crates = set(ALL_OPEN_CORE_CRATES) | set(CLOSED_SOURCE_CRATES)
    for name in sorted(set(workspace_by_name) - known_crates):
        errors.append(
            f"ERROR BOUNDARY001: unclassified workspace crate '{name}' must be added to "
            "OPEN_CORE_CRATES, DEV_ONLY_OPEN_CORE_CRATES, or CLOSED_SOURCE_CRATES"
        )

    # 2. Assert no open-core crate reaches any closed-source crate under --no-default-features
    for name in ALL_OPEN_CORE_CRATES:
        pkg = workspace_by_name.get(name)
        if not pkg:
            continue
        chain = find_path_to_forbidden(pkg["id"], all_adj, id_to_name, CLOSED_SOURCE_CRATES)
        if chain is not None:
            errors.append(
                f"ERROR BOUNDARY002: open-core crate '{name}' depends on closed-source crate under "
                f"--no-default-features: {' -> '.join(chain)}"
            )

    # 3. Extra isolation assertions on newly extracted open-core crates
    if "xcloom-edge-relay" in workspace_by_name:
        chain = find_path_to_forbidden(
            workspace_by_name["xcloom-edge-relay"]["id"],
            all_adj,
            id_to_name,
            frozenset({"rusqlite", "xcloom-cas", "xcloom-server"}),
        )
        if chain is not None:
            errors.append(
                f"ERROR BOUNDARY003: 'xcloom-edge-relay' must not depend on rusqlite/xcloom-cas/xcloom-server: "
                f"{' -> '.join(chain)}"
            )

    if "xcloom-direct" in workspace_by_name:
        chain = find_path_to_forbidden(
            workspace_by_name["xcloom-direct"]["id"],
            runtime_adj,
            id_to_name,
            frozenset({"lzma-rs", "xcloom-linux", "xcloom-server"}),
        )
        if chain is not None:
            errors.append(
                f"ERROR BOUNDARY004: 'xcloom-direct' must not depend on lzma-rs/xcloom-linux/xcloom-server: "
                f"{' -> '.join(chain)}"
            )

    # 4. Assert closed-source crates set `publish = false`
    for name in sorted(CLOSED_SOURCE_CRATES):
        pkg = workspace_by_name.get(name)
        if not pkg:
            continue
        publish_val = pkg.get("publish")
        if publish_val != []:
            errors.append(
                f"ERROR BOUNDARY005: closed-source crate '{name}' must set `publish = false` "
                f"(cargo metadata publish={publish_val!r})"
            )
        manifest_path = Path(pkg["manifest_path"])
        manifest_txt = manifest_path.read_text(encoding="utf-8", errors="replace")
        if not re.search(r"(?m)^\s*publish\s*=\s*false\s*$", manifest_txt):
            errors.append(
                f"ERROR BOUNDARY005: {manifest_path.relative_to(root)} missing explicit `publish = false`"
            )

    # 5. Assert xcloom-canvas gates closed-source Studio UI embedding behind `studio-ui`
    web_ui_path = root / "crates/xcloom-canvas/src/web_ui.rs"
    if web_ui_path.is_file():
        web_ui_lines = web_ui_path.read_text(encoding="utf-8", errors="replace").splitlines()
        for idx, line in enumerate(web_ui_lines):
            if 'include_str!("../ui/' in line:
                prev_window = "\n".join(web_ui_lines[max(0, idx - 3) : idx])
                if 'feature = "studio-ui"' not in prev_window:
                    errors.append(
                        f"ERROR BOUNDARY006: crates/xcloom-canvas/src/web_ui.rs:{idx + 1} "
                        'embeds `../ui/` without `#[cfg(feature = "studio-ui")]`'
                    )

    # 6. Assert closed-source features stay disabled in the resolved --no-default-features graph
    forbidden_features_by_crate = {
        "xcloom-canvas": frozenset({"studio-ui"}),
        "xcloom-cli": CLOSED_SOURCE_FEATURES,
    }
    node_features = {node["id"]: set(node.get("features", [])) for node in nodes}
    for crate_name, bad_feats in forbidden_features_by_crate.items():
        pkg = workspace_by_name.get(crate_name)
        if not pkg:
            continue
        active = node_features.get(pkg["id"], set())
        leaked = sorted(active & bad_feats)
        if leaked:
            errors.append(
                f"ERROR BOUNDARY007: '{crate_name}' enabled closed-source feature(s) {leaked} "
                "under --no-default-features"
            )

    # 6b. `xcloom-cluster` is reachable from open crates only through `xcloom-cli`'s optional
    # `cluster-worker = ["dep:xcloom-cluster"]` feature, and `xcloom-worker` declares no
    # closed-source features at all.
    if not oss_tree:
        cluster_edges = 0
        for name in ALL_OPEN_CORE_CRATES:
            pkg = workspace_by_name.get(name)
            if not pkg:
                continue
            for dep in pkg.get("dependencies", []):
                if dep.get("name") != CLUSTER_CRATE:
                    continue
                cluster_edges += 1
                if name != CLUSTER_FEATURE_OWNER or dep.get("kind") is not None or not dep.get("optional"):
                    errors.append(
                        f"ERROR BOUNDARY013: open-core crate '{name}' declares a "
                        f"{dep.get('kind') or 'normal'}{' optional' if dep.get('optional') else ''} "
                        f"dependency on '{CLUSTER_CRATE}'; only '{CLUSTER_FEATURE_OWNER}' may, as an "
                        f"optional dependency behind feature '{CLUSTER_FEATURE[0]}'"
                    )
            if name == CLUSTER_FEATURE_OWNER:
                feats = pkg.get("features", {})
                fname, fvalue = CLUSTER_FEATURE
                if feats.get(fname) != fvalue:
                    errors.append(
                        f"ERROR BOUNDARY013: '{name}' feature '{fname}' must be exactly {fvalue!r} "
                        f"(found {feats.get(fname)!r})"
                    )
                for other, value in feats.items():
                    if other != fname and f"dep:{CLUSTER_CRATE}" in value:
                        errors.append(
                            f"ERROR BOUNDARY013: '{name}' feature '{other}' must not enable "
                            f"'{CLUSTER_CRATE}' (only '{fname}' may)"
                        )
        if cluster_edges == 0:
            errors.append(
                f"ERROR BOUNDARY013: no open-core crate declares '{CLUSTER_CRATE}'; expected "
                f"'{CLUSTER_FEATURE_OWNER}' feature '{CLUSTER_FEATURE[0]}' to link it"
            )
        worker = workspace_by_name.get("xcloom-worker")
        if worker:
            leaked = sorted(set(worker.get("features", {})) & CLOSED_SOURCE_FEATURES)
            if leaked:
                errors.append(
                    f"ERROR BOUNDARY013: 'xcloom-worker' must declare no closed-source features, found {leaked}"
                )

    # 7. Enforce three-tier license architecture (Tier 1 Apache-2.0, Tier 2 FSL-1.1-ALv2, Tier 3 Proprietary)
    root_license = root / "LICENSE"
    root_fsl_copy = root / "LICENSE-FSL-1.1-ALv2"
    root_apache = root / "LICENSE-APACHE"
    skills_apache = root / "skills" / "LICENSE-APACHE"
    legacy_mit = root / "LICENSE-MIT"

    if legacy_mit.exists():
        errors.append(
            "ERROR BOUNDARY008: legacy root LICENSE-MIT must be removed under the FSL-1.1-ALv2 policy"
        )

    if not root_license.is_file():
        errors.append("ERROR BOUNDARY008: root LICENSE (FSL-1.1-ALv2) is missing")
    else:
        root_license_bytes = root_license.read_bytes()
        root_license_txt = root_license_bytes.decode("utf-8", errors="replace")
        for marker in FSL_REQUIRED_MARKERS:
            if marker not in root_license_txt:
                errors.append(
                    f"ERROR BOUNDARY008: root LICENSE missing required FSL-1.1-ALv2 marker {marker!r}"
                )
        actual_fsl_sha = hashlib.sha256(root_license_bytes).hexdigest()
        if actual_fsl_sha != FSL_1_1_ALV2_SHA256:
            errors.append(
                f"ERROR BOUNDARY008: root LICENSE sha256={actual_fsl_sha} does not match verbatim FSL-1.1-ALv2 ({FSL_1_1_ALV2_SHA256})"
            )
        if not root_fsl_copy.is_file():
            errors.append("ERROR BOUNDARY008: root LICENSE-FSL-1.1-ALv2 is missing")
        elif root_fsl_copy.read_bytes() != root_license_bytes:
            errors.append(
                "ERROR BOUNDARY008: root LICENSE-FSL-1.1-ALv2 must match root LICENSE verbatim"
            )

    for apache_path in (root_apache, skills_apache):
        rel = apache_path.relative_to(root)
        if not apache_path.is_file():
            errors.append(f"ERROR BOUNDARY008: required Tier 1 / future license file {rel} is missing")
        else:
            apache_bytes = apache_path.read_bytes()
            apache_txt = apache_bytes.decode("utf-8", errors="replace")
            for marker in APACHE_REQUIRED_MARKERS:
                if marker not in apache_txt:
                    errors.append(
                        f"ERROR BOUNDARY008: {rel} missing required Apache-2.0 marker {marker!r}"
                    )
            actual_apache_sha = hashlib.sha256(apache_bytes).hexdigest()
            if actual_apache_sha != APACHE_2_0_SHA256:
                errors.append(
                    f"ERROR BOUNDARY008: {rel} sha256={actual_apache_sha} does not match verbatim Apache-2.0 ({APACHE_2_0_SHA256})"
                )

    root_cargo = root / "Cargo.toml"
    if root_cargo.is_file():
        root_cargo_txt = root_cargo.read_text(encoding="utf-8", errors="replace")
        if not re.search(r'(?m)^\s*license-file\s*=\s*"LICENSE"\s*$', root_cargo_txt):
            errors.append(
                'ERROR BOUNDARY009: workspace Cargo.toml must set `license-file = "LICENSE"` under [workspace.package]'
            )
        if re.search(r'(?m)^\s*license\s*=', root_cargo_txt):
            errors.append(
                "ERROR BOUNDARY009: workspace Cargo.toml must not set `[workspace.package] license = ...`; use `license-file = \"LICENSE\"`"
            )

    expected_root_license = root_license.resolve()
    for name in ALL_OPEN_CORE_CRATES:
        pkg = workspace_by_name.get(name)
        if not pkg:
            continue
        manifest_path = Path(pkg["manifest_path"])
        rel_manifest = manifest_path.relative_to(root)
        pkg_license = pkg.get("license")
        pkg_license_file = pkg.get("license_file")
        if pkg_license is not None:
            errors.append(
                f"ERROR BOUNDARY010: open-core crate '{name}' ({rel_manifest}) must not set "
                f"SPDX `license = {pkg_license!r}`; inherit `license-file` pointing to root LICENSE"
            )
        if not pkg_license_file:
            errors.append(
                f"ERROR BOUNDARY010: open-core crate '{name}' ({rel_manifest}) missing `license-file` pointing to root LICENSE"
            )
        else:
            resolved_lf = (manifest_path.parent / pkg_license_file).resolve()
            if resolved_lf != expected_root_license:
                errors.append(
                    f"ERROR BOUNDARY010: open-core crate '{name}' ({rel_manifest}) license_file "
                    f"resolves to {resolved_lf}, expected {expected_root_license}"
                )

    forbidden_closed_license_re = re.compile(r"(?i)\b(?:mit|apache(?:-2\.0)?|fsl(?:-[\w.-]+)?)\b")
    for name in sorted(CLOSED_SOURCE_CRATES):
        pkg = workspace_by_name.get(name)
        if not pkg:
            continue
        manifest_path = Path(pkg["manifest_path"])
        rel_manifest = manifest_path.relative_to(root)
        pkg_license = (pkg.get("license") or "").strip()
        pkg_license_file = pkg.get("license_file")
        if pkg_license_file:
            resolved_lf = (manifest_path.parent / pkg_license_file).resolve()
            if resolved_lf in {
                expected_root_license,
                root_fsl_copy.resolve(),
                root_apache.resolve(),
                skills_apache.resolve(),
            }:
                errors.append(
                    f"ERROR BOUNDARY011: closed-source crate '{name}' ({rel_manifest}) must not "
                    f"reference open-core/Apache license file {pkg_license_file!r}"
                )
        if not pkg_license and not pkg_license_file:
            errors.append(
                f"ERROR BOUNDARY011: closed-source crate '{name}' ({rel_manifest}) must declare "
                "proprietary license metadata (e.g. `license = \"LicenseRef-XCLoom-Proprietary\"`)"
            )
        if pkg_license and forbidden_closed_license_re.search(pkg_license):
            errors.append(
                f"ERROR BOUNDARY011: closed-source crate '{name}' ({rel_manifest}) has non-proprietary "
                f"`license = {pkg_license!r}`"
            )
        if pkg_license and not pkg_license.startswith("LicenseRef-"):
            errors.append(
                f"ERROR BOUNDARY011: closed-source crate '{name}' ({rel_manifest}) `license = {pkg_license!r}` "
                "must use a `LicenseRef-*` proprietary identifier"
            )

    # 8. Assert release, packaging, NOTICE, fuzz, Studio UI, and plugin manifests never reference
    # removed LICENSE-MIT or legacy dual MIT licensing, and public releases build with --no-default-features.
    no_legacy_mit_files = (
        "NOTICE",
        ".github/workflows/release.yml",
        "packaging/homebrew/xcloom.rb",
        "fuzz/Cargo.toml",
        ".claude-plugin/marketplace.json",
        ".claude-plugin/plugin.json",
        ".codex-plugin/plugin.json",
        ".cursor-plugin/plugin.json",
    )
    for rel_str in no_legacy_mit_files:
        fpath = root / rel_str
        if not fpath.is_file():
            continue
        txt = fpath.read_text(encoding="utf-8", errors="replace")
        if "LICENSE-MIT" in txt:
            errors.append(
                f"ERROR BOUNDARY012: {rel_str} still references removed LICENSE-MIT"
            )
        if rel_str != "NOTICE" and re.search(
            r'MIT\s+OR\s+Apache-2\.0|Apache-2\.0\s+OR\s+MIT|any_of:\s*\[\s*"MIT"',
            txt,
        ):
            errors.append(
                f"ERROR BOUNDARY012: {rel_str} still declares legacy MIT dual-licensing"
            )

    release_yml = root / ".github/workflows/release.yml"
    if release_yml.is_file():
        rtxt = release_yml.read_text(encoding="utf-8", errors="replace")
        for build_cmd in re.findall(r"(?m)^\s*(?:run:\s*)?(cargo\s+(?:zig)?build\s+[^\n]+)$", rtxt):
            if "--no-default-features" not in build_cmd:
                errors.append(
                    f"ERROR BOUNDARY012: .github/workflows/release.yml build command lacks --no-default-features: {build_cmd.strip()}"
                )
        tar_lines = [line for line in rtxt.splitlines() if "tar -C dist -czf" in line]
        if not tar_lines:
            errors.append("ERROR BOUNDARY012: .github/workflows/release.yml missing tar packaging step")
        else:
            tar_tokens = set(tar_lines[0].split())
            for req_tok in ("LICENSE", "LICENSE-FSL-1.1-ALv2", "LICENSE-APACHE", "skills/LICENSE-APACHE", "NOTICE"):
                if req_tok not in tar_tokens:
                    errors.append(
                        f"ERROR BOUNDARY012: .github/workflows/release.yml tar archive missing {req_tok}"
                    )

    homebrew_rb = root / "packaging/homebrew/xcloom.rb"
    if homebrew_rb.is_file():
        htxt = homebrew_rb.read_text(encoding="utf-8", errors="replace")
        for needle in ('"LICENSE"', '"LICENSE-FSL-1.1-ALv2"', '"LICENSE-APACHE"', '"skills/LICENSE-APACHE"'):
            if needle not in htxt:
                errors.append(
                    f"ERROR BOUNDARY012: packaging/homebrew/xcloom.rb must install {needle}"
                )

    studio_pkg_json = root / "crates/xcloom-canvas/ui/package.json"
    if studio_pkg_json.is_file():
        try:
            spkg = json.loads(studio_pkg_json.read_text(encoding="utf-8", errors="replace"))
            slic = str(spkg.get("license") or "").strip()
            if slic != "UNLICENSED":
                errors.append(
                    f"ERROR BOUNDARY012: crates/xcloom-canvas/ui/package.json must set \"license\": \"UNLICENSED\", found {slic!r}"
                )
        except json.JSONDecodeError as exc:
            errors.append(f"ERROR BOUNDARY012: crates/xcloom-canvas/ui/package.json invalid JSON: {exc}")

    for err in errors:
        print(err, file=sys.stderr)

    if errors:
        print(
            f"check-opencore-boundaries: FAILED with {len(errors)} violation(s)",
            file=sys.stderr,
        )
        return 1

    print(
        f"check-opencore-boundaries: PASS ({len(OPEN_CORE_CRATES)} public open-core crates + "
        f"{len(DEV_ONLY_OPEN_CORE_CRATES)} dev-only helper under FSL-1.1-ALv2, skills/ under Apache-2.0, "
        f"isolated from {len(CLOSED_SOURCE_CRATES)} closed-source publish=false crates)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
