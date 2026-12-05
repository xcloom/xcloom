#!/usr/bin/env python3
"""Live Build & Fallback Gauntlet for XCLoom against external OSS iOS repos and shell fixtures.

Runs the real `xcloom` binary against:
  1. External open-source Apple-platform repositories cloned copy-on-write (`cp -c -R`)
     into an isolated work directory (leaving the source repos directory untouched).
  2. Three generated minimal compilable cross-platform shell fixtures (zero network):
     - `shell-cocoapods`: `.xcworkspace` linking an App `.xcodeproj` + `Pods/Pods.xcodeproj`
       static library target with `Podfile` / `Podfile.lock` / `Pods/Manifest.lock`.
     - `shell-rn`: React Native layout (`package.json`, `ios/App.xcodeproj`).
     - `shell-flutter`: Flutter layout (`pubspec.yaml`, `ios/Runner.xcodeproj`).

For every target:
  - Step A: `xcloom frameworks detect --json` + `xcloom init --no-generate --force --json`.
  - Step B: `xcloom build --local --engine auto --platform <platform> --json` (strictly
    bounded with process-group kill on timeout; tests unassisted auto-detection first,
    then explicit `--scheme` if `init` failed or picked an incompatible scheme).
  - Step C: For every target that produces an `.app`:
    - Warm no-op build timing + engine/cache stats.
    - 1-file Swift body edit: `xcloom hot` (when Direct Engine ran) + incremental build timing.
    - `xcloom preflight <app> --json` (default `app-store` and `development` methods) +
      `xcloom xray <app> --json`, verifying structured JSON output and zero crashes/panics.

Never boots simulators, never touches macOS Keychain, and isolates caches, DerivedData,
and HOME strictly inside `--work-dir`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


# ---------------------------------------------------------------------------
# Process execution with strict timeout + process-group cleanup


@dataclass
class CmdResult:
    argv: list[str]
    cwd: str
    exit_code: int
    timed_out: bool
    wall_seconds: float
    stdout: str
    stderr: str
    json_out: dict[str, Any] | None


def parse_json_loose(raw: str) -> dict[str, Any] | None:
    text = raw.strip()
    if not text:
        return None
    try:
        val = json.loads(text)
        return val if isinstance(val, dict) else {"value": val}
    except json.JSONDecodeError:
        pass
    # Handle cases where non-JSON lines precede a pretty-printed JSON object.
    first_brace = text.find("{")
    last_brace = text.rfind("}")
    if first_brace != -1 and last_brace > first_brace:
        try:
            val = json.loads(text[first_brace : last_brace + 1])
            return val if isinstance(val, dict) else {"value": val}
        except json.JSONDecodeError:
            return None
    return None


def run_isolated_cmd(
    argv: list[str],
    *,
    cwd: Path,
    env: dict[str, str],
    timeout_s: int,
) -> CmdResult:
    t0 = time.monotonic()
    proc = subprocess.Popen(
        argv,
        cwd=str(cwd),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    timed_out = False
    try:
        stdout, stderr = proc.communicate(timeout=timeout_s)
        rc = proc.returncode
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            stdout, stderr = proc.communicate(timeout=3)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            stdout, stderr = proc.communicate()
        rc = -9
    wall = round(time.monotonic() - t0, 3)
    return CmdResult(
        argv=argv,
        cwd=str(cwd),
        exit_code=rc,
        timed_out=timed_out,
        wall_seconds=wall,
        stdout=stdout,
        stderr=stderr,
        json_out=parse_json_loose(stdout),
    )


def build_isolated_env(work_dir: Path, case_id: str) -> dict[str, str]:
    """Construct a clean, host-isolated environment rooted strictly inside `work_dir`."""
    home_dir = work_dir / "home"
    spm_cache_root = work_dir / "spm-cache"
    spm_org_cache = spm_cache_root / "org.swift.swiftpm"
    home_caches = home_dir / "Library" / "Caches"
    home_spm_link = home_caches / "org.swift.swiftpm"
    tmp_dir = work_dir / "tmp"
    cache_dir = work_dir / "cache" / case_id
    dd_dir = work_dir / "dd" / case_id
    global_cas_dir = cache_dir / "global-cas"

    for d in (home_dir, spm_org_cache, home_caches, tmp_dir, cache_dir, dd_dir, global_cas_dir):
        d.mkdir(parents=True, exist_ok=True)
    if not home_spm_link.exists() and not home_spm_link.is_symlink():
        home_spm_link.symlink_to(spm_org_cache)

    env: dict[str, str] = {
        "PATH": "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin",
        "HOME": str(home_dir),
        "TMPDIR": str(tmp_dir),
        "LANG": "en_US.UTF-8",
        "LC_ALL": "en_US.UTF-8",
        "TERM": "dumb",
        "GIT_TERMINAL_PROMPT": "0",
        "XCLOOM_LOCAL_CACHE_DIR": str(cache_dir),
        "XCLOOM_CACHE_DIR": str(cache_dir),
        "XCLOOM_LOCAL_DERIVED_DATA_DIR": str(dd_dir),
        "XCLOOM_GLOBAL_CAS_DIR": str(global_cas_dir),
    }
    for key in ("USER", "LOGNAME", "DEVELOPER_DIR"):
        val = os.environ.get(key)
        if val:
            env[key] = val
    return env


def has_panic(stdout: str, stderr: str) -> bool:
    combined = f"{stdout}\n{stderr}"
    return (
        "panicked at" in combined
        or "RUST_BACKTRACE" in combined
        or "fatal runtime error" in combined
        or "SIGSEGV" in combined
        or "SIGABRT" in combined
    )


def extract_fallback_reason(res: CmdResult) -> str | None:
    if res.json_out:
        fr = res.json_out.get("engine_fallback_reason")
        if isinstance(fr, str) and fr.strip():
            return fr.strip()
    m = re.search(r"engine=auto falling back to xcodebuild:\s*(.+)", res.stderr)
    if m:
        return m.group(1).strip()
    return None


def extract_engine(res: CmdResult, fallback_reason: str | None) -> str:
    if res.json_out:
        eng = res.json_out.get("engine")
        if isinstance(eng, str) and eng.strip():
            return eng.strip()
    if fallback_reason:
        return "xcodebuild"
    if res.exit_code == 0 and res.json_out and res.json_out.get("build_id") == "local_direct":
        return "direct"
    return "failed"


def extract_error_summary(res: CmdResult) -> tuple[str | None, str, list[dict[str, Any]]]:
    code: str | None = None
    msg = ""
    diags: list[dict[str, Any]] = []
    if res.timed_out:
        return "TIMEOUT", f"command timed out after {res.wall_seconds:.1f}s", diags
    if res.json_out:
        err_obj = res.json_out.get("error")
        if isinstance(err_obj, dict):
            code = err_obj.get("code")
            msg = str(err_obj.get("message") or "")
        elif isinstance(err_obj, str):
            msg = err_obj
        raw_diags = res.json_out.get("diagnostics")
        if isinstance(raw_diags, list):
            for d in raw_diags[:15]:
                if isinstance(d, dict):
                    diags.append(d)
    if not msg:
        lines = [ln.strip() for ln in res.stderr.splitlines() if ln.strip()]
        msg = "\n".join(lines[-12:]) if lines else res.stdout.strip()[-600:]
    return code, msg[:2000], diags


# ---------------------------------------------------------------------------
# Deterministic minimal `.xcodeproj` / `.xcworkspace` generator for 3 shells


_BARE_PBX = re.compile(r"^[A-Za-z0-9_$/.:-]+$")


def _pbx_quote(val: Any) -> str:
    s = str(val)
    if s and _BARE_PBX.match(s) and "//" not in s and not s.startswith("."):
        return s
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n") + '"'


def _pbx_render(val: Any, indent: int = 0) -> str:
    pad = "\t" * indent
    if isinstance(val, dict):
        inner = "".join(f"{pad}\t{_pbx_quote(k)} = {_pbx_render(v, indent + 1)};\n" for k, v in val.items())
        return "{\n" + inner + pad + "}"
    if isinstance(val, list):
        inner = "".join(f"{pad}\t{_pbx_render(v, indent + 1)},\n" for v in val)
        return "(\n" + inner + pad + ")"
    return _pbx_quote(val)


def _pbx_id(salt: str, *parts: str) -> str:
    h = hashlib.sha1(("|".join((salt, *parts))).encode("utf-8")).hexdigest()
    return h[:24].upper()


def _write_minimal_xcodeproj(
    proj_dir: Path,
    *,
    project_name: str,
    target_name: str,
    product_kind: str,  # "app" or "static_lib"
    source_files: list[str],
    extra_target_settings: dict[str, Any] | None = None,
    has_assets: bool = False,
    assets_rel: str | None = None,
    scheme_extra_entries: list[tuple[str, str, str, str]] | None = None,
) -> tuple[str, str]:
    """Write a minimal compilable `.xcodeproj` and shared `.xcscheme`.

    Returns `(target_id, product_filename)`.
    """
    salt = f"{project_name}:{target_name}"
    objs: dict[str, dict[str, Any]] = {}

    proj_id = _pbx_id(salt, "project")
    main_group = _pbx_id(salt, "group", "main")
    src_group = _pbx_id(salt, "group", "src")
    products_group = _pbx_id(salt, "group", "products")
    target_id = _pbx_id(salt, "target", target_name)
    product_ref = _pbx_id(salt, "product", target_name)

    if product_kind == "app":
        ptype = "com.apple.product-type.application"
        ftype = "wrapper.application"
        product_filename = f"{target_name}.app"
    elif product_kind == "static_lib":
        ptype = "com.apple.product-type.library.static"
        ftype = "archive.ar"
        product_filename = f"lib{target_name}.a"
    else:
        raise ValueError(f"unsupported product_kind: {product_kind}")

    objs[product_ref] = {
        "isa": "PBXFileReference",
        "explicitFileType": ftype,
        "includeInIndex": "0",
        "path": product_filename,
        "sourceTree": "BUILT_PRODUCTS_DIR",
    }

    src_group_children: list[str] = []
    src_build_files: list[str] = []
    res_build_files: list[str] = []

    for rel in source_files:
        fref = _pbx_id(salt, "file", rel)
        ext = Path(rel).suffix
        ltype = {
            ".swift": "sourcecode.swift",
            ".m": "sourcecode.c.objc",
            ".c": "sourcecode.c.c",
            ".h": "sourcecode.c.h",
        }.get(ext, "text")
        objs[fref] = {
            "isa": "PBXFileReference",
            "lastKnownFileType": ltype,
            "path": rel,
            "sourceTree": "<group>",
        }
        src_group_children.append(fref)
        if ext in (".swift", ".m", ".c"):
            bf = _pbx_id(salt, "bf", rel)
            objs[bf] = {"isa": "PBXBuildFile", "fileRef": fref}
            src_build_files.append(bf)

    if has_assets and assets_rel:
        aref = _pbx_id(salt, "file", assets_rel)
        objs[aref] = {
            "isa": "PBXFileReference",
            "lastKnownFileType": "folder.assetcatalog",
            "path": assets_rel,
            "sourceTree": "<group>",
        }
        src_group_children.append(aref)
        abf = _pbx_id(salt, "bf", assets_rel)
        objs[abf] = {"isa": "PBXBuildFile", "fileRef": aref}
        res_build_files.append(abf)

    objs[src_group] = {
        "isa": "PBXGroup",
        "children": src_group_children,
        "name": target_name,
        "sourceTree": "<group>",
    }
    objs[products_group] = {
        "isa": "PBXGroup",
        "children": [product_ref],
        "name": "Products",
        "sourceTree": "<group>",
    }
    objs[main_group] = {
        "isa": "PBXGroup",
        "children": [src_group, products_group],
        "sourceTree": "<group>",
    }

    phases: list[str] = []
    src_phase = _pbx_id(salt, "phase", "sources")
    objs[src_phase] = {
        "isa": "PBXSourcesBuildPhase",
        "buildActionMask": "2147483647",
        "files": src_build_files,
        "runOnlyForDeploymentPostprocessing": "0",
    }
    phases.append(src_phase)

    fw_phase = _pbx_id(salt, "phase", "frameworks")
    objs[fw_phase] = {
        "isa": "PBXFrameworksBuildPhase",
        "buildActionMask": "2147483647",
        "files": [],
        "runOnlyForDeploymentPostprocessing": "0",
    }
    phases.append(fw_phase)

    if product_kind == "app":
        res_phase = _pbx_id(salt, "phase", "resources")
        objs[res_phase] = {
            "isa": "PBXResourcesBuildPhase",
            "buildActionMask": "2147483647",
            "files": res_build_files,
            "runOnlyForDeploymentPostprocessing": "0",
        }
        phases.append(res_phase)

    base_proj_settings: dict[str, Any] = {
        "ALWAYS_SEARCH_USER_PATHS": "NO",
        "CLANG_ENABLE_MODULES": "YES",
        "CLANG_ENABLE_OBJC_ARC": "YES",
        "IPHONEOS_DEPLOYMENT_TARGET": "17.0",
        "SDKROOT": "iphoneos",
        "SUPPORTED_PLATFORMS": "iphoneos iphonesimulator",
        "SWIFT_VERSION": "5.0",
        "TARGETED_DEVICE_FAMILY": "1,2",
    }
    proj_debug = dict(base_proj_settings)
    proj_debug.update({
        "DEBUG_INFORMATION_FORMAT": "dwarf",
        "ENABLE_TESTABILITY": "YES",
        "GCC_OPTIMIZATION_LEVEL": "0",
        "ONLY_ACTIVE_ARCH": "YES",
        "SWIFT_ACTIVE_COMPILATION_CONDITIONS": "DEBUG",
        "SWIFT_OPTIMIZATION_LEVEL": "-Onone",
    })
    proj_release = dict(base_proj_settings)
    proj_release.update({
        "DEBUG_INFORMATION_FORMAT": "dwarf-with-dsym",
        "ENABLE_NS_ASSERTIONS": "NO",
        "SWIFT_COMPILATION_MODE": "wholemodule",
        "SWIFT_OPTIMIZATION_LEVEL": "-O",
    })

    def add_cfg_list(owner: str, dbg_s: dict[str, Any], rel_s: dict[str, Any]) -> str:
        dbg_id = _pbx_id(salt, "cfg", owner, "Debug")
        rel_id = _pbx_id(salt, "cfg", owner, "Release")
        list_id = _pbx_id(salt, "cfglist", owner)
        objs[dbg_id] = {
            "isa": "XCBuildConfiguration",
            "buildSettings": dict(sorted(dbg_s.items())),
            "name": "Debug",
        }
        objs[rel_id] = {
            "isa": "XCBuildConfiguration",
            "buildSettings": dict(sorted(rel_s.items())),
            "name": "Release",
        }
        objs[list_id] = {
            "isa": "XCConfigurationList",
            "buildConfigurations": [dbg_id, rel_id],
            "defaultConfigurationIsVisible": "0",
            "defaultConfigurationName": "Debug",
        }
        return list_id

    if product_kind == "app":
        t_settings: dict[str, Any] = {
            "CODE_SIGN_STYLE": "Automatic",
            "CURRENT_PROJECT_VERSION": "1",
            "GENERATE_INFOPLIST_FILE": "YES",
            "INFOPLIST_KEY_CFBundleDisplayName": target_name,
            "INFOPLIST_KEY_UIApplicationSupportsIndirectInputEvents": "YES",
            "INFOPLIST_KEY_UILaunchScreen_Generation": "YES",
            "INFOPLIST_KEY_UISupportedInterfaceOrientations": "UIInterfaceOrientationPortrait",
            "LD_RUNPATH_SEARCH_PATHS": "$(inherited) @executable_path/Frameworks",
            "MARKETING_VERSION": "1.0",
            "PRODUCT_BUNDLE_IDENTIFIER": f"dev.xcloom.gauntlet.{target_name.lower()}",
            "PRODUCT_NAME": "$(TARGET_NAME)",
        }
        if has_assets:
            t_settings["ASSETCATALOG_COMPILER_APPICON_NAME"] = "AppIcon"
    else:
        t_settings = {
            "DEFINES_MODULE": "YES",
            "PRODUCT_MODULE_NAME": target_name,
            "PRODUCT_NAME": "$(TARGET_NAME)",
            "SKIP_INSTALL": "YES",
        }
    if extra_target_settings:
        t_settings.update(extra_target_settings)

    target_cfg_list = add_cfg_list(f"target-{target_name}", t_settings, t_settings)
    proj_cfg_list = add_cfg_list("project", proj_debug, proj_release)

    objs[target_id] = {
        "isa": "PBXNativeTarget",
        "buildConfigurationList": target_cfg_list,
        "buildPhases": phases,
        "buildRules": [],
        "dependencies": [],
        "name": target_name,
        "productName": target_name,
        "productReference": product_ref,
        "productType": ptype,
    }
    objs[proj_id] = {
        "isa": "PBXProject",
        "attributes": {"BuildIndependentTargetsInParallel": "1", "LastUpgradeCheck": "1600"},
        "buildConfigurationList": proj_cfg_list,
        "compatibilityVersion": "Xcode 14.0",
        "developmentRegion": "en",
        "hasScannedForEncodings": "0",
        "knownRegions": ["en", "Base"],
        "mainGroup": main_group,
        "productRefGroup": products_group,
        "projectDirPath": "",
        "projectRoot": "",
        "targets": [target_id],
    }

    pbx_doc = {
        "archiveVersion": "1",
        "classes": {},
        "objectVersion": "56",
        "objects": dict(sorted(objs.items())),
        "rootObject": proj_id,
    }
    xcodeproj = proj_dir / f"{project_name}.xcodeproj"
    xcodeproj.mkdir(parents=True, exist_ok=True)
    (xcodeproj / "project.pbxproj").write_text(
        "// !$*UTF8*$!\n" + _pbx_render(pbx_doc, 0) + "\n",
        encoding="utf-8",
    )

    if product_kind == "app":
        schemes_dir = xcodeproj / "xcshareddata" / "xcschemes"
        schemes_dir.mkdir(parents=True, exist_ok=True)
        entries_xml = []
        for bid, bname, bpname, container in scheme_extra_entries or []:
            entries_xml.append(
                f"""         <BuildActionEntry
            buildForTesting = "YES"
            buildForRunning = "YES"
            buildForProfiling = "YES"
            buildForArchiving = "YES"
            buildForAnalyzing = "YES">
            <BuildableReference
               BuildableIdentifier = "primary"
               BlueprintIdentifier = "{bid}"
               BuildableName = "{bname}"
               BlueprintName = "{bpname}"
               ReferencedContainer = "{container}">
            </BuildableReference>
         </BuildActionEntry>"""
            )
        entries_xml.append(
            f"""         <BuildActionEntry
            buildForTesting = "YES"
            buildForRunning = "YES"
            buildForProfiling = "YES"
            buildForArchiving = "YES"
            buildForAnalyzing = "YES">
            <BuildableReference
               BuildableIdentifier = "primary"
               BlueprintIdentifier = "{target_id}"
               BuildableName = "{product_filename}"
               BlueprintName = "{target_name}"
               ReferencedContainer = "container:{project_name}.xcodeproj">
            </BuildableReference>
         </BuildActionEntry>"""
        )
        scheme_xml = f"""<?xml version="1.0" encoding="UTF-8"?>
<Scheme
   LastUpgradeVersion = "1600"
   version = "1.7">
   <BuildAction
      parallelizeBuildables = "NO"
      buildImplicitDependencies = "YES">
      <BuildActionEntries>
{chr(10).join(entries_xml)}
      </BuildActionEntries>
   </BuildAction>
   <LaunchAction
      buildConfiguration = "Debug"
      selectedDebuggerIdentifier = "Xcode.DebuggerFoundation.Debugger.LLDB"
      selectedLauncherIdentifier = "Xcode.DebuggerFoundation.Launcher.LLDB"
      launchStyle = "0"
      useCustomWorkingDirectory = "NO"
      ignoresPersistentStateOnLaunch = "NO"
      debugDocumentVersioning = "YES"
      allowLocationSimulation = "YES">
      <BuildableProductRunnable
         runnableDebuggingMode = "0">
         <BuildableReference
            BuildableIdentifier = "primary"
            BlueprintIdentifier = "{target_id}"
            BuildableName = "{product_filename}"
            BlueprintName = "{target_name}"
            ReferencedContainer = "container:{project_name}.xcodeproj">
         </BuildableReference>
      </BuildableProductRunnable>
   </LaunchAction>
</Scheme>
"""
        (schemes_dir / f"{target_name}.xcscheme").write_text(scheme_xml, encoding="utf-8")

    return target_id, product_filename


def _write_minimal_xcassets(xcassets_dir: Path) -> None:
    (xcassets_dir / "AppIcon.appiconset").mkdir(parents=True, exist_ok=True)
    (xcassets_dir / "Contents.json").write_text(
        json.dumps({"info": {"author": "xcode", "version": 1}}, indent=2) + "\n",
        encoding="utf-8",
    )
    (xcassets_dir / "AppIcon.appiconset" / "Contents.json").write_text(
        json.dumps(
            {
                "images": [{"idiom": "universal", "platform": "ios", "size": "1024x1024"}],
                "info": {"author": "xcode", "version": 1},
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )


def generate_shell_cocoapods(shells_root: Path) -> Path:
    root = shells_root / "shell-cocoapods"
    if root.exists():
        shutil.rmtree(root)
    root.mkdir(parents=True, exist_ok=True)

    podfile_txt = (
        "platform :ios, '17.0'\n"
        "target 'ShellApp' do\n"
        "  use_modular_headers!\n"
        "  pod 'PodHelper', :path => 'Pods/PodHelper'\n"
        "end\n"
    )
    lock_txt = (
        "PODS:\n"
        "  - PodHelper (1.0.0)\n"
        "\n"
        "DEPENDENCIES:\n"
        "  - PodHelper (from `Pods/PodHelper`)\n"
        "\n"
        "SPEC CHECKSUMS:\n"
        "  PodHelper: 0123456789abcdef0123456789abcdef01234567\n"
        "\n"
        "COCOAPODS: 1.16.2\n"
    )
    (root / "Podfile").write_text(podfile_txt, encoding="utf-8")
    (root / "Podfile.lock").write_text(lock_txt, encoding="utf-8")

    pods_dir = root / "Pods"
    pod_src_dir = pods_dir / "PodHelper"
    pod_src_dir.mkdir(parents=True, exist_ok=True)
    (pods_dir / "Manifest.lock").write_text(lock_txt, encoding="utf-8")
    (pod_src_dir / "PodHelper.swift").write_text(
        "public enum PodHelper {\n"
        "    public static func greeting() -> String {\n"
        '        return "hello-from-pod"\n'
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    pod_target_id, pod_product = _write_minimal_xcodeproj(
        pods_dir,
        project_name="Pods",
        target_name="PodHelper",
        product_kind="static_lib",
        source_files=["PodHelper/PodHelper.swift"],
    )

    app_src_dir = root / "ShellApp"
    app_src_dir.mkdir(parents=True, exist_ok=True)
    (app_src_dir / "ShellApp.swift").write_text(
        "import SwiftUI\n"
        "import PodHelper\n"
        "\n"
        "@main\n"
        "struct ShellApp: App {\n"
        "    var body: some Scene {\n"
        "        WindowGroup {\n"
        "            ShellContentView()\n"
        "        }\n"
        "    }\n"
        "}\n"
        "\n"
        "struct ShellContentView: View {\n"
        "    var body: some View {\n"
        "        Text(bannerText())\n"
        "    }\n"
        "\n"
        "    func bannerText() -> String {\n"
        '        let prefix = "pod:"\n'
        "        return prefix + PodHelper.greeting()\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    _write_minimal_xcassets(app_src_dir / "Assets.xcassets")
    _write_minimal_xcodeproj(
        root,
        project_name="ShellApp",
        target_name="ShellApp",
        product_kind="app",
        source_files=["ShellApp/ShellApp.swift"],
        has_assets=True,
        assets_rel="ShellApp/Assets.xcassets",
        extra_target_settings={
            "LIBRARY_SEARCH_PATHS": "$(inherited) $(BUILT_PRODUCTS_DIR)",
            "OTHER_LDFLAGS": "$(inherited) -lPodHelper",
            "SWIFT_INCLUDE_PATHS": "$(inherited) $(BUILT_PRODUCTS_DIR)",
        },
        scheme_extra_entries=[
            (pod_target_id, pod_product, "PodHelper", "container:Pods/Pods.xcodeproj"),
        ],
    )

    ws_dir = root / "ShellApp.xcworkspace"
    ws_dir.mkdir(parents=True, exist_ok=True)
    (ws_dir / "contents.xcworkspacedata").write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<Workspace version = "1.0">\n'
        '   <FileRef location = "group:ShellApp.xcodeproj">\n'
        "   </FileRef>\n"
        '   <FileRef location = "group:Pods/Pods.xcodeproj">\n'
        "   </FileRef>\n"
        "</Workspace>\n",
        encoding="utf-8",
    )
    return root


def generate_shell_rn(shells_root: Path) -> Path:
    root = shells_root / "shell-rn"
    if root.exists():
        shutil.rmtree(root)
    root.mkdir(parents=True, exist_ok=True)

    (root / "package.json").write_text(
        json.dumps(
            {
                "name": "shell-rn",
                "version": "1.0.0",
                "private": True,
                "dependencies": {
                    "react": "19.0.0",
                    "react-native": "0.79.0",
                },
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    (root / "package-lock.json").write_text(
        json.dumps({"name": "shell-rn", "lockfileVersion": 3, "packages": {}}, indent=2) + "\n",
        encoding="utf-8",
    )
    nm = root / "node_modules"
    nm.mkdir(parents=True, exist_ok=True)
    (nm / ".package-lock.json").write_text(
        json.dumps({"name": "shell-rn", "lockfileVersion": 3, "packages": {}}, indent=2) + "\n",
        encoding="utf-8",
    )

    ios_dir = root / "ios"
    app_src_dir = ios_dir / "App"
    app_src_dir.mkdir(parents=True, exist_ok=True)
    (app_src_dir / "App.swift").write_text(
        "import SwiftUI\n"
        "\n"
        "@main\n"
        "struct RNHostApp: App {\n"
        "    var body: some Scene {\n"
        "        WindowGroup {\n"
        "            RNRootView()\n"
        "        }\n"
        "    }\n"
        "}\n"
        "\n"
        "struct RNRootView: View {\n"
        "    var body: some View {\n"
        "        Text(statusLabel())\n"
        "    }\n"
        "\n"
        "    func statusLabel() -> String {\n"
        '        return "rn-shell-ready"\n'
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    _write_minimal_xcassets(app_src_dir / "Assets.xcassets")
    _write_minimal_xcodeproj(
        ios_dir,
        project_name="App",
        target_name="App",
        product_kind="app",
        source_files=["App/App.swift"],
        has_assets=True,
        assets_rel="App/Assets.xcassets",
    )
    return root


def generate_shell_flutter(shells_root: Path) -> Path:
    root = shells_root / "shell-flutter"
    if root.exists():
        shutil.rmtree(root)
    root.mkdir(parents=True, exist_ok=True)

    (root / "pubspec.yaml").write_text(
        "name: shell_flutter\n"
        "description: Minimal compilable Flutter iOS shell fixture.\n"
        "version: 1.0.0+1\n"
        "environment:\n"
        "  sdk: '>=3.5.0 <4.0.0'\n"
        "dependencies:\n"
        "  flutter:\n"
        "    sdk: flutter\n",
        encoding="utf-8",
    )
    (root / "pubspec.lock").write_text("# Generated by pub\npackages: {}\n", encoding="utf-8")

    ios_dir = root / "ios"
    flutter_dir = ios_dir / "Flutter"
    flutter_dir.mkdir(parents=True, exist_ok=True)
    (flutter_dir / "Generated.xcconfig").write_text(
        "FLUTTER_BUILD_NAME=1.0.0\nFLUTTER_BUILD_NUMBER=1\n",
        encoding="utf-8",
    )
    runner_src_dir = ios_dir / "Runner"
    runner_src_dir.mkdir(parents=True, exist_ok=True)
    (runner_src_dir / "RunnerApp.swift").write_text(
        "import SwiftUI\n"
        "\n"
        "@main\n"
        "struct RunnerApp: App {\n"
        "    var body: some Scene {\n"
        "        WindowGroup {\n"
        "            RunnerRootView()\n"
        "        }\n"
        "    }\n"
        "}\n"
        "\n"
        "struct RunnerRootView: View {\n"
        "    var body: some View {\n"
        "        Text(engineBanner())\n"
        "    }\n"
        "\n"
        "    func engineBanner() -> String {\n"
        '        return "flutter-shell-ready"\n'
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    _write_minimal_xcassets(runner_src_dir / "Assets.xcassets")
    _write_minimal_xcodeproj(
        ios_dir,
        project_name="Runner",
        target_name="Runner",
        product_kind="app",
        source_files=["Runner/RunnerApp.swift"],
        has_assets=True,
        assets_rel="Runner/Assets.xcassets",
    )
    return root


# ---------------------------------------------------------------------------
# Target specifications


@dataclass
class GauntletCase:
    case_id: str
    kind: str  # "oss" | "shell"
    repo_name: str
    subdir: str
    platform: str
    expected_scheme: str
    edit_swift_candidates: list[str] = field(default_factory=list)
    notes: str = ""


DEFAULT_SHELL_CASES: list[GauntletCase] = [
    GauntletCase(
        case_id="shell-cocoapods",
        kind="shell",
        repo_name="shell-cocoapods",
        subdir=".",
        platform="ios-simulator",
        expected_scheme="ShellApp",
        edit_swift_candidates=["ShellApp/ShellApp.swift"],
        notes="Minimal .xcworkspace linking ShellApp.xcodeproj + Pods/Pods.xcodeproj static lib",
    ),
    GauntletCase(
        case_id="shell-rn",
        kind="shell",
        repo_name="shell-rn",
        subdir=".",
        platform="ios-simulator",
        expected_scheme="App",
        edit_swift_candidates=["ios/App/App.swift"],
        notes="Minimal React Native layout (package.json + ios/App.xcodeproj)",
    ),
    GauntletCase(
        case_id="shell-flutter",
        kind="shell",
        repo_name="shell-flutter",
        subdir=".",
        platform="ios-simulator",
        expected_scheme="Runner",
        edit_swift_candidates=["ios/Runner/RunnerApp.swift"],
        notes="Minimal Flutter layout (pubspec.yaml + ios/Runner.xcodeproj)",
    ),
]

DEFAULT_OSS_CASES: list[GauntletCase] = [
    GauntletCase(
        case_id="apple-food-truck-ios",
        kind="oss",
        repo_name="apple-food-truck",
        subdir=".",
        platform="ios-simulator",
        expected_scheme="Food Truck",
        edit_swift_candidates=["App/FoodTruckApp.swift", "App/Navigation/ContentView.swift"],
        notes="Apple Food Truck multiplatform app (iOS Simulator)",
    ),
    GauntletCase(
        case_id="apple-food-truck-macos",
        kind="oss",
        repo_name="apple-food-truck",
        subdir=".",
        platform="macos",
        expected_scheme="Food Truck",
        edit_swift_candidates=["App/FoodTruckApp.swift", "App/Navigation/ContentView.swift"],
        notes="Apple Food Truck multiplatform app (macOS)",
    ),
    GauntletCase(
        case_id="icecubes",
        kind="oss",
        repo_name="icecubes",
        subdir=".",
        platform="ios-simulator",
        expected_scheme="IceCubesApp",
        edit_swift_candidates=["IceCubesApp/App/IceCubesApp.swift"],
        notes="IceCubes Mastodon client (Xcode + local/remote SPM packages)",
    ),
    GauntletCase(
        case_id="netnewswire-ios",
        kind="oss",
        repo_name="netnewswire",
        subdir=".",
        platform="ios-simulator",
        expected_scheme="NetNewsWire-iOS",
        edit_swift_candidates=["iOS/AppDelegate.swift", "iOS/SceneDelegate.swift"],
        notes="NetNewsWire RSS reader (iOS Simulator scheme)",
    ),
    GauntletCase(
        case_id="netnewswire-macos",
        kind="oss",
        repo_name="netnewswire",
        subdir=".",
        platform="macos",
        expected_scheme="NetNewsWire",
        edit_swift_candidates=["Mac/AppDelegate.swift"],
        notes="NetNewsWire RSS reader (macOS scheme)",
    ),
    GauntletCase(
        case_id="swiftfin",
        kind="oss",
        repo_name="swiftfin",
        subdir=".",
        platform="ios-simulator",
        expected_scheme="Swiftfin",
        edit_swift_candidates=["Swiftfin/App/SwiftfinApp.swift"],
        notes="Swiftfin Jellyfin client (SwiftUI + SwiftfinMacros + remote SPM)",
    ),
    GauntletCase(
        case_id="wikipedia-ios",
        kind="oss",
        repo_name="wikipedia-ios",
        subdir=".",
        platform="ios-simulator",
        expected_scheme="Wikipedia",
        edit_swift_candidates=["Wikipedia/Code/AppDelegate.swift"],
        notes="Wikipedia iOS app (large mixed Swift/ObjC project + local/remote SPM)",
    ),
    GauntletCase(
        case_id="firefox-ios-root",
        kind="oss",
        repo_name="firefox-ios",
        subdir=".",
        platform="ios-simulator",
        expected_scheme="Firefox",
        notes="Firefox iOS monorepo root (contains root Package.swift + nested Client.xcodeproj)",
    ),
    GauntletCase(
        case_id="firefox-ios-sample-component-library",
        kind="oss",
        repo_name="firefox-ios",
        subdir="SampleComponentLibraryApp",
        platform="ios-simulator",
        expected_scheme="SampleComponentLibraryApp",
        edit_swift_candidates=["SampleComponentLibraryApp/AppDelegate.swift"],
        notes="Firefox iOS SampleComponentLibraryApp standalone subproject",
    ),
    GauntletCase(
        case_id="firefox-ios-client",
        kind="oss",
        repo_name="firefox-ios",
        subdir="firefox-ios",
        platform="ios-simulator",
        expected_scheme="Firefox",
        notes="Firefox iOS main Client.xcodeproj inside firefox-ios/ subdirectory",
    ),
    GauntletCase(
        case_id="home-assistant-ios",
        kind="oss",
        repo_name="home-assistant-ios",
        subdir=".",
        platform="ios-simulator",
        expected_scheme="App-Debug",
        notes="Home Assistant iOS (Xcode + SPM + SwiftGen/BuildTools)",
    ),
    GauntletCase(
        case_id="kickstarter-ios",
        kind="oss",
        repo_name="kickstarter-ios",
        subdir=".",
        platform="ios-simulator",
        expected_scheme="Kickstarter iOS",
        notes="Kickstarter iOS (Xcode + local/remote SPM + GraphQL/Secrets)",
    ),
    GauntletCase(
        case_id="element-ios",
        kind="oss",
        repo_name="element-ios",
        subdir=".",
        platform="ios-simulator",
        expected_scheme="Riot",
        notes="Element iOS (CocoaPods Podfile + XcodeGen project.yml + partial Riot.xcworkspace)",
    ),
    GauntletCase(
        case_id="signal-ios",
        kind="oss",
        repo_name="signal-ios",
        subdir=".",
        platform="ios-simulator",
        expected_scheme="Signal",
        notes="Signal iOS (Signal.xcworkspace + BinaryDependencies + Makefile/codegen)",
    ),
]


# ---------------------------------------------------------------------------
# 1-file body-only Swift edit helper


_FUNC_BODY_RE = re.compile(
    r"(func\s+[A-Za-z_][A-Za-z0-9_]*\s*\([^{}\n]*\)[^{}\n]*\{\n)",
    flags=re.MULTILINE,
)
_VIEW_BODY_RE = re.compile(
    r"(var\s+body\s*:\s*some\s+View\s*\{\n)",
    flags=re.MULTILINE,
)


def find_editable_swift_file(
    target_root: Path,
    candidates: list[str],
) -> tuple[Path, str, str] | None:
    """Locate a Swift source file belonging to the app target and prepare a body-only edit.

    Returns `(swift_file, original_text, mutated_text)` or `None`.
    """
    ordered: list[Path] = []
    for rel in candidates:
        p = target_root / rel
        if p.is_file():
            ordered.append(p)

    if not ordered:
        skip = {".git", "Pods", "Carthage", "DerivedData", "Tests", "UITests", "BuildTools", "Tools", "Scripts", "node_modules"}
        for dp, dns, fns in os.walk(target_root):
            dns[:] = [d for d in sorted(dns) if d not in skip and not d.endswith("Tests")]
            for fn in sorted(fns):
                if fn.endswith(".swift") and not fn.endswith("Tests.swift") and fn != "Package.swift":
                    ordered.append(Path(dp) / fn)
                    if len(ordered) >= 40:
                        break
            if len(ordered) >= 40:
                break

    for path in ordered:
        try:
            orig = path.read_text(encoding="utf-8")
        except Exception:
            continue
        m = _FUNC_BODY_RE.search(orig)
        if m:
            # Pure body-only statement inside an existing function: preserves type/ABI layout for `xcloom hot`.
            inject = "        let _xcloomGauntletBodyEdit = 1; _ = _xcloomGauntletBodyEdit\n"
            mutated = orig[: m.end()] + inject + orig[m.end() :]
            return path, orig, mutated
        m2 = _VIEW_BODY_RE.search(orig)
        if m2:
            inject = "        let _ = 1\n"
            mutated = orig[: m2.end()] + inject + orig[m2.end() :]
            return path, orig, mutated
    return None


# ---------------------------------------------------------------------------
# Per-case gauntlet execution


def clone_repo_cow(src_repo: Path, dst_repo: Path) -> None:
    if dst_repo.exists():
        shutil.rmtree(dst_repo)
    dst_repo.parent.mkdir(parents=True, exist_ok=True)
    # APFS copy-on-write clone on macOS (`cp -c -R`), fallback to shutil.copytree if non-APFS.
    p = subprocess.run(["/bin/cp", "-c", "-R", str(src_repo), str(dst_repo)], capture_output=True, text=True)
    if p.returncode != 0:
        shutil.copytree(src_repo, dst_repo, symlinks=True)


def run_preflight_and_xray(
    xcloom_bin: Path,
    app_path: Path,
    *,
    cwd: Path,
    env: dict[str, str],
    timeout_s: int,
) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for method in ("app-store", "development"):
        pf = run_isolated_cmd(
            [str(xcloom_bin), "preflight", str(app_path), "--method", method, "--json"],
            cwd=cwd,
            env=env,
            timeout_s=min(timeout_s, 120),
        )
        pj = pf.json_out or {}
        issues = pj.get("issues") if isinstance(pj.get("issues"), list) else []
        err_count = sum(1 for f in issues if isinstance(f, dict) and f.get("severity") == "error")
        warn_count = sum(1 for f in issues if isinstance(f, dict) and f.get("severity") == "warning")
        out[f"preflight_{method.replace('-', '_')}"] = {
            "exit_code": pf.exit_code,
            "wall_seconds": pf.wall_seconds,
            "json_valid": pf.json_out is not None,
            "panic": has_panic(pf.stdout, pf.stderr),
            "ok": pj.get("ok"),
            "checks_passed": pj.get("checks_passed"),
            "error_count": err_count,
            "warning_count": warn_count,
            "sample_issue_codes": [
                f.get("code") for f in issues[:8] if isinstance(f, dict)
            ],
            "sample_issues": issues[:6],
            "stderr_tail": pf.stderr.strip()[-400:] if pf.stderr.strip() else "",
        }

    xr = run_isolated_cmd(
        [str(xcloom_bin), "xray", str(app_path), "--json"],
        cwd=cwd,
        env=env,
        timeout_s=min(timeout_s, 120),
    )
    xj = xr.json_out or {}
    xrep = xj.get("report") if isinstance(xj.get("report"), dict) else {}
    binaries = xrep.get("binaries") if isinstance(xrep.get("binaries"), list) else []
    insights = xrep.get("insights") if isinstance(xrep.get("insights"), list) else []
    out["xray"] = {
        "exit_code": xr.exit_code,
        "wall_seconds": xr.wall_seconds,
        "json_valid": xr.json_out is not None and bool(xrep),
        "panic": has_panic(xr.stdout, xr.stderr),
        "uncompressed_bytes": xrep.get("uncompressed_bytes"),
        "compressed_bytes": xrep.get("compressed_bytes"),
        "binaries_count": len(binaries),
        "insights_count": len(insights),
        "elapsed_ms_reported": xrep.get("elapsed_ms"),
        "stderr_tail": xr.stderr.strip()[-400:] if xr.stderr.strip() else "",
    }
    return out


def summarize_build_cmd(res: CmdResult) -> dict[str, Any]:
    fb = extract_fallback_reason(res)
    engine = extract_engine(res, fb)
    err_code, err_msg, diags = extract_error_summary(res)
    j = res.json_out or {}
    app_path = j.get("app_path") if isinstance(j.get("app_path"), str) else None
    app_exists = bool(app_path and Path(app_path).exists())
    return {
        "cmd": res.argv,
        "exit_code": res.exit_code,
        "timed_out": res.timed_out,
        "wall_seconds": res.wall_seconds,
        "panic": has_panic(res.stdout, res.stderr),
        "json_valid": res.json_out is not None,
        "status": j.get("status") or ("timeout" if res.timed_out else "failed"),
        "engine": engine,
        "engine_requested": j.get("engine_requested"),
        "engine_fallback_reason": fb,
        "scheme": j.get("scheme"),
        "platform": j.get("platform"),
        "app_path": app_path,
        "app_exists": app_exists,
        "cache_hits": j.get("cache_hits"),
        "cache_misses": j.get("cache_misses"),
        "total_seconds_reported": j.get("total_seconds"),
        "phase_timings_ms": j.get("phase_timings_ms"),
        "framework_env_warnings": j.get("framework_env_warnings"),
        "error_code": err_code,
        "error_message": err_msg if res.exit_code != 0 else "",
        "diagnostics": diags,
        "stderr_tail": res.stderr.strip()[-1200:] if res.stderr.strip() else "",
    }


def run_case(
    case: GauntletCase,
    *,
    xcloom_bin: Path,
    repos_dir: Path,
    work_dir: Path,
    timeout_s: int,
) -> dict[str, Any]:
    print(f"\n=== [{case.case_id}] ({case.kind}, platform={case.platform}) ===", flush=True)
    env = build_isolated_env(work_dir, case.case_id)

    if case.kind == "shell":
        shells_root = work_dir / "shells"
        shells_root.mkdir(parents=True, exist_ok=True)
        if case.case_id == "shell-cocoapods":
            clone_root = generate_shell_cocoapods(shells_root)
        elif case.case_id == "shell-rn":
            clone_root = generate_shell_rn(shells_root)
        elif case.case_id == "shell-flutter":
            clone_root = generate_shell_flutter(shells_root)
        else:
            raise ValueError(f"unknown shell case: {case.case_id}")
        target_root = clone_root
    else:
        src_repo = repos_dir / case.repo_name
        if not src_repo.is_dir():
            return {
                "case_id": case.case_id,
                "kind": case.kind,
                "error": f"source repo not found: {src_repo}",
                "skipped": True,
            }
        clone_root = work_dir / "clones" / case.case_id
        t_cp = time.monotonic()
        clone_repo_cow(src_repo, clone_root)
        print(f"  cloned CoW in {time.monotonic() - t_cp:.2f}s -> {clone_root}", flush=True)
        target_root = (clone_root / case.subdir).resolve() if case.subdir != "." else clone_root

    record: dict[str, Any] = {
        "case_id": case.case_id,
        "kind": case.kind,
        "repo_name": case.repo_name,
        "subdir": case.subdir,
        "platform": case.platform,
        "expected_scheme": case.expected_scheme,
        "notes": case.notes,
        "target_root": str(target_root),
    }

    # Step A1: `xcloom frameworks detect --json`
    fw_res = run_isolated_cmd(
        [str(xcloom_bin), "frameworks", "detect", "--repo", str(target_root), "--json"],
        cwd=target_root,
        env=env,
        timeout_s=60,
    )
    record["frameworks_detect"] = {
        "exit_code": fw_res.exit_code,
        "wall_seconds": fw_res.wall_seconds,
        "panic": has_panic(fw_res.stdout, fw_res.stderr),
        "json": fw_res.json_out,
        "stderr_tail": fw_res.stderr.strip()[-400:] if fw_res.stderr.strip() else "",
    }
    fw_j = fw_res.json_out or {}
    fw_kind = fw_j.get("framework")
    missing_prereqs = (fw_j.get("detection") or {}).get("missing_prerequisites") or []
    print(f"  frameworks detect: rc={fw_res.exit_code} framework={fw_kind} missing_prereqs={len(missing_prereqs)}", flush=True)

    # Step A2: `xcloom init --no-generate --force --json`
    init_res = run_isolated_cmd(
        [str(xcloom_bin), "init", "--no-generate", "--force", "--json", "--repo", str(target_root)],
        cwd=target_root,
        env=env,
        timeout_s=60,
    )
    init_j = init_res.json_out or {}
    detected_scheme = init_j.get("scheme") if init_res.exit_code == 0 else None
    auto_scheme_mismatch = detected_scheme != case.expected_scheme
    record["init"] = {
        "exit_code": init_res.exit_code,
        "wall_seconds": init_res.wall_seconds,
        "panic": has_panic(init_res.stdout, init_res.stderr),
        "json": init_res.json_out,
        "detected_scheme": detected_scheme,
        "auto_scheme_mismatch": auto_scheme_mismatch,
        "stderr_tail": init_res.stderr.strip()[-600:] if init_res.stderr.strip() else "",
    }
    print(
        f"  init: rc={init_res.exit_code} workspace={init_j.get('workspace')} "
        f"project={init_j.get('project')} scheme={detected_scheme} "
        f"(expected={case.expected_scheme}, mismatch={auto_scheme_mismatch})",
        flush=True,
    )

    # Step B: Cold build (`--local --engine auto`)
    # If `init` failed OR picked a different scheme than expected, test the unassisted command first
    # when `init` succeeded with a mismatched scheme, or record why `--scheme` override was needed.
    use_explicit_scheme = False
    if init_res.exit_code != 0 or auto_scheme_mismatch:
        # First probe unassisted build behavior ONLY if init wrote a mismatched scheme on a quick probe
        # or always record unassisted build attempt on mismatch when repo is quick? Better: run unassisted
        # dry-run or real build? Actually, if init succeeded with a DIFFERENT scheme (e.g., NetNewsWire macOS
        # scheme on ios-simulator), running unassisted build catches real UX bugs! Let's run unassisted
        # `build --dry-run` first to record what unassisted build resolves, and if init succeeded with
        # wrong scheme on ios-simulator, also test with `--scheme <expected_scheme>`.
        dry_unassisted = run_isolated_cmd(
            [
                str(xcloom_bin),
                "build",
                "--local",
                "--engine",
                "auto",
                "--platform",
                case.platform,
                "--dry-run",
                "--json",
                "--repo",
                str(target_root),
            ],
            cwd=target_root,
            env=env,
            timeout_s=60,
        )
        record["unassisted_dry_run"] = {
            "exit_code": dry_unassisted.exit_code,
            "wall_seconds": dry_unassisted.wall_seconds,
            "json": dry_unassisted.json_out,
            "stderr_tail": dry_unassisted.stderr.strip()[-600:] if dry_unassisted.stderr.strip() else "",
        }
        use_explicit_scheme = True

    build_argv = [
        str(xcloom_bin),
        "build",
        "--local",
        "--engine",
        "auto",
        "--platform",
        case.platform,
        "--json",
        "--repo",
        str(target_root),
    ]
    if use_explicit_scheme and case.expected_scheme:
        build_argv.extend(["--scheme", case.expected_scheme])

    print(f"  cold build: {' '.join(build_argv)}", flush=True)
    cold_res = run_isolated_cmd(build_argv, cwd=target_root, env=env, timeout_s=timeout_s)
    cold_sum = summarize_build_cmd(cold_res)
    cold_sum["explicit_scheme_override"] = use_explicit_scheme
    record["cold_build"] = cold_sum
    print(
        f"  cold result: rc={cold_sum['exit_code']} timed_out={cold_sum['timed_out']} "
        f"wall={cold_sum['wall_seconds']}s engine={cold_sum['engine']} "
        f"fallback={cold_sum['engine_fallback_reason']} app_exists={cold_sum['app_exists']}",
        flush=True,
    )
    if cold_sum["exit_code"] != 0:
        first_err = (cold_sum["error_message"] or "").splitlines()[:3]
        print(f"    error: {' | '.join(first_err)}", flush=True)

    # Step C: If cold build succeeded and produced an `.app`, run warm + 1-file edit + hot + preflight + xray
    if cold_sum["exit_code"] == 0 and cold_sum["app_exists"] and cold_sum["app_path"]:
        app_path = Path(cold_sum["app_path"])

        # C1: Warm no-op build
        print("  warm no-op build...", flush=True)
        warm_res = run_isolated_cmd(build_argv, cwd=target_root, env=env, timeout_s=timeout_s)
        warm_sum = summarize_build_cmd(warm_res)
        record["warm_build"] = warm_sum
        print(
            f"  warm result: rc={warm_sum['exit_code']} wall={warm_sum['wall_seconds']}s "
            f"engine={warm_sum['engine']} fallback={warm_sum['engine_fallback_reason']} "
            f"hits={warm_sum['cache_hits']} misses={warm_sum['cache_misses']}",
            flush=True,
        )

        # C2: 1-file Swift body edit -> `xcloom hot` (if Direct Engine ran on cold or warm) + incremental build
        edit_info = find_editable_swift_file(target_root, case.edit_swift_candidates)
        if edit_info is not None:
            swift_path, orig_src, mutated_src = edit_info
            rel_swift = swift_path.relative_to(target_root).as_posix()
            try:
                swift_path.write_text(mutated_src, encoding="utf-8")

                ran_direct = (
                    (cold_sum["exit_code"] == 0 and cold_sum["engine"] == "direct")
                    or (warm_sum["exit_code"] == 0 and warm_sum["engine"] == "direct")
                )
                if ran_direct:
                    hot_argv = [
                        str(xcloom_bin),
                        "hot",
                        "--local",
                        "--engine",
                        "direct",
                        "--platform",
                        case.platform,
                        "--repo",
                        str(target_root),
                        "--file",
                        str(swift_path),
                        "--json",
                    ]
                    if use_explicit_scheme and case.expected_scheme:
                        hot_argv.extend(["--scheme", case.expected_scheme])
                    print(f"  hot patch ({rel_swift})...", flush=True)
                    hot_res = run_isolated_cmd(hot_argv, cwd=target_root, env=env, timeout_s=min(timeout_s, 120))
                    hj = hot_res.json_out or {}
                    record["hot_patch"] = {
                        "edited_file": rel_swift,
                        "exit_code": hot_res.exit_code,
                        "wall_seconds": hot_res.wall_seconds,
                        "panic": has_panic(hot_res.stdout, hot_res.stderr),
                        "json_valid": hot_res.json_out is not None,
                        "requires_full_rebuild": hj.get("requires_full_rebuild"),
                        "rebuild_reason": hj.get("rebuild_reason"),
                        "dylib_bytes": hj.get("dylib_bytes"),
                        "compile_ms": hj.get("compile_ms"),
                        "link_ms": hj.get("link_ms"),
                        "sign_ms": hj.get("sign_ms"),
                        "total_seconds_reported": hj.get("total_seconds"),
                        "error_message": (hot_res.stderr.strip() or hot_res.stdout.strip())[-600:]
                        if hot_res.exit_code != 0
                        else "",
                    }
                    print(
                        f"  hot result: rc={hot_res.exit_code} wall={hot_res.wall_seconds}s "
                        f"full_rebuild={hj.get('requires_full_rebuild')} dylib_bytes={hj.get('dylib_bytes')}",
                        flush=True,
                    )

                print(f"  incremental 1-file edit build ({rel_swift})...", flush=True)
                inc_res = run_isolated_cmd(build_argv, cwd=target_root, env=env, timeout_s=timeout_s)
                inc_sum = summarize_build_cmd(inc_res)
                inc_sum["edited_file"] = rel_swift
                record["incremental_build"] = inc_sum
                print(
                    f"  incremental result: rc={inc_sum['exit_code']} wall={inc_sum['wall_seconds']}s "
                    f"engine={inc_sum['engine']} hits={inc_sum['cache_hits']} misses={inc_sum['cache_misses']}",
                    flush=True,
                )
                if inc_sum["exit_code"] == 0 and inc_sum["app_exists"] and inc_sum["app_path"]:
                    app_path = Path(inc_sum["app_path"])
            finally:
                swift_path.write_text(orig_src, encoding="utf-8")
        else:
            record["incremental_build"] = {"skipped": True, "reason": "no editable Swift function body located"}

        # C3: `xcloom preflight` + `xcloom xray`
        print(f"  preflight & xray on {app_path.name}...", flush=True)
        record["inspection"] = run_preflight_and_xray(
            xcloom_bin,
            app_path,
            cwd=target_root,
            env=env,
            timeout_s=timeout_s,
        )
        ins = record["inspection"]
        print(
            f"  preflight(app-store): rc={ins['preflight_app_store']['exit_code']} "
            f"json={ins['preflight_app_store']['json_valid']} errs={ins['preflight_app_store']['error_count']} "
            f"warns={ins['preflight_app_store']['warning_count']} | "
            f"xray: rc={ins['xray']['exit_code']} json={ins['xray']['json_valid']} "
            f"wall={ins['xray']['wall_seconds']}s",
            flush=True,
        )

    return record


# ---------------------------------------------------------------------------
# Summary Markdown rendering


def render_markdown_summary(report: dict[str, Any]) -> str:
    lines: list[str] = [
        "# XCLoom OSS Live Build & Fallback Gauntlet Report",
        "",
        f"- **xcloom binary**: `{report['xcloom_bin']}` (`{report['xcloom_version']}`)",
        f"- **Xcode**: `{report['xcode_version']}`",
        f"- **Per-command timeout**: `{report['timeout_seconds']}s`",
        f"- **Total wall time**: `{report['elapsed_seconds']}s`",
        "",
        "## Timings & Engine Summary",
        "",
        "| Case | Platform | Init Scheme | Expected | Cold (s) | Cold Engine | Warm (s) | Warm Engine | 1-File Inc (s) | Hot `.dylib` (s) | Preflight JSON | X-Ray (s) |",
        "|------|----------|-------------|----------|----------|-------------|----------|-------------|----------------|------------------|----------------|-----------|",
    ]

    for r in report["cases"]:
        if r.get("skipped"):
            lines.append(f"| `{r['case_id']}` | - | SKIPPED | - | - | {r.get('error', '')} | - | - | - | - | - | - |")
            continue
        init_s = r.get("init", {}).get("detected_scheme") or f"ERR({r.get('init', {}).get('exit_code')})"
        exp_s = r.get("expected_scheme", "")
        cb = r.get("cold_build", {})
        wb = r.get("warm_build", {})
        ib = r.get("incremental_build", {})
        hp = r.get("hot_patch", {})
        ins = r.get("inspection", {})

        c_wall = f"{cb.get('wall_seconds')}s" + (" (FAIL)" if cb.get("exit_code") != 0 else "")
        if cb.get("timed_out"):
            c_wall = f"TIMEOUT({cb.get('wall_seconds')}s)"
        w_wall = f"{wb.get('wall_seconds')}s" if wb else "-"
        i_wall = f"{ib.get('wall_seconds')}s" if (ib and not ib.get("skipped")) else "-"
        h_wall = f"{hp.get('wall_seconds')}s" if hp else "-"
        pf_as = ins.get("preflight_app_store") if ins else None
        pf_txt = (
            f"rc={pf_as['exit_code']} json={pf_as['json_valid']} e={pf_as['error_count']} w={pf_as['warning_count']}"
            if pf_as
            else "-"
        )
        xr = ins.get("xray") if ins else None
        xr_txt = f"rc={xr['exit_code']} {xr['wall_seconds']}s" if xr else "-"

        lines.append(
            f"| `{r['case_id']}` | `{r['platform']}` | `{init_s}` | `{exp_s}` | "
            f"{c_wall} | `{cb.get('engine', '-')}` | {w_wall} | `{wb.get('engine', '-') if wb else '-'}` | "
            f"{i_wall} | {h_wall} | {pf_txt} | {xr_txt} |"
        )

    lines.extend(["", "## Fallback Reasons Observed", ""])
    fb_rows = []
    for r in report["cases"]:
        for stage in ("cold_build", "warm_build", "incremental_build"):
            st = r.get(stage)
            if isinstance(st, dict) and st.get("engine_fallback_reason"):
                fb_rows.append((r["case_id"], stage, st["engine_fallback_reason"]))
    if fb_rows:
        for cid, stg, reason in fb_rows:
            lines.append(f"- `{cid}` ({stg}): {reason}")
    else:
        lines.append("- None observed.")

    lines.extend(["", "## Failures & Errors", ""])
    any_fail = False
    for r in report["cases"]:
        cb = r.get("cold_build", {})
        if cb and cb.get("exit_code") != 0:
            any_fail = True
            lines.append(f"### `{r['case_id']}` (`rc={cb.get('exit_code')}`, `timed_out={cb.get('timed_out')}`)")
            if cb.get("engine_fallback_reason"):
                lines.append(f"- Fallback reason: `{cb['engine_fallback_reason']}`")
            if cb.get("error_code"):
                lines.append(f"- Error code: `{cb['error_code']}`")
            lines.append("```text")
            lines.append((cb.get("error_message") or cb.get("stderr_tail") or "(no output)")[:1500])
            lines.append("```")
            lines.append("")
    if not any_fail:
        lines.append("All cases built cleanly.")

    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Entry point


def main() -> int:
    default_xcloom = shutil.which("xcloom") or str(Path.home() / ".local" / "bin" / "xcloom")
    default_repos = os.environ.get("XCLOOM_OSS_REPOS_DIR", "repos")
    default_work = os.environ.get(
        "XCLOOM_GAUNTLET_WORK_DIR",
        str(Path(tempfile.gettempdir()) / "xcloom-oss-live-gauntlet"),
    )

    parser = argparse.ArgumentParser(
        description="Run live XCLoom builds against external OSS iOS repos and cross-platform shell fixtures."
    )
    parser.add_argument(
        "--repos-dir",
        type=Path,
        default=Path(default_repos),
        help="Directory containing external OSS repo clones (read-only; APFS CoW cloned into work-dir).",
    )
    parser.add_argument(
        "--work-dir",
        type=Path,
        default=Path(default_work),
        help="Isolated working directory for clones, shells, caches, DerivedData, and SPM cache.",
    )
    parser.add_argument(
        "--xcloom-bin",
        type=Path,
        default=Path(default_xcloom),
        help="Path to the compiled xcloom CLI binary.",
    )
    parser.add_argument(
        "--report-json",
        type=Path,
        default=None,
        help="Output JSON report path (defaults to <work-dir>/live_gauntlet_report.json).",
    )
    parser.add_argument(
        "--report-md",
        type=Path,
        default=None,
        help="Output Markdown summary path (defaults to <work-dir>/live_gauntlet_report.md).",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=240,
        help="Strict per-command timeout in seconds (process group killed on expiry).",
    )
    parser.add_argument(
        "--only",
        type=str,
        default="",
        help="Comma-separated list of case IDs to run (defaults to all shells + all 10 OSS repos).",
    )
    parser.add_argument("--skip-shells", action="store_true", help="Skip generated shell fixtures.")
    parser.add_argument("--skip-repos", action="store_true", help="Skip external OSS repos.")
    parser.add_argument(
        "--clean-intermediates",
        action="store_true",
        help="Delete <work-dir>/clones and <work-dir>/dd after writing reports.",
    )
    args = parser.parse_args()

    xcloom_bin = args.xcloom_bin.expanduser().resolve()
    if not xcloom_bin.is_file():
        print(f"error: xcloom binary not found: {xcloom_bin}", file=sys.stderr)
        return 2

    work_dir = args.work_dir.expanduser().resolve()
    work_dir.mkdir(parents=True, exist_ok=True)
    repos_dir = args.repos_dir.expanduser().resolve()

    report_json = (args.report_json or (work_dir / "live_gauntlet_report.json")).expanduser().resolve()
    report_md = (args.report_md or (work_dir / "live_gauntlet_report.md")).expanduser().resolve()

    cases: list[GauntletCase] = []
    if not args.skip_shells:
        cases.extend(DEFAULT_SHELL_CASES)
    if not args.skip_repos:
        cases.extend(DEFAULT_OSS_CASES)

    if args.only.strip():
        wanted = {c.strip() for c in args.only.split(",") if c.strip()}
        cases = [c for c in cases if c.case_id in wanted]
        if not cases:
            print(f"error: --only matched no cases: {sorted(wanted)}", file=sys.stderr)
            return 2

    xc_ver_p = subprocess.run(["/usr/bin/xcodebuild", "-version"], capture_output=True, text=True)
    xcode_version = " / ".join(ln.strip() for ln in xc_ver_p.stdout.splitlines() if ln.strip())
    xl_ver_p = subprocess.run([str(xcloom_bin), "--version"], capture_output=True, text=True)
    xcloom_version = xl_ver_p.stdout.strip()

    t_all = time.monotonic()
    results: list[dict[str, Any]] = []
    partial_path = work_dir / "live_gauntlet_report.partial.json"
    for case in cases:
        results.append(
            run_case(
                case,
                xcloom_bin=xcloom_bin,
                repos_dir=repos_dir,
                work_dir=work_dir,
                timeout_s=args.timeout,
            )
        )
        partial_path.write_text(json.dumps({"cases": results}, indent=2) + "\n", encoding="utf-8")

    elapsed_all = round(time.monotonic() - t_all, 2)
    report: dict[str, Any] = {
        "schema": 1,
        "elapsed_seconds": elapsed_all,
        "xcloom_bin": str(xcloom_bin),
        "xcloom_version": xcloom_version,
        "xcode_version": xcode_version,
        "timeout_seconds": args.timeout,
        "cases_total": len(results),
        "cases_built": sum(
            1 for r in results if r.get("cold_build", {}).get("exit_code") == 0 and r.get("cold_build", {}).get("app_exists")
        ),
        "cases_direct_cold": sum(1 for r in results if r.get("cold_build", {}).get("engine") == "direct"),
        "cases_xcodebuild_fallback_cold": sum(
            1 for r in results if r.get("cold_build", {}).get("engine") == "xcodebuild"
        ),
        "cases_panicked": sum(
            1
            for r in results
            if any(
                isinstance(r.get(k), dict) and r[k].get("panic")
                for k in ("frameworks_detect", "init", "cold_build", "warm_build", "incremental_build", "hot_patch")
            )
            or any(
                isinstance(v, dict) and v.get("panic")
                for v in (r.get("inspection") or {}).values()
            )
        ),
        "cases": results,
    }

    report_json.parent.mkdir(parents=True, exist_ok=True)
    report_json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    report_md.parent.mkdir(parents=True, exist_ok=True)
    report_md.write_text(render_markdown_summary(report), encoding="utf-8")

    print(
        f"\nGauntlet complete in {elapsed_all}s: built={report['cases_built']}/{report['cases_total']} "
        f"(direct_cold={report['cases_direct_cold']}, xcodebuild_fallback_cold={report['cases_xcodebuild_fallback_cold']}, "
        f"panics={report['cases_panicked']})",
        flush=True,
    )
    print(f"JSON report: {report_json}", flush=True)
    print(f"MD report:   {report_md}", flush=True)

    if args.clean_intermediates:
        for sub in ("clones", "dd"):
            p = work_dir / sub
            if p.exists():
                shutil.rmtree(p, ignore_errors=True)
        print("Cleaned intermediates (clones/, dd/).", flush=True)

    return 0


if __name__ == "__main__":
    sys.exit(main())
