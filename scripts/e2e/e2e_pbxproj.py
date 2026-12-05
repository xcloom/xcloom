"""Deterministic `.xcodeproj` writer for E2E fixtures (no XcodeGen required).

Supports exactly what the fixture shapes need: application and app-extension
targets, Swift/C sources, Core Data models (`.xcdatamodeld`), asset catalogs,
storyboards/xibs (Base.lproj variant groups), localized `.strings`, privacy
manifests, local Swift packages, extension embedding and one shared scheme.
Object IDs are SHA-1 derived so the same spec always yields byte-identical
projects (the project-generator skip check relies on that).
"""

from __future__ import annotations

import hashlib
import os
import re

SOURCE_EXT = {".swift", ".m", ".c", ".mm", ".cpp"}
FILE_TYPES = {
    ".swift": "sourcecode.swift",
    ".m": "sourcecode.c.objc",
    ".c": "sourcecode.c.c",
    ".h": "sourcecode.c.h",
    ".xcassets": "folder.assetcatalog",
    ".storyboard": "file.storyboard",
    ".xib": "file.xib",
    ".strings": "text.plist.strings",
    ".xcstrings": "text.json.xcstrings",
    ".xcprivacy": "text.xml",
    ".json": "text.json",
    ".png": "image.png",
    ".plist": "text.plist.xml",
    ".entitlements": "text.plist.entitlements",
    ".xcdatamodel": "wrapper.xcdatamodel",
}
PRODUCT_TYPES = {
    "app": ("com.apple.product-type.application", "wrapper.application", ".app"),
    "widget": ("com.apple.product-type.app-extension", "wrapper.app-extension", ".appex"),
}
_BARE = re.compile(r"^[A-Za-z0-9_$/.:-]+$")


def _q(value) -> str:
    s = str(value)
    if s and _BARE.match(s) and "//" not in s and not s.startswith("."):
        return s
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n") + '"'


class _Ids:
    def __init__(self, salt: str):
        self.salt = salt

    def __call__(self, *key) -> str:
        h = hashlib.sha1((self.salt + "|" + "|".join(map(str, key))).encode()).hexdigest()
        return h[:24].upper()


def _render(value, indent: int) -> str:
    pad = "\t" * indent
    if isinstance(value, dict):
        inner = "".join(f"{pad}\t{_q(k)} = {_render(v, indent + 1)};\n" for k, v in value.items())
        return "{\n" + inner + pad + "}"
    if isinstance(value, list):
        inner = "".join(f"{pad}\t{_render(v, indent + 1)},\n" for v in value)
        return "(\n" + inner + pad + ")"
    return _q(value)


def _walk(root: str, rel: str):
    """Yield sorted directory entries, treating bundle-like dirs as leaves."""
    full = os.path.join(root, rel)
    for name in sorted(os.listdir(full)):
        if name.startswith("."):
            continue
        yield name, os.path.join(rel, name) if rel else name


def write_project(fixture_dir: str, spec) -> str:
    """Write `<spec.project_name>.xcodeproj` into `fixture_dir`; return its path."""
    ids = _Ids(spec.project_name)
    objs: dict[str, dict] = {}
    proj_id = ids("project")
    main_group = ids("group", "")
    products_group = ids("group", "__products")
    target_ids = {t.name: ids("target", t.name) for t in spec.targets}
    product_refs = {t.name: ids("product", t.name) for t in spec.targets}
    # file ref id -> role, per target membership
    target_sources: dict[str, list[str]] = {t.name: [] for t in spec.targets}
    target_resources: dict[str, list[str]] = {t.name: [] for t in spec.targets}
    excluded = set()
    for t in spec.targets:
        for p in (t.info_plist, t.entitlements):
            if p:
                excluded.add(os.path.normpath(p))

    def owner_of(rel: str):
        for t in spec.targets:
            for d in t.sources:
                d = os.path.normpath(d)
                if rel == d or rel.startswith(d + os.sep):
                    return t.name
        return None

    def add_member(owner, ref_id, ext):
        if owner is None:
            return
        if ext in SOURCE_EXT or ext == ".xcdatamodeld":
            target_sources[owner].append(ref_id)
        elif ext not in (".h", ".entitlements", ".plist"):
            target_resources[owner].append(ref_id)

    def build_group(rel: str, gid: str, name: str | None):
        children = []
        variant_groups: dict[str, dict] = {}
        for entry, child_rel in _walk(fixture_dir, rel):
            full = os.path.join(fixture_dir, child_rel)
            ext = os.path.splitext(entry)[1]
            if entry.endswith(".xcodeproj") or entry in ("project.yml", ".xcloom.json"):
                continue
            if rel == "" and entry in spec.package_paths_top:
                ref = ids("pkgref", entry)
                objs[ref] = {"isa": "PBXFileReference", "lastKnownFileType": "wrapper", "path": entry, "sourceTree": "<group>"}
                children.append(ref)
                continue
            if os.path.normpath(child_rel) in excluded:
                ref = ids("file", child_rel)
                objs[ref] = {"isa": "PBXFileReference", "lastKnownFileType": FILE_TYPES.get(ext, "text"), "path": entry, "sourceTree": "<group>"}
                children.append(ref)
                continue
            if entry.endswith(".lproj") and os.path.isdir(full):
                region = entry[: -len(".lproj")]
                for leaf in sorted(os.listdir(full)):
                    vg = variant_groups.setdefault(leaf, {"regions": []})
                    vg["regions"].append((region, os.path.join(entry, leaf)))
                continue
            if ext == ".xcdatamodeld":
                vid = ids("versiongroup", child_rel)
                kids = []
                current = None
                for m in sorted(os.listdir(full)):
                    if m.endswith(".xcdatamodel"):
                        mid = ids("file", os.path.join(child_rel, m))
                        objs[mid] = {"isa": "PBXFileReference", "lastKnownFileType": "wrapper.xcdatamodel", "path": m, "sourceTree": "<group>"}
                        kids.append(mid)
                        current = mid
                objs[vid] = {"isa": "XCVersionGroup", "children": kids, "currentVersion": current, "path": entry, "sourceTree": "<group>", "versionGroupType": "wrapper.xcdatamodel"}
                children.append(vid)
                add_member(owner_of(child_rel), vid, ".xcdatamodeld")
                continue
            if os.path.isdir(full) and ext not in (".xcassets",):
                sub = ids("group", child_rel)
                build_group(child_rel, sub, None)
                objs[sub]["path"] = entry
                children.append(sub)
                continue
            ref = ids("file", child_rel)
            objs[ref] = {"isa": "PBXFileReference", "lastKnownFileType": FILE_TYPES.get(ext, "text"), "path": entry, "sourceTree": "<group>"}
            children.append(ref)
            add_member(owner_of(child_rel), ref, ext)
        for leaf, info in sorted(variant_groups.items()):
            vgid = ids("variant", rel, leaf)
            kids = []
            for region, path in info["regions"]:
                fid = ids("file", rel, path)
                objs[fid] = {"isa": "PBXFileReference", "lastKnownFileType": FILE_TYPES.get(os.path.splitext(leaf)[1], "text"), "name": region, "path": path, "sourceTree": "<group>"}
                kids.append(fid)
            objs[vgid] = {"isa": "PBXVariantGroup", "children": kids, "name": leaf, "sourceTree": "<group>"}
            children.append(vgid)
            add_member(owner_of(os.path.join(rel, info["regions"][0][1])), vgid, ".strings")
        group = {"isa": "PBXGroup", "children": children, "sourceTree": "<group>"}
        if name:
            group["name"] = name
        objs[gid] = group

    build_group("", main_group, None)
    objs[main_group]["children"].append(products_group)
    objs[products_group] = {"isa": "PBXGroup", "children": [product_refs[t.name] for t in spec.targets], "name": "Products", "sourceTree": "<group>"}

    pkg_refs = {}
    for pname, ppath in spec.packages.items():
        pid = ids("localpkg", pname)
        objs[pid] = {"isa": "XCLocalSwiftPackageReference", "relativePath": ppath}
        pkg_refs[pname] = pid

    def config_list(owner: str, debug: dict, release: dict) -> str:
        dbg, rel = ids("cfg", owner, "Debug"), ids("cfg", owner, "Release")
        objs[dbg] = {"isa": "XCBuildConfiguration", "buildSettings": dict(sorted(debug.items())), "name": "Debug"}
        objs[rel] = {"isa": "XCBuildConfiguration", "buildSettings": dict(sorted(release.items())), "name": "Release"}
        lid = ids("cfglist", owner)
        objs[lid] = {"isa": "XCConfigurationList", "buildConfigurations": [dbg, rel], "defaultConfigurationIsVisible": "0", "defaultConfigurationName": "Release"}
        return lid

    for t in spec.targets:
        ptype, ftype, suffix = PRODUCT_TYPES[t.kind]
        objs[product_refs[t.name]] = {"isa": "PBXFileReference", "explicitFileType": ftype, "includeInIndex": "0", "path": t.name + suffix, "sourceTree": "BUILT_PRODUCTS_DIR"}
        src_files = []
        for ref in target_sources[t.name]:
            bid = ids("bf", t.name, ref)
            objs[bid] = {"isa": "PBXBuildFile", "fileRef": ref}
            src_files.append(bid)
        res_files = []
        for ref in target_resources[t.name]:
            bid = ids("bf", t.name, ref)
            objs[bid] = {"isa": "PBXBuildFile", "fileRef": ref}
            res_files.append(bid)
        fw_files, pkg_deps = [], []
        for pname, product in t.package_products:
            dep = ids("pkgdep", t.name, product)
            objs[dep] = {"isa": "XCSwiftPackageProductDependency", "package": pkg_refs[pname], "productName": product}
            pkg_deps.append(dep)
            bid = ids("bf", t.name, "pkg", product)
            objs[bid] = {"isa": "PBXBuildFile", "productRef": dep}
            fw_files.append(bid)
        phases = []
        for kind, files in (("PBXSourcesBuildPhase", src_files), ("PBXFrameworksBuildPhase", fw_files), ("PBXResourcesBuildPhase", res_files)):
            pid = ids("phase", t.name, kind)
            objs[pid] = {"isa": kind, "buildActionMask": "2147483647", "files": files, "runOnlyForDeploymentPostprocessing": "0"}
            phases.append(pid)
        deps = []
        if t.embeds:
            emb_files = []
            for ext_name in t.embeds:
                bid = ids("bf", t.name, "embed", ext_name)
                objs[bid] = {"isa": "PBXBuildFile", "fileRef": product_refs[ext_name], "settings": {"ATTRIBUTES": ["RemoveHeadersOnCopy"]}}
                emb_files.append(bid)
                proxy = ids("proxy", t.name, ext_name)
                objs[proxy] = {"isa": "PBXContainerItemProxy", "containerPortal": proj_id, "proxyType": "1", "remoteGlobalIDString": target_ids[ext_name], "remoteInfo": ext_name}
                dep = ids("dep", t.name, ext_name)
                objs[dep] = {"isa": "PBXTargetDependency", "target": target_ids[ext_name], "targetProxy": proxy}
                deps.append(dep)
            pid = ids("phase", t.name, "embed")
            objs[pid] = {"isa": "PBXCopyFilesBuildPhase", "buildActionMask": "2147483647", "dstPath": "", "dstSubfolderSpec": "13", "files": emb_files, "name": "Embed Foundation Extensions", "runOnlyForDeploymentPostprocessing": "0"}
            phases.append(pid)
        settings = dict(t.settings)
        if t.info_plist:
            settings["INFOPLIST_FILE"] = t.info_plist
        if t.entitlements:
            settings["CODE_SIGN_ENTITLEMENTS"] = t.entitlements
        lid = config_list("target-" + t.name, settings, settings)
        target = {
            "isa": "PBXNativeTarget",
            "buildConfigurationList": lid,
            "buildPhases": phases,
            "buildRules": [],
            "dependencies": deps,
            "name": t.name,
            "productName": t.name,
            "productReference": product_refs[t.name],
            "productType": ptype,
        }
        if pkg_deps:
            target["packageProductDependencies"] = pkg_deps
        objs[target_ids[t.name]] = target

    proj_list = config_list("project", spec.project_settings("Debug"), spec.project_settings("Release"))
    project = {
        "isa": "PBXProject",
        "attributes": {"BuildIndependentTargetsInParallel": "1", "LastSwiftUpdateCheck": "1600", "LastUpgradeCheck": "1600"},
        "buildConfigurationList": proj_list,
        "compatibilityVersion": "Xcode 14.0",
        "developmentRegion": "en",
        "hasScannedForEncodings": "0",
        "knownRegions": ["en", "Base", "zh-Hans"],
        "mainGroup": main_group,
        "productRefGroup": products_group,
        "projectDirPath": "",
        "projectRoot": "",
        "targets": [target_ids[t.name] for t in spec.targets],
    }
    if pkg_refs:
        project["packageReferences"] = list(pkg_refs.values())
    objs[proj_id] = project

    body = "// !$*UTF8*$!\n{\n\tarchiveVersion = 1;\n\tclasses = {\n\t};\n\tobjectVersion = 60;\n\tobjects = {\n"
    by_isa: dict[str, list[str]] = {}
    for oid, obj in objs.items():
        by_isa.setdefault(obj["isa"], []).append(oid)
    for isa in sorted(by_isa):
        body += f"\n/* Begin {isa} section */\n"
        for oid in sorted(by_isa[isa]):
            body += f"\t\t{oid} = {_render(objs[oid], 2)};\n"
        body += f"/* End {isa} section */\n"
    body += f"\t}};\n\trootObject = {proj_id};\n}}\n"

    proj_dir = os.path.join(fixture_dir, spec.project_name + ".xcodeproj")
    os.makedirs(os.path.join(proj_dir, "xcshareddata", "xcschemes"), exist_ok=True)
    _write_if_changed(os.path.join(proj_dir, "project.pbxproj"), body)
    app = spec.targets[0]
    _write_if_changed(
        os.path.join(proj_dir, "xcshareddata", "xcschemes", spec.scheme + ".xcscheme"),
        scheme_xml(target_ids[app.name], app.name, spec.project_name),
    )
    return proj_dir


def scheme_xml(blueprint: str, target: str, project: str) -> str:
    ref = (
        f'<BuildableReference BuildableIdentifier = "primary" BlueprintIdentifier = "{blueprint}" '
        f'BuildableName = "{target}.app" BlueprintName = "{target}" '
        f'ReferencedContainer = "container:{project}.xcodeproj"></BuildableReference>'
    )
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<Scheme LastUpgradeVersion = "1600" version = "1.7">
   <BuildAction parallelizeBuildables = "YES" buildImplicitDependencies = "YES">
      <BuildActionEntries>
         <BuildActionEntry buildForTesting = "YES" buildForRunning = "YES" buildForProfiling = "YES" buildForArchiving = "YES" buildForAnalyzing = "YES">
            {ref}
         </BuildActionEntry>
      </BuildActionEntries>
   </BuildAction>
   <TestAction buildConfiguration = "Debug" selectedDebuggerIdentifier = "Xcode.DebuggerFoundation.Debugger.LLDB" selectedLauncherIdentifier = "Xcode.DebuggerFoundation.Launcher.LLDB" shouldUseLaunchSchemeArgsEnv = "YES"></TestAction>
   <LaunchAction buildConfiguration = "Debug" selectedDebuggerIdentifier = "Xcode.DebuggerFoundation.Debugger.LLDB" selectedLauncherIdentifier = "Xcode.DebuggerFoundation.Launcher.LLDB" launchStyle = "0" useCustomWorkingDirectory = "NO" ignoresPersistentStateOnLaunch = "NO" debugDocumentVersioning = "YES" debugServiceExtension = "internal" allowLocationSimulation = "YES">
      <BuildableProductRunnable runnableDebuggingMode = "0">
         {ref}
      </BuildableProductRunnable>
   </LaunchAction>
   <ProfileAction buildConfiguration = "Release" shouldUseLaunchSchemeArgsEnv = "YES" savedToolIdentifier = "" useCustomWorkingDirectory = "NO" debugDocumentVersioning = "YES"></ProfileAction>
   <AnalyzeAction buildConfiguration = "Debug"></AnalyzeAction>
   <ArchiveAction buildConfiguration = "Release" revealArchiveInOrganizer = "YES"></ArchiveAction>
</Scheme>
"""


def _write_if_changed(path: str, text: str) -> None:
    data = text.encode()
    try:
        with open(path, "rb") as fh:
            if fh.read() == data:
                return
    except FileNotFoundError:
        pass
    with open(path, "wb") as fh:
        fh.write(data)
