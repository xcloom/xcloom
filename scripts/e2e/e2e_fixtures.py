"""E2E fixture apps: one spec drives both XcodeGen (`project.yml`) and the
native `.xcodeproj` writer, so every fixture can be generated without XcodeGen.

Each fixture is a tiny but real app shape that `xcodebuild` compiles. The
`expect` block tells the ladder what Apple's tools must observe: the entry view
type (`xray` must not call it unreachable), on-screen text (simulator AX tree),
asset names (`assetutil`), and a resource to mutate for `diff-ipa`.
"""

from __future__ import annotations

import json
import os
import shutil
from dataclasses import dataclass, field

import e2e_pbxproj
import e2e_png

DEPLOYMENT_TARGET = "17.0"
BUNDLE_PREFIX = "dev.xcloom.e2e"


@dataclass
class Target:
    name: str
    kind: str  # "app" | "widget"
    sources: list[str]
    settings: dict
    info_plist: str | None = None
    entitlements: str | None = None
    embeds: list[str] = field(default_factory=list)
    package_products: list[tuple[str, str]] = field(default_factory=list)


@dataclass
class Fixture:
    name: str
    project_name: str
    generator: str  # "xcodegen" (project.yml + generator hook) | "xcodeproj" (checked-in style)
    targets: list[Target]
    files: dict[str, bytes]
    expect: dict
    packages: dict[str, str] = field(default_factory=dict)
    tags: list[str] = field(default_factory=list)

    @property
    def scheme(self) -> str:
        return self.targets[0].name

    @property
    def app_name(self) -> str:
        return self.targets[0].name

    @property
    def package_paths_top(self) -> set[str]:
        return {p.split("/")[0] for p in self.packages.values()}

    def project_settings(self, config: str) -> dict:
        s = {
            "ALWAYS_SEARCH_USER_PATHS": "NO",
            "CLANG_ENABLE_MODULES": "YES",
            "CLANG_ENABLE_OBJC_ARC": "YES",
            "ENABLE_USER_SCRIPT_SANDBOXING": "YES",
            "GCC_C_LANGUAGE_STANDARD": "gnu17",
            "IPHONEOS_DEPLOYMENT_TARGET": DEPLOYMENT_TARGET,
            "SDKROOT": "iphoneos",
            "SWIFT_VERSION": "5.0",
            "TARGETED_DEVICE_FAMILY": "1,2",
        }
        if config == "Debug":
            s.update({
                "DEBUG_INFORMATION_FORMAT": "dwarf",
                "ENABLE_TESTABILITY": "YES",
                "GCC_OPTIMIZATION_LEVEL": "0",
                "ONLY_ACTIVE_ARCH": "YES",
                "SWIFT_ACTIVE_COMPILATION_CONDITIONS": "DEBUG",
                "SWIFT_OPTIMIZATION_LEVEL": "-Onone",
            })
        else:
            s.update({
                "DEBUG_INFORMATION_FORMAT": "dwarf-with-dsym",
                "ENABLE_NS_ASSERTIONS": "NO",
                "SWIFT_COMPILATION_MODE": "wholemodule",
                "SWIFT_OPTIMIZATION_LEVEL": "-O",
                "VALIDATE_PRODUCT": "YES",
            })
        return s


# ---------------------------------------------------------------------------
# shared file builders


def _app_settings(name: str, extra: dict | None = None) -> dict:
    s = {
        "PRODUCT_BUNDLE_IDENTIFIER": f"{BUNDLE_PREFIX}.{name.lower()}",
        "PRODUCT_NAME": "$(TARGET_NAME)",
        "MARKETING_VERSION": "1.0",
        "CURRENT_PROJECT_VERSION": "1",
        "CODE_SIGN_STYLE": "Automatic",
        "GENERATE_INFOPLIST_FILE": "YES",
        "INFOPLIST_KEY_CFBundleDisplayName": name,
        "INFOPLIST_KEY_UIApplicationSupportsIndirectInputEvents": "YES",
        "INFOPLIST_KEY_UISupportedInterfaceOrientations": "UIInterfaceOrientationPortrait UIInterfaceOrientationLandscapeLeft UIInterfaceOrientationLandscapeRight",
        "INFOPLIST_KEY_UISupportedInterfaceOrientations_iPad": "UIInterfaceOrientationPortrait UIInterfaceOrientationPortraitUpsideDown UIInterfaceOrientationLandscapeLeft UIInterfaceOrientationLandscapeRight",
        "LD_RUNPATH_SEARCH_PATHS": "$(inherited) @executable_path/Frameworks",
        "ASSETCATALOG_COMPILER_APPICON_NAME": "AppIcon",
        "ASSETCATALOG_COMPILER_GLOBAL_ACCENT_COLOR_NAME": "AccentColor",
        "SWIFT_EMIT_LOC_STRINGS": "YES",
        "ENABLE_PREVIEWS": "YES",
    }
    s.update(extra or {})
    return s


def _assets(seed: int, extra_colors: dict | None = None, images: list[str] | None = None) -> dict[str, bytes]:
    root = "Assets.xcassets"
    files = {
        f"{root}/Contents.json": _json({"info": {"author": "xcode", "version": 1}}),
        f"{root}/AppIcon.appiconset/Contents.json": _json({
            "images": [{"filename": "icon-1024.png", "idiom": "universal", "platform": "ios", "size": "1024x1024"}],
            "info": {"author": "xcode", "version": 1},
        }),
        f"{root}/AppIcon.appiconset/icon-1024.png": e2e_png.icon_png(1024, seed),
        f"{root}/AccentColor.colorset/Contents.json": _colorset(0.10, 0.45, 0.90),
    }
    for cname, rgb in (extra_colors or {}).items():
        files[f"{root}/{cname}.colorset/Contents.json"] = _colorset(*rgb)
    for iname in images or []:
        files[f"{root}/{iname}.imageset/Contents.json"] = _json({
            "images": [{"filename": f"{iname}.png", "idiom": "universal", "scale": "2x"}],
            "info": {"author": "xcode", "version": 1},
        })
        files[f"{root}/{iname}.imageset/{iname}.png"] = e2e_png.icon_png(96, seed + 7)
    return files


def _colorset(r: float, g: float, b: float) -> bytes:
    comp = {"red": f"{r:.3f}", "green": f"{g:.3f}", "blue": f"{b:.3f}", "alpha": "1.000"}
    return _json({
        "colors": [{"color": {"color-space": "srgb", "components": comp}, "idiom": "universal"}],
        "info": {"author": "xcode", "version": 1},
    })


def _json(obj) -> bytes:
    return (json.dumps(obj, indent=2, sort_keys=True) + "\n").encode()


PRIVACY_MANIFEST = b"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
\t<key>NSPrivacyTracking</key>
\t<false/>
\t<key>NSPrivacyTrackingDomains</key>
\t<array/>
\t<key>NSPrivacyCollectedDataTypes</key>
\t<array/>
\t<key>NSPrivacyAccessedAPITypes</key>
\t<array>
\t\t<dict>
\t\t\t<key>NSPrivacyAccessedAPIType</key>
\t\t\t<string>NSPrivacyAccessedAPICategoryUserDefaults</string>
\t\t\t<key>NSPrivacyAccessedAPITypeReasons</key>
\t\t\t<array>
\t\t\t\t<string>CA92.1</string>
\t\t\t</array>
\t\t</dict>
\t</array>
</dict>
</plist>
"""


def _plist(body: str) -> bytes:
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
        f'<plist version="1.0">\n<dict>\n{body}</dict>\n</plist>\n'
    ).encode()


# Shared Swift helpers that give the symbolicator real call frames to resolve:
# a non-inlined function plus an always-inlined callee (DWARF inlined subroutine).
def _checksum_swift(module: str) -> str:
    return f"""import Foundation

/// Deterministic work so Release builds keep real frames for symbolication.
@inline(__always)
func {module.lower()}Mix(_ a: UInt64, _ b: UInt64) -> UInt64 {{
    var x = a &* 0x9E37_79B9_7F4A_7C15 ^ b
    x ^= x >> 31
    return x &* 0xBF58_476D_1CE4_E5B9
}}

@inline(never)
public func {module.lower()}Checksum(_ text: String) -> UInt64 {{
    var acc: UInt64 = 1469598103934665603
    for (i, byte) in text.utf8.enumerated() {{
        acc = {module.lower()}Mix(acc, UInt64(byte) &+ UInt64(i))
    }}
    return acc
}}
"""


# ---------------------------------------------------------------------------
# fixture: pure SwiftUI (XcodeGen)


def fixture_swiftui() -> Fixture:
    name = "SwiftUIBasic"
    files = {
        "Sources/SwiftUIBasicApp.swift": f"""import SwiftUI

@main
struct SwiftUIBasicApp: App {{
    var body: some Scene {{
        WindowGroup {{
            ContentView()
        }}
    }}
}}
""".encode(),
        "Sources/ContentView.swift": """import SwiftUI

let incrementalMarker = "incremental-marker-0"

struct ContentView: View {
    @AppStorage("launchCount") private var launchCount = 0

    var body: some View {
        VStack(spacing: 16) {
            Image(systemName: "hammer.fill")
                .font(.system(size: 64))
                .foregroundStyle(Color("BrandColor"))
            Text("fixture.greeting")
                .font(.title)
                .accessibilityIdentifier("greeting")
            Text("SwiftUI fixture ready")
                .accessibilityIdentifier("status")
            Text(verbatim: "checksum \\(swiftuibasicChecksum(incrementalMarker) % 1000)")
            Text(verbatim: bundledGreeting())
        }
        .padding()
        .onAppear { launchCount += 1 }
    }

    private func bundledGreeting() -> String {
        guard let url = Bundle.main.url(forResource: "greeting", withExtension: "json"),
              let data = try? Data(contentsOf: url),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: String]
        else { return "greeting.json missing" }
        return obj["message"] ?? "greeting.json has no message"
    }
}
""".encode(),
        "Sources/Checksum.swift": _checksum_swift(name).encode(),
        "Resources/en.lproj/Localizable.strings": b'"fixture.greeting" = "Hello from XCLoom";\n',
        "Resources/zh-Hans.lproj/Localizable.strings": '"fixture.greeting" = "你好 XCLoom";\n'.encode(),
        "Resources/PrivacyInfo.xcprivacy": PRIVACY_MANIFEST,
        "Resources/greeting.json": b'{"message": "bundled resource v1"}\n',
    }
    files.update({f"Resources/{k}": v for k, v in _assets(11, {"BrandColor": (0.95, 0.40, 0.10)}).items()})
    target = Target(
        name=name,
        kind="app",
        sources=["Sources", "Resources"],
        settings=_app_settings(name, {
            "INFOPLIST_KEY_UIApplicationSceneManifest_Generation": "YES",
            "INFOPLIST_KEY_UILaunchScreen_Generation": "YES",
        }),
    )
    return Fixture(
        name="swiftui-basic",
        project_name=name,
        generator="xcodegen",
        targets=[target],
        files=files,
        tags=["swiftui", "xcodegen", "assets", "localization", "privacy-manifest"],
        expect={
            "entry_types": ["ContentView", "SwiftUIBasicApp"],
            "ax_text": ["SwiftUI fixture ready", "bundled resource v1"],
            "assets": ["AppIcon", "AccentColor", "BrandColor"],
            # Referenced from code by name: `Color("BrandColor")`, `Bundle.main.url(forResource: "greeting", ...)`.
            "used_assets": ["BrandColor"],
            "used_resources": ["greeting.json"],
            "mutate_resource": "greeting.json",
            "incremental_file": "Sources/ContentView.swift",
            "checksum_symbol": "swiftuibasicChecksum",
            "dry_run_check": True,
        },
    )


# ---------------------------------------------------------------------------
# fixture: UIKit + storyboard + xib + Core Data (native .xcodeproj, no XcodeGen)

_IB_DEPS = """    <dependencies>
        <plugIn identifier="com.apple.InterfaceBuilder.IBCocoaTouchPlugin" version="22504"/>
        <capability name="Safe area layout guides" minToolsVersion="9.0"/>
        <capability name="documents saved in the Xcode 8 format" minToolsVersion="8.0"/>
    </dependencies>
"""


def _storyboard(initial: str, scene: str) -> bytes:
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<document type="com.apple.InterfaceBuilder3.CocoaTouch.Storyboard.XIB" version="3.0" toolsVersion="22505" targetRuntime="iOS.CocoaTouch" propertyAccessControl="none" useAutolayout="YES" useTraitCollections="YES" useSafeAreas="YES" colorMatched="YES" initialViewController="{initial}">
    <device id="retina6_12" orientation="portrait" appearance="light"/>
{_IB_DEPS}    <scenes>
{scene}    </scenes>
</document>
""".encode()


def fixture_uikit() -> Fixture:
    name = "UIKitStoryboard"
    main_scene = f"""        <scene sceneID="tne-QT-ifu">
            <objects>
                <viewController id="BYZ-38-t0r" customClass="RootViewController" customModule="{name}" customModuleProvider="target" sceneMemberID="viewController">
                    <view key="view" contentMode="scaleToFill" id="8bC-Xf-vdC">
                        <rect key="frame" x="0.0" y="0.0" width="393" height="852"/>
                        <autoresizingMask key="autoresizingMask" widthSizable="YES" heightSizable="YES"/>
                        <subviews>
                            <label opaque="NO" userInteractionEnabled="NO" contentMode="left" text="UIKit fixture ready" textAlignment="center" lineBreakMode="tailTruncation" baselineAdjustment="alignBaselines" adjustsFontSizeToFit="NO" id="Lbl-aa-001">
                                <rect key="frame" x="20" y="300" width="353" height="40"/>
                                <autoresizingMask key="autoresizingMask" widthSizable="YES" flexibleMaxY="YES"/>
                                <fontDescription key="fontDescription" type="system" pointSize="24"/>
                                <nil key="highlightedColor"/>
                            </label>
                        </subviews>
                        <viewLayoutGuide key="safeArea" id="6Tk-OE-BBY"/>
                        <color key="backgroundColor" red="0.96" green="0.97" blue="1" alpha="1" colorSpace="custom" customColorSpace="sRGB"/>
                    </view>
                    <connections>
                        <outlet property="statusLabel" destination="Lbl-aa-001" id="Out-aa-001"/>
                    </connections>
                </viewController>
                <placeholder placeholderIdentifier="IBFirstResponder" id="dkx-z0-nzr" sceneMemberID="firstResponder"/>
            </objects>
        </scene>
"""
    launch_scene = """        <scene sceneID="EHf-IW-A2E">
            <objects>
                <viewController id="01J-lp-oVM" sceneMemberID="viewController">
                    <view key="view" contentMode="scaleToFill" id="Ze5-6b-2t3">
                        <rect key="frame" x="0.0" y="0.0" width="393" height="852"/>
                        <autoresizingMask key="autoresizingMask" widthSizable="YES" heightSizable="YES"/>
                        <viewLayoutGuide key="safeArea" id="Bcu-3y-fUS"/>
                        <color key="backgroundColor" red="0.96" green="0.97" blue="1" alpha="1" colorSpace="custom" customColorSpace="sRGB"/>
                    </view>
                </viewController>
                <placeholder placeholderIdentifier="IBFirstResponder" id="iYj-Kq-Ea1" userLabel="First Responder" sceneMemberID="firstResponder"/>
            </objects>
        </scene>
"""
    xib = f"""<?xml version="1.0" encoding="UTF-8"?>
<document type="com.apple.InterfaceBuilder3.CocoaTouch.XIB" version="3.0" toolsVersion="22505" targetRuntime="iOS.CocoaTouch" propertyAccessControl="none" useAutolayout="YES" useTraitCollections="YES" useSafeAreas="YES" colorMatched="YES">
    <device id="retina6_12" orientation="portrait" appearance="light"/>
{_IB_DEPS}    <objects>
        <placeholder placeholderIdentifier="IBFilesOwner" id="-1" userLabel="File's Owner"/>
        <placeholder placeholderIdentifier="IBFirstResponder" id="-2" customClass="UIResponder"/>
        <view contentMode="scaleToFill" id="iN0-l3-epB" customClass="BadgeView" customModule="{name}" customModuleProvider="target">
            <rect key="frame" x="0.0" y="0.0" width="240" height="44"/>
            <autoresizingMask key="autoresizingMask" flexibleMaxX="YES" flexibleMaxY="YES"/>
            <subviews>
                <label opaque="NO" userInteractionEnabled="NO" contentMode="left" text="Loaded from xib" textAlignment="center" lineBreakMode="tailTruncation" baselineAdjustment="alignBaselines" adjustsFontSizeToFit="NO" id="Xib-bb-001">
                    <rect key="frame" x="0.0" y="0.0" width="240" height="44"/>
                    <autoresizingMask key="autoresizingMask" widthSizable="YES" heightSizable="YES"/>
                    <fontDescription key="fontDescription" type="system" pointSize="17"/>
                    <nil key="highlightedColor"/>
                </label>
            </subviews>
            <color key="backgroundColor" red="1" green="0.85" blue="0.3" alpha="1" colorSpace="custom" customColorSpace="sRGB"/>
            <connections>
                <outlet property="titleLabel" destination="Xib-bb-001" id="Out-bb-001"/>
            </connections>
        </view>
    </objects>
</document>
""".encode()
    model = b"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<model type="com.apple.IDECoreDataModeler.DataModel" documentVersion="1.0" lastSavedToolsVersion="22505" systemVersion="24A335" minimumToolsVersion="Automatic" sourceLanguage="Swift" userDefinedModelVersionIdentifier="">
    <entity name="Note" representedClassName="Note" syncable="YES" codeGenerationType="class">
        <attribute name="createdAt" optional="YES" attributeType="Date" usesScalarValueType="NO"/>
        <attribute name="title" optional="YES" attributeType="String"/>
    </entity>
</model>
"""
    files = {
        "UIKitStoryboard/AppDelegate.swift": b"""import UIKit

@main
final class AppDelegate: UIResponder, UIApplicationDelegate {
    func application(_ application: UIApplication, didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?) -> Bool {
        true
    }

    func application(_ application: UIApplication, configurationForConnecting connectingSceneSession: UISceneSession, options: UIScene.ConnectionOptions) -> UISceneConfiguration {
        UISceneConfiguration(name: "Default Configuration", sessionRole: connectingSceneSession.role)
    }
}
""",
        "UIKitStoryboard/SceneDelegate.swift": b"""import UIKit

final class SceneDelegate: UIResponder, UIWindowSceneDelegate {
    var window: UIWindow?
}
""",
        "UIKitStoryboard/RootViewController.swift": b"""import CoreData
import UIKit

let incrementalMarker = "incremental-marker-0"

final class RootViewController: UIViewController {
    @IBOutlet var statusLabel: UILabel!

    override func viewDidLoad() {
        super.viewDidLoad()
        let badge = BadgeView.loadFromNib()
        badge.frame.origin = CGPoint(x: 76, y: 380)
        view.addSubview(badge)
        let store = PersistenceController.shared
        let count = store.insertNote(title: incrementalMarker)
        let footer = UILabel(frame: CGRect(x: 20, y: 460, width: 353, height: 24))
        footer.textAlignment = .center
        footer.text = "notes \\(count) checksum \\(uikitstoryboardChecksum(incrementalMarker) % 1000)"
        view.addSubview(footer)
    }
}
""",
        "UIKitStoryboard/BadgeView.swift": b"""import UIKit

final class BadgeView: UIView {
    @IBOutlet var titleLabel: UILabel!

    static func loadFromNib() -> BadgeView {
        let nib = UINib(nibName: "BadgeView", bundle: .main)
        return nib.instantiate(withOwner: nil).first as! BadgeView
    }
}
""",
        "UIKitStoryboard/PersistenceController.swift": b"""import CoreData

final class PersistenceController {
    static let shared = PersistenceController()
    let container: NSPersistentContainer

    init() {
        container = NSPersistentContainer(name: "Model")
        let description = NSPersistentStoreDescription()
        description.type = NSInMemoryStoreType
        container.persistentStoreDescriptions = [description]
        container.loadPersistentStores { _, error in
            if let error { fatalError("Core Data store failed: \\(error)") }
        }
    }

    func insertNote(title: String) -> Int {
        let note = Note(context: container.viewContext)
        note.title = title
        note.createdAt = Date()
        try? container.viewContext.save()
        return (try? container.viewContext.count(for: Note.fetchRequest())) ?? -1
    }
}
""",
        "UIKitStoryboard/Checksum.swift": _checksum_swift(name).encode(),
        "UIKitStoryboard/BadgeView.xib": xib,
        "UIKitStoryboard/Model.xcdatamodeld/Model.xcdatamodel/contents": model,
        "UIKitStoryboard/Base.lproj/Main.storyboard": _storyboard("BYZ-38-t0r", main_scene),
        "UIKitStoryboard/Base.lproj/LaunchScreen.storyboard": _storyboard("01J-lp-oVM", launch_scene),
        "UIKitStoryboard/PrivacyInfo.xcprivacy": PRIVACY_MANIFEST,
        "UIKitStoryboard/catalog.json": b'{"items": ["alpha", "beta"]}\n',
        "Support/UIKitStoryboard-Info.plist": _plist(
            "\t<key>UIApplicationSceneManifest</key>\n\t<dict>\n"
            "\t\t<key>UIApplicationSupportsMultipleScenes</key>\n\t\t<false/>\n"
            "\t\t<key>UISceneConfigurations</key>\n\t\t<dict>\n"
            "\t\t\t<key>UIWindowSceneSessionRoleApplication</key>\n\t\t\t<array>\n\t\t\t\t<dict>\n"
            "\t\t\t\t\t<key>UISceneConfigurationName</key>\n\t\t\t\t\t<string>Default Configuration</string>\n"
            "\t\t\t\t\t<key>UISceneDelegateClassName</key>\n\t\t\t\t\t<string>$(PRODUCT_MODULE_NAME).SceneDelegate</string>\n"
            "\t\t\t\t\t<key>UISceneStoryboardFile</key>\n\t\t\t\t\t<string>Main</string>\n"
            "\t\t\t\t</dict>\n\t\t\t</array>\n\t\t</dict>\n\t</dict>\n"
        ),
    }
    files.update({f"UIKitStoryboard/{k}": v for k, v in _assets(23).items()})
    target = Target(
        name=name,
        kind="app",
        sources=["UIKitStoryboard"],
        info_plist="Support/UIKitStoryboard-Info.plist",
        settings=_app_settings(name, {
            "INFOPLIST_KEY_UILaunchStoryboardName": "LaunchScreen",
            "INFOPLIST_KEY_UIMainStoryboardFile": "Main",
        }),
    )
    return Fixture(
        name="uikit-storyboard",
        project_name=name,
        generator="xcodeproj",
        targets=[target],
        files=files,
        tags=["uikit", "storyboard", "xib", "core-data", "xcodeproj"],
        expect={
            "entry_types": ["RootViewController", "AppDelegate"],
            "ax_text": ["UIKit fixture ready", "Loaded from xib"],
            # `UINib(nibName: "BadgeView", ...)` loads the compiled xib by name.
            "used_resources": ["BadgeView.nib"],
            "assets": ["AppIcon", "AccentColor"],
            "mutate_resource": "catalog.json",
            "incremental_file": "UIKitStoryboard/RootViewController.swift",
            "checksum_symbol": "uikitstoryboardChecksum",
            "dry_run_check": False,
        },
    )


# ---------------------------------------------------------------------------
# fixture: SwiftUI app + WidgetKit extension + App Group + URL scheme (XcodeGen)


def fixture_widget() -> Fixture:
    name, ext = "WidgetHost", "WidgetHostWidget"
    group = f"group.{BUNDLE_PREFIX}.widgethost"
    ents = _plist(
        "\t<key>com.apple.security.application-groups</key>\n"
        f"\t<array>\n\t\t<string>{group}</string>\n\t</array>\n"
    )
    files = {
        "App/WidgetHostApp.swift": f"""import SwiftUI

let appGroup = "{group}"
let incrementalMarker = "incremental-marker-0"

@main
struct WidgetHostApp: App {{
    @State private var lastURL = "none"

    var body: some Scene {{
        WindowGroup {{
            RootView(lastURL: lastURL)
                .onOpenURL {{ url in lastURL = url.absoluteString }}
        }}
    }}
}}

struct RootView: View {{
    let lastURL: String

    var body: some View {{
        VStack(spacing: 12) {{
            Text("Widget host ready")
                .foregroundStyle(Color("WidgetTint"))
            Text("Opened: \\(lastURL)")
            Text(verbatim: "checksum \\(widgethostChecksum(incrementalMarker) % 1000)")
        }}
        .onAppear {{
            UserDefaults(suiteName: appGroup)?.set(Date().timeIntervalSince1970, forKey: "hostLaunch")
        }}
    }}
}}
""".encode(),
        "App/Checksum.swift": _checksum_swift(name).encode(),
        "App/PrivacyInfo.xcprivacy": PRIVACY_MANIFEST,
        "App/widget-config.json": b'{"refreshMinutes": 15}\n',
        "Widget/HostWidget.swift": f"""import SwiftUI
import WidgetKit

struct HostEntry: TimelineEntry {{
    let date: Date
    let launches: Double
}}

struct HostProvider: TimelineProvider {{
    func placeholder(in context: Context) -> HostEntry {{ HostEntry(date: .now, launches: 0) }}

    func getSnapshot(in context: Context, completion: @escaping (HostEntry) -> Void) {{
        completion(placeholder(in: context))
    }}

    func getTimeline(in context: Context, completion: @escaping (Timeline<HostEntry>) -> Void) {{
        let value = UserDefaults(suiteName: "{group}")?.double(forKey: "hostLaunch") ?? 0
        completion(Timeline(entries: [HostEntry(date: .now, launches: value)], policy: .never))
    }}
}}

struct HostWidgetView: View {{
    let entry: HostEntry
    var body: some View {{
        Link(destination: URL(string: "xcloomfixture://widget")!) {{
            Text("Last launch \\(Int(entry.launches))")
        }}
        .containerBackground(.fill.tertiary, for: .widget)
    }}
}}

@main
struct HostWidget: Widget {{
    var body: some WidgetConfiguration {{
        StaticConfiguration(kind: "HostWidget", provider: HostProvider()) {{ entry in
            HostWidgetView(entry: entry)
        }}
        .configurationDisplayName("Host")
        .supportedFamilies([.systemSmall])
    }}
}}
""".encode(),
        "Support/WidgetHost-Info.plist": _plist(
            "\t<key>CFBundleURLTypes</key>\n\t<array>\n\t\t<dict>\n"
            "\t\t\t<key>CFBundleURLName</key>\n\t\t\t<string>$(PRODUCT_BUNDLE_IDENTIFIER)</string>\n"
            "\t\t\t<key>CFBundleURLSchemes</key>\n\t\t\t<array>\n\t\t\t\t<string>xcloomfixture</string>\n\t\t\t</array>\n"
            "\t\t</dict>\n\t</array>\n"
        ),
        "Support/WidgetHostWidget-Info.plist": _plist(
            "\t<key>NSExtension</key>\n\t<dict>\n"
            "\t\t<key>NSExtensionPointIdentifier</key>\n\t\t<string>com.apple.widgetkit-extension</string>\n"
            "\t</dict>\n"
        ),
        "Support/WidgetHost.entitlements": ents,
        "Support/WidgetHostWidget.entitlements": ents,
    }
    files.update({f"App/{k}": v for k, v in _assets(37, {"WidgetTint": (0.2, 0.7, 0.4)}).items()})
    app = Target(
        name=name,
        kind="app",
        sources=["App"],
        info_plist="Support/WidgetHost-Info.plist",
        entitlements="Support/WidgetHost.entitlements",
        embeds=[ext],
        settings=_app_settings(name, {
            "INFOPLIST_KEY_UIApplicationSceneManifest_Generation": "YES",
            "INFOPLIST_KEY_UILaunchScreen_Generation": "YES",
        }),
    )
    widget = Target(
        name=ext,
        kind="widget",
        sources=["Widget"],
        info_plist="Support/WidgetHostWidget-Info.plist",
        entitlements="Support/WidgetHostWidget.entitlements",
        settings={
            "PRODUCT_BUNDLE_IDENTIFIER": f"{BUNDLE_PREFIX}.widgethost.widget",
            "PRODUCT_NAME": "$(TARGET_NAME)",
            "MARKETING_VERSION": "1.0",
            "CURRENT_PROJECT_VERSION": "1",
            "CODE_SIGN_STYLE": "Automatic",
            "GENERATE_INFOPLIST_FILE": "YES",
            "INFOPLIST_KEY_CFBundleDisplayName": "Host Widget",
            "LD_RUNPATH_SEARCH_PATHS": "$(inherited) @executable_path/Frameworks @executable_path/../../Frameworks",
            "SKIP_INSTALL": "YES",
            "SWIFT_EMIT_LOC_STRINGS": "YES",
            "APPLICATION_EXTENSION_API_ONLY": "YES",
        },
    )
    return Fixture(
        name="widget-ext",
        project_name=name,
        generator="xcodegen",
        targets=[app, widget],
        files=files,
        tags=["swiftui", "widget-extension", "app-group", "url-scheme", "xcodegen"],
        expect={
            "entry_types": ["RootView", "WidgetHostApp", "HostWidget"],
            "ax_text": ["Widget host ready"],
            "used_assets": ["WidgetTint"],
            "assets": ["AppIcon", "AccentColor", "WidgetTint"],
            "mutate_resource": "widget-config.json",
            "incremental_file": "App/WidgetHostApp.swift",
            "checksum_symbol": "widgethostChecksum",
            "appex": [f"{ext}.appex"],
            "dry_run_check": False,
        },
    )


# ---------------------------------------------------------------------------
# fixture: app + local SwiftPM package (resource bundle + C target) (XcodeGen)


def fixture_spm() -> Fixture:
    name = "PackageHost"
    pkg = "Packages/FixtureKit"
    files = {
        f"{pkg}/Package.swift": b"""// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "FixtureKit",
    platforms: [.iOS(.v17)],
    products: [.library(name: "FixtureKit", targets: ["FixtureKit"])],
    targets: [
        .target(name: "CFixtureMath"),
        .target(
            name: "FixtureKit",
            dependencies: ["CFixtureMath"],
            resources: [.process("Resources")]
        ),
    ]
)
""",
        f"{pkg}/Sources/CFixtureMath/include/cfixturemath.h": b"""#ifndef CFIXTUREMATH_H
#define CFIXTUREMATH_H
#include <stdint.h>
uint32_t cfixture_fold(const char *text);
#endif
""",
        f"{pkg}/Sources/CFixtureMath/cfixturemath.c": b"""#include "cfixturemath.h"

__attribute__((noinline)) uint32_t cfixture_fold(const char *text) {
    uint32_t h = 2166136261u;
    for (const char *p = text; *p; ++p) {
        h ^= (uint8_t)*p;
        h *= 16777619u;
    }
    return h;
}
""",
        f"{pkg}/Sources/FixtureKit/FixtureKit.swift": b"""import CFixtureMath
import Foundation

public enum FixtureKit {
    public static func bundledMessage() -> String {
        guard let url = Bundle.module.url(forResource: "kit-message", withExtension: "json"),
              let data = try? Data(contentsOf: url),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: String]
        else { return "missing resource" }
        return obj["message"] ?? "missing key"
    }

    public static func fold(_ text: String) -> UInt32 {
        text.withCString { cfixture_fold($0) }
    }
}
""",
        f"{pkg}/Sources/FixtureKit/Resources/kit-message.json": b'{"message": "Package resource loaded"}\n',
        "App/PackageHostApp.swift": b"""import FixtureKit
import SwiftUI

let incrementalMarker = "incremental-marker-0"

@main
struct PackageHostApp: App {
    var body: some Scene {
        WindowGroup { PackageRootView() }
    }
}

struct PackageRootView: View {
    var body: some View {
        VStack(spacing: 12) {
            Text("Package host ready")
            Text(FixtureKit.bundledMessage())
            Text(verbatim: "fold \\(FixtureKit.fold(incrementalMarker) % 1000) checksum \\(packagehostChecksum(incrementalMarker) % 1000)")
        }
    }
}
""",
        "App/Checksum.swift": _checksum_swift(name).encode(),
        "App/PrivacyInfo.xcprivacy": PRIVACY_MANIFEST,
        "App/host-settings.json": b'{"theme": "light"}\n',
    }
    files.update({f"App/{k}": v for k, v in _assets(53).items()})
    app = Target(
        name=name,
        kind="app",
        sources=["App"],
        package_products=[("FixtureKit", "FixtureKit")],
        settings=_app_settings(name, {
            "INFOPLIST_KEY_UIApplicationSceneManifest_Generation": "YES",
            "INFOPLIST_KEY_UILaunchScreen_Generation": "YES",
        }),
    )
    return Fixture(
        name="spm-local",
        project_name=name,
        generator="xcodegen",
        targets=[app],
        files=files,
        packages={"FixtureKit": pkg},
        tags=["swiftui", "spm", "spm-resources", "c-target", "xcodegen"],
        expect={
            "entry_types": ["PackageRootView", "PackageHostApp"],
            "ax_text": ["Package host ready", "Package resource loaded"],
            # `Bundle.module.url(forResource: "kit-message", ...)` inside the SwiftPM resource bundle.
            "used_resources": ["kit-message.json"],
            "assets": ["AppIcon", "AccentColor"],
            "mutate_resource": "host-settings.json",
            "incremental_file": "App/PackageHostApp.swift",
            "checksum_symbol": "packagehostChecksum",
            "bundles": ["FixtureKit_FixtureKit.bundle"],
            "dry_run_check": False,
        },
    )


ALL = [fixture_swiftui, fixture_uikit, fixture_widget, fixture_spm]


def all_fixtures() -> list[Fixture]:
    return [f() for f in ALL]


# ---------------------------------------------------------------------------
# generation


def project_yml(fx: Fixture) -> str:
    """Render the fixture as an XcodeGen spec (JSON is valid YAML)."""
    targets = {}
    for t in fx.targets:
        entry = {
            "type": "application" if t.kind == "app" else "app-extension",
            "platform": "iOS",
            "deploymentTarget": DEPLOYMENT_TARGET,
            "sources": [{"path": s} for s in t.sources],
            "settings": {"base": dict(sorted(t.settings.items()))},
        }
        if t.info_plist:
            entry["settings"]["base"]["INFOPLIST_FILE"] = t.info_plist
        if t.entitlements:
            entry["settings"]["base"]["CODE_SIGN_ENTITLEMENTS"] = t.entitlements
        deps = [{"target": e, "embed": True} for e in t.embeds]
        deps += [{"package": p, "product": prod} for p, prod in t.package_products]
        if deps:
            entry["dependencies"] = deps
        targets[t.name] = entry
    spec = {
        "name": fx.project_name,
        "options": {"bundleIdPrefix": BUNDLE_PREFIX, "developmentLanguage": "en", "createIntermediateGroups": True},
        "settings": {
            "configs": {"Debug": fx.project_settings("Debug"), "Release": fx.project_settings("Release")},
        },
        "targets": targets,
        "schemes": {
            fx.scheme: {
                "build": {"targets": {fx.scheme: "all"}},
                "run": {"config": "Debug"},
                "archive": {"config": "Release"},
            }
        },
    }
    if fx.packages:
        spec["packages"] = {k: {"path": v} for k, v in fx.packages.items()}
    return "# Generated by scripts/e2e/e2e_fixtures.py (XcodeGen spec; JSON subset of YAML)\n" + json.dumps(spec, indent=2) + "\n"


def xcloom_json(fx: Fixture, use_xcodegen: bool) -> str:
    cfg = {
        "name": fx.name,
        "project": f"{fx.project_name}.xcodeproj",
        "scheme": fx.scheme,
        "platform": "ios",
    }
    if fx.generator == "xcodegen" and use_xcodegen:
        cfg["project_generator"] = "xcodegen generate --quiet"
    return json.dumps(cfg, indent=2) + "\n"


def materialize(fx: Fixture, dest: str, use_xcodegen: bool, xcodegen_bin: str = "xcodegen", log=None) -> dict:
    """Write fixture sources into `dest` (write-if-changed, prune strays) and its project.

    Returns {"generator": "xcodegen"|"native", "project": path}.
    """
    os.makedirs(dest, exist_ok=True)
    wanted = dict(fx.files)
    if fx.generator == "xcodegen":
        wanted["project.yml"] = project_yml(fx).encode()
    wanted[".xcloom.json"] = xcloom_json(fx, use_xcodegen).encode()
    for rel, data in wanted.items():
        path = os.path.join(dest, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        try:
            with open(path, "rb") as fh:
                if fh.read() == data:
                    continue
        except FileNotFoundError:
            pass
        with open(path, "wb") as fh:
            fh.write(data)
    keep_dirs = {f"{fx.project_name}.xcodeproj"}
    for root, dirs, names in os.walk(dest):
        rel_root = os.path.relpath(root, dest)
        if rel_root.split(os.sep)[0] in keep_dirs:
            continue
        dirs[:] = [d for d in dirs if not (rel_root == "." and d in keep_dirs)]
        for n in names:
            rel = os.path.normpath(os.path.join(rel_root, n))
            if rel not in wanted and not n.startswith(".xcloom-"):
                os.remove(os.path.join(root, n))
    for root, dirs, _ in os.walk(dest, topdown=False):
        for d in dirs:
            p = os.path.join(root, d)
            if not os.listdir(p):
                os.rmdir(p)
    proj = os.path.join(dest, f"{fx.project_name}.xcodeproj")
    if fx.generator == "xcodegen" and use_xcodegen:
        import subprocess

        out = subprocess.run([xcodegen_bin, "generate", "--quiet"], cwd=dest, capture_output=True, text=True)
        if log:
            log(f"$ {xcodegen_bin} generate --quiet (cwd={dest}) -> {out.returncode}\n{out.stdout}{out.stderr}")
        if out.returncode != 0:
            raise RuntimeError(f"xcodegen generate failed: {(out.stderr or out.stdout).strip().splitlines()[-1:]}")
        return {"generator": "xcodegen", "project": proj}
    if fx.generator == "xcodegen" and os.path.isdir(proj):
        shutil.rmtree(proj)  # switching backends: drop the XcodeGen output
    e2e_pbxproj.write_project(dest, fx)
    return {"generator": "native", "project": proj}
