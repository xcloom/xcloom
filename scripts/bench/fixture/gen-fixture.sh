#!/usr/bin/env bash
# Generate the worktree-cache benchmark fixture: a representative multi-module iOS app.
#
#   gen-fixture.sh <out-dir> [scale] [swift-syntax-url]
#
# Layout (scale = Swift files per framework, default 36):
#   BenchApp            iOS app (SwiftUI, App Intents, asset catalog, storyboard, run-script phase,
#                       #filePath usage) embedding:
#   BenchWidget         WidgetKit app extension
#   CoreModel           Swift framework (Codable / generic heavy)
#   FeatureKit          Swift framework (SwiftUI views) -> CoreModel, Networking
#   LegacyKit           mixed Objective-C / C / Swift framework
#   Packages/Networking local SwiftPM package with resources (JSON + .xcassets + strings)
#   Packages/MacroKit   local SwiftPM package with a Swift macro (remote swift-syntax dependency)
#
# The project is generated with XcodeGen once; the generated .xcodeproj is committed by the caller
# so every git worktree builds exactly the same project file.
set -euo pipefail

OUT="${1:?usage: gen-fixture.sh <out-dir> [scale] [swift-syntax-url]}"
SCALE="${2:-36}"
SYNTAX_URL="${3:-https://github.com/swiftlang/swift-syntax.git}"
SYNTAX_FROM="${XCLOOM_BENCH_SWIFT_SYNTAX_FROM:-604.0.0}"

mkdir -p "$OUT"
cd "$OUT"

# ---------------------------------------------------------------- CoreModel (Swift framework)
mkdir -p CoreModel
for i in $(seq 1 "$SCALE"); do
  cat > "CoreModel/Model$i.swift" <<EOF
import Foundation

public enum Kind$i: String, CaseIterable, Codable, Sendable {
    case alpha, beta, gamma, delta, epsilon
    public var weight: Double {
        switch self {
        case .alpha: return 1.0
        case .beta: return 2.5
        case .gamma: return 3.25
        case .delta: return 4.125
        case .epsilon: return 5.0625
        }
    }
}

public struct Model$i: Codable, Hashable, Sendable, Identifiable {
    public var id: Int
    public var name: String
    public var kind: Kind$i
    public var values: [Double]
    public var tags: Set<String>
    public var attributes: [String: String]
    public var created: Date

    public init(id: Int, name: String, kind: Kind$i = .alpha, values: [Double] = [], tags: Set<String> = [], attributes: [String: String] = [:], created: Date = Date(timeIntervalSince1970: 0)) {
        self.id = id
        self.name = name
        self.kind = kind
        self.values = values
        self.tags = tags
        self.attributes = attributes
        self.created = created
    }

    public func score() -> Double {
        let base = values.reduce(0, +) * kind.weight
        let tagBonus = Double(tags.count) * 0.5 + Double(attributes.count) * 0.25
        return (base + tagBonus) / Double(max(id, 1))
    }

    public func normalized() -> [Double] {
        guard let maxV = values.max(), maxV > 0 else { return values }
        return values.map { \$0 / maxV }.sorted(by: >)
    }

    public static func make(_ n: Int) -> [Model$i] {
        (0..<n).map { k in
            Model$i(id: k, name: "m$i-\(k)", kind: Kind$i.allCases[k % Kind$i.allCases.count],
                    values: (0..<8).map { Double(\$0 * k) + 0.5 },
                    tags: Set((0..<(k % 5)).map { "t\(\$0)" }),
                    attributes: Dictionary(uniqueKeysWithValues: (0..<(k % 3)).map { ("k\(\$0)", "v\(\$0)") }))
        }
    }
}

public final class Store$i<Element: Hashable & Sendable>: @unchecked Sendable {
    private var items: [Element] = []
    private var index: [Element: Int] = [:]
    private let lock = NSLock()

    public init() {}

    @discardableResult
    public func insert(_ e: Element) -> Bool {
        lock.lock(); defer { lock.unlock() }
        if index[e] != nil { return false }
        index[e] = items.count
        items.append(e)
        return true
    }

    public func snapshot() -> [Element] {
        lock.lock(); defer { lock.unlock() }
        return items
    }

    public func grouped<Key: Hashable>(by key: (Element) -> Key) -> [Key: [Element]] {
        Dictionary(grouping: snapshot(), by: key)
    }
}

public extension Collection where Element == Model$i {
    func topScoring(_ k: Int) -> [Model$i] {
        sorted { \$0.score() > \$1.score() }.prefix(k).map { \$0 }
    }
    func histogram() -> [Kind$i: Int] {
        reduce(into: [:]) { acc, m in acc[m.kind, default: 0] += 1 }
    }
}

public func roundTrip$i(_ models: [Model$i]) throws -> [Model$i] {
    let data = try JSONEncoder().encode(models)
    return try JSONDecoder().decode([Model$i].self, from: data)
}
EOF
done

# ---------------------------------------------------------------- FeatureKit (SwiftUI framework)
mkdir -p FeatureKit
for i in $(seq 1 "$SCALE"); do
  m=$(( (i - 1) % SCALE + 1 ))
  cat > "FeatureKit/Feature$i.swift" <<EOF
import SwiftUI
import CoreModel
import Networking

@Observable
public final class Feature${i}ViewModel {
    public var models: [Model$m] = Model$m.make(24)
    public var filter: String = ""
    public var selected: Model$m.ID?

    public init() {}

    public var visible: [Model$m] {
        let f = filter.trimmingCharacters(in: .whitespaces).lowercased()
        let base = f.isEmpty ? models : models.filter { \$0.name.lowercased().contains(f) }
        return base.topScoring(base.count)
    }

    public func reload(using client: APIClient) async {
        let fetched: [String] = (try? await client.names(prefix: "f$i")) ?? []
        models = fetched.enumerated().map { Model$m(id: \$0.offset, name: \$0.element) }
    }
}

public struct Feature${i}Row: View {
    let model: Model$m
    public init(model: Model$m) { self.model = model }
    public var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            VStack(alignment: .leading, spacing: 2) {
                Text(model.name).font(.headline)
                Text(model.kind.rawValue.capitalized).font(.caption).foregroundStyle(.secondary)
            }
            Spacer(minLength: 12)
            Text(model.score(), format: .number.precision(.fractionLength(2)))
                .monospacedDigit()
                .padding(.horizontal, 6)
                .background(.thinMaterial, in: Capsule())
        }
        .accessibilityElement(children: .combine)
    }
}

public struct Feature${i}Screen: View {
    @State private var vm = Feature${i}ViewModel()
    public init() {}
    public var body: some View {
        List(vm.visible) { m in
            Feature${i}Row(model: m)
                .listRowBackground(vm.selected == m.id ? Color.accentColor.opacity(0.15) : Color.clear)
                .onTapGesture { vm.selected = m.id }
        }
        .searchable(text: \$vm.filter)
        .navigationTitle("Feature $i")
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Button("Sort") { vm.models.sort { \$0.score() < \$1.score() } }
            }
        }
    }
}
EOF
done

# ---------------------------------------------------------------- LegacyKit (ObjC + C + Swift)
mkdir -p LegacyKit/include
LEGACY_N=$(( SCALE / 2 + 1 ))
{
  echo '#import <Foundation/Foundation.h>'
  echo 'FOUNDATION_EXPORT double LegacyKitVersionNumber;'
  echo 'FOUNDATION_EXPORT const unsigned char LegacyKitVersionString[];'
  for i in $(seq 1 "$LEGACY_N"); do echo "#import <LegacyKit/LKWidget$i.h>"; done
  echo '#import <LegacyKit/lk_math.h>'
} > LegacyKit/include/LegacyKit.h
for i in $(seq 1 "$LEGACY_N"); do
  cat > "LegacyKit/include/LKWidget$i.h" <<EOF
#import <Foundation/Foundation.h>
NS_ASSUME_NONNULL_BEGIN
@interface LKWidget$i : NSObject <NSCopying, NSSecureCoding>
@property (nonatomic, copy) NSString *title;
@property (nonatomic, copy) NSArray<NSNumber *> *samples;
@property (nonatomic, assign) NSInteger revision;
- (instancetype)initWithTitle:(NSString *)title samples:(NSArray<NSNumber *> *)samples;
- (double)mean;
- (double)variance;
- (NSDictionary<NSString *, id> *)dictionaryRepresentation;
+ (NSArray<LKWidget$i *> *)widgetsWithCount:(NSUInteger)count;
@end
NS_ASSUME_NONNULL_END
EOF
  cat > "LegacyKit/LKWidget$i.m" <<EOF
#import "LKWidget$i.h"
#import "lk_math.h"
@implementation LKWidget$i
+ (BOOL)supportsSecureCoding { return YES; }
- (instancetype)initWithTitle:(NSString *)title samples:(NSArray<NSNumber *> *)samples {
    if ((self = [super init])) { _title = [title copy]; _samples = [samples copy]; _revision = $i; }
    return self;
}
- (id)copyWithZone:(NSZone *)zone { return [[LKWidget$i alloc] initWithTitle:self.title samples:self.samples]; }
- (void)encodeWithCoder:(NSCoder *)coder {
    [coder encodeObject:self.title forKey:@"title"];
    [coder encodeObject:self.samples forKey:@"samples"];
    [coder encodeInteger:self.revision forKey:@"revision"];
}
- (nullable instancetype)initWithCoder:(NSCoder *)coder {
    NSString *t = [coder decodeObjectOfClass:[NSString class] forKey:@"title"] ?: @"";
    NSArray *s = [coder decodeObjectOfClasses:[NSSet setWithObjects:[NSArray class], [NSNumber class], nil] forKey:@"samples"] ?: @[];
    return [self initWithTitle:t samples:s];
}
- (double)mean {
    double buf[64]; size_t n = 0;
    for (NSNumber *v in self.samples) { if (n < 64) buf[n++] = v.doubleValue; }
    return lk_mean(buf, n);
}
- (double)variance {
    double buf[64]; size_t n = 0;
    for (NSNumber *v in self.samples) { if (n < 64) buf[n++] = v.doubleValue; }
    return lk_variance(buf, n);
}
- (NSDictionary<NSString *, id> *)dictionaryRepresentation {
    return @{ @"title": self.title, @"mean": @([self mean]), @"variance": @([self variance]), @"rev": @(self.revision) };
}
+ (NSArray<LKWidget$i *> *)widgetsWithCount:(NSUInteger)count {
    NSMutableArray *out = [NSMutableArray arrayWithCapacity:count];
    for (NSUInteger k = 0; k < count; k++) {
        NSMutableArray *s = [NSMutableArray array];
        for (NSUInteger j = 0; j < 16; j++) [s addObject:@((double)(j * k) + 0.5)];
        [out addObject:[[LKWidget$i alloc] initWithTitle:[NSString stringWithFormat:@"w$i-%lu", (unsigned long)k] samples:s]];
    }
    return out;
}
@end
EOF
done
cat > LegacyKit/include/lk_math.h <<'EOF'
#ifndef LK_MATH_H
#define LK_MATH_H
#include <stddef.h>
#ifdef __cplusplus
extern "C" {
#endif
double lk_mean(const double *v, size_t n);
double lk_variance(const double *v, size_t n);
unsigned int lk_crc32(const unsigned char *buf, size_t len);
#ifdef __cplusplus
}
#endif
#endif
EOF
cat > LegacyKit/lk_math.c <<'EOF'
#include "lk_math.h"
double lk_mean(const double *v, size_t n) {
    if (n == 0) return 0.0;
    double s = 0.0;
    for (size_t i = 0; i < n; i++) s += v[i];
    return s / (double)n;
}
double lk_variance(const double *v, size_t n) {
    if (n < 2) return 0.0;
    double m = lk_mean(v, n), acc = 0.0;
    for (size_t i = 0; i < n; i++) acc += (v[i] - m) * (v[i] - m);
    return acc / (double)(n - 1);
}
unsigned int lk_crc32(const unsigned char *buf, size_t len) {
    unsigned int crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++) {
        crc ^= buf[i];
        for (int k = 0; k < 8; k++) crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1u)));
    }
    return ~crc;
}
EOF
cat > LegacyKit/LegacyBridge.swift <<'EOF'
import Foundation

public enum LegacyBridge {
    public static func summary(count: Int) -> String {
        let widgets = LKWidget1.widgets(withCount: UInt(count))
        let means = widgets.map { $0.mean() }
        let checksum = Array("legacy".utf8).withUnsafeBufferPointer { lk_crc32($0.baseAddress, $0.count) }
        return "widgets=\(widgets.count) mean=\(means.reduce(0, +) / Double(max(means.count, 1))) crc=\(checksum)"
    }
}
EOF

# ---------------------------------------------------------------- Packages/Networking (resources)
mkdir -p Packages/Networking/Sources/Networking/Resources/Media.xcassets/Logo.imageset
cat > Packages/Networking/Package.swift <<'EOF'
// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "Networking",
    defaultLocalization: "en",
    platforms: [.iOS(.v17)],
    products: [.library(name: "Networking", targets: ["Networking"])],
    targets: [
        .target(name: "Networking", resources: [.process("Resources")]),
    ]
)
EOF
for i in $(seq 1 $(( SCALE / 3 + 1 ))); do
  cat > "Packages/Networking/Sources/Networking/Endpoint$i.swift" <<EOF
import Foundation

public struct Endpoint$i: Sendable, Hashable {
    public var path: String
    public var query: [URLQueryItem]
    public init(path: String = "/v1/e$i", query: [URLQueryItem] = []) { self.path = path; self.query = query }
    public func url(base: URL) -> URL? {
        var c = URLComponents(url: base.appendingPathComponent(path), resolvingAgainstBaseURL: false)
        c?.queryItems = query.isEmpty ? nil : query
        return c?.url
    }
    public func decode<T: Decodable>(_ type: T.Type, from data: Data) throws -> T {
        let d = JSONDecoder()
        d.keyDecodingStrategy = .convertFromSnakeCase
        d.dateDecodingStrategy = .iso8601
        return try d.decode(type, from: data)
    }
}
EOF
done
cat > Packages/Networking/Sources/Networking/APIClient.swift <<'EOF'
import Foundation

public actor APIClient {
    public static let shared = APIClient()
    private var memo: [String: [String]] = [:]

    public init() {}

    public func names(prefix: String) async throws -> [String] {
        if let hit = memo[prefix] { return hit }
        let url = Bundle.module.url(forResource: "seed", withExtension: "json")!
        let all = try JSONDecoder().decode([String].self, from: Data(contentsOf: url))
        let out = all.map { "\(prefix)-\($0)" }
        memo[prefix] = out
        return out
    }

    public nonisolated func greeting() -> String {
        String(localized: "greeting", bundle: .module)
    }
}
EOF
cat > Packages/Networking/Sources/Networking/Resources/seed.json <<'EOF'
["ant", "bee", "cat", "dog", "eel", "fox", "gnu", "hen", "ibis", "jay", "kiwi", "lark"]
EOF
mkdir -p Packages/Networking/Sources/Networking/Resources/en.lproj
printf '"greeting" = "Hello from Networking";\n' > Packages/Networking/Sources/Networking/Resources/en.lproj/Localizable.strings
cat > Packages/Networking/Sources/Networking/Resources/Media.xcassets/Contents.json <<'EOF'
{ "info" : { "author" : "xcode", "version" : 1 } }
EOF
cat > Packages/Networking/Sources/Networking/Resources/Media.xcassets/Logo.imageset/Contents.json <<'EOF'
{ "images" : [ { "filename" : "logo.svg", "idiom" : "universal" } ], "info" : { "author" : "xcode", "version" : 1 }, "properties" : { "preserves-vector-representation" : true } }
EOF
cat > Packages/Networking/Sources/Networking/Resources/Media.xcassets/Logo.imageset/logo.svg <<'EOF'
<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="0 0 64 64"><rect width="64" height="64" rx="14" fill="#2B6CB0"/><circle cx="32" cy="32" r="14" fill="#F6E05E"/></svg>
EOF

# ---------------------------------------------------------------- Packages/MacroKit (Swift macro)
mkdir -p Packages/MacroKit/Sources/MacroKit Packages/MacroKit/Sources/MacroKitMacros
cat > Packages/MacroKit/Package.swift <<EOF
// swift-tools-version: 6.0
import PackageDescription
import CompilerPluginSupport

let package = Package(
    name: "MacroKit",
    platforms: [.iOS(.v17), .macOS(.v13)],
    products: [.library(name: "MacroKit", targets: ["MacroKit"])],
    dependencies: [
        .package(url: "$SYNTAX_URL", from: "$SYNTAX_FROM"),
    ],
    targets: [
        .macro(
            name: "MacroKitMacros",
            dependencies: [
                .product(name: "SwiftSyntaxMacros", package: "swift-syntax"),
                .product(name: "SwiftCompilerPlugin", package: "swift-syntax"),
            ]
        ),
        .target(name: "MacroKit", dependencies: ["MacroKitMacros"]),
    ]
)
EOF
cat > Packages/MacroKit/Sources/MacroKit/MacroKit.swift <<'EOF'
/// Returns the expression together with its source text: `#stringify(a + b)` -> `(a + b, "a + b")`.
@freestanding(expression)
public macro stringify<T>(_ value: T) -> (T, String) = #externalMacro(module: "MacroKitMacros", type: "StringifyMacro")
EOF
cat > Packages/MacroKit/Sources/MacroKitMacros/StringifyMacro.swift <<'EOF'
import SwiftCompilerPlugin
import SwiftSyntax
import SwiftSyntaxBuilder
import SwiftSyntaxMacros

public struct StringifyMacro: ExpressionMacro {
    public static func expansion(
        of node: some FreestandingMacroExpansionSyntax,
        in context: some MacroExpansionContext
    ) -> ExprSyntax {
        guard let argument = node.arguments.first?.expression else {
            fatalError("compiler bug: the macro does not have any arguments")
        }
        return "(\(argument), \(literal: argument.description))"
    }
}

@main
struct MacroKitPlugin: CompilerPlugin {
    let providingMacros: [Macro.Type] = [StringifyMacro.self]
}
EOF

# ---------------------------------------------------------------- BenchApp
mkdir -p BenchApp/Assets.xcassets/AppIcon.appiconset BenchApp/Assets.xcassets/AccentColor.colorset BenchApp/Base.lproj
for c in $(seq 1 12); do
  mkdir -p "BenchApp/Assets.xcassets/Brand$c.colorset"
  cat > "BenchApp/Assets.xcassets/Brand$c.colorset/Contents.json" <<EOF
{ "colors" : [ { "color" : { "color-space" : "srgb", "components" : { "alpha" : "1.000", "blue" : "0.$((c * 7 % 10))00", "green" : "0.$((c * 3 % 10))00", "red" : "0.$((c % 10))00" } }, "idiom" : "universal" } ], "info" : { "author" : "xcode", "version" : 1 } }
EOF
done
cat > BenchApp/Assets.xcassets/Contents.json <<'EOF'
{ "info" : { "author" : "xcode", "version" : 1 } }
EOF
cat > BenchApp/Assets.xcassets/AccentColor.colorset/Contents.json <<'EOF'
{ "colors" : [ { "idiom" : "universal" } ], "info" : { "author" : "xcode", "version" : 1 } }
EOF
cat > BenchApp/Assets.xcassets/AppIcon.appiconset/Contents.json <<'EOF'
{ "images" : [ { "filename" : "icon.png", "idiom" : "universal", "platform" : "ios", "size" : "1024x1024" } ], "info" : { "author" : "xcode", "version" : 1 } }
EOF
# Deterministic 1024x1024 opaque PNG app icon (gradient), written without external tools.
/usr/bin/python3 -I - BenchApp/Assets.xcassets/AppIcon.appiconset/icon.png <<'PY'
import struct, sys, zlib
w = h = 1024
rows = b"".join(b"\x00" + bytes(v for x in range(w) for v in ((x + y) // 8 % 256, 96, 255 - (x // 4 % 256))) for y in range(h))
def chunk(t, d):
    return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)
png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(rows, 6)) + chunk(b"IEND", b"")
open(sys.argv[1], "wb").write(png)
PY
cat > BenchApp/Base.lproj/LaunchScreen.storyboard <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<document type="com.apple.InterfaceBuilder3.CocoaTouch.Storyboard.XIB" version="3.0" toolsVersion="23504" targetRuntime="iOS.CocoaTouch" propertyAccessControl="none" useAutolayout="YES" launchScreen="YES" useTraitCollections="YES" useSafeAreas="YES" colorMatched="YES" initialViewController="01J-lp-oVM">
    <dependencies>
        <plugIn identifier="com.apple.InterfaceBuilder.IBCocoaTouchPlugin" version="23506"/>
        <capability name="Safe area layout guides" minToolsVersion="9.0"/>
        <capability name="documents saved in the Xcode 8 format" minToolsVersion="8.0"/>
    </dependencies>
    <scenes>
        <scene sceneID="EHf-IW-A2E">
            <objects>
                <viewController id="01J-lp-oVM" sceneMemberID="viewController">
                    <view key="view" contentMode="scaleToFill" id="Ze5-6b-2t3">
                        <rect key="frame" x="0.0" y="0.0" width="393" height="852"/>
                        <autoresizingMask key="autoresizingMask" widthSizable="YES" heightSizable="YES"/>
                        <subviews>
                            <label opaque="NO" userInteractionEnabled="NO" contentMode="left" text="Bench" textAlignment="center" lineBreakMode="tailTruncation" translatesAutoresizingMaskIntoConstraints="NO" id="lbl-01-xyz">
                                <rect key="frame" x="0.0" y="400" width="393" height="40"/>
                                <fontDescription key="fontDescription" type="boldSystem" pointSize="28"/>
                                <nil key="textColor"/>
                                <nil key="highlightedColor"/>
                            </label>
                        </subviews>
                        <viewLayoutGuide key="safeArea" id="6Tk-OE-BBY"/>
                        <color key="backgroundColor" systemColor="systemBackgroundColor"/>
                        <constraints>
                            <constraint firstItem="lbl-01-xyz" firstAttribute="centerY" secondItem="Ze5-6b-2t3" secondAttribute="centerY" id="c1"/>
                            <constraint firstItem="lbl-01-xyz" firstAttribute="leading" secondItem="Ze5-6b-2t3" secondAttribute="leading" id="c2"/>
                            <constraint firstItem="lbl-01-xyz" firstAttribute="trailing" secondItem="Ze5-6b-2t3" secondAttribute="trailing" id="c3"/>
                        </constraints>
                    </view>
                </viewController>
                <placeholder placeholderIdentifier="IBFirstResponder" id="iYj-Kq-Ea1" userLabel="First Responder" sceneMemberID="firstResponder"/>
            </objects>
            <point key="canvasLocation" x="53" y="375"/>
        </scene>
    </scenes>
    <resources>
        <systemColor name="systemBackgroundColor">
            <color white="1" alpha="1" colorSpace="custom" customColorSpace="genericGamma22GrayColorSpace"/>
        </systemColor>
    </resources>
</document>
EOF
cat > BenchApp/BenchApp.swift <<'EOF'
import SwiftUI
import AppIntents
import CoreModel
import FeatureKit
import LegacyKit
import Networking
import MacroKit

@main
struct BenchApp: App {
    var body: some Scene {
        WindowGroup { RootView() }
    }
}

struct RootView: View {
    var body: some View {
        NavigationStack {
            List {
                Section("Status") {
                    Text(BuildInfo.summary)
                    Text(LegacyBridge.summary(count: 4))
                    Text(APIClient.shared.greeting())
                    Text(Diagnostics.sourceLocation)
                }
                Section("Features") { FeatureLinks() }
            }
            .navigationTitle("Bench")
        }
        .tint(Color("Brand1"))
    }
}

enum BuildInfo {
    static var summary: String {
        let (value, text) = #stringify(6 * 7)
        return "\(text) = \(value)"
    }
}

enum Diagnostics {
    /// `#filePath` is affected by compilation-cache prefix mapping; the bench differential check
    /// reports how this literal differs between configurations.
    static let sourceLocation = "\(#filePath):\(#line)"
}

struct OpenFeatureIntent: AppIntent {
    static let title: LocalizedStringResource = "Open Feature"
    @Parameter(title: "Feature number") var number: Int
    init() {}
    func perform() async throws -> some IntentResult & ReturnsValue<String> {
        .result(value: "feature-\(number)")
    }
}

struct BenchShortcuts: AppShortcutsProvider {
    static var appShortcuts: [AppShortcut] {
        AppShortcut(intent: OpenFeatureIntent(), phrases: ["Open a feature in \(.applicationName)"], shortTitle: "Open Feature", systemImageName: "square.grid.2x2")
    }
}
EOF
{
  echo 'import SwiftUI'
  echo 'import FeatureKit'
  echo 'struct FeatureLinks: View {'
  echo '    var body: some View {'
  echo '        Group {'
  for i in $(seq 1 "$SCALE"); do
    echo "            NavigationLink(\"Feature $i\") { Feature${i}Screen() }"
  done
  echo '        }'
  echo '    }'
  echo '}'
} > BenchApp/FeatureLinks.swift

# ---------------------------------------------------------------- BenchWidget (app extension)
mkdir -p BenchWidget
cat > BenchWidget/BenchWidget.swift <<'EOF'
import WidgetKit
import SwiftUI
import CoreModel

struct Entry: TimelineEntry { let date: Date; let score: Double }

struct Provider: TimelineProvider {
    func placeholder(in context: Context) -> Entry { Entry(date: .now, score: 0) }
    func getSnapshot(in context: Context, completion: @escaping (Entry) -> Void) {
        completion(Entry(date: .now, score: Model1.make(8).topScoring(1).first?.score() ?? 0))
    }
    func getTimeline(in context: Context, completion: @escaping (Timeline<Entry>) -> Void) {
        completion(Timeline(entries: [Entry(date: .now, score: 1)], policy: .never))
    }
}

struct BenchWidgetView: View {
    let entry: Entry
    var body: some View {
        VStack { Text("Score"); Text(entry.score, format: .number) }
            .containerBackground(.fill.tertiary, for: .widget)
    }
}

@main
struct BenchWidget: Widget {
    var body: some WidgetConfiguration {
        StaticConfiguration(kind: "BenchWidget", provider: Provider()) { BenchWidgetView(entry: $0) }
            .configurationDisplayName("Bench")
    }
}
EOF

# ---------------------------------------------------------------- project.yml (XcodeGen)
cat > project.yml <<'EOF'
name: BenchApp
options:
  bundleIdPrefix: dev.xcloom.bench
  deploymentTarget:
    iOS: "17.0"
  createIntermediateGroups: true
settings:
  base:
    SWIFT_VERSION: "6.0"
    SWIFT_STRICT_CONCURRENCY: minimal
    CODE_SIGNING_ALLOWED: "NO"
    CODE_SIGN_STYLE: Automatic
    GENERATE_INFOPLIST_FILE: "YES"
    CURRENT_PROJECT_VERSION: "1"
    MARKETING_VERSION: "1.0"
packages:
  Networking:
    path: Packages/Networking
  MacroKit:
    path: Packages/MacroKit
targets:
  CoreModel:
    type: framework
    platform: iOS
    sources: [CoreModel]
  FeatureKit:
    type: framework
    platform: iOS
    sources: [FeatureKit]
    dependencies:
      - target: CoreModel
      - package: Networking
  LegacyKit:
    type: framework
    platform: iOS
    sources:
      - path: LegacyKit
        excludes: ["include/*.h"]
      - path: LegacyKit/include
        buildPhase: headers
        headerVisibility: public
    settings:
      base:
        DEFINES_MODULE: "YES"
        CLANG_ENABLE_MODULES: "YES"
  BenchWidget:
    type: app-extension
    platform: iOS
    sources: [BenchWidget]
    settings:
      base:
        INFOPLIST_KEY_CFBundleDisplayName: BenchWidget
        PRODUCT_BUNDLE_IDENTIFIER: dev.xcloom.bench.BenchApp.BenchWidget
    info:
      path: BenchWidget/Info.plist
      properties:
        CFBundleDisplayName: BenchWidget
        NSExtension:
          NSExtensionPointIdentifier: com.apple.widgetkit-extension
    dependencies:
      - target: CoreModel
  BenchApp:
    type: application
    platform: iOS
    sources:
      - path: BenchApp
    settings:
      base:
        INFOPLIST_KEY_UILaunchStoryboardName: LaunchScreen
        ASSETCATALOG_COMPILER_APPICON_NAME: AppIcon
        ASSETCATALOG_COMPILER_GLOBAL_ACCENT_COLOR_NAME: AccentColor
    dependencies:
      - target: CoreModel
      - target: FeatureKit
      - target: LegacyKit
      - target: BenchWidget
      - package: Networking
      - package: MacroKit
    postCompileScripts:
      - name: Stamp build info
        script: |
          mkdir -p "${DERIVED_FILE_DIR}"
          echo "configuration=${CONFIGURATION}" > "${DERIVED_FILE_DIR}/bench-stamp.txt"
        basedOnDependencyAnalysis: false
schemes:
  BenchApp:
    build:
      targets:
        BenchApp: all
EOF

xcodegen generate --quiet --spec project.yml
cat > .gitignore <<'EOF'
DerivedData/
.build/
.swiftpm/
*.xcresult
EOF
