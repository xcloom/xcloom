//! Table of `explain` entries recognised from one log line that need no repository inspection or
//! auto-fix. Entries that inspect the repository or carry a [`super::SafeAutoFix`] stay in
//! [`super::explain_error_text`].
//!
//! # Catalog Scope and Freeze Policy
//!
//! This offline catalog is intentionally bounded. New catalog entries are limited to:
//! - Opaque Apple numeric or hex codes (`ITMS-*`, `0xe800*`, AMFI, codesign, and provisioning).
//! - XCLoom's own `XCLOOM-*` codes and stable `snake_case` CLI error codes (`catalog_cli_codes.rs`).
//! - Failures paired with a deterministic, root-confined [`super::SafeAutoFix`].
//! - First-run environment failures a new user hits before any build works: only the Command
//!   Line Tools selected, no simulator runtime, an untrusted TLS proxy, a refused server
//!   connection, and package resolution without network.
//!
//! Ordinary Swift and Objective-C compiler diagnostics (type mismatches, missing members, syntax
//! errors) are intentionally excluded; diagnose those by reading the compiler output directly or
//! handing the `file:line` diagnostic to a coding agent.

use super::ExplainSeverity;

/// One catalog entry.
pub(super) struct CatalogRule {
    /// Stable family key; also the reported `id` unless one of `codes` occurs in the line.
    pub id: &'static str,
    /// Apple or XCLoom codes reported as the `id` when they occur in the matched line.
    pub codes: &'static [&'static str],
    pub severity: ExplainSeverity,
    pub priority: u32,
    pub title: &'static str,
    pub root_cause: &'static str,
    pub commands: &'static [&'static str],
    /// Lower-case needles. A line matches when it contains every needle of at least one group.
    pub any_of: &'static [&'static [&'static str]],
    /// A real error line of this kind. Tests check that each rule matches its own example.
    pub example: &'static str,
}

impl CatalogRule {
    /// `line_lower` must already be ASCII-lower-cased. Reference for
    /// [`super::needle_index::LineRules`], which finds the same matches in one pass.
    #[cfg(test)]
    pub fn matches(&self, line_lower: &str) -> bool {
        self.any_of
            .iter()
            .any(|group| group.iter().all(|needle| line_lower.contains(needle)))
    }

    /// The reported id for a matched line: the first of `codes` present, else `id`.
    pub fn reported_id(&self, line: &str) -> &'static str {
        let upper = line.to_ascii_uppercase();
        self.codes
            .iter()
            .copied()
            .find(|code| upper.contains(code))
            .unwrap_or(self.id)
    }
}

use ExplainSeverity::{Error, Info, Warning};

const PREFLIGHT_IPA: &str = "xcloom preflight <path/to/App.ipa> --method app-store";

pub(super) static CATALOG: &[CatalogRule] = &[
    // Simulator state
    CatalogRule {
        id: "SimulatorAppLaunchFailed",
        codes: &[],
        severity: Error,
        priority: 88,
        title: "Simulator Could Not Launch the App",
        root_cause: "`simctl launch` could not start the app: `NSPOSIXErrorDomain code=3` (No such process) means the app process exited before simctl got its handle, usually a crash or abort at launch; `FBSOpenApplicationServiceErrorDomain` means SpringBoard refused to open it, usually because the bundle ID is not installed on that simulator, the install is incomplete, or the simulator is still booting.",
        commands: &[
            "xcloom crash latest",
            "xcloom logs --since 2m --level error",
            "xcrun simctl listapps <UDID>",
            "xcloom sim status",
        ],
        any_of: &[
            &["simulator device failed to launch"],
            &["fbsopenapplicationserviceerrordomain"],
            &["did not return a process handle nor launch error"],
        ],
        example: "An error was encountered processing the command (domain=FBSOpenApplicationServiceErrorDomain, code=4): Simulator device failed to launch com.example.app.",
    },
    CatalogRule {
        id: "SimulatorAlreadyBooted",
        codes: &[],
        severity: Warning,
        priority: 85,
        title: "Simulator Is Already Booted",
        root_cause: "`simctl boot` was asked to boot a simulator that is already running (CoreSimulator code 405). The simulator is ready to use; nothing needs fixing. Scripts can check the state first or treat this error as success.",
        commands: &["xcrun simctl list devices booted", "xcloom sim status"],
        any_of: &[&["unable to boot device in current state: booted"]],
        example: "An error was encountered processing the command (domain=com.apple.CoreSimulator.SimError, code=405): Unable to boot device in current state: Booted",
    },
    CatalogRule {
        id: "SimulatorAlreadyShutdown",
        codes: &[],
        severity: Warning,
        priority: 84,
        title: "Simulator Is Already Shut Down",
        root_cause: "`simctl shutdown` was asked to stop a simulator that is not running. Nothing needs fixing.",
        commands: &["xcrun simctl list devices"],
        any_of: &[&["unable to shutdown device in current state: shutdown"]],
        example: "An error was encountered processing the command (domain=com.apple.CoreSimulator.SimError, code=405): Unable to shutdown device in current state: Shutdown",
    },
    CatalogRule {
        id: "DestinationNotFound",
        codes: &[],
        severity: Error,
        priority: 90,
        title: "No Simulator Runtime or Device Matches the Destination",
        root_cause: "No installed simulator runtime or connected device matches `-destination`. Usually the iOS runtime for this Xcode has not been downloaded, or the named simulator does not exist.",
        commands: &[
            "xcrun simctl list runtimes",
            "xcodebuild -downloadPlatform iOS",
            "xcloom sim list",
        ],
        any_of: &[
            &["unable to find a destination matching the provided destination specifier"],
            &["is not installed", "download and install the platform"],
        ],
        example: "xcodebuild: error: Unable to find a destination matching the provided destination specifier:",
    },
    // First-run environment
    CatalogRule {
        id: "CommandLineToolsSelected",
        codes: &[],
        severity: Error,
        priority: 92,
        title: "Only the Command Line Tools Are Selected",
        root_cause: "The active developer directory is /Library/Developer/CommandLineTools, set by `DEVELOPER_DIR` or `xcode-select`. The Command Line Tools have no simctl, no xcodebuild and no iOS SDKs, so xcrun cannot find them even when Xcode is installed.",
        commands: &[
            "unset DEVELOPER_DIR",
            "sudo xcode-select -s /Applications/Xcode.app/Contents/Developer",
            "xcloom doctor",
        ],
        any_of: &[
            &["xcrun: error: unable to find utility"],
            &["selects only the command line tools"],
        ],
        example: "xcloom: xcrun simctl list failed: xcrun: error: unable to find utility \"simctl\", not a developer tool or in PATH",
    },
    CatalogRule {
        id: "SimulatorRuntimeMissing",
        codes: &[],
        severity: Error,
        priority: 91,
        title: "No Simulator Runtime Is Installed",
        root_cause: "Xcode is installed but no iOS Simulator runtime is, so there is no simulator to boot or test on. Xcode downloads simulator runtimes separately from the app.",
        commands: &[
            "xcodebuild -downloadPlatform iOS",
            "xcrun simctl list runtimes",
            "xcloom doctor",
        ],
        any_of: &[
            &["no ios simulator runtime is installed"],
            &["no available simulators installed"],
            &["ios sim runtimes", "0 available"],
        ],
        example: "xcloom: error [runtime_error]: no iOS Simulator runtime is installed (0 available iOS Simulators); run `xcodebuild -downloadPlatform iOS`, then retry",
    },
    CatalogRule {
        id: "TlsCertificateUntrusted",
        codes: &[],
        severity: Error,
        priority: 88,
        title: "HTTPS Certificate Is Not Trusted (Proxy or Custom CA)",
        root_cause: "The HTTPS server's certificate chains to a certificate authority this tool does not trust. On company networks this is usually a proxy that inspects TLS and re-signs traffic with its own root certificate. `curl -v` shows which certificate the server presents.",
        commands: &[
            "Install the proxy's root certificate in the system trust store (macOS: System keychain, set to Always Trust; Debian/Ubuntu: copy it to /usr/local/share/ca-certificates and run `sudo update-ca-certificates`)",
            "export HTTPS_PROXY=http://<PROXY_HOST>:<PORT>",
            "List the hosts that skip the proxy in NO_PROXY",
            "curl -v https://<HOST>",
        ],
        any_of: &[
            &["unknownissuer"],
            &["unable to get local issuer certificate"],
            &["self signed certificate in certificate chain"],
            &["self-signed certificate in certificate chain"],
        ],
        example: "xcloom: error: error sending request for url (https://cloud.xcloom.dev/v1/whoami): client error (Connect): invalid peer certificate: UnknownIssuer",
    },
    CatalogRule {
        id: "ServerConnectionRefused",
        codes: &[],
        severity: Error,
        priority: 87,
        title: "Server Refused the Connection",
        root_cause: "Nothing accepted the connection at the URL XCLoom used. The XCLoom Cloud, cluster, or `xcloom cache serve` URL is wrong (often a localhost URL left from a test login), that server is not running, or a firewall rejects the port.",
        commands: &[
            "xcloom whoami",
            "xcloom login --url <CLOUD_URL>",
            "curl -v <URL>",
        ],
        any_of: &[
            &["tcp connect error", "connection refused"],
            &["connection refused (os error 61)"],
            &["connection refused (os error 111)"],
        ],
        example: "xcloom: error: error sending request for url (http://127.0.0.1:1/v1/whoami): client error (Connect): tcp connect error: Connection refused (os error 61)",
    },
    CatalogRule {
        id: "SwiftPMNetworkUnavailable",
        codes: &[],
        severity: Error,
        priority: 90,
        title: "Package Resolution Could Not Reach the Network",
        root_cause: "Swift Package Manager had to fetch a package but the host name did not resolve or the machine is offline. Packages already fetched into a SourcePackages directory can be reused without network.",
        commands: &[
            "Reconnect, then run `xcodebuild -resolvePackageDependencies`",
            "xcloom build --local --engine direct --cloned-source-packages-dir <SOURCE_PACKAGES_DIR> --locked-packages",
        ],
        any_of: &[
            &["could not resolve host"],
            &["internet connection appears to be offline"],
            &["resolvepackagedependencies", "network is unreachable"],
        ],
        example: "xcloom: error: xcodebuild -resolvePackageDependencies exited with status 74: fatal: unable to access 'https://github.com/apple/swift-collections.git/': Could not resolve host: github.com",
    },
    // Signing and provisioning
    CatalogRule {
        id: "SigningRequiresDevelopmentTeam",
        codes: &[],
        severity: Error,
        priority: 93,
        title: "Signed Target Has No Development Team",
        root_cause: "The target is code-signed but DEVELOPMENT_TEAM is empty. Device builds, archives and signed extensions need a team. Simulator builds do not need signing.",
        commands: &[
            "xcloom build --platform ios-simulator",
            "xcloom build --platform ios --team-id <TEAM_ID>",
            "Set DEVELOPMENT_TEAM for every signed target (project.yml `settings`, an .xcconfig, or Signing & Capabilities in Xcode)",
        ],
        any_of: &[&["requires a development team"]],
        example: "error: Signing for \"App\" requires a development team. Select a development team in the Signing & Capabilities editor. (in target 'App' from project 'App')",
    },
    CatalogRule {
        id: "NoMatchingProvisioningProfile",
        codes: &["ITMS-90174", "ITMS-90161"],
        severity: Error,
        priority: 93,
        title: "No Provisioning Profile for This Bundle ID",
        root_cause: "No provisioning profile for the bundle ID, team and distribution type is installed on this Mac or embedded in the app, and xcodebuild was not allowed to create one. Automatic signing creates profiles only when `-allowProvisioningUpdates` is passed; manual signing needs the profile installed. An app without embedded.mobileprovision installs on no device and App Store Connect rejects it; an App Store upload also needs an App Store distribution profile, not a development or ad hoc one (ITMS-90161).",
        commands: &[
            "xcloom provision --bundle-id <BUNDLE_ID> --profile-type <PROFILE_TYPE> --team-id <TEAM_ID>",
            "xcodebuild -allowProvisioningUpdates -scheme <SCHEME> -destination generic/platform=iOS build",
        ],
        any_of: &[
            &["no profiles for '", "were found"],
            &["requires a provisioning profile"],
            &["no provisioning profiles", "matching"],
            &["no matching provisioning profiles found"],
            &["itms-90174"],
            &["itms-90161"],
            &["no embedded.mobileprovision"],
        ],
        example: "error: No profiles for 'com.example.app' were found: Xcode couldn't find any iOS App Development provisioning profiles matching 'com.example.app'. Automatic signing is disabled and unable to generate a profile. To enable automatic signing, pass -allowProvisioningUpdates to xcodebuild. (in target 'App' from project 'App')",
    },
    CatalogRule {
        id: "ProvisioningProfileMissingEntitlement",
        codes: &[],
        severity: Error,
        priority: 92,
        title: "Provisioning Profile Lacks an Entitlement",
        root_cause: "The entitlements file asks for a capability that the App ID or the profile does not have. This usually happens when a capability is added to the project after the profile was made.",
        commands: &[
            "xcloom provision --bundle-id <BUNDLE_ID> --entitlements <path/to/App.entitlements> --profile-type <PROFILE_TYPE> --force-refresh",
            "codesign -d --entitlements :- <path/to/App.app>",
        ],
        any_of: &[
            &["provisioning profile", "doesn't include the", "entitlement"],
            &["provisioning profile", "does not include the", "entitlement"],
            &["provisioning profile", "doesn't support the", "capability"],
        ],
        example: "error: Provisioning profile \"iOS Team Provisioning Profile: com.example.app\" doesn't include the com.apple.developer.healthkit entitlement. (in target 'App' from project 'App')",
    },
    CatalogRule {
        id: "NoSigningCertificate",
        codes: &[],
        severity: Error,
        priority: 92,
        title: "No Signing Certificate with a Private Key",
        root_cause: "The keychain has no certificate of the required type, with its private key, for this team. It was never created on this Mac, its private key is on another Mac, or it has expired.",
        commands: &[
            "xcloom sign list-keychain",
            "xcloom provision --bundle-id <BUNDLE_ID> --profile-type <PROFILE_TYPE> --team-id <TEAM_ID>",
            "security find-identity -v -p codesigning",
        ],
        any_of: &[
            &["no signing certificate"],
            &["signing certificate matching team id"],
            &["no certificate for team"],
            &["no valid signing identities"],
        ],
        example: "error: No signing certificate \"iOS Development\" found: No \"iOS Development\" signing certificate matching team ID \"ABCDE12345\" with a private key was found. (in target 'App' from project 'App')",
    },
    CatalogRule {
        id: "CertificateOrProfileExpired",
        codes: &["ITMS-90165"],
        severity: Error,
        priority: 92,
        title: "Signing Certificate or Profile Expired, Revoked, or Untrusted",
        root_cause: "The signing certificate or embedded provisioning profile has expired or was revoked, or the Apple WWDR intermediate certificate that links the signing certificate to Apple's root is missing from the keychain. A revoked or expired certificate also invalidates every profile made with it.",
        commands: &[
            "xcloom sign list-keychain",
            "xcloom provision --bundle-id <BUNDLE_ID> --profile-type <PROFILE_TYPE> --revoke-expired --force-refresh",
            "Install the current Apple WWDR intermediate certificate from https://www.apple.com/certificateauthority/",
        ],
        any_of: &[
            &["itms-90165"],
            &["cssmerr_tp_cert_revoked"],
            &["cssmerr_tp_cert_expired"],
            &["cssmerr_tp_not_trusted"],
            &["unable to build chain to self-signed root"],
            &["signing certificate", "expired"],
            &["signing certificate", "revoked"],
            &["provisioning profile", "expired"],
        ],
        example: "/tmp/App.app: CSSMERR_TP_CERT_REVOKED",
    },
    CatalogRule {
        id: "CertificateQuotaReached",
        codes: &[],
        severity: Error,
        priority: 90,
        title: "Apple Developer Certificate Limit Reached",
        root_cause: "The team already has the maximum number of certificates of this type, so App Store Connect refused to create another one.",
        commands: &[
            "xcloom provision --bundle-id <BUNDLE_ID> --revoke-expired --dry-run",
            "xcloom provision --bundle-id <BUNDLE_ID> --revoke-expired",
        ],
        any_of: &[
            &["you already have a current", "certificate"],
            &["maximum number of", "certificates"],
        ],
        example: "There is a problem with the request entity - You already have a current Distribution certificate or a pending certificate request.",
    },
    CatalogRule {
        id: "AppStoreConnectAuthFailed",
        codes: &[],
        severity: Error,
        priority: 91,
        title: "App Store Connect API Key Rejected",
        root_cause: "App Store Connect rejected the API token: the key ID, issuer ID or .p8 file do not belong together, the key was revoked, or the key's role lacks access to this action.",
        commands: &["xcloom doctor"],
        any_of: &[
            &["authentication credentials are missing or invalid"],
            &["not_authorized"],
            &["401", "app store connect"],
        ],
        example: "App Store Connect returned 401 NOT_AUTHORIZED: Authentication credentials are missing or invalid.",
    },
    // Device install and launch
    CatalogRule {
        id: "DeviceLocked",
        codes: &[],
        severity: Error,
        priority: 88,
        title: "Device Is Locked",
        root_cause: "The iPhone or iPad was locked, so it refused the install or launch.",
        commands: &[
            "Unlock the device, keep it unlocked, and retry",
            "xcrun devicectl list devices",
        ],
        any_of: &[
            &["device is locked"],
            &["could not be, unlocked"],
            &["kamdmobileimagemounterdevicelocked"],
        ],
        example: "ERROR: The application failed to launch. (com.apple.dt.CoreDeviceError error 10002.) Unable to launch com.example.app because the device was not, or could not be, unlocked.",
    },
    CatalogRule {
        id: "DeveloperModeDisabled",
        codes: &[],
        severity: Error,
        priority: 89,
        title: "Developer Mode Is Off on the Device",
        root_cause: "Developer Mode is turned off on the device, so it will not install or run development-signed apps.",
        commands: &[
            "On the device: Settings > Privacy & Security > Developer Mode, turn it on and restart",
            "xcrun devicectl list devices",
        ],
        any_of: &[
            &["developer mode", "disabled"],
            &["developer mode is not enabled"],
            &["enable developer mode"],
        ],
        example: "ERROR: The device rejected the request because Developer Mode is disabled.",
    },
    CatalogRule {
        id: "DeveloperNotTrusted",
        codes: &[],
        severity: Error,
        priority: 88,
        title: "Device Does Not Trust the App's Developer",
        root_cause: "The device has not been told to trust the certificate the app was signed with. This is common for enterprise builds and free personal-team builds.",
        commands: &[
            "On the device: Settings > General > VPN & Device Management, select the developer, and tap Trust",
        ],
        any_of: &[
            &["profile has not been explicitly trusted by the user"],
            &["untrusted developer"],
        ],
        example: "The request to open \"com.example.app\" failed. The request was denied by service delegate (SBMainWorkspace) for reason: Security (\"Unable to launch com.example.app because it has an invalid code signature, inadequate entitlements or its profile has not been explicitly trusted by the user\").",
    },
    CatalogRule {
        id: "SimulatorLaunchSignatureRejected",
        codes: &[],
        severity: Error,
        priority: 89,
        title: "Simulator Refused to Launch the App Because of Its Code Signature",
        root_cause: "The simulator's code-signing check (amfid) rejected the app or test runner, so it never started. A common cause is an ad-hoc signature that carries a Team ID: ad-hoc signatures must not name a team (amfid logs `Broken signature with Team ID`). Rebuild the app, or re-sign it ad-hoc without a Team ID.",
        commands: &[
            "xcloom build --platform ios-simulator",
            "codesign --force --sign - --deep <path/to/App.app>",
            "codesign -dv <path/to/App.app>",
        ],
        any_of: &[
            &["security policy issue"],
            &["broken signature with team id"],
        ],
        example: "amfid: /private/var/containers/Bundle/Application/ID/App.app/App: Broken signature with Team ID fatal",
    },
    // Compile, link and build system
    CatalogRule {
        id: "LocalPackageOutsideSourceRoot",
        codes: &[],
        severity: Error,
        priority: 91,
        title: "Local Package Lies Outside the Build's Source Root",
        root_cause: "The project references a local Swift package with a `../` path that leaves the directory XCLoom confines the build to. In a monorepo the shared packages sit above the app directory; XCLoom widens the root to the enclosing git root or `.xcloom.json`, or to `workspace_root`, but none of those covers this package.",
        commands: &[
            "xcloom build --local --workspace-root <MONOREPO_ROOT>",
            "Set \"workspace_root\": \"../..\" (relative to the app) in .xcloom.json",
        ],
        any_of: &[&["resolves outside source_root"], &["escapes source_root"]],
        example: "XCLocalSwiftPackageReference '/work/apps/a/ios/../../packages/Core' resolves outside source_root '/work/apps/a/ios'",
    },
    CatalogRule {
        id: "SwiftModuleNotFound",
        codes: &[],
        severity: Error,
        priority: 90,
        title: "Swift Module Not Found",
        root_cause: "The compiler found no built module with this name for this target and platform. Common causes: the package product is not added to this target (or to the test target that imports it), packages were not resolved, a CocoaPods project was built from the .xcodeproj instead of the .xcworkspace, or the dependency does not support this platform.",
        commands: &[
            "xcodebuild -resolvePackageDependencies",
            "Add the package product to the target (project.yml: `dependencies: - package: <Package>` with `product: <Module>`; Xcode: Frameworks, Libraries, and Embedded Content)",
            "xcloom frameworks detect --repo .",
        ],
        any_of: &[&["no such module '"], &["unable to find module dependency:"]],
        example: "/work/App/ContentView.swift:2:8: error: No such module 'SomePackage'",
    },
    CatalogRule {
        id: "LinkerUndefinedSymbols",
        codes: &[],
        severity: Error,
        priority: 89,
        title: "Linker: Undefined Symbols",
        root_cause: "Code references symbols that no linked object, library or framework defines. A source file is not a member of this target, a framework or package product is not linked, or a prebuilt binary lacks this platform or architecture.",
        commands: &[
            "Check the target membership of the file that defines the symbol and the target's linked frameworks",
            "xcrun nm -m <path/to/library> | grep <symbol>",
            "lipo -info <path/to/library>",
        ],
        any_of: &[&["undefined symbols for architecture"], &["undefined symbol:"]],
        example: "Undefined symbols for architecture arm64:",
    },
    CatalogRule {
        id: "LinkerLibraryNotFound",
        codes: &[],
        severity: Error,
        priority: 89,
        title: "Linker: Framework or Library Not Found",
        root_cause: "The linker could not find a framework or library the target links. The search paths do not reach it, the dependency was not built first, or CocoaPods dependencies were not installed. In a CocoaPods project, run `pod install` and build the `.xcworkspace`.",
        commands: &[
            "pod install",
            "xcodebuild -showBuildSettings -scheme <SCHEME> | grep SEARCH_PATHS",
        ],
        any_of: &[
            &["ld: framework", "not found"],
            &["ld: library", "not found"],
        ],
        example: "ld: framework 'SomeKit' not found",
    },
    CatalogRule {
        id: "BuildDependencyCycle",
        codes: &[],
        severity: Error,
        priority: 89,
        title: "Build Phase Dependency Cycle",
        root_cause: "The target's build phases form a loop, typically a Run Script phase without declared inputs and outputs placed after Copy or Embed phases that write into the same bundle.",
        commands: &[
            "Move Run Script phases that read the built product to the end of the target, and declare their input and output files",
            "Move the Embed App Extensions / Embed Frameworks phase above any Run Script phase that reads the bundle",
        ],
        any_of: &[
            &["cycle in dependencies between targets"],
            &["cycle inside", "building could produce unreliable results"],
        ],
        example: "error: Cycle inside App; building could produce unreliable results.",
    },
    CatalogRule {
        id: "SchemeNotFound",
        codes: &[],
        severity: Error,
        priority: 90,
        title: "Scheme Not Found",
        root_cause: "The project or workspace has no shared scheme with this name. Schemes that are not shared live under xcuserdata and are invisible to command-line builds on other machines.",
        commands: &["xcodebuild -list", "xcloom build --scheme <SCHEME>"],
        any_of: &[&["does not contain a scheme named"]],
        example: "xcodebuild: error: The project named \"App\" does not contain a scheme named \"Ap\". The \"-list\" option can be used to find the names of the schemes in the project.",
    },
    CatalogRule {
        id: "BuildDatabaseLocked",
        codes: &[],
        severity: Error,
        priority: 90,
        title: "Two Builds Share One DerivedData Folder",
        root_cause: "Another build is using the same DerivedData folder. Xcode's build database allows one build at a time per folder.",
        commands: &[
            "Wait for the other build, or give each concurrent build its own -derivedDataPath",
            "xcloom build --local",
        ],
        any_of: &[
            &["build database", "database is locked"],
            &["two concurrent builds running in the same filesystem location"],
        ],
        example: "error: unable to attach DB: error: accessing build database \"/tmp/DerivedData/App/Build/Intermediates.noindex/XCBuildData/build.db\": database is locked Possibly there are two concurrent builds running in the same filesystem location.",
    },
    CatalogRule {
        id: "RunScriptPhaseFailed",
        codes: &[],
        severity: Info,
        priority: 60,
        title: "A Run Script Build Phase Failed",
        root_cause: "A Run Script build phase exited with a non-zero status. This line only summarises the failure; the script's own error message is printed above it in the full log. Explaining the full log matches that error too.",
        commands: &[
            "xcloom explain ./build.log",
        ],
        any_of: &[&["command phasescriptexecution failed with a nonzero exit code"]],
        example: "error: Command PhaseScriptExecution failed with a nonzero exit code",
    },
    // App Store Connect upload codes. Every code `xcloom preflight` reports has an entry here
    // or in `explain_error_text`.
    CatalogRule {
        id: "ITMS-90683",
        codes: &["ITMS-90683"],
        severity: Error,
        priority: 94,
        title: "Missing Purpose String in Info.plist",
        root_cause: "The binary, or an SDK linked into it, references an API that needs user permission (camera, photos, location, microphone, contacts and so on), and Info.plist has no NS...UsageDescription key for it. Apple rejects the upload even if the app never calls that API.",
        commands: &[
            PREFLIGHT_IPA,
            "Add the named NS...UsageDescription key to Info.plist (or INFOPLIST_KEY_<key> in build settings) with a sentence that says why the app needs the access",
        ],
        any_of: &[&["itms-90683"], &["missing purpose string in"]],
        example: "ERROR ITMS-90683: \"Missing purpose string in Info.plist. Your app's code references one or more APIs that access sensitive user data. The Info.plist file for the \"App.app\" bundle should contain a NSCameraUsageDescription key with a user-facing purpose string explaining clearly and completely why your app needs the data.\"",
    },
    CatalogRule {
        id: "ITMS-90035",
        codes: &["ITMS-90035"],
        severity: Error,
        priority: 94,
        title: "Invalid Code Signature for App Store",
        root_cause: "The upload's code signature does not verify: a file was changed after signing, a nested bundle is unsigned or ad-hoc signed, or the certificate is not a distribution certificate that chains to Apple's root.",
        commands: &[
            PREFLIGHT_IPA,
            "codesign --verify --deep --strict --verbose=2 <path/to/App.app>",
        ],
        any_of: &[&["itms-90035"]],
        example: "ERROR ITMS-90035: \"Invalid Signature. A sealed resource is missing or invalid.\"",
    },
    CatalogRule {
        id: "AppStoreBundleStructure",
        codes: &["ITMS-90086", "ITMS-90171", "ITMS-90205"],
        severity: Error,
        priority: 93,
        title: "Invalid Bundle Structure or Executable",
        root_cause: "An executable is missing, not marked executable, or has no arm64 slice (ITMS-90086), or Frameworks/ contains a static library, an unlinked object file, or a nested Frameworks folder (ITMS-90171, ITMS-90205). Static libraries must be linked into the app, not embedded.",
        commands: &[
            PREFLIGHT_IPA,
            "lipo -info <path/to/binary>",
            "Set static frameworks and packages to Do Not Embed",
        ],
        any_of: &[&["itms-90086"], &["itms-90171"], &["itms-90205"]],
        example: "ERROR ITMS-90171: \"Invalid Bundle Structure - The binary file 'App.app/Frameworks/SomeKit.framework/SomeKit' is not permitted.\"",
    },
    CatalogRule {
        id: "ITMS-90347",
        codes: &["ITMS-90347"],
        severity: Error,
        priority: 93,
        title: "App Extension Bundle ID or Team Mismatch",
        root_cause: "An app extension's bundle ID does not start with the host app's bundle ID followed by '.', or the extension is signed by a different team than the app.",
        commands: &[
            PREFLIGHT_IPA,
            "codesign -dv <path/to/App.app>/PlugIns/<Extension>.appex",
        ],
        any_of: &[&["itms-90347"]],
        example: "ITMS-90347: appex 'Widget.appex' TeamIdentifier 'BBBBB22222' does not match host app TeamIdentifier 'AAAAA11111'",
    },
    CatalogRule {
        id: "ITMS-90473",
        codes: &["ITMS-90473"],
        severity: Error,
        priority: 93,
        title: "Nested Extension, Watch App, or App Clip Version Mismatch",
        root_cause: "A nested .appex extension, companion Watch/*.app, or AppClips/*.app has a CFBundleVersion or CFBundleShortVersionString that is missing or does not match its containing host app. Watch app and App Clip mismatches fail App Store upload; .appex mismatches trigger App Store Connect warning emails.",
        commands: &[
            PREFLIGHT_IPA,
            "Align MARKETING_VERSION and CURRENT_PROJECT_VERSION across the host app, every .appex target, any Watch app target, and any App Clip target",
        ],
        any_of: &[&["itms-90473"]],
        example: "WARNING ITMS-90473: \"CFBundleVersion Mismatch - The CFBundleVersion value '2' of extension 'App.app/PlugIns/Widget.appex' does not match the CFBundleVersion value '1' of its containing iOS application 'App.app'.\"",
    },
    CatalogRule {
        id: "ITMS-91061",
        codes: &["ITMS-91061"],
        severity: Error,
        priority: 92,
        title: "Third-Party SDK Missing Privacy Manifest",
        root_cause: "An embedded third-party SDK on Apple's commonly used SDK list is missing its PrivacyInfo.xcprivacy manifest.",
        commands: &[
            PREFLIGHT_IPA,
            "Update the embedded third-party SDK to a release that bundles PrivacyInfo.xcprivacy",
        ],
        any_of: &[&["itms-91061"]],
        example: "ERROR ITMS-91061: \"Missing privacy manifest - Your app includes 'Frameworks/Alamofire.framework', which includes Alamofire, an SDK that was identified in documentation as a commonly used third-party SDK.\"",
    },
    CatalogRule {
        id: "ITMS-91065",
        codes: &["ITMS-91065"],
        severity: Error,
        priority: 92,
        title: "Third-Party SDK XCFramework Missing Vendor Signature",
        root_cause: "An upstream third-party SDK .xcframework on Apple's commonly used SDK list lacks a valid vendor signature (unsigned, ad-hoc, tampered, or missing signing certificates; valid self-signed vendor signatures emit a warning). Re-signing Frameworks/<SDK>.framework inside the app bundle does not satisfy ITMS-91065.",
        commands: &[
            "codesign -dv --verbose=4 <path/to/SDK>.xcframework",
            "xcloom preflight <path/to/SDK>.xcframework --method app-store",
            "xcloom preflight <path/to/App.xcarchive> --method app-store",
        ],
        any_of: &[&["itms-91065"]],
        example: "ERROR ITMS-91065: \"Missing signature - Your app includes 'Frameworks/Alamofire.framework', which includes Alamofire, an SDK that was identified in documentation as a privacy-impacting third-party SDK.\"",
    },
    CatalogRule {
        id: "AppIconMissingOrInvalid",
        codes: &["ITMS-90022", "ITMS-90023", "ITMS-90713", "ITMS-90717"],
        severity: Error,
        priority: 92,
        title: "App Icon Missing or Invalid",
        root_cause: "The bundle has no compiled AppIcon, lacks the 1024x1024 App Store icon, does not name the icon set in Info.plist (CFBundleIconName), has an App Store icon with transparency, or carries a damaged Assets.car.",
        commands: &[
            "xcloom car inspect <path/to/App.app>/Assets.car",
            PREFLIGHT_IPA,
        ],
        any_of: &[
            &["itms-90022"],
            &["itms-90023"],
            &["itms-90713"],
            &["itms-90717"],
            &["missing required icon file"],
        ],
        example: "ERROR ITMS-90713: \"Missing Info.plist value. A value for the Info.plist key 'CFBundleIconName' is missing in the bundle 'com.example.app'.\"",
    },
    CatalogRule {
        id: "InfoPlistIdentityInvalid",
        codes: &["ITMS-90056", "ITMS-90057", "ITMS-90059", "ITMS-90060"],
        severity: Error,
        priority: 92,
        title: "Info.plist Missing or Bundle ID / Version Invalid",
        root_cause: "The root Info.plist is missing, CFBundleIdentifier is missing or invalid, or CFBundleShortVersionString / CFBundleVersion are empty or not dot-separated numbers.",
        commands: &[
            "plutil -p <path/to/App.app>/Info.plist",
            PREFLIGHT_IPA,
        ],
        any_of: &[
            &["itms-90056"],
            &["itms-90057"],
            &["itms-90059"],
            &["itms-90060"],
        ],
        example: "ERROR ITMS-90060: \"This bundle is invalid. The value for key CFBundleShortVersionString '1.0 beta' in the Info.plist file must be a period-separated list of at most three non-negative integers.\"",
    },
    CatalogRule {
        id: "ITMS-90725",
        codes: &["ITMS-90725"],
        severity: Error,
        priority: 92,
        title: "Built with an SDK App Store Connect No Longer Accepts",
        root_cause: "The app was built with an older SDK than App Store Connect currently requires, or Info.plist lacks DTSDKName / DTSDKBuild because the bundle was not produced by an Xcode build.",
        commands: &[
            "xcloom toolchain status",
            "xcloom archive --xcode <VERSION>",
            PREFLIGHT_IPA,
        ],
        any_of: &[&["itms-90725"]],
        example: "WARNING ITMS-90725: \"SDK version issue. This app was built with the iOS 17.5 SDK. All iOS and iPadOS apps must be built with the iOS 18 SDK or later.\"",
    },
    CatalogRule {
        id: "RedundantBinaryUpload",
        codes: &["ITMS-90189", "ITMS-4238"],
        severity: Error,
        priority: 91,
        title: "Build Number Already Uploaded",
        root_cause: "A build with this CFBundleVersion was already uploaded for this app version. Each upload needs a new build number; `xcloom testflight` generates one by default.",
        commands: &[
            "xcloom testflight",
            "xcloom testflight --build-number <N>",
        ],
        any_of: &[
            &["itms-90189"],
            &["itms-4238"],
            &["redundant binary upload"],
        ],
        example: "ERROR ITMS-90189: \"Redundant Binary Upload. You've already uploaded a build with build number '1' for version number '1.0'. Make sure you increment the build string before you upload your app to App Store Connect.\"",
    },
    CatalogRule {
        id: "VersionTrainClosed",
        codes: &["ITMS-90062", "ITMS-90186"],
        severity: Error,
        priority: 91,
        title: "App Version Already Released or Closed",
        root_cause: "The CFBundleShortVersionString is not higher than the last approved version, or that version's TestFlight train is closed for new builds.",
        commands: &[
            "xcloom testflight --auto-bump-closed-train",
            "Raise MARKETING_VERSION (CFBundleShortVersionString) above the last approved version",
        ],
        any_of: &[
            &["itms-90062"],
            &["itms-90186"],
            &["pre-release train", "closed"],
        ],
        example: "ERROR ITMS-90186: \"Invalid Pre-Release Train. The train version '1.0' is closed for new build submissions\"",
    },
    CatalogRule {
        id: "XCLOOM-DUO-001",
        codes: &["XCLOOM-DUO-001"],
        severity: Warning,
        priority: 80,
        title: "UIRequiresFullScreen Blocks Resizable Layouts",
        root_cause: "UIRequiresFullScreen=YES opts the app out of resizable windows on iPad and foldable iPhone displays.",
        commands: &[
            "Remove UIRequiresFullScreen and adopt adaptive layouts (NavigationSplitView, .tabViewStyle(.sidebarAdaptable))",
            PREFLIGHT_IPA,
        ],
        any_of: &[&["xcloom-duo-001"]],
        example: "XCLOOM-DUO-001: UIRequiresFullScreen=YES disables resizable/adaptive multitasking layouts on foldable and iPadOS displays",
    },
    CatalogRule {
        id: "XCLOOM-PRIVACY-SDK-ONLY",
        codes: &["XCLOOM-PRIVACY-SDK-ONLY"],
        severity: Warning,
        priority: 83,
        title: "Required-Reason API Declared Only by SDK Manifests",
        root_cause: "The app binary references a required-reason API category that is declared only by SDK manifests (resource bundles of statically linked SwiftPM or CocoaPods SDKs). That covers calls made by those statically linked SDKs; if the app's own code calls these APIs, declare the category in the app's root PrivacyInfo.xcprivacy.",
        commands: &[
            PREFLIGHT_IPA,
            "If the app's own code calls the API, add the category with an approved reason code to the app target's PrivacyInfo.xcprivacy",
        ],
        any_of: &[&["xcloom-privacy-sdk-only"]],
        example: "XCLOOM-PRIVACY-SDK-ONLY: App 'App.app' binary 'App' references NSPrivacyAccessedAPICategoryUserDefaults. NSPrivacyAccessedAPICategoryUserDefaults is declared only by SDK manifests (App.app/SomeSDK_SomeSDK.bundle/PrivacyInfo.xcprivacy).",
    },
    CatalogRule {
        id: "XCLOOM-PREFLIGHT-SIMULATOR-BUILD",
        codes: &["XCLOOM-PREFLIGHT-SIMULATOR-BUILD"],
        severity: Warning,
        priority: 82,
        title: "Simulator Build Checked for Device Distribution",
        root_cause: "The app was built for the iOS Simulator only. Simulator binaries cannot be installed on an iPhone or iPad with any distribution method.",
        commands: &[
            "xcloom archive --platform ios",
            "xcloom preflight <path/to/App.ipa> --method development",
        ],
        any_of: &[&["xcloom-preflight-simulator-build"]],
        example: "XCLOOM-PREFLIGHT-SIMULATOR-BUILD: App.app is built for the iOS Simulator only and cannot be installed on a device with development distribution",
    },
];

/// Every single-line rule: [`CATALOG`], XCLoom's own codes
/// ([`super::catalog_xcloom::XCLOOM_CATALOG`], [`super::catalog_cli_codes::CLI_CODE_CATALOG`]),
/// and the codes XCLoom Cloud returns ([`super::catalog_remote_codes::REMOTE_CODE_CATALOG`]).
pub(super) fn all_rules() -> impl Iterator<Item = &'static CatalogRule> {
    CATALOG
        .iter()
        .chain(super::catalog_xcloom::XCLOOM_CATALOG.iter())
        .chain(super::catalog_cli_codes::CLI_CODE_CATALOG.iter())
        .chain(super::catalog_remote_codes::REMOTE_CODE_CATALOG.iter())
}

/// Short description of what the catalog covers, shown when nothing matched.
pub(super) const COVERAGE_NOTE: &str = "The catalog covers first-run setup (Command Line Tools selected, no simulator runtime, TLS proxy, refused connections, offline package resolution), signing, provisioning, device install, simulator state, dependency resolution, linker and build-system errors, App Store Connect upload codes (ITMS-*), XCLoom's own error codes, and the error codes XCLoom Cloud returns. It does not explain ordinary Swift or Objective-C compile errors such as type mismatches or missing members; for those, read the first `error:` line and its file:line.";
