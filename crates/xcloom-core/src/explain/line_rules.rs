//! Needle groups of the hand-written rules in [`super::explain_error_text`]: the rules that read
//! the repository, carry a [`super::SafeAutoFix`], or report a cause read from the matched line.
//! A line matches a rule when it contains every needle of at least one of its groups.

use super::needle_index::AnyOf;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LineRule {
    ExtensionBundleIdPrefix,
    DeviceNotRegistered,
    ProfileOrEntitlementsMismatch,
    AppStoreEntitlements,
    AppStoreBinarySlice,
    PrivacyManifest,
    Guideline252,
    KeychainUnimported,
    KeychainLockedOrUnimported,
    SwiftVersionIncompatible,
    ClangModuleCacheCorrupt,
    MultipleCommandsProduce,
    SandboxDenied,
    XcodeLicense,
    CocoaPodsNotInstalled,
    SwiftPmResolutionFailed,
    SimulatorBootTimeout,
    CodeSignIdentityAmbiguous,
}

impl LineRule {
    pub(super) const ALL: [LineRule; 18] = [
        Self::ExtensionBundleIdPrefix,
        Self::DeviceNotRegistered,
        Self::ProfileOrEntitlementsMismatch,
        Self::AppStoreEntitlements,
        Self::AppStoreBinarySlice,
        Self::PrivacyManifest,
        Self::Guideline252,
        Self::KeychainUnimported,
        Self::KeychainLockedOrUnimported,
        Self::SwiftVersionIncompatible,
        Self::ClangModuleCacheCorrupt,
        Self::MultipleCommandsProduce,
        Self::SandboxDenied,
        Self::XcodeLicense,
        Self::CocoaPodsNotInstalled,
        Self::SwiftPmResolutionFailed,
        Self::SimulatorBootTimeout,
        Self::CodeSignIdentityAmbiguous,
    ];

    /// Position in [`Self::ALL`].
    pub(super) fn index(self) -> usize {
        self as usize
    }

    pub(super) fn any_of(self) -> AnyOf {
        match self {
            Self::ExtensionBundleIdPrefix => &[
                &["0xe800003a"],
                &["appextensionbundleidentifierprefix"],
                &["bundle identifier", "prefixed with"],
                &["bundle identifier", "does not have the prefix"],
                &["bundle identifier", "bundle identifier prefix"],
                &["cfbundleidentifier", "prefixed with"],
                &["cfbundleidentifier", "does not have the prefix"],
                &["cfbundleidentifier", "bundle identifier prefix"],
            ],
            Self::DeviceNotRegistered => &[
                &["0xe800801c"],
                &["devicenotregistered"],
                &["does not include the currently selected device"],
                &["doesn't include the currently selected device"],
                &["is not included in the provisioning profile"],
                &["device udid is not registered"],
            ],
            Self::ProfileOrEntitlementsMismatch => &[
                &["0xe8008015"],
                &["0xe8008016"],
                &["a valid provisioning profile for this executable was not found"],
                &["the executable was signed with invalid entitlements"],
                &["doesn't match the entitlements file's value"],
                &["code signing entitlements file are invalid"],
            ],
            Self::AppStoreEntitlements => &[
                &["itms-90045"],
                &["itms-90046"],
                &["itms-90047"],
                &["get-task-allow", "entitlement"],
                &["get-task-allow", "app store"],
                &["get-task-allow", "invalid"],
                &["get-task-allow", "not allowed"],
                &["beta-reports-active", "missing"],
                &["beta-reports-active", "entitlement"],
                &["beta-reports-active", "testflight"],
            ],
            Self::AppStoreBinarySlice => &[
                &["itms-90087"],
                &["itms-90208"],
                &["itms-90111"],
                &["unsupported architectures", "x86_64"],
                &["unsupported architectures", "i386"],
                &["unsupported architectures", "simulator"],
                &["unsupported architectures", "framework"],
                &["invalid toolchain", "beta"],
            ],
            Self::PrivacyManifest => &[
                &["itms-91053"],
                &["itms-91056"],
                &["privacyinfo.xcprivacy", "missing"],
                &["privacyinfo.xcprivacy", "invalid"],
                &["privacyinfo.xcprivacy", "required reason"],
                &["nsprivacyaccessedapitypes", "missing"],
                &["nsprivacyaccessedapitypes", "invalid"],
            ],
            Self::Guideline252 => &[
                &["xcloom-252-"],
                &["guideline 2.5.2", "residue"],
                &["guideline 2.5.2", "hot-reload"],
                &["guideline 2.5.2", "sancov"],
                &["guideline 2.5.2", "__xcloom_scov"],
                &["guideline 2.5.2", "tunnel"],
            ],
            // The caller also requires the line not to mention `errSec`.
            Self::KeychainUnimported => &[&["xcloom-sign-keychain-unimported"]],
            Self::KeychainLockedOrUnimported => &[
                &["xcloom-sign-keychain-unimported"],
                &["errsecinternalcomponent"],
                &["errsecinteractionnotallowed"],
                &["user interaction is not allowed"],
                &["keychain", "locked"],
            ],
            Self::SwiftVersionIncompatible => &[
                &["cannot be imported by the swift"],
                &["compiled with swift", "cannot be imported"],
                &["module compiled with swift"],
                &["failed to build module", "swiftinterface"],
            ],
            Self::ClangModuleCacheCorrupt => &[
                &["malformed or corrupted ast file"],
                &["pch file built from a different branch"],
                &["was compiled with module cache path"],
                &[
                    "has been modified since the precompiled header",
                    "fatal error",
                ],
                &["module file", "out of date"],
                &["module file", "corrupt"],
            ],
            Self::MultipleCommandsProduce => &[&["multiple commands produce"]],
            // A Seatbelt denial (`Sandbox:` + `deny(`), never an env dump that merely mentions
            // `ENABLE_USER_SCRIPT_SANDBOXING=YES`.
            Self::SandboxDenied => &[&["sandbox:", "deny("]],
            Self::XcodeLicense => &[
                &["have not agreed to the xcode license"],
                &["xcode/ios license requires admin privileges"],
                &["tool 'xcodebuild' requires xcode"],
                &["unable to get active developer directory"],
                &["requires xcode", "active developer directory"],
            ],
            Self::CocoaPodsNotInstalled => &[
                &["pods/target support files/", "unable to open file"],
                &["pods/target support files/", "no such file or directory"],
                &["pods/target support files/", "cannot be opened"],
                &["sandbox is not in sync with the podfile.lock"],
                &["pods/manifest.lock: no such file or directory"],
            ],
            Self::SwiftPmResolutionFailed => &[
                &["could not resolve package dependencies"],
                &["package.resolved", "out of sync"],
                &["package.resolved", "could not be resolved"],
                &["package.resolved", "cannot be updated"],
                &["package.resolved", "missing"],
                &["package.resolved", "corrupt"],
                &["missing package product", "error"],
                &["failed to clone", "swift"],
                &["failed to clone", "package"],
                &["failed to clone", "authentication failed"],
            ],
            Self::SimulatorBootTimeout => &[
                &["coresimulatorservice", "invalid"],
                &["coresimulatorservice", "hung"],
                &["coresimulatorservice", "timed out"],
                &["coresimulatorservice", "unable to lookup"],
                &["coresimulatorservice", "failed"],
                &["bootstatus", "timed out"],
                &["bootstatus", "timeout"],
                &["bootstatus", "failed"],
                &["timed out waiting for simulator"],
            ],
            Self::CodeSignIdentityAmbiguous => &[
                &["ambiguous (matches"],
                &["is ambiguous", "keychain"],
                &["is ambiguous", "apple development"],
                &["is ambiguous", "apple distribution"],
                &["is ambiguous", "iphone distribution"],
                &["is ambiguous", "signing identity"],
            ],
        }
    }
}
