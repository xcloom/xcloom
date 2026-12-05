# Section 5: Legal (App Review Guidelines 5.1–5.6)

Load this reference for every submission. Legal and privacy rejections block release until disclosures, purpose strings, consent flows, and deletion endpoints match the actual code behavior.

## Guideline 5.1.1: Privacy Policy, Purpose Strings, and Registration Minimization

### Purpose Strings (`Info.plist`)
Every protected framework or sensor accessed by the app or its dependencies must have a clear, specific usage description in `Info.plist` explaining *what user feature* uses that permission (vague strings such as `"Needs camera"` or `"For app functionality"` are rejected):
- Camera / Mic / Photos: `NSCameraUsageDescription`, `NSMicrophoneUsageDescription`, `NSPhotoLibraryUsageDescription`, `NSPhotoLibraryAddUsageDescription`
- Location: `NSLocationWhenInUseUsageDescription`, `NSLocationAlwaysAndWhenInUseUsageDescription`
- Contacts / Calendar / Reminders: `NSContactsUsageDescription`, `NSCalendarsFullAccessUsageDescription`, `NSCalendarsWriteOnlyAccessUsageDescription`, `NSRemindersFullAccessUsageDescription`
- Connectivity / Biometrics / Speech / Motion / Health / NFC: `NSBluetoothAlwaysUsageDescription`, `NSLocalNetworkUsageDescription`, `NSFaceIDUsageDescription`, `NSSpeechRecognitionUsageDescription`, `NSMotionUsageDescription`, `NSHealthShareUsageDescription`, `NSHealthUpdateUsageDescription`, `NFCReaderUsageDescription`

### Source Checks
- Cross-reference framework imports and API calls (`AVCaptureDevice`, `CLLocationManager`, `PHPhotoLibrary`, `CNContactStore`, `EKEventStore`, `CBCentralManager`, `LAContext`, `SFSpeechRecognizer`, `CMMotionActivityManager`, `HKHealthStore`, `NFCNDEFReaderSession`) against `Info.plist`.
- Flag both missing purpose strings (causes runtime termination on iOS) and stale purpose strings for unused frameworks.
- `xcloom preflight --method app-store` reports `ITMS-90683` with the triggering symbol when a built binary references a protected API without its purpose string. It reads only the binary and `Info.plist`, so also review the source for access paths it does not cover.
- Confirm the app contains an accessible in-app Privacy Policy link (settings and onboarding/paywall) that loads over HTTPS and matches App Store Connect metadata.
- **Registration minimization (5.1.1(v))**: if core features do not genuinely depend on an account, do not force users to sign up before accessing non-account content.

## Guideline 5.1.1(v): In-App Account Deletion

Any app that supports account creation must also allow users to initiate permanent account deletion directly inside the app.

### Source Checks
- Search auth views for registration flows (`Sign Up`, `Create Account`, OAuth registration, Sign in with Apple).
- If account creation exists, verify all of the following in Account/Settings views:
  1. A clearly labeled `Delete Account` control is reachable inside the app without forcing the user to email support or call a phone number to initiate deletion.
  2. Calling the flow actually deletes the account record and associated personal data (not merely signing out or toggling a temporary disable flag).
  3. If Sign in with Apple is supported, the backend revokes the user's Apple token via `https://appleid.apple.com/auth/revoke` as part of account deletion.
  4. If the app offers auto-renewable subscriptions, the deletion confirmation informs the user that deleting the account does not cancel active App Store subscriptions and provides a path to manage subscriptions (`AppStore.showManageSubscriptions(in:)`).
  5. A confirmation step (such as re-authentication or explicit confirmation dialog) is fine to prevent accidental deletion, as long as deletion completes without manual support friction.

### False-Positive Exclusions
- Do not flag 5.1.1(v) when the app has no account creation (local-only apps, or strictly employer-provisioned enterprise apps where users cannot create accounts in-app).

## Guideline 5.1.2: Data Use, Sharing, and App Tracking Transparency (ATT)

- **When tracking occurs**: if the app accesses IDFA (`ASIdentifierManager.shared().advertisingIdentifier`), embeds ad attribution SDKs, links user/device data with third-party data for targeted advertising, or shares hashed email/phone identifiers with ad networks:
  1. Include `NSUserTrackingUsageDescription` in `Info.plist`.
  2. Call `ATTrackingManager.requestTrackingAuthorization` before any tracking or IDFA read occurs.
  3. Honor `.denied` and `.restricted` strictly: never gate features behind tracking consent or offer rewards for tapping Allow.
  4. Set `NSPrivacyTracking = true` and declare tracking endpoints in `NSPrivacyTrackingDomains` in `PrivacyInfo.xcprivacy`.
- **When tracking does not occur**: remove `NSUserTrackingUsageDescription`, remove unused `AppTrackingTransparency` / `AdSupport` imports, and set `NSPrivacyTracking = false`. Requesting ATT permission when the app does not track triggers review confusion and rejections.

## Guideline 5.1.2(i): Third-Party AI/LLM Data Disclosure and Explicit Consent

Apps must not share personal data with third parties (including third-party AI or LLM inference providers) without clearly disclosing what data is sent, identifying who receives it, and obtaining explicit user permission first.

### Source Checks
- Search source files and dependency manifests for third-party AI endpoints and SDKs (`api.openai.com`, `api.anthropic.com`, `generativelanguage.googleapis.com`, `api.groq.com`, `openrouter.ai`, `OpenAI`, `Anthropic`, `GoogleGenerativeAI`, or proxy endpoints forwarding user data to external model providers).
- Trace the first path where user prompts, uploaded files, audio recordings, images, notes, or account metadata leave the device to an external AI provider:
  1. Verify an explicit, affirmative consent UI runs **before** the first personal-data transmission (not buried in fine print or assumed at app launch).
  2. Verify the consent prompt and Privacy Policy state what user data is transmitted and which third-party AI provider(s) receive it.
  3. Verify the user can decline (keeping non-AI features usable where applicable) or change their choice in Settings.
  4. Verify on-device inference (for example Apple Foundation Models or local MLX/CoreML models that never leave the device) is clearly distinguished and not falsely flagged as third-party sharing.

## Guideline 5.2: Intellectual Property, Copyright, and Trademarks

- Inspect app icons, launch screens, bundled media, fonts, and user-facing copy for unauthorized third-party logos, copyrighted images/audio, or improper Apple trademark usage (`Apple`, `iPhone`, `App Store`, Apple logo glyphs in app names or icons).
- Check bundled third-party libraries and fonts for required license notices (`NOTICE`, in-app Acknowledgements / Licenses view).

## Guideline 5.6: Regional Compliance and Developer Code of Conduct

- Verify storefront scope and regional legal obligations where applicable:
  - Mainland China distribution: ICP filing / MIIT registration numbers and required approvals for regulated content/AI services if distributing in the China storefront.
  - EEA / GDPR and regional privacy laws: lawful basis, data access/export/deletion flows, and age-of-consent handling.
  - Regulated verticals (finance, crypto trading, VPN, healthcare, gambling): ensure required licenses and corporate developer entity documentation are ready, or restrict storefront availability in App Store Connect.
- **Ratings and reviews (1.1.7 / 5.6.1)**: prompt for ratings only via Apple's native `SKStoreReviewController` / `AppStore.requestReview(in:)`; never build custom pre-filtering prompts that divert unhappy users away from the App Store review sheet or incentivize positive reviews.
