# Section 1: Safety (App Review Guidelines 1.1–1.6)

Load this reference when the app hosts user-generated content, generates content via AI models, targets children, reads or writes HealthKit/medical data, or exposes user-to-user messaging or public profiles.

## Guideline 1.2: User-Generated Content (UGC)

Any app that lets users create, upload, or share text, images, audio, video, profiles, or comments visible to other users must include all four safeguards:
1. **Content filtering**: an automated or pre-publication mechanism that filters objectionable material.
2. **Reporting mechanism**: an in-app action on each piece of UGC (post, comment, message, profile) so users can flag offensive content for review.
3. **Blocking mechanism**: an in-app action to block abusive users. Blocking must immediately remove the blocked user's content from the blocking user's feed and notify the developer for review.
4. **Published contact and moderation**: a reachable developer contact method and a commitment to act on reports promptly (removing offending content and ejecting repeat offenders).

### Source Checks
- Search view files for post, comment, message, feed, upload, or profile components (`TextEditor`, `PhotosPicker`, `UIImagePickerController`, chat cells).
- Confirm each UGC item exposes Report and Block actions (for example via a menu or action sheet) wired to real handlers, not empty stubs.
- Confirm blocking updates local UI state immediately instead of requiring a manual app restart.
- Check onboarding or terms views for an EULA / community guidelines acceptance step that states zero tolerance for objectionable content and abusive users.

### False-Positive Exclusions
- Do not flag private single-user notes, local drafts, personal bookmarks, or iCloud private-database sync visible only to the signed-in owner.

## Guideline 1.2: AI-Generated Content Safeguards

Apps that generate text, images, audio, or video using on-device or cloud AI models are reviewed under Guideline 1.2 for safety controls:
- Provide an in-app way to report or flag harmful, sexually explicit, hateful, or illegal generated outputs.
- Apply provider safety filters or server-side moderation before rendering generated media or public AI posts.
- Handle moderation refusals cleanly in UI (show a clear non-crashing message rather than raw HTTP JSON or blank screens).
- Prevent non-consensual likeness or impersonation workflows (for example, face-swap or voice-cloning flows without explicit consent and watermarking/controls).

### Source Checks
- Inspect AI response views (chat bubbles, image viewers, generated summaries) for a flag/report affordance when outputs can be harmful or shared.
- Inspect API client error handling for provider content-filter responses (`content_filter`, safety block status codes) to ensure the UI recovers cleanly.

## Guideline 1.3: Kids Category

Applies only when the app is distributed in the Kids Category or is explicitly marketed to children.
- **No third-party behavioral ads**: remove ad networks that serve behavioral advertising or transmit persistent device identifiers.
- **No third-party analytics**: third-party analytics SDKs may not collect or transmit user or device data from children's apps.
- **Parental gate required**: place a non-trivial adult verification gate (such as a randomized multiplication challenge or adult-only PIN, not a single tap) before:
  - any link leaving the app (`Link`, `UIApplication.shared.open`, `SFSafariViewController`),
  - any In-App Purchase or subscription prompt,
  - any external social or support flow.
- **No ATT tracking**: omit `NSUserTrackingUsageDescription` and `ATTrackingManager` requests.

### Source Checks
- Inspect `Package.resolved`, `Podfile.lock`, and `Info.plist` for ad/analytics SDKs (`GoogleMobileAds`, `FBSDKCoreKit`, `Amplitude`, `Mixpanel`, `FirebaseAnalytics`, `AppsFlyer`, `Adjust`).
- Trace every `Link(destination:)`, `openURL`, `SFSafariViewController`, and `Product.purchase()` call to verify a parental gate executes before opening or transacting.

## Guideline 1.4: Physical Harm, HealthKit, and Medical Disclaimers

- **HealthKit restrictions** (`com.apple.developer.healthkit`, `NSHealthShareUsageDescription`, `NSHealthUpdateUsageDescription`):
  - Never send HealthKit data to advertising networks, data brokers, third-party analytics, or crash-reporting payloads.
  - Never write synthetic, unverified, or fabricated readings to HealthKit.
  - Clearly disclose in the privacy policy and usage strings how health data is used.
- **Medical and wellness claims (1.4.1)**:
  - Apps offering health advice, symptom checkers, dosage calculators, or diagnostic outputs that are not cleared medical devices must display clear informational disclaimers advising users to consult a qualified physician before making medical decisions, and cite clinical references for medical calculations.
  - Apps acting as regulated medical devices must supply regulatory clearance documentation in App Review Notes.

### Source Checks
- Search for `HKHealthStore`, `HKQuantitySample`, `HKSampleQuery`, and `com.apple.developer.healthkit`.
- Verify HealthKit queries do not pass metrics into third-party telemetry, logging, or LLM prompt payloads without explicit user-initiated action and disclosure (see `references/5-legal.md` Guideline 5.1.2(i)).
- Inspect onboarding, dashboard, and calculation result views for non-medical disclaimer copy when presenting clinical or biometric interpretations.

## Guidelines 1.5 and 1.6: Developer Information and Data Security

- **Support contact (1.5)**: verify the support URL in metadata and in-app help/settings resolves over HTTPS and provides a working way to reach the developer.
- **Transport and credential security (1.6)**:
  - Inspect `NSAppTransportSecurity` in `Info.plist`. Flag `NSAllowsArbitraryLoads = true` as `WARNING` or `BLOCKER` unless narrowly scoped with `NSExceptionDomains` and justified.
  - Check where auth tokens, session secrets, and API keys are stored. Sensitive credentials should use Keychain (`SecItemAdd` / `SecItemCopyMatching`), not `UserDefaults` or plaintext files inside `Documents/`.
  - Check that third-party service API keys with write or billing authority are not hardcoded into client binaries where extraction compromises user data.
