# Section 4: Design (App Review Guidelines 4.1–4.8 and HIG)

Load this reference for every app with a user interface, web views, app extensions, widgets, third-party authentication, or multi-size device support.

## Guideline 4.2: Minimum Functionality and Web-Wrapper Rejection

Apps must provide native functionality, navigation, and value beyond a repackaged website or static brochure.
- **High-risk patterns**:
  - Root view consists solely of a full-screen `WKWebView` or `SFSafariViewController` loading a remote website.
  - Launching offline displays a blank white screen or raw `NSURLErrorDomain` alert with no retry control or cached content.
  - Core navigation relies entirely on web chrome with no native navigation bar, tab bar, haptics, notifications, widgets, or platform integration.
- **Source checks**:
  - Inspect the root `App` / `SceneDelegate` / `WindowGroup` hierarchy for `WKWebView` wrappers.
  - If web views host meaningful features, verify offline error handling (`webView(_:didFailProvisionalNavigation:withError:)`), native chrome, and genuine native capabilities.
- **False-positive exclusions**:
  - Using `WKWebView`, `SFSafariViewController`, or `ASWebAuthenticationSession` for OAuth login, Terms of Use, Privacy Policy, help articles, or rich HTML rendering inside an otherwise native app is standard and compliant.

## Guideline 4.3: Spam and Clone Apps

- Do not submit multiple apps with nearly identical codebases, layouts, or functionality differentiated only by branding, location, or content skins under the same developer account.
- Where an organization serves multiple venues, clients, or topics, use a single container app with a selector instead of separate white-label binaries, or document the distinct native functionality in App Review Notes.

## Guideline 4.4: Extensions and Widgets

- App extensions (`.appex`: Home Screen Widgets, Lock Screen Widgets, Live Activities, Share, Action, Safari, Notification Service/Content, Keyboard) must complement the host app's core functionality.
- Verify `xcloom preflight` reports zero `ITMS-90347` issues (every `.appex` `CFBundleIdentifier` starts with `<host_bundle_id>.` and shares the host `TeamIdentifier`).
- **Widgets and Live Activities**: must display relevant live or placeholder states cleanly without serving ads or marketing banners, and must handle unauthenticated or empty data states gracefully without crashing.
- **Keyboard extensions (4.4.1)**: must provide actual text-input functionality, include a next-keyboard switch when required (`needsInputModeSwitchKey`), remain usable without `RequestsOpenAccess = true` unless network features strictly require it, and avoid collecting keystrokes for undisclosed purposes.

## Guideline 4.8: Sign in with Apple Parity

Whenever an app uses a third-party or social login service to set up or authenticate the user's primary account, it must also offer Sign in with Apple as an equivalent option.

### Source Checks
- Search `Package.resolved`, `Podfile.lock`, `Info.plist` (`CFBundleURLTypes`), and auth views for third-party login SDKs or OAuth providers: Google Sign-In, Facebook Login, GitHub, Discord, X/Twitter, WeChat, Kakao, Line, or social buttons wired through Auth0, Firebase Auth, Supabase, or Clerk.
- If any third-party social login is present, verify all of the following:
  1. `com.apple.developer.applesignin` entitlement is present in `*.entitlements`.
  2. `AuthenticationServices` (`SignInWithAppleButton` or `ASAuthorizationAppleIDButton`) is presented with visual parity alongside other login buttons.
  3. Backend and client accept Apple Private Email Relay addresses (`@privaterelay.appleid.com`).
  4. Client and backend handle repeated Sign in with Apple logins where Apple returns `fullName` and `email` as `nil` (only provided on initial authorization) without failing sign-in or requiring the user to re-enter them on every login.
  5. Account deletion revokes the Sign in with Apple token via Apple's `/auth/revoke` endpoint (see `references/5-legal.md` Guideline 5.1.1(v)).

### Exemptions (Check Before Flagging)
Do **not** flag Guideline 4.8 when the app exclusively uses:
- The company's own first-party email/password, passkey, or phone OTP authentication with zero third-party social login options.
- Enterprise, educational, or internal employee accounts managed strictly by an organization.
- Government or citizen identification systems.
- Authentication as a dedicated client for one specific third-party service (for example, a standalone GitHub or Slack client signing into that service).

## iPhone Duo Crease and Adaptive Layout (iOS 27.1+)

- Check Phase 1 outputs from `xcloom preflight` (`XCLOOM-DUO-001`) and `xcloom canvas audit` (`DUO_HINGE_CREASE_OCCLUSION`, `DUO_LETTERBOX_FIXED_WIDTH`).
- Interactive controls must not sit across the central fold band on unfolded `iPhone Duo` (`951x669pt` landscape-open or `669x951pt` portrait-open). Use `GeometryProxy.reservedRegions(kind: .division)`, `ArrangementView`, or `openHacking/DuoKit` to keep buttons and text fields clear of the crease.
- Adaptive multi-column navigation (`NavigationSplitView`, `.tabViewStyle(.sidebarAdaptable)`, `horizontalSizeClass`) should fill the unfolded display instead of pinning containers to fixed `375pt` or `393pt` phone widths or querying `UIScreen.main.bounds`.

## HIG Touch Targets, Dynamic Type, Dark Mode, and RTL

- **Touch targets**: interactive buttons and custom tap areas should be at least `44x44pt` (`HIG_TAP_TARGET_TOO_SMALL` in `xcloom canvas audit`; standard system toggles, sliders, and steppers manage their own hit regions).
- **4-state verification**: `xcloom matrix` captures `light`, `dark`, `compact` (`375x667`) and `dark-ax-xxxl` by default, at the simulator's native size except `compact`; it has no RTL cell unless you pass `--states` with `rtl` or `dark-rtl` (at most 4 states). `xcloom canvas matrix-act` captures `Light 393x852`, `Compact 375x667`, `Dark + AX-XXXL` and `RTL`. Inspect the captures for:
  - Truncated titles, clipped CTA buttons, or overlapping price labels at `AX-XXXL` Dynamic Type (avoid fixed heights on text containers and unnecessary `.lineLimit(1)` on primary actions).
  - Unreadable text in Dark Mode caused by hardcoded `.black` or `.white` foreground/background colors instead of semantic system colors (`Color.primary`, `Color(.systemBackground)`).
  - Unflipped directional icons or hardcoded `.left`/`.right` alignment instead of `.leading`/`.trailing` in RTL locales.
