# Section 3: Business (App Review Guidelines 3.1–3.2)

Load this reference when the app includes StoreKit products, subscriptions, paywalls, digital unlocks, virtual currency, third-party payment SDKs, external checkout links, or multiplatform/reader accounts.

## Guideline 3.1.1: In-App Purchase and StoreKit 2

- Digital goods, feature unlocks, subscriptions, consumable credits, and ad removal consumed inside the app must use Apple In-App Purchase (`StoreKit` / StoreKit 2).
- Physical goods, real-world services delivered outside the app (food delivery, rides, lodging, live in-person services), and peer-to-peer transfers must not use IAP and may use Apple Pay or third-party payment processors (Guideline 3.1.5).

### StoreKit 2 Source Checks
- Search for `Product.products(for:)`, `product.purchase()`, `Transaction.updates`, `Transaction.currentEntitlements`, and `SKPaymentQueue`.
- Confirm `Transaction.updates` is observed near app startup so interrupted purchases, Ask to Buy approvals, and renewals complete reliably.
- Confirm `transaction.finish()` is called only after verifying the transaction (`.verified`) and granting the entitlement.
- Confirm `Product.PurchaseResult` handles `.success(.verified)`, `.success(.unverified)`, `.userCancelled`, and `.pending` without getting stuck on a loading spinner.
- Confirm empty or failed `Product.products(for:)` responses display a clear retry/error state rather than blank pricing or a crash.
- Check for third-party payment SDKs (`Stripe`, `Braintree`, `Adyen`, `Paddle`, `RevenueCat` web checkout) and verify they are used only for physical goods/services or entitled external purchase flows, never for unentitled digital IAP bypass.

## Guideline 3.1.1(a): External Purchase Links and Regional Entitlements

- Linking or steering users from inside the app to an external website to buy digital goods or subscriptions is restricted unless the app holds the appropriate Apple entitlement for the user's storefront and follows Apple's required presentation rules.
- Inspect `*.entitlements` and source code for:
  - `com.apple.developer.storekit.external-purchase-link` / `com.apple.developer.storekit.external-purchase`
  - `ExternalPurchase`, `ExternalPurchaseLink`, `ExternalPurchaseCustomLink`
  - `Storefront.current` gating so external purchase controls appear only in eligible storefronts where the entitlement applies.
- Inspect paywalls, upgrade prompts, empty states, and settings screens for outbound checkout URLs (`stripe.com`, `paddle.com`, `lemonsqueezy`, `/billing`, `/pricing`, `/checkout`, `"upgrade on web"`). Flag unentitled steering text or links as `BLOCKER`.

## Guideline 3.1.2: Auto-Renewable Subscriptions

Every subscription paywall must present clear, accurate billing disclosures before the user taps to purchase:
1. **Subscription title**: name of the plan or tier being purchased.
2. **Billing period**: exact renewal interval (weekly, monthly, quarterly, annual).
3. **Full billed price**: localized price pulled directly from StoreKit (`product.displayPrice`), never hardcoded dollar amounts or static currency symbols. Any per-month breakdown of an annual plan must not visually overshadow the actual billed amount.
4. **Auto-renewal and cancellation terms**: clear notice that payment is charged to the Apple Account, the subscription automatically renews unless canceled before the end of the current period, and management/cancellation happens in Apple Account Settings.
5. **Functional Privacy Policy and Terms of Use links**: live clickable links on the paywall (or in-app terms plus Apple Standard EULA link if no custom EULA is used), matching the links entered in App Store Connect metadata.
6. **Restore Purchases action**: a visible, functional Restore Purchases button (`AppStore.sync()` / `Transaction.currentEntitlements` refresh) on the paywall and/or settings screen that gives clear feedback when restoration succeeds or finds no active purchase.

### Source Checks
- Open every paywall and upgrade view (`PaywallView`, `SubscriptionView`, `SubscriptionStoreView`).
- Flag hardcoded price strings (`"$9.99"`, `"$4.99/mo"`), missing renewal/cancellation copy, dead Terms/Privacy URLs, or missing Restore Purchases buttons.
- Note: SwiftUI's native `SubscriptionStoreView` renders standard localized pricing from StoreKit, but still verify Terms/Privacy links (`.subscriptionStorePolicyDestination`) and Restore Purchases (`.storeButton(.visible, for: .restorePurchases)`).

## Guideline 3.1.3: Reader, Multiplatform, Enterprise, and Free Companion Rules

Check whether a sign-in-without-IAP flow fits an approved category before flagging under 3.1.1:
- **Reader apps (3.1.3(a))**: apps whose primary purpose is reading or playing previously purchased digital magazines, newspapers, books, audio, music, or video may let users sign in to access existing content without offering IAP. Adding a link to create or manage an external account requires the External Link Account Entitlement (`com.apple.developer.storekit.external-link.account`) and `ExternalLinkAccount.open()`.
- **Multiplatform services (3.1.3(b))**: apps that let users access content or subscriptions purchased on other platforms are permitted if those items are also available via IAP inside the app (or fall under another applicable 3.1.3 exception).
- **Enterprise services (3.1.3(c))**: apps sold directly to organizations or groups for employees or students may allow sign-in without IAP.
- **Free stand-alone apps (3.1.3(f))**: free apps acting as a companion to a paid web tool (such as cloud storage, email, or developer hosting) do not have to use IAP as long as the app does not direct users inside the app to purchase externally without an applicable entitlement.

## Free Trials, Introductory Offers, and Paywall Honesty

- Clearly state the free trial length, when billing begins, and the exact recurring price after the trial (`product.subscription?.introductoryOffer`).
- Check introductory offer eligibility (`await product.subscription?.isEligibleForIntroOffer`) before displaying `"Start Free Trial"` copy so returning subscribers are not shown a trial they cannot receive.
- Do not disguise a purchase action with misleading labels (such as `"Continue"` with no price visible) or hide the dismiss button on an optional paywall with near-invisible contrast or deceptive countdown timers.
- Confirm that non-paying users can still access promised free functionality or cleanly close an optional upsell sheet.
