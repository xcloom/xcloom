//! Phone install page shared by the local OTA server, the `xcloom preview` hub, and the hosted
//! `/p/:id` share page, plus the hosted status pages (passcode form, expired, not found).
//!
//! The relay Worker (`deploy/cloudflare-relay/src/install_page.ts`) renders the same install
//! page (client layouts, app icon, desktop QR code, troubleshooting); its test
//! `markup, styles, script and wording match the Rust install page` compares it with these
//! files, so change both together. The relay renders the expired and not-found status pages
//! from the same template and wording for browser requests, and JSON for API clients.
//!
//! The markup lives in `ota_install_page.html` / `ota_status_page.html`, the shared styles in
//! `ota_install_page.css`, and the script in `ota_install_page.js`. Every value substituted
//! into a template is HTML-escaped (the per-page script config is JSON with `<`, `>`, `&`,
//! U+2028 and U+2029 escaped). Pages are served with a per-response nonce CSP
//! ([`ota_install_page_csp`], [`ota_status_page_csp`]).
//!
//! `itms-services://` support by browser. Apple documents over-the-air installs only for
//! Safari, and other distribution services tell testers the same (Firebase App Distribution
//! tester guide: "On an iOS device, open the email invitation in Safari."). In-app web views
//! (WeChat, Slack, Instagram, ...) are known to drop the link. Chrome, Firefox, Edge and Opera
//! on iOS hand unknown URL schemes to iOS and there are reports of installs working from
//! Chrome (oore-ci/oore.build issue 879), but nothing official. So: Safari gets the install
//! button, the other iOS browsers get "Open in Safari" first and a secondary install button,
//! in-app web views (WeChat with its own menu wording) get no install button, and devices that
//! are not iPhones or iPads get a QR code of the page. The numbered steps name the install
//! button, so they are shown only where the button is.

use rand::TryRng;
use serde_json::json;
pub use xcloom_core::escape_html;
/// RFC 3986 unreserved percent-encoding for embedding `manifest_https_url` inside
/// `itms-services://?action=download-manifest&url=<encoded>`.
pub use xcloom_core::percent_encode_url_query as percent_encode_url_param;
use xcloom_core::qr::{encode_qr_matrix, render_qr_svg, QrEcLevel};

/// Install page template. Placeholders are filled in one pass, so values that contain
/// placeholder text are never expanded.
pub const OTA_INSTALL_PAGE_TEMPLATE: &str = include_str!("ota_install_page.html");

/// Status page template (passcode form, expired link, unknown preview).
pub const OTA_STATUS_PAGE_TEMPLATE: &str = include_str!("ota_status_page.html");

/// Styles shared by both templates.
pub const OTA_INSTALL_PAGE_STYLE: &str = include_str!("ota_install_page.css");

/// Inline script: iPad-in-desktop-mode switch, Copy Link (clipboard, then select-and-copy
/// fallback), install-tap feedback, local expiry date, and the expiry flip that disables the
/// install button. No network use.
pub const OTA_INSTALL_PAGE_SCRIPT: &str = include_str!("ota_install_page.js");

/// iOS apps whose built-in web view cannot follow `itms-services://`. Matched as whole words
/// (so `Line` does not match `Linear` or `Linux`, and `QQ` does not match `MQQBrowser`).
pub(crate) const IN_APP_TOKENS: [&str; 20] = [
    "MicroMessenger",
    "Slack",
    "Telegram",
    "FBAN",
    "FBAV",
    "Instagram",
    "Line",
    "Twitter",
    "DingTalk",
    "Lark",
    "Feishu",
    "LinkedInApp",
    "GSA",
    "WhatsApp",
    "Discord",
    "Teams",
    "QQ",
    "GitHub",
    "Notion",
    "Linear",
];

/// Third-party iOS browsers: Chrome, Firefox, Edge, Opera, QQ Browser.
pub(crate) const OTHER_BROWSER_TOKENS: [&str; 5] =
    ["CriOS", "FxiOS", "EdgiOS", "OPiOS", "MQQBrowser"];

/// Which install layout a request gets, from its `User-Agent`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum InstallClient {
    /// Safari on iPhone or iPad, and requests without a recognizable `User-Agent`.
    #[default]
    IosSafari,
    /// Chrome, Firefox, Edge, Opera or QQ Browser on iOS: "Open in Safari" first, install
    /// button second.
    IosOtherBrowser,
    /// An app's built-in web view on iOS: "Open in Safari", no install button.
    IosInApp,
    /// WeChat's built-in web view on iOS: like [`Self::IosInApp`], with WeChat's menu wording.
    IosWeChat,
    /// Mac, Windows, Linux, Android: QR code of the page and Copy Link. iPadOS Safari reports
    /// a Mac `User-Agent`; the page script switches it back to the install button.
    OtherDevice,
}

impl InstallClient {
    /// Name used in the page config.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::IosSafari => "ios_safari",
            Self::IosOtherBrowser => "ios_other_browser",
            Self::IosInApp => "ios_in_app",
            Self::IosWeChat => "ios_wechat",
            Self::OtherDevice => "other_device",
        }
    }
}

fn has_word(user_agent: &str, token: &str) -> bool {
    let word = |c: Option<char>| c.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
    user_agent.match_indices(token).any(|(i, _)| {
        let before = user_agent[..i].chars().next_back();
        let after = user_agent[i + token.len()..].chars().next();
        !word(before) && !word(after)
    })
}

/// Classify a `User-Agent` for the install page (see [`InstallClient`]).
///
/// On iOS: WeChat, then another in-app token, then a third-party browser token, then a missing `Safari/`
/// token (a plain `WKWebView` reports `Mobile/15E148` without `Safari/`). Requests that name
/// no known platform get the Safari layout, as before this classification existed.
pub fn classify_install_client(user_agent: &str) -> InstallClient {
    let ios = ["iPhone", "iPad", "iPod"]
        .iter()
        .any(|t| has_word(user_agent, t));
    if ios {
        if has_word(user_agent, "MicroMessenger") {
            return InstallClient::IosWeChat;
        }
        if IN_APP_TOKENS.iter().any(|t| has_word(user_agent, t)) {
            return InstallClient::IosInApp;
        }
        if OTHER_BROWSER_TOKENS.iter().any(|t| has_word(user_agent, t)) {
            return InstallClient::IosOtherBrowser;
        }
        if !user_agent.contains("Safari/") {
            return InstallClient::IosInApp;
        }
        return InstallClient::IosSafari;
    }
    let other = ["Macintosh", "Windows", "X11", "Linux", "Android", "CrOS"]
        .iter()
        .any(|t| has_word(user_agent, t));
    if other {
        InstallClient::OtherDevice
    } else {
        InstallClient::IosSafari
    }
}

/// Page language.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum InstallPageLang {
    #[default]
    En,
    Zh,
}

/// Metadata and request facts for one install page. Optional rows are left out when `None`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OtaInstallPage {
    pub lang: InstallPageLang,
    pub title: String,
    pub bundle_id: String,
    pub version: String,
    pub build: Option<String>,
    pub branch: Option<String>,
    pub commit: Option<String>,
    pub ipa_bytes: Option<u64>,
    pub expires_at_unix: Option<u64>,
    /// Current Unix time, for the relative expiry text.
    pub now_unix: u64,
    pub manifest_https_url: String,
    /// This page's own URL, offered by Copy Link and encoded in the desktop QR code.
    pub page_url: String,
    /// Layout picked from the request's `User-Agent`.
    pub client: InstallClient,
    /// Same-origin path of the app icon (`/p/<id>/icon.png?...`). Anything that is not a
    /// root-relative path is ignored, so the CSP's `img-src 'self'` always covers it.
    pub icon_url: Option<String>,
    /// The IPA is gone from storage: show a notice instead of the install button.
    pub ipa_missing: bool,
    /// A relay-mode `xcloom preview --live` build, whose app takes a 6-digit code in Pair with
    /// Mac: the steps end with one plain line saying so. The page itself takes no code.
    pub pair_hint: bool,
    /// CSP nonce of the response; [`install_page_response`] sets a fresh one.
    pub nonce: String,
}

impl OtaInstallPage {
    /// The icon path when it is root-relative (`/...`, not `//host`).
    pub fn same_origin_icon(&self) -> Option<&str> {
        self.icon_url
            .as_deref()
            .map(str::trim)
            .filter(|u| u.starts_with('/') && !u.starts_with("//") && !u.contains('\\'))
    }
}

struct Copy {
    page_title: &'static str,
    untitled: &'static str,
    version: &'static str,
    branch: &'static str,
    commit: &'static str,
    size: &'static str,
    expires: &'static str,
    install: &'static str,
    install_other_browser: &'static str,
    install_started: &'static str,
    unavailable: &'static str,
    steps: [&'static str; 2],
    pair_step: &'static str,
    help_title: &'static str,
    help: [&'static str; 3],
    details_title: &'static str,
    bundle_id: &'static str,
    in_app_title: &'static str,
    wechat_title: &'static str,
    in_app_body: &'static str,
    wechat_body: &'static str,
    other_browser_body: &'static str,
    desktop_title: &'static str,
    desktop_body: &'static str,
    copy: &'static str,
    copied: &'static str,
    copy_failed: &'static str,
    link_label: &'static str,
    expired: &'static str,
    brand: &'static str,
    report_brand: &'static str,
    report_not_found_heading: &'static str,
    report_expired_body: &'static str,
    passcode_heading: &'static str,
    passcode_body: &'static str,
    passcode_label: &'static str,
    passcode_button: &'static str,
    passcode_wrong: &'static str,
    passcode_busy: &'static str,
    expired_heading: &'static str,
    expired_body: &'static str,
    expired_at: &'static str,
    app: &'static str,
    not_found_heading: &'static str,
    not_found_body: &'static str,
}

const EN: Copy = Copy {
    page_title: "Install ",
    untitled: "iOS build",
    version: "Version",
    branch: "Branch",
    commit: "Commit",
    size: "Size",
    expires: "Expires",
    install: "Install on iPhone",
    install_other_browser: "Try installing in this browser",
    install_started: "Install started. Go to your Home Screen to watch the download.",
    unavailable: "This build is no longer available. Ask the person who shared the link for a new one.",
    steps: [
        "Tap the install button above, then tap Install when iOS asks.",
        "Go to your Home Screen. The app icon shows the download progress.",
    ],
    pair_step: "After installing, open the app, tap the side handle, choose Pair with Mac, and enter the 6-digit code shown on your Mac.",
    help_title: "If the app does not install or open",
    help: [
        "\u{201c}Untrusted Developer\u{201d}: open Settings > General > VPN & Device Management, tap the developer name, then Trust.",
        "\u{201c}Developer Mode required\u{201d} (iOS 16 and later): open Settings > Privacy & Security > Developer Mode, turn it on, and restart the iPhone.",
        "\u{201c}Unable to Install\u{201d}: this iPhone is probably not on the build\u{2019}s list of test devices yet. Ask the developer to add this iPhone to their test devices, then open the new link they send.",
    ],
    details_title: "Build details",
    bundle_id: "Bundle ID",
    in_app_title: "Open in Safari to install",
    wechat_title: "Open in your browser to install",
    in_app_body: "This in-app browser cannot install apps. Open this page in Safari from the app\u{2019}s menu, or copy the link and paste it into Safari.",
    wechat_body: "WeChat cannot install apps. Tap \u{b7}\u{b7}\u{b7} in the top-right corner and choose Open in Default Browser, or copy the link and paste it into Safari.",
    other_browser_body: "Only Safari installs apps from a link reliably. Copy the link and open it in Safari, or try the button below.",
    desktop_title: "Install on your iPhone",
    desktop_body: "Scan this code with the iPhone Camera, or copy the link and open it in Safari on the iPhone.",
    copy: "Copy Link",
    copied: "Link copied. Paste it into Safari.",
    copy_failed: "Could not copy. Press and hold the link below to copy it.",
    link_label: "Install page link",
    expired: "Expired",
    brand: "XCLoom preview",
    report_brand: "XCLoom PR audit",
    report_not_found_heading: "Report not found",
    report_expired_body: "This report is no longer available. Ask the person who shared it for a new link.",
    passcode_heading: "Enter passcode",
    passcode_body: "This install page is protected. Enter the passcode from the person who shared the link.",
    passcode_label: "Passcode",
    passcode_button: "Unlock",
    passcode_wrong: "That passcode is not right. Try again.",
    passcode_busy: "The server is busy. Try again in a moment.",
    expired_heading: "This link has expired",
    expired_body: "Ask the person who shared it for a new install link.",
    expired_at: "Expired",
    app: "App",
    not_found_heading: "Preview not found",
    not_found_body: "Check the link, or ask the person who shared it for a new one.",
};

const ZH: Copy = Copy {
    page_title: "安装 ",
    untitled: "iOS 测试包",
    version: "版本",
    branch: "分支",
    commit: "提交",
    size: "大小",
    expires: "过期时间",
    install: "安装到 iPhone",
    install_other_browser: "在当前浏览器中尝试安装",
    install_started: "已开始安装。回到主屏幕查看下载进度。",
    unavailable: "此安装包已失效，请联系发链接的同事重新分享。",
    steps: [
        "点上方的安装按钮，在 iOS 弹出的提示中点\u{201c}安装\u{201d}。",
        "回到主屏幕，App 图标上会显示下载进度。",
    ],
    pair_step: "安装完成后打开 App，轻点侧边浮条 \u{2192} Pair with Mac，输入 Mac 终端显示的 6 位配对码即可。",
    help_title: "无法安装或打开时",
    help: [
        "提示\u{201c}未受信任的开发者\u{201d}：打开 设置 > 通用 > VPN 与设备管理，选择对应的开发者名称，再轻点\u{201c}信任\u{201d}。",
        "提示需要\u{201c}开发者模式\u{201d}（iOS 16 及以上）：打开 设置 > 隐私与安全性 > 开发者模式，打开后重启 iPhone。",
        "提示\u{201c}无法安装\u{201d}：这台 iPhone 可能还不在这个测试包的设备名单里。请开发者将这台 iPhone 添加到测试设备列表，再打开对方发来的新链接。",
    ],
    details_title: "构建详情",
    bundle_id: "Bundle ID",
    in_app_title: "请在 Safari 中打开以安装",
    wechat_title: "请在浏览器中打开以安装",
    in_app_body: "当前 App 内置的浏览器无法安装应用。请通过右上角菜单在 Safari 中打开此页，或复制链接后粘贴到 Safari。",
    wechat_body: "微信内无法安装应用。点右上角 \u{b7}\u{b7}\u{b7}，选择\u{201c}在默认浏览器中打开\u{201d}；或复制链接，粘贴到 Safari 中打开。",
    other_browser_body: "只有 Safari 能稳定地通过链接安装应用。复制链接后在 Safari 中打开，或者试试下面的按钮。",
    desktop_title: "安装到你的 iPhone",
    desktop_body: "用 iPhone 相机扫描这个二维码，或者复制链接，在 iPhone 的 Safari 中打开。",
    copy: "复制链接",
    copied: "链接已复制，请粘贴到 Safari 中打开。",
    copy_failed: "无法复制。请长按下方链接手动复制。",
    link_label: "安装页面链接",
    expired: "已过期",
    brand: "XCLoom 预览",
    report_brand: "XCLoom PR 审查",
    report_not_found_heading: "找不到这份报告",
    report_expired_body: "这份报告已失效，请联系分享链接的同事重新分享。",
    passcode_heading: "输入访问口令",
    passcode_body: "此安装页需要访问口令，请输入发链接的同事提供的口令。",
    passcode_label: "访问口令",
    passcode_button: "查看安装包",
    passcode_wrong: "口令不对，请重试。",
    passcode_busy: "服务器繁忙，请稍后再试。",
    expired_heading: "链接已过期",
    expired_body: "请联系发链接的同事重新分享安装链接。",
    expired_at: "过期时间",
    app: "App",
    not_found_heading: "找不到这个安装包",
    not_found_body: "请检查链接，或联系发链接的同事重新分享。",
};

fn copy_for(lang: InstallPageLang) -> &'static Copy {
    match lang {
        InstallPageLang::En => &EN,
        InstallPageLang::Zh => &ZH,
    }
}

/// Chinese when the first preferred language in `Accept-Language` is Chinese, else English.
pub fn pick_install_page_lang(accept_language: Option<&str>) -> InstallPageLang {
    let first = accept_language
        .unwrap_or("")
        .split(',')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if first.starts_with("zh") {
        InstallPageLang::Zh
    } else {
        InstallPageLang::En
    }
}

/// SI megabytes with one decimal (`1 MB = 1,000,000 bytes`); below 0.1 MB `< 0.1 MB`.
pub fn format_size_mb(bytes: u64) -> String {
    let mb = bytes as f64 / 1_000_000.0;
    if mb < 0.1 {
        "< 0.1 MB".to_string()
    } else {
        format!("{mb:.1} MB")
    }
}

/// Relative expiry text, plus the calendar date once a day or more remains.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpiryText {
    pub lang: InstallPageLang,
    /// `in 42 min`, `in 5 hours`, `in 7 days`, `Expired` (Chinese: `42 分钟后`, `5 小时后`,
    /// `7 天后`, `已过期`, under the label `过期时间`).
    pub relative: String,
    /// UTC calendar date (`Dec 10` / `12月10日`); the page script swaps in the viewer's local
    /// date.
    pub date: Option<String>,
}

impl ExpiryText {
    /// `relative` and `date` joined with the language's brackets; both parts are inserted as
    /// given, so the caller decides on escaping.
    fn join(&self, relative: &str, date: Option<&str>) -> String {
        match (date, self.lang) {
            (Some(d), InstallPageLang::En) => format!("{relative} ({d})"),
            (Some(d), InstallPageLang::Zh) => format!("{relative}（{d}）"),
            (None, _) => relative.to_string(),
        }
    }
}

impl std::fmt::Display for ExpiryText {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.join(&self.relative, self.date.as_deref()))
    }
}

fn utc_date(lang: InstallPageLang, unix: u64) -> Option<String> {
    let at = chrono::DateTime::from_timestamp(i64::try_from(unix).ok()?, 0)?;
    Some(match lang {
        InstallPageLang::En => at.format("%b %-d").to_string(),
        InstallPageLang::Zh => at.format("%-m月%-d日").to_string(),
    })
}

/// UTC calendar date for the expired page: `Dec 3, 2026` / `2026年12月3日` (a tester has no use
/// for the minute or the time zone name).
pub fn format_utc_date(lang: InstallPageLang, unix: u64) -> String {
    let Some(at) = i64::try_from(unix)
        .ok()
        .and_then(|s| chrono::DateTime::from_timestamp(s, 0))
    else {
        return String::new();
    };
    match lang {
        InstallPageLang::En => at.format("%b %-d, %Y").to_string(),
        InstallPageLang::Zh => at.format("%Y年%-m月%-d日").to_string(),
    }
}

/// Expiry wording for `remaining_secs` left until `expires_at_unix`:
///
/// - nothing left: `Expired`
/// - under an hour: whole minutes rounded up (`in 42 min`)
/// - under a day: whole hours rounded down, so the page never promises more time than is
///   left (`in 1 hour`, `in 23 hours`)
/// - a day or more: whole days, counting the last hour as a full day so a fresh 7-day link
///   reads `in 7 days`, plus the date (`in 7 days (Dec 10)`)
pub fn format_expiry(
    lang: InstallPageLang,
    remaining_secs: i64,
    expires_at_unix: u64,
) -> ExpiryText {
    let c = copy_for(lang);
    let plain = |relative: String| ExpiryText {
        lang,
        relative,
        date: None,
    };
    if remaining_secs <= 0 {
        return plain(c.expired.to_string());
    }
    if remaining_secs < 3600 {
        let m = ((remaining_secs + 59) / 60).max(1);
        return plain(match lang {
            InstallPageLang::En => format!("in {m} min"),
            InstallPageLang::Zh => format!("{m} 分钟后"),
        });
    }
    if remaining_secs < 86_400 {
        let h = remaining_secs / 3600;
        return plain(match (lang, h) {
            (InstallPageLang::En, 1) => "in 1 hour".to_string(),
            (InstallPageLang::En, h) => format!("in {h} hours"),
            (InstallPageLang::Zh, h) => format!("{h} 小时后"),
        });
    }
    let d = (remaining_secs + 3600) / 86_400;
    ExpiryText {
        lang,
        relative: match (lang, d) {
            (InstallPageLang::En, 1) => "in 1 day".to_string(),
            (InstallPageLang::En, d) => format!("in {d} days"),
            (InstallPageLang::Zh, d) => format!("{d} 天后"),
        },
        date: utc_date(lang, expires_at_unix),
    }
}

/// Lockout message: the wait in seconds under a minute, else in minutes rounded up.
pub fn format_passcode_lockout(lang: InstallPageLang, retry_after_secs: u64) -> String {
    let secs = retry_after_secs.max(1);
    let min = secs.div_ceil(60);
    match (lang, secs < 60) {
        (InstallPageLang::En, true) => {
            format!("Too many wrong passcodes. Try again in {secs} s.")
        }
        (InstallPageLang::En, false) => {
            format!("Too many wrong passcodes. Try again in {min} min.")
        }
        (InstallPageLang::Zh, true) => format!("口令错误次数过多，请 {secs} 秒后再试。"),
        (InstallPageLang::Zh, false) => format!("口令错误次数过多，请 {min} 分钟后再试。"),
    }
}

/// JSON safe to place inside an inline `<script>` element.
fn script_json(value: &serde_json::Value) -> String {
    value
        .to_string()
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}

/// Fresh 128-bit CSP nonce as hex (the Worker uses `randomHex(16)`).
pub fn new_csp_nonce() -> String {
    let mut buf = [0u8; 16];
    rand::rngs::SysRng
        .try_fill_bytes(&mut buf)
        .expect("OS CSPRNG failed");
    hex::encode(buf)
}

/// `Content-Security-Policy` of the install page: the nonce-tagged style and scripts, and
/// same-origin images only when the page shows an app icon. The desktop QR code is inline
/// SVG markup and needs no image source.
pub fn ota_install_page_csp(nonce: &str, self_images: bool) -> String {
    let img = if self_images { " img-src 'self';" } else { "" };
    format!(
        "default-src 'none';{img} style-src 'nonce-{nonce}'; script-src 'nonce-{nonce}'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    )
}

/// `Content-Security-Policy` of a status page: the nonce-tagged style, no script, and form
/// posts to this origin only when the page carries the passcode form.
pub fn ota_status_page_csp(nonce: &str, has_form: bool) -> String {
    let form = if has_form { "'self'" } else { "'none'" };
    format!(
        "default-src 'none'; style-src 'nonce-{nonce}'; base-uri 'none'; form-action {form}; frame-ancestors 'none'"
    )
}

fn non_empty(v: Option<&str>) -> Option<&str> {
    v.map(str::trim).filter(|s| !s.is_empty())
}

fn short_commit(raw: &str) -> &str {
    match raw.char_indices().nth(12) {
        Some((idx, _)) => &raw[..idx],
        None => raw,
    }
}

fn facts_list(rows: &[(&str, String, &str)]) -> String {
    if rows.is_empty() {
        return String::new();
    }
    let body: String = rows
        .iter()
        .map(|(label, value_html, attrs)| {
            format!(
                "<div><dt>{}</dt><dd{attrs}>{value_html}</dd></div>",
                escape_html(label)
            )
        })
        .collect();
    format!("<dl class=\"facts\">{body}</dl>")
}

fn version_text(version: &str, build: Option<&str>) -> Option<String> {
    let v = non_empty(Some(version))?;
    Some(match non_empty(build) {
        Some(b) => format!("{v} ({b})"),
        None => v.to_string(),
    })
}

fn render_facts(page: &OtaInstallPage, c: &Copy) -> String {
    let mut rows: Vec<(&str, String, &str)> = Vec::new();
    if let Some(text) = version_text(&page.version, page.build.as_deref()) {
        rows.push((c.version, escape_html(&text), ""));
    }
    // Without an IPA there is nothing to download or to expire: only the version stays.
    if let Some(bytes) = page.ipa_bytes.filter(|&b| b > 0 && !page.ipa_missing) {
        rows.push((c.size, escape_html(&format_size_mb(bytes)), ""));
    }
    if let Some(at) = page.expires_at_unix.filter(|&a| a > 0 && !page.ipa_missing) {
        let iso = i64::try_from(at)
            .ok()
            .and_then(|s| chrono::DateTime::from_timestamp(s, 0))
            .map(|d| d.to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
            .unwrap_or_default();
        let text = format_expiry(page.lang, at as i64 - page.now_unix as i64, at);
        let date = text
            .date
            .as_deref()
            .map(|d| format!("<span id=\"expires-date\">{}</span>", escape_html(d)));
        let inner = text.join(&escape_html(&text.relative), date.as_deref());
        rows.push((
            c.expires,
            format!("<time id=\"expires\" datetime=\"{iso}\">{inner}</time>"),
            "",
        ));
    }
    facts_list(&rows)
}

/// Bundle ID, branch and commit, folded under "Build details": testers rarely need them, the
/// developer who shared the link sometimes does.
fn render_build_details(page: &OtaInstallPage, c: &Copy) -> String {
    let mut rows: Vec<(&str, String, &str)> = Vec::new();
    if let Some(b) = non_empty(Some(&page.bundle_id)) {
        rows.push((c.bundle_id, escape_html(b), " class=\"mono\""));
    }
    if let Some(b) = non_empty(page.branch.as_deref()) {
        rows.push((c.branch, escape_html(b), " class=\"mono\""));
    }
    if let Some(cm) = non_empty(page.commit.as_deref()) {
        rows.push((c.commit, escape_html(short_commit(cm)), " class=\"mono\""));
    }
    if rows.is_empty() {
        return String::new();
    }
    format!(
        "<details class=\"help more\"><summary>{}</summary>{}</details>",
        escape_html(c.details_title),
        facts_list(&rows)
    )
}

/// Where the install button is visible, so the numbered steps that name it make sense: Safari
/// and the other iOS browsers show it; the desktop layout keeps it (and the steps) hidden until
/// the page script finds an iPad; in-app web views and a missing IPA have none.
fn steps_block(page: &OtaInstallPage, c: &Copy) -> String {
    let hidden = match page.client {
        _ if page.ipa_missing => return String::new(),
        InstallClient::IosInApp | InstallClient::IosWeChat => return String::new(),
        InstallClient::IosSafari | InstallClient::IosOtherBrowser => "",
        InstallClient::OtherDevice => " hidden",
    };
    let items: String = c
        .steps
        .iter()
        .chain(page.pair_hint.then_some(&c.pair_step))
        .map(|s| format!("<li>{}</li>", escape_html(s)))
        .collect();
    format!("<ol class=\"steps\" id=\"steps\"{hidden}>{items}</ol>")
}

/// Troubleshooting for an installed or installing app; nothing when there is no IPA.
fn help_block(page: &OtaInstallPage, c: &Copy) -> String {
    if page.ipa_missing {
        return String::new();
    }
    let items: String = c
        .help
        .iter()
        .map(|s| format!("<li>{}</li>", escape_html(s)))
        .collect();
    format!(
        "<details class=\"help\"><summary>{}</summary><ul>{items}</ul></details>",
        escape_html(c.help_title)
    )
}

/// Fill `template` in one pass; unknown placeholders are left as they are.
fn fill_template(template: &str, values: &[(&str, &str)]) -> String {
    let mut out = String::with_capacity(template.len() + 8192);
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        match after.find("}}") {
            Some(end) => {
                let key = &after[..end];
                match values.iter().find(|(k, _)| *k == key) {
                    Some((_, v)) => out.push_str(v),
                    None => {
                        out.push_str("{{");
                        out.push_str(key);
                        out.push_str("}}");
                    }
                }
                rest = &after[end + 2..];
            }
            None => {
                out.push_str(&rest[start..]);
                rest = "";
            }
        }
    }
    out.push_str(rest);
    out
}

fn html_lang(lang: InstallPageLang) -> &'static str {
    match lang {
        InstallPageLang::En => "en",
        InstallPageLang::Zh => "zh-Hans",
    }
}

/// Inline SVG QR code of `url`, or nothing when it does not fit a QR code.
fn qr_block(url: &str) -> String {
    let url = url.trim();
    if url.is_empty() {
        return String::new();
    }
    encode_qr_matrix(url.as_bytes(), QrEcLevel::M)
        .or_else(|_| encode_qr_matrix(url.as_bytes(), QrEcLevel::L))
        .map(|m| format!("<div class=\"qr\">{}</div>", render_qr_svg(&m, 2)))
        .unwrap_or_default()
}

/// Download arrow at the start of the install button (same markup as the relay's `INSTALL_ICON_SVG`).
pub const INSTALL_ICON_SVG: &str = r#"<svg viewBox="0 0 20 20" aria-hidden="true" focusable="false"><path d="M10 3.5v9M6 8.75l4 4 4-4M4.5 16.5h11" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/></svg>"#;

/// Without an app icon the header shows the title's first character, upper-cased, on a tile
/// (relay `badgeLetter`). Characters are Unicode scalar values on both sides.
pub fn badge_letter(title: &str) -> String {
    title
        .chars()
        .find(|ch| !ch.is_whitespace() && !ch.is_control() && *ch != '\u{feff}')
        .map(|ch| ch.to_uppercase().collect())
        .unwrap_or_default()
}

fn install_block(page: &OtaInstallPage, c: &Copy) -> String {
    if page.ipa_missing {
        return format!(
            "<p class=\"unavailable\" id=\"install-unavailable\">{}</p>",
            escape_html(c.unavailable)
        );
    }
    let href = escape_html(&format!(
        "itms-services://?action=download-manifest&url={}",
        percent_encode_url_param(page.manifest_https_url.trim())
    ));
    match page.client {
        InstallClient::IosSafari => format!(
            "<a class=\"install\" id=\"install\" href=\"{href}\">{INSTALL_ICON_SVG}{}</a>",
            escape_html(c.install)
        ),
        InstallClient::IosOtherBrowser => format!(
            "<a class=\"install secondary\" id=\"install\" href=\"{href}\">{INSTALL_ICON_SVG}{}</a>",
            escape_html(c.install_other_browser)
        ),
        InstallClient::IosInApp | InstallClient::IosWeChat => String::new(),
        InstallClient::OtherDevice => format!(
            "<a class=\"install\" id=\"install\" href=\"{href}\" hidden>{INSTALL_ICON_SVG}{}</a>",
            escape_html(c.install)
        ),
    }
}

/// Render the self-contained install page (no external requests) for `page`.
pub fn render_ota_install_page_html(page: &OtaInstallPage) -> String {
    let c = copy_for(page.lang);
    let title = non_empty(Some(&page.title))
        .or_else(|| non_empty(Some(&page.bundle_id)))
        .unwrap_or(c.untitled);
    let icon_block = page
        .same_origin_icon()
        .map(|src| {
            format!(
                "<img class=\"icon\" src=\"{}\" alt=\"\" width=\"64\" height=\"64\">",
                escape_html(src)
            )
        })
        .unwrap_or_else(|| {
            format!(
                "<span class=\"badge\" aria-hidden=\"true\">{}</span>",
                escape_html(&badge_letter(title))
            )
        });
    let (panel_class, panel_title, panel_body) = match page.client {
        InstallClient::OtherDevice => ("panel", c.desktop_title, c.desktop_body),
        InstallClient::IosOtherBrowser => ("panel warn", c.in_app_title, c.other_browser_body),
        InstallClient::IosWeChat => ("panel warn", c.wechat_title, c.wechat_body),
        InstallClient::IosSafari | InstallClient::IosInApp => {
            ("panel warn", c.in_app_title, c.in_app_body)
        }
    };
    let panel_hidden = page.ipa_missing || page.client == InstallClient::IosSafari;
    let qr = if page.client == InstallClient::OtherDevice && !page.ipa_missing {
        qr_block(&page.page_url)
    } else {
        String::new()
    };
    let expires_at_ms = page
        .expires_at_unix
        .filter(|&a| a > 0 && !page.ipa_missing)
        .map(|a| a.saturating_mul(1000));
    let cfg = json!({
        "client": page.client.as_str(),
        "lang": html_lang(page.lang),
        "url": page.page_url,
        "copied": c.copied,
        "copyFailed": c.copy_failed,
        "started": c.install_started,
        "expired": c.expired,
        "expiresAtMs": expires_at_ms,
    });
    let nonce = escape_html(&page.nonce);
    fill_template(
        OTA_INSTALL_PAGE_TEMPLATE,
        &[
            ("HTML_LANG", html_lang(page.lang)),
            (
                "PAGE_TITLE",
                &escape_html(&format!("{}{title}", c.page_title)),
            ),
            ("NONCE", &nonce),
            ("STYLE", OTA_INSTALL_PAGE_STYLE),
            ("BRAND", &escape_html(c.brand)),
            ("ICON_BLOCK", &icon_block),
            ("PANEL_CLASS", panel_class),
            ("PANEL_HIDDEN", if panel_hidden { " hidden" } else { "" }),
            ("PANEL_TITLE", &escape_html(panel_title)),
            ("PANEL_BODY", &escape_html(panel_body)),
            ("QR_BLOCK", &qr),
            ("COPY", &escape_html(c.copy)),
            ("PAGE_URL", &escape_html(&page.page_url)),
            ("LINK_LABEL", &escape_html(c.link_label)),
            ("TITLE", &escape_html(title)),
            ("FACTS_BLOCK", &render_facts(page, c)),
            ("INSTALL_BLOCK", &install_block(page, c)),
            ("STEPS_BLOCK", &steps_block(page, c)),
            ("HELP_BLOCK", &help_block(page, c)),
            ("DETAILS_BLOCK", &render_build_details(page, c)),
            ("CFG_JSON", &script_json(&cfg)),
            ("SCRIPT", OTA_INSTALL_PAGE_SCRIPT),
        ],
    )
}

/// Why the passcode form is shown again.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum PasscodeNotice {
    /// First visit, or the form was sent empty.
    #[default]
    None,
    Wrong,
    /// Too many wrong passcodes for this preview or from this address.
    LockedOut {
        retry_after_secs: u64,
    },
    Busy,
}

/// Which status page to show.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OtaStatusKind {
    /// Passcode form posting to `action` (a same-origin path such as `/p/<id>/unlock`).
    PasscodeRequired {
        action: String,
        notice: PasscodeNotice,
    },
    /// The link has expired. App name and version are shown only when given; callers leave
    /// them out for passcode-protected previews.
    Expired {
        app_name: Option<String>,
        version: Option<String>,
        expired_at_unix: Option<u64>,
    },
    NotFound,
    /// A shared PR audit report (`/a/:id`) that expired, with the date when known.
    ReportExpired {
        expired_at_unix: Option<u64>,
    },
    /// A shared PR audit report id that does not exist (or was purged).
    ReportNotFound,
}

/// One status page: language, kind, and the response's CSP nonce.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtaStatusPage {
    pub lang: InstallPageLang,
    pub kind: OtaStatusKind,
    pub nonce: String,
}

fn passcode_form(lang: InstallPageLang, c: &Copy, action: &str, notice: PasscodeNotice) -> String {
    let error = match notice {
        PasscodeNotice::None => None,
        PasscodeNotice::Wrong => Some(c.passcode_wrong.to_string()),
        PasscodeNotice::LockedOut { retry_after_secs } => {
            Some(format_passcode_lockout(lang, retry_after_secs))
        }
        PasscodeNotice::Busy => Some(c.passcode_busy.to_string()),
    };
    let error_html = error
        .map(|e| {
            format!(
                "<p class=\"error\" id=\"passcode-error\" role=\"alert\">{}</p>",
                escape_html(&e)
            )
        })
        .unwrap_or_default();
    let described = if error_html.is_empty() {
        ""
    } else {
        " aria-describedby=\"passcode-error\" aria-invalid=\"true\""
    };
    format!(
        "<form class=\"unlock\" method=\"post\" action=\"{}\">\
         <label for=\"passcode\">{}</label>\
         <input id=\"passcode\" name=\"passcode\" type=\"password\" required autofocus autocomplete=\"off\" autocapitalize=\"off\" autocorrect=\"off\" spellcheck=\"false\" enterkeyhint=\"go\"{described}>\
         {error_html}\
         <button type=\"submit\">{}</button>\
         </form>",
        escape_html(action),
        escape_html(c.passcode_label),
        escape_html(c.passcode_button),
    )
}

/// Render a status page (no script, no external requests).
pub fn render_ota_status_page_html(page: &OtaStatusPage) -> String {
    let c = copy_for(page.lang);
    let brand = match page.kind {
        OtaStatusKind::ReportExpired { .. } | OtaStatusKind::ReportNotFound => c.report_brand,
        _ => c.brand,
    };
    let (heading, body, facts, form) = match &page.kind {
        OtaStatusKind::PasscodeRequired { action, notice } => (
            c.passcode_heading,
            c.passcode_body,
            String::new(),
            passcode_form(page.lang, c, action, *notice),
        ),
        OtaStatusKind::Expired {
            app_name,
            version,
            expired_at_unix,
        } => {
            let mut rows: Vec<(&str, String, &str)> = Vec::new();
            if let Some(name) = non_empty(app_name.as_deref()) {
                rows.push((c.app, escape_html(name), ""));
            }
            if let Some(v) = non_empty(version.as_deref()) {
                rows.push((c.version, escape_html(v), ""));
            }
            if let Some(at) = expired_at_unix.filter(|&a| a > 0) {
                rows.push((
                    c.expired_at,
                    escape_html(&format_utc_date(page.lang, at)),
                    "",
                ));
            }
            (
                c.expired_heading,
                c.expired_body,
                facts_list(&rows),
                String::new(),
            )
        }
        OtaStatusKind::NotFound => (
            c.not_found_heading,
            c.not_found_body,
            String::new(),
            String::new(),
        ),
        OtaStatusKind::ReportExpired { expired_at_unix } => {
            let rows: Vec<(&str, String, &str)> = expired_at_unix
                .filter(|&a| a > 0)
                .map(|at| {
                    (
                        c.expired_at,
                        escape_html(&format_utc_date(page.lang, at)),
                        "",
                    )
                })
                .into_iter()
                .collect();
            (
                c.expired_heading,
                c.report_expired_body,
                facts_list(&rows),
                String::new(),
            )
        }
        OtaStatusKind::ReportNotFound => (
            c.report_not_found_heading,
            c.not_found_body,
            String::new(),
            String::new(),
        ),
    };
    fill_template(
        OTA_STATUS_PAGE_TEMPLATE,
        &[
            ("HTML_LANG", html_lang(page.lang)),
            ("PAGE_TITLE", &escape_html(heading)),
            ("NONCE", &escape_html(&page.nonce)),
            ("STYLE", OTA_INSTALL_PAGE_STYLE),
            ("BRAND", &escape_html(brand)),
            ("HEADING", &escape_html(heading)),
            ("BODY", &escape_html(body)),
            ("FACTS_BLOCK", &facts),
            ("FORM_BLOCK", &form),
        ],
    )
}
