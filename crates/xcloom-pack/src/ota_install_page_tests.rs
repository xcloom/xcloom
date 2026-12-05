//! Install and status page markup: escaping, client layouts, both languages, expiry wording,
//! metadata rows, troubleshooting list, palette, and the nonce CSPs.

use super::install_page::{badge_letter, INSTALL_ICON_SVG, IN_APP_TOKENS, OTHER_BROWSER_TOKENS};
use super::*;

fn sample_page() -> OtaInstallPage {
    OtaInstallPage {
        title: "Example Dev".into(),
        bundle_id: "com.example.app.dev".into(),
        version: "1.4.2".into(),
        build: Some("57".into()),
        branch: Some("feature/login".into()),
        commit: Some("0123456789abcdef0123".into()),
        ipa_bytes: Some(12_345_678),
        expires_at_unix: Some(1_795_000_000),
        now_unix: 1_795_000_000 - 2 * 3600 - 300,
        manifest_https_url: "https://abc.trycloudflare.com/manifest/tok/manifest.plist".into(),
        page_url: "https://abc.trycloudflare.com/install/tok".into(),
        nonce: "abcd1234".into(),
        ..Default::default()
    }
}

const ITMS: &str = "itms-services://?action=download-manifest&amp;url=";

// Real iOS User-Agent shapes. Safari, Chrome (CriOS), Firefox (FxiOS), Edge (EdgiOS) and the
// Google app (GSA) follow the formats those browsers publish; the in-app strings follow what
// the apps append to the system WKWebView string (`Mobile/15E148` and no `Safari/`).
const SAFARI: &str = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1";
const WKWEBVIEW: &str = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148";

#[test]
fn install_clients_are_classified_from_real_user_agents() {
    use InstallClient::*;
    let cases: &[(&str, InstallClient)] = &[
        (SAFARI, IosSafari),
        ("Mozilla/5.0 (iPad; CPU OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1", IosSafari),
        ("Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/126.0.6478.54 Mobile/15E148 Safari/604.1", IosOtherBrowser),
        ("Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) FxiOS/127.0 Mobile/15E148 Safari/605.1.15", IosOtherBrowser),
        ("Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 EdgiOS/126.2592.56 Mobile/15E148 Safari/605.1.15", IosOtherBrowser),
        ("Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) OPiOS/16.0.15.124050 Mobile/15E148 Safari/9537.53", IosOtherBrowser),
        // QQ Browser is a browser: `MQQBrowser` must not count as the QQ app.
        ("Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 MQQBrowser/14.9.5 Mobile/15E148 Safari/604.1", IosOtherBrowser),
        ("Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 QQ/9.0.60.600 V1_IPH_SQ_9.0.60_1_APP_A Pixel/1179 Core/WKWebView NetType/WIFI", IosInApp),
        ("Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 MicroMessenger/8.0.49(0x18003133) NetType/WIFI Language/zh_CN", IosWeChat),
        // The Google app reports `Safari/`; its token still marks it as an in-app view.
        ("Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) GSA/321.0.648017773 Mobile/15E148 Safari/604.1", IosInApp),
        ("Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 [LinkedInApp]/9.29.8406", IosInApp),
        ("Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 [FBAN/FBIOS;FBAV/470.0.0.44.109;FBBV/612345678]", IosInApp),
        ("Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 Instagram 337.0.3.23.54 (iPhone16,1; iOS 17_5; en_US)", IosInApp),
        (WKWEBVIEW, IosInApp),
        ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15", OtherDevice),
        ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36", OtherDevice),
        ("Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36", OtherDevice),
        ("Mozilla/5.0 (X11; Linux x86_64; rv:127.0) Gecko/20100101 Firefox/127.0", OtherDevice),
        ("Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36", OtherDevice),
        // No recognizable platform keeps the Safari layout.
        ("", IosSafari),
        ("curl/8.7.1", IosSafari),
    ];
    for (ua, want) in cases {
        assert_eq!(classify_install_client(ua), *want, "{ua}");
    }

    // Every in-app token is caught even next to `Safari/`, and only as a whole word.
    for token in IN_APP_TOKENS {
        let ua = format!("{SAFARI} {token}/1.0");
        let want = if token == "MicroMessenger" {
            IosWeChat
        } else {
            IosInApp
        };
        assert_eq!(classify_install_client(&ua), want, "{ua}");
        let glued = format!("{SAFARI} X{token}Y/1.0");
        assert_eq!(classify_install_client(&glued), IosSafari, "{glued}");
    }
    for token in OTHER_BROWSER_TOKENS {
        let ua = format!("{SAFARI} {token}/1.0");
        assert_eq!(classify_install_client(&ua), IosOtherBrowser, "{ua}");
    }
    for (ua, want) in [
        (format!("{SAFARI} Feishu/7.20.5"), IosInApp),
        (format!("{SAFARI} Telegram-iOS/11.3"), IosInApp),
        (format!("{SAFARI} Slacker/2.0"), IosSafari),
        (format!("{SAFARI} Linear/1.27"), IosInApp),
        (format!("{SAFARI} Linearity/2"), IosSafari),
        (format!("{SAFARI} Teamsters/1"), IosSafari),
    ] {
        assert_eq!(classify_install_client(&ua), want, "{ua}");
    }
}

fn page_for(client: InstallClient) -> String {
    render_ota_install_page_html(&OtaInstallPage {
        client,
        ..sample_page()
    })
}

#[test]
fn each_client_gets_its_install_layout() {
    let safari = page_for(InstallClient::IosSafari);
    assert!(safari.contains(&format!(
        "<a class=\"install\" id=\"install\" href=\"{ITMS}"
    )));
    assert!(safari.contains("aria-labelledby=\"panel-title\" hidden>"));
    assert!(!safari.contains("class=\"qr\""), "no QR code on the phone");

    let chrome = page_for(InstallClient::IosOtherBrowser);
    assert!(chrome
        .contains("<section class=\"panel warn\" id=\"panel\" aria-labelledby=\"panel-title\">"));
    assert!(chrome.contains("Only Safari installs apps from a link reliably."));
    assert!(chrome.contains(&format!(
        "<a class=\"install secondary\" id=\"install\" href=\"{ITMS}"
    )));
    assert!(chrome.contains(">Try installing in this browser</a>"));

    let in_app = page_for(InstallClient::IosInApp);
    assert!(in_app
        .contains("<section class=\"panel warn\" id=\"panel\" aria-labelledby=\"panel-title\">"));
    assert!(in_app.contains("<h2 id=\"panel-title\">Open in Safari to install</h2>"));
    assert!(in_app.contains("<button type=\"button\" id=\"copy-link\">Copy Link</button>"));
    assert!(in_app.contains("value=\"https://abc.trycloudflare.com/install/tok\""));
    assert!(
        !in_app.contains("id=\"install\""),
        "no install button in a web view"
    );
    assert!(!in_app.contains(ITMS));

    let desktop = page_for(InstallClient::OtherDevice);
    assert!(
        desktop.contains("<section class=\"panel\" id=\"panel\" aria-labelledby=\"panel-title\">")
    );
    assert!(desktop.contains("<h2 id=\"panel-title\">Install on your iPhone</h2>"));
    assert!(desktop.contains("<div class=\"qr\"><svg xmlns=\"http://www.w3.org/2000/svg\""));
    assert!(desktop.contains("aria-label=\"QR code\""));
    assert!(
        desktop.contains(&format!(
            "<a class=\"install\" id=\"install\" href=\"{ITMS}"
        )) && desktop.contains(&format!(
            "\" hidden>{INSTALL_ICON_SVG}Install on iPhone</a>"
        )),
        "kept hidden so the script can show it on an iPad in desktop mode"
    );
    let qr_url = xcloom_core::qr::encode_qr_matrix(
        b"https://abc.trycloudflare.com/install/tok",
        xcloom_core::qr::QrEcLevel::M,
    )
    .unwrap();
    assert!(desktop.contains(&xcloom_core::qr::render_qr_svg(&qr_url, 2)));
    for token in [
        "cfg.client === \"other_device\"",
        "navigator.maxTouchPoints > 1",
        "navigator.clipboard.writeText",
        "execCommand(\"copy\")",
        "cfg.started",
    ] {
        assert!(OTA_INSTALL_PAGE_SCRIPT.contains(token), "{token}");
    }
    assert!(desktop.contains("\"client\":\"other_device\""));
    assert!(safari.contains("\"client\":\"ios_safari\""));
}

#[test]
fn missing_ipa_shows_a_notice_and_no_install_link() {
    for client in [
        InstallClient::IosSafari,
        InstallClient::IosOtherBrowser,
        InstallClient::IosInApp,
        InstallClient::IosWeChat,
        InstallClient::OtherDevice,
    ] {
        let html = render_ota_install_page_html(&OtaInstallPage {
            client,
            ipa_missing: true,
            ..sample_page()
        });
        assert!(!html.contains("itms-services://"), "{client:?}");
        assert!(!html.contains("id=\"install\""), "{client:?}");
        assert!(!html.contains("class=\"qr\""), "{client:?}");
        assert!(html.contains(
            "<p class=\"unavailable\" id=\"install-unavailable\">This build is no longer available. Ask the person who shared the link for a new one.</p>"
        ));
        // Nothing to install, so no steps and no troubleshooting.
        assert!(!html.contains("class=\"steps\""), "{client:?}");
        assert!(
            !html.contains("If the app does not install or open"),
            "{client:?}"
        );
        assert!(html.contains("aria-labelledby=\"panel-title\" hidden>"));
    }
}

#[test]
fn install_page_escapes_every_hostile_field() {
    let hostile = "</script><img src=x onerror=alert(1)>{{SCRIPT}}\"'&";
    let page = OtaInstallPage {
        title: "<script>alert(1)</script>".into(),
        bundle_id: hostile.into(),
        version: hostile.into(),
        build: Some(hostile.into()),
        branch: Some(hostile.into()),
        commit: Some("<b>deadbeef</b>".into()),
        ipa_bytes: Some(1),
        expires_at_unix: Some(10),
        page_url: "https://h.example/i\"></script><script>x()</script>".into(),
        manifest_https_url: "https://h.example/m\"><script>x()</script>".into(),
        icon_url: Some("/p/x/icon.png?a=\"><script>y()</script>".into()),
        client: InstallClient::OtherDevice,
        nonce: "n0nce".into(),
        ..Default::default()
    };
    let html = render_ota_install_page_html(&page);
    // Only the config JSON element and the page script.
    assert_eq!(html.matches("<script").count(), 2, "{html}");
    assert_eq!(html.matches("</script>").count(), 2, "{html}");
    assert!(!html.contains("<b>"), "{html}");
    assert_eq!(html.matches("<img").count(), 1, "only the icon: {html}");
    assert!(html.contains("<h1>&lt;script&gt;alert(1)&lt;/script&gt;</h1>"));
    assert!(html.contains("<title>Install &lt;script&gt;alert(1)&lt;/script&gt;</title>"));
    assert!(html.contains("&lt;/script&gt;&lt;img src=x onerror=alert(1)&gt;"));
    assert!(html.contains("&quot;&#x27;&amp;"));
    assert!(html.contains("src=\"/p/x/icon.png?a=&quot;&gt;&lt;script&gt;y()&lt;/script&gt;\""));
    assert!(
        html.contains("{{SCRIPT}}"),
        "placeholder text is printed, never expanded"
    );
    assert_eq!(html.matches(OTA_INSTALL_PAGE_SCRIPT).count(), 1);
    assert!(
        html.contains("\\u003c/script\\u003e"),
        "config JSON escapes `<`"
    );
    assert!(html.contains(
        "href=\"itms-services://?action=download-manifest&amp;url=https%3A%2F%2Fh.example%2Fm%22%3E%3Cscript%3Ex%28%29%3C%2Fscript%3E\""
    ));
    assert!(!html.contains("<code>"), "{html}");
}

#[test]
fn icon_is_shown_only_for_same_origin_paths_and_widens_the_csp() {
    let with_icon = OtaInstallPage {
        icon_url: Some("/p/prv_1/icon.png?exp=1&sig=ab".into()),
        ..sample_page()
    };
    let html = render_ota_install_page_html(&with_icon);
    assert!(html.contains(
        "<img class=\"icon\" src=\"/p/prv_1/icon.png?exp=1&amp;sig=ab\" alt=\"\" width=\"64\" height=\"64\">"
    ));
    assert!(
        !html.contains("class=\"badge\""),
        "the icon replaces the letter tile"
    );
    for foreign in [
        "https://evil.example/i.png",
        "//evil.example/i.png",
        "/\\evil.example/i.png",
        "data:image/png;base64,AAAA",
        "",
    ] {
        let page = OtaInstallPage {
            icon_url: Some(foreign.into()),
            ..sample_page()
        };
        assert_eq!(page.same_origin_icon(), None, "{foreign}");
        assert!(
            !render_ota_install_page_html(&page).contains("<img"),
            "{foreign}"
        );
    }
    let csp = |r: &Response| {
        r.headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string()
    };
    let icon_csp = csp(&install_page_response(with_icon));
    assert!(
        icon_csp.starts_with("default-src 'none'; img-src 'self'; style-src 'nonce-"),
        "{icon_csp}"
    );
    assert!(!icon_csp.contains("data:"), "{icon_csp}");
    let plain_csp = csp(&install_page_response(sample_page()));
    assert!(!plain_csp.contains("img-src"), "{plain_csp}");
}

#[test]
fn install_page_language_follows_accept_language() {
    assert_eq!(
        pick_install_page_lang(Some("zh-CN,zh;q=0.9,en;q=0.8")),
        InstallPageLang::Zh
    );
    assert_eq!(
        pick_install_page_lang(Some("zh-Hant-TW")),
        InstallPageLang::Zh
    );
    assert_eq!(
        pick_install_page_lang(Some("en-US,zh-CN;q=0.9")),
        InstallPageLang::En
    );
    assert_eq!(pick_install_page_lang(None), InstallPageLang::En);
    let mut page = sample_page();
    page.lang = InstallPageLang::Zh;
    page.client = InstallClient::IosInApp;
    let zh = render_ota_install_page_html(&page);
    for token in [
        "<html lang=\"zh-Hans\">",
        "<title>安装 Example Dev</title>",
        "请在 Safari 中打开以安装",
        "复制链接",
        "<dt>版本</dt>",
        "<dt>过期时间</dt>",
        ">2 小时后</time>",
        "VPN 与设备管理",
        "开发者模式",
        "\"lang\":\"zh-Hans\"",
    ] {
        assert!(zh.contains(token), "zh page misses {token}");
    }
    page.client = InstallClient::IosSafari;
    assert!(render_ota_install_page_html(&page).contains("安装到 iPhone"));
    let en = render_ota_install_page_html(&sample_page());
    assert!(en.contains("<html lang=\"en\">") && en.contains("<title>Install Example Dev</title>"));
}

#[test]
fn expiry_wording_covers_minutes_hours_one_day_and_many_days() {
    use InstallPageLang::{En, Zh};
    // 2026-12-10T00:00:00Z
    let at = 1_796_860_800;
    let en = |r: i64| format_expiry(En, r, at).to_string();
    let zh = |r: i64| format_expiry(Zh, r, at).to_string();
    assert_eq!(en(-5), "Expired");
    assert_eq!(en(0), "Expired");
    assert_eq!(en(1), "in 1 min");
    assert_eq!(en(59), "in 1 min");
    assert_eq!(en(61), "in 2 min");
    assert_eq!(en(3599), "in 60 min");
    assert_eq!(en(3600), "in 1 hour");
    assert_eq!(en(3601), "in 1 hour");
    assert_eq!(en(7199), "in 1 hour", "never rounds up");
    assert_eq!(en(2 * 3600 + 300), "in 2 hours");
    assert_eq!(en(86_399), "in 23 hours");
    assert_eq!(en(86_400), "in 1 day (Dec 10)");
    assert_eq!(en(46 * 3600), "in 1 day (Dec 10)");
    assert_eq!(
        en(47 * 3600),
        "in 2 days (Dec 10)",
        "the last hour counts as a day"
    );
    assert_eq!(en(2 * 86_400 - 3600), "in 2 days (Dec 10)");
    assert_eq!(
        en(7 * 86_400 - 100),
        "in 7 days (Dec 10)",
        "a fresh 7-day link"
    );
    assert_eq!(en(30 * 86_400), "in 30 days (Dec 10)");
    assert_eq!(zh(0), "已过期");
    assert_eq!(zh(30), "1 分钟后");
    assert_eq!(zh(7200), "2 小时后");
    assert_eq!(zh(7 * 86_400), "7 天后（12月10日）");
    assert_eq!(format_expiry(En, 600, at).date, None);

    let page = OtaInstallPage {
        expires_at_unix: Some(at),
        now_unix: at - 7 * 86_400 + 100,
        ..sample_page()
    };
    let html = render_ota_install_page_html(&page);
    assert!(html.contains(
        "<dt>Expires</dt><dd><time id=\"expires\" datetime=\"2026-12-10T00:00:00.000Z\">in 7 days (<span id=\"expires-date\">Dec 10</span>)</time></dd>"
    ), "{html}");
    assert!(html.contains("\"expiresAtMs\":1796860800000"));
    assert!(OTA_INSTALL_PAGE_SCRIPT.contains("toLocaleDateString(cfg.lang"));
    let short = render_ota_install_page_html(&sample_page());
    assert!(short.contains(">in 2 hours</time>"), "{short}");
    assert!(!short.contains("<span id=\"expires-date\">"));
}

#[test]
fn install_page_shows_metadata_rows_palette_and_troubleshooting() {
    let html = render_ota_install_page_html(&sample_page());
    assert!(html.contains("<h1>Example Dev</h1>"));
    assert!(html.contains("<dl class=\"facts\"><div><dt>Version</dt><dd>1.4.2 (57)</dd></div>"));
    // Bundle ID, branch and commit sit folded under "Build details", below the install button.
    let details = html
        .split("<details class=\"help more\"><summary>Build details</summary>")
        .nth(1)
        .expect("build details");
    assert!(details.contains("<dt>Bundle ID</dt><dd class=\"mono\">com.example.app.dev</dd>"));
    assert!(details.contains("<dt>Branch</dt><dd class=\"mono\">feature/login</dd>"));
    assert!(details.contains("<dt>Commit</dt><dd class=\"mono\">0123456789ab</dd>"));
    let install_at = html.find("id=\"install\"").unwrap();
    assert!(html.find("Build details").unwrap() > install_at);
    assert!(!html.contains("class=\"bundle\""));
    assert!(html.contains("<dt>Size</dt><dd>12.3 MB</dd>"));
    assert_eq!(format_size_mb(99_999), "< 0.1 MB");
    for token in [
        "#F1F1EF",
        "#0B0B0C",
        "#55555A",
        "#F8F2E5",
        "#B8300C",
        "#161618",
        "#F5F5F3",
        "#F2481B",
        "prefers-color-scheme:dark",
        "viewport-fit=cover",
        "-webkit-text-size-adjust:100%",
        "env(safe-area-inset-top)",
        "min-height:48px",
        "border-radius:9999px;background:var(--cta);background-clip:padding-box",
        "backdrop-filter:blur(20px) saturate(180%)",
        "@media (prefers-reduced-transparency:reduce){main{background:var(--card);-webkit-backdrop-filter:none;backdrop-filter:none}",
        "Install on iPhone",
        "<details class=\"help\"><summary>If the app does not install or open</summary>",
        "Untrusted Developer",
        "VPN &amp; Device Management",
        "Developer Mode required",
        "(iOS 16 and later)",
        "Settings &gt; Privacy &amp; Security &gt; Developer Mode",
        "Unable to Install",
        "not on the build\u{2019}s list of test devices yet",
        "Ask the developer to add this iPhone to their test devices",
        "id=\"install-status\" role=\"status\"",
    ] {
        assert!(html.contains(token), "page misses {token}");
    }
    for external in ["<link", "@import", "url(", "src=\"http"] {
        assert!(!html.contains(external), "page references {external}");
    }

    let minimal = render_ota_install_page_html(&OtaInstallPage {
        bundle_id: "a.b".into(),
        manifest_https_url: "https://x.example/m.plist".into(),
        ..Default::default()
    });
    assert!(
        minimal.contains("<h1>a.b</h1>"),
        "title falls back to the bundle id"
    );
    assert_eq!(
        minimal.matches("<dl").count(),
        1,
        "no facts list without facts; only the build details: {minimal}"
    );
    assert!(minimal
        .contains("<summary>Build details</summary><dl class=\"facts\"><div><dt>Bundle ID</dt>"));
    let bare = render_ota_install_page_html(&OtaInstallPage {
        manifest_https_url: "https://x.example/m.plist".into(),
        ..Default::default()
    });
    assert!(
        !bare.contains("<dl") && !bare.contains("Build details"),
        "{bare}"
    );
    let untitled = render_ota_install_page_html(&OtaInstallPage::default());
    assert!(untitled.contains("<h1>iOS build</h1>"));
}

#[test]
fn install_page_response_uses_a_fresh_nonce_csp() {
    let a = install_page_response(sample_page());
    let b = install_page_response(sample_page());
    let csp = |r: &Response| {
        r.headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string()
    };
    let (ca, cb) = (csp(&a), csp(&b));
    assert_ne!(ca, cb, "every response gets its own nonce");
    let nonce = ca
        .split("'nonce-")
        .nth(1)
        .unwrap()
        .split('\'')
        .next()
        .unwrap()
        .to_string();
    assert_eq!(nonce.len(), 32);
    assert_eq!(
        ca,
        format!("default-src 'none'; style-src 'nonce-{nonce}'; script-src 'nonce-{nonce}'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
    );
    assert_eq!(
        a.headers().get(header::REFERRER_POLICY).unwrap(),
        "no-referrer"
    );
    assert_eq!(a.headers().get(header::CACHE_CONTROL).unwrap(), "no-store");
    let mut page = sample_page();
    page.nonce = nonce.clone();
    let html = render_ota_install_page_html(&page);
    assert_eq!(html.matches(&format!("nonce=\"{nonce}\"")).count(), 3);
}

fn status(kind: OtaStatusKind) -> String {
    render_ota_status_page_html(&OtaStatusPage {
        lang: InstallPageLang::En,
        kind,
        nonce: "n0nce".into(),
    })
}

#[test]
fn passcode_form_posts_to_the_unlock_path_and_explains_each_refusal() {
    let form = |notice| {
        status(OtaStatusKind::PasscodeRequired {
            action: "/p/prv_1/unlock".into(),
            notice,
        })
    };
    let first = form(PasscodeNotice::None);
    assert!(first.contains("<h1>Enter passcode</h1>"));
    assert!(first.contains("<form class=\"unlock\" method=\"post\" action=\"/p/prv_1/unlock\">"));
    assert!(first.contains("name=\"passcode\" type=\"password\" required"));
    assert!(!first.contains("role=\"alert\""));
    assert!(!first.contains("<script"), "status pages run no script");
    assert!(first.contains("<style nonce=\"n0nce\">"));
    assert!(first.contains("</svg>XCLoom preview</p>"));

    let wrong = form(PasscodeNotice::Wrong);
    assert!(wrong.contains("role=\"alert\">That passcode is not right. Try again.</p>"));
    assert!(wrong.contains("aria-invalid=\"true\""));
    let locked = form(PasscodeNotice::LockedOut {
        retry_after_secs: 125,
    });
    assert!(locked.contains("Too many wrong passcodes. Try again in 3 min."));
    assert!(form(PasscodeNotice::Busy).contains("The server is busy."));

    let hostile = status(OtaStatusKind::PasscodeRequired {
        action: "/p/\"><script>x()</script>/unlock".into(),
        notice: PasscodeNotice::None,
    });
    assert!(!hostile.contains("<script"), "{hostile}");

    use InstallPageLang::{En, Zh};
    assert_eq!(
        format_passcode_lockout(En, 0),
        "Too many wrong passcodes. Try again in 1 s."
    );
    assert_eq!(
        format_passcode_lockout(En, 59),
        "Too many wrong passcodes. Try again in 59 s."
    );
    assert_eq!(
        format_passcode_lockout(En, 60),
        "Too many wrong passcodes. Try again in 1 min."
    );
    assert_eq!(
        format_passcode_lockout(Zh, 900),
        "口令错误次数过多，请 15 分钟后再试。"
    );
}

#[test]
fn expired_and_not_found_pages_show_only_what_they_are_given() {
    let expired = status(OtaStatusKind::Expired {
        app_name: Some("<script>alert(1)</script>".into()),
        version: Some("2.0 (7)".into()),
        expired_at_unix: Some(1_796_860_800 + 14 * 3600 + 300),
    });
    assert!(expired.contains("<h1>This link has expired</h1>"));
    assert!(expired.contains("<dt>App</dt><dd>&lt;script&gt;alert(1)&lt;/script&gt;</dd>"));
    assert!(!expired.contains("<script"), "{expired}");
    assert!(expired.contains("<dt>Version</dt><dd>2.0 (7)</dd>"));
    assert!(expired.contains("<dt>Expired</dt><dd>Dec 10, 2026</dd>"));
    assert!(!expired.contains("UTC"), "{expired}");
    assert!(!expired.contains("<form"));

    let anonymous = status(OtaStatusKind::Expired {
        app_name: None,
        version: None,
        expired_at_unix: None,
    });
    assert!(!anonymous.contains("<dl"), "{anonymous}");

    let missing = status(OtaStatusKind::NotFound);
    assert!(missing.contains("<h1>Preview not found</h1>"));
    assert!(missing.contains("<title>Preview not found</title>"));

    let zh = render_ota_status_page_html(&OtaStatusPage {
        lang: InstallPageLang::Zh,
        kind: OtaStatusKind::Expired {
            app_name: None,
            version: None,
            expired_at_unix: Some(1_796_860_800),
        },
        nonce: String::new(),
    });
    assert!(zh.contains("<h1>链接已过期</h1>") && zh.contains("<dd>2026年12月10日</dd>"));
    assert!(!zh.contains("UTC"), "{zh}");

    assert_eq!(
        ota_status_page_csp("n", true),
        "default-src 'none'; style-src 'nonce-n'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    );
    assert!(ota_status_page_csp("n", false).contains("form-action 'none'"));
    assert!(!ota_status_page_csp("n", true).contains("script-src"));
}

/// The numbered steps name the install button, so they appear only where the button does:
/// Safari and other iOS browsers show them; the desktop layout keeps them hidden for the iPad
/// switch; in-app web views (WeChat included) have neither.
#[test]
fn steps_follow_the_install_button() {
    let steps = "<ol class=\"steps\" id=\"steps\">";
    for client in [InstallClient::IosSafari, InstallClient::IosOtherBrowser] {
        let html = page_for(client);
        assert!(html.contains(steps), "{client:?}");
        assert!(html.contains("Tap the install button above"), "{client:?}");
    }
    let desktop = page_for(InstallClient::OtherDevice);
    assert!(desktop.contains("<ol class=\"steps\" id=\"steps\" hidden>"));
    assert!(OTA_INSTALL_PAGE_SCRIPT.contains("if (steps) steps.hidden = false;"));
    for client in [InstallClient::IosInApp, InstallClient::IosWeChat] {
        let html = page_for(client);
        assert!(!html.contains("class=\"steps\""), "{client:?}");
        assert!(!html.contains("id=\"install\""), "{client:?}");
        assert!(
            html.contains("If the app does not install or open"),
            "troubleshooting stays: {client:?}"
        );
    }
}

/// A relay live build ends the steps with one plain Pair with Mac line; the page still has no
/// form, field, button or extra script, and other builds keep the two install steps.
#[test]
fn pair_hint_adds_one_plain_step_and_no_form() {
    let en = "After installing, open the app, tap the side handle, choose Pair with Mac, and enter the 6-digit code shown on your Mac.";
    let zh = "\u{5b89}\u{88c5}\u{5b8c}\u{6210}\u{540e}\u{6253}\u{5f00} App\u{ff0c}\u{8f7b}\u{70b9}\u{4fa7}\u{8fb9}\u{6d6e}\u{6761} \u{2192} Pair with Mac\u{ff0c}\u{8f93}\u{5165} Mac \u{7ec8}\u{7aef}\u{663e}\u{793a}\u{7684} 6 \u{4f4d}\u{914d}\u{5bf9}\u{7801}\u{5373}\u{53ef}\u{3002}";
    for (lang, line) in [(InstallPageLang::En, en), (InstallPageLang::Zh, zh)] {
        for client in [
            InstallClient::IosSafari,
            InstallClient::IosOtherBrowser,
            InstallClient::OtherDevice,
        ] {
            let page = |pair_hint| {
                render_ota_install_page_html(&OtaInstallPage {
                    lang,
                    client,
                    pair_hint,
                    ..sample_page()
                })
            };
            let (with, without) = (page(true), page(false));
            let li = format!("<li>{}</li></ol>", escape_html(line));
            assert!(with.contains(&li), "{lang:?} {client:?}");
            assert!(!without.contains(line), "{lang:?} {client:?}");
            assert_eq!(
                with.matches("<li>").count(),
                without.matches("<li>").count() + 1
            );
            for needle in [
                "<input id=\"pair",
                "pair-card",
                "pair-submit",
                "pair-cfg",
                "connect-src",
            ] {
                assert!(!with.contains(needle), "{lang:?} {client:?}: {needle}");
            }
            assert_eq!(
                with.matches("<script").count(),
                without.matches("<script").count()
            );
        }
        // No steps where there is no install button, so no line either.
        for client in [InstallClient::IosInApp, InstallClient::IosWeChat] {
            let html = render_ota_install_page_html(&OtaInstallPage {
                lang,
                client,
                pair_hint: true,
                ..sample_page()
            });
            assert!(!html.contains(line), "{lang:?} {client:?}");
        }
        let missing = render_ota_install_page_html(&OtaInstallPage {
            lang,
            pair_hint: true,
            ipa_missing: true,
            ..sample_page()
        });
        assert!(!missing.contains(line), "{lang:?} missing ipa");
    }
}

/// WeChat gets its own menu wording; other in-app views get the generic one, without WeChat.
#[test]
fn wechat_and_other_in_app_views_get_their_own_wording() {
    let wechat = page_for(InstallClient::IosWeChat);
    assert!(wechat.contains(
        "Tap \u{b7}\u{b7}\u{b7} in the top-right corner and choose Open in Default Browser"
    ));
    assert!(wechat.contains("\"client\":\"ios_wechat\""));
    let slack = page_for(InstallClient::IosInApp);
    assert!(slack.contains("Open this page in Safari from the app\u{2019}s menu"));
    assert!(!slack.contains("WeChat"), "{slack}");
    let zh = render_ota_install_page_html(&OtaInstallPage {
        lang: InstallPageLang::Zh,
        client: InstallClient::IosWeChat,
        ..sample_page()
    });
    assert!(zh.contains("选择\u{201c}在默认浏览器中打开\u{201d}"));
    assert!(
        !zh.contains("在 Safari 中打开\u{201d}"),
        "WeChat has no such menu item"
    );
}

/// The people who open an install page install apps; they do not build them. No page in
/// either language, for any client, names a CLI command or a provisioning profile type.
#[test]
fn install_pages_carry_no_developer_commands() {
    for lang in [InstallPageLang::En, InstallPageLang::Zh] {
        for client in [
            InstallClient::IosSafari,
            InstallClient::IosOtherBrowser,
            InstallClient::IosInApp,
            InstallClient::IosWeChat,
            InstallClient::OtherDevice,
        ] {
            let html = render_ota_install_page_html(&OtaInstallPage {
                lang,
                client,
                ..sample_page()
            });
            for word in ["xcloom ", "--profile-type", "Ad Hoc", "adhoc", "<code>"] {
                assert!(!html.contains(word), "{lang:?} {client:?} shows {word}");
            }
        }
    }
}

/// The install page opens with the same brand line as the status pages, in both languages, and
/// the WeChat panel's title matches its body (the default browser, not Safari).
#[test]
fn install_page_has_the_brand_line_and_wechat_says_browser() {
    let en = render_ota_install_page_html(&sample_page());
    let main_at = en.find("<main>").unwrap();
    assert!(
        en[main_at..].starts_with("<main>\n<p class=\"brand\"><svg class=\"mark\"")
            && en.contains("</svg>XCLoom preview</p>\n<div class=\"app\">"),
        "{en}"
    );
    assert!(
        !en.contains("UDID"),
        "testers are not asked for a UDID: {en}"
    );
    let zh = render_ota_install_page_html(&OtaInstallPage {
        lang: InstallPageLang::Zh,
        client: InstallClient::IosWeChat,
        ..sample_page()
    });
    assert!(zh.contains("</svg>XCLoom 预览</p>"), "{zh}");
    assert!(
        zh.contains("<h2 id=\"panel-title\">请在浏览器中打开以安装</h2>"),
        "{zh}"
    );
    assert!(
        zh.contains("请开发者将这台 iPhone 添加到测试设备列表"),
        "{zh}"
    );
    let wechat = page_for(InstallClient::IosWeChat);
    assert!(wechat.contains("<h2 id=\"panel-title\">Open in your browser to install</h2>"));
    let slack = page_for(InstallClient::IosInApp);
    assert!(slack.contains("<h2 id=\"panel-title\">Open in Safari to install</h2>"));
}

/// A page whose IPA is gone shows the version only: no size and no expiry for a file that
/// cannot be downloaded, and no expiry timer in the script.
#[test]
fn a_missing_ipa_shows_only_the_version() {
    let html = render_ota_install_page_html(&OtaInstallPage {
        ipa_missing: true,
        ipa_bytes: Some(12_345_678),
        expires_at_unix: Some(1_796_860_800),
        now_unix: 1_796_860_800 - 3600,
        ..sample_page()
    });
    assert!(
        html.contains("<dt>Version</dt><dd>1.4.2 (57)</dd>"),
        "{html}"
    );
    for gone in ["<dt>Size</dt>", "<dt>Expires</dt>", "id=\"expires\""] {
        assert!(!html.contains(gone), "{gone}: {html}");
    }
    assert!(html.contains("\"expiresAtMs\":null"), "{html}");
}

/// Shared PR audit reports get status pages of their own wording, brand and date, never the
/// install-link wording.
#[test]
fn report_status_pages_speak_of_reports() {
    let render = |lang, kind| {
        render_ota_status_page_html(&OtaStatusPage {
            lang,
            kind,
            nonce: "n".into(),
        })
    };
    let expired = render(
        InstallPageLang::En,
        OtaStatusKind::ReportExpired {
            expired_at_unix: Some(1_796_860_800),
        },
    );
    assert!(expired.contains("</svg>XCLoom PR audit</p>"), "{expired}");
    assert!(expired.contains("<h1>This link has expired</h1>"));
    assert!(expired.contains("This report is no longer available."));
    assert!(expired.contains("<dt>Expired</dt><dd>Dec 10, 2026</dd>"));
    assert!(!expired.contains("install link"), "{expired}");
    let missing = render(InstallPageLang::Zh, OtaStatusKind::ReportNotFound);
    assert!(missing.contains("<h1>找不到这份报告</h1>"), "{missing}");
    assert!(missing.contains("XCLoom PR 审查"));
    assert!(!missing.contains("安装包"), "{missing}");
    assert!(!missing.contains("<script"));
}

/// Both folded sections (troubleshooting, build details) show a drawn arrow that turns when
/// open; the browser's own marker is hidden (the summary is a flex box, which drops it in
/// Chrome and Firefox), so there is exactly one arrow everywhere.
#[test]
fn folded_sections_show_a_turning_arrow() {
    for rule in [
        ".help summary::after{content:\"\"",
        ".help[open]>summary::after{transform:translateY(1px) rotate(-135deg)}",
        ".help summary::-webkit-details-marker{display:none}",
        "min-height:44px;list-style:none",
        ".help summary::after{transition:none}",
    ] {
        assert!(OTA_INSTALL_PAGE_STYLE.contains(rule), "{rule}");
    }
    assert!(!OTA_INSTALL_PAGE_STYLE.contains("summary::before"));
    let html = render_ota_install_page_html(&sample_page());
    assert_eq!(html.matches("<details class=\"help").count(), 2, "{html}");
    assert!(html.contains("<details class=\"help more\"><summary>Build details</summary>"));
}

/// Without an app icon the header shows a letter tile; the relay test uses the same cases.
#[test]
fn badge_letter_takes_the_first_character() {
    for (title, letter) in [
        ("Food Truck Dev", "F"),
        ("  food", "F"),
        ("预览应用", "预"),
        ("ßeta", "SS"),
        ("😀 Emoji", "😀"),
        ("", ""),
        ("\u{0}App", "A"),
        ("\u{7} \tbeta", "B"),
        ("\u{feff}xcode", "X"),
        ("\u{0}", ""),
    ] {
        assert_eq!(badge_letter(title), letter, "{title:?}");
    }
    let mut page = sample_page();
    page.title = "<b>x".to_string();
    let html = render_ota_install_page_html(&page);
    assert!(
        html.contains("<span class=\"badge\" aria-hidden=\"true\">&lt;</span>"),
        "{html}"
    );
    assert!(
        !html.contains("url("),
        "the inline mark and arrow need no url()"
    );
}
