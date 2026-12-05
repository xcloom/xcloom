use super::*;

const HOSTED: &str = "https://relay.xcloom.dev";

#[test]
fn every_tunnel_and_login_combination_picks_one_transport() {
    let relay = |base: &str, fallback| TunnelPlan::Relay {
        base: base.to_string(),
        fallback,
    };
    let cf = |notice| TunnelPlan::Cloudflare { notice };
    let own = "https://relay.example.com";
    // (tunnel, --relay-url, signed in) -> plan
    let table = [
        ("auto", None, true, relay(HOSTED, true)),
        ("auto", None, false, cf(Some(NOT_SIGNED_IN_NOTICE))),
        ("", None, true, relay(HOSTED, true)),
        ("AUTO", None, false, cf(Some(NOT_SIGNED_IN_NOTICE))),
        ("relay", None, true, relay(HOSTED, false)),
        ("relay", None, false, relay(HOSTED, false)),
        ("cloudflare", None, true, cf(None)),
        ("cloudflare", None, false, cf(None)),
        ("auto", Some(own), false, relay(own, false)),
        ("auto", Some(own), true, relay(own, false)),
        ("relay", Some(own), false, relay(own, false)),
        ("cloudflare", Some(own), true, relay(own, false)),
        ("auto", Some("  "), true, relay(HOSTED, true)),
    ];
    for (tunnel, url, signed_in, want) in table {
        assert_eq!(
            plan_preview_tunnel(tunnel, url, signed_in),
            Ok(want),
            "{tunnel:?} {url:?} {signed_in}"
        );
    }
    let err = plan_preview_tunnel("ngrok", None, true).unwrap_err();
    assert!(
        err.contains("'ngrok'") && err.contains("auto, relay or cloudflare"),
        "{err}"
    );
    assert!(plan_preview_tunnel("local", Some(own), true).is_err());
}

#[test]
fn only_auto_on_the_xcloom_relay_may_fall_back() {
    assert!(plan_preview_tunnel("auto", None, true)
        .unwrap()
        .may_fall_back());
    for (tunnel, url) in [
        ("relay", None),
        ("auto", Some("https://r.example")),
        ("relay", Some(HOSTED)),
    ] {
        assert!(
            !plan_preview_tunnel(tunnel, url, true)
                .unwrap()
                .may_fall_back(),
            "{tunnel} {url:?}"
        );
    }
    assert_eq!(
        plan_preview_tunnel("cloudflare", None, true)
            .unwrap()
            .relay_base(),
        None
    );
}

fn refused(status: u16) -> anyhow::Error {
    anyhow::Error::new(xcloom_core::edge_tunnel::RelayHttpStatus {
        action: "creating edge relay room at https://relay.xcloom.dev".into(),
        status,
        body: "{\"detail\":\"x\"}".into(),
    })
    .context("XCLOOM-PREVIEW-RELAY-UNAVAILABLE: failed to create E2EE preview room")
}

#[test]
fn fallback_statuses_come_from_the_typed_relay_status_only() {
    for status in [401, 402, 403, 413, 429, 503] {
        assert_eq!(fallback_status(&refused(status)), Some(status));
    }
    for status in [400, 404, 409, 500, 502] {
        assert_eq!(fallback_status(&refused(status)), None, "{status}");
    }
    // Text that looks like a refusal is not one.
    for text in [
        "relay said (HTTP 429 Too Many Requests) in a log line",
        "connection refused",
    ] {
        assert_eq!(fallback_status(&anyhow::anyhow!("{text}")), None, "{text}");
    }
    // The message still reads as before.
    let msg = format!("{:#}", refused(429));
    assert!(
        msg.ends_with("creating edge relay room at https://relay.xcloom.dev failed (HTTP 429 Too Many Requests): {\"detail\":\"x\"}"),
        "{msg}"
    );
}

#[test]
fn only_an_auto_plan_marks_a_refusal_for_the_local_tunnel() {
    let auto = plan_preview_tunnel("auto", None, true).unwrap();
    let marked = mark_auto_fallback(&auto, refused(413));
    assert_eq!(
        marked.downcast_ref::<AutoRelayFallback>(),
        Some(&AutoRelayFallback { status: 413 })
    );
    assert_eq!(
        fallback_status(&marked),
        Some(413),
        "the relay status stays in the chain"
    );
    assert!(mark_auto_fallback(&auto, refused(500))
        .downcast_ref::<AutoRelayFallback>()
        .is_none());
    for plan in [
        plan_preview_tunnel("relay", None, true).unwrap(),
        plan_preview_tunnel("auto", Some("https://r.example"), true).unwrap(),
    ] {
        assert!(mark_auto_fallback(&plan, refused(429))
            .downcast_ref::<AutoRelayFallback>()
            .is_none());
    }
}

#[test]
fn fallback_notice_names_the_status_and_the_way_to_stop() {
    for (status, why) in [
        (401, "xcloom login"),
        (402, "plan"),
        (403, "refused"),
        (413, "this large"),
        (429, "used up"),
        (503, "unavailable"),
    ] {
        let n = fallback_notice(status);
        assert!(
            n.contains(&format!("HTTP {status}")) && n.contains(why),
            "{n}"
        );
        assert!(
            n.contains("cloudflared") && n.contains("--tunnel relay"),
            "{n}"
        );
    }
}

#[test]
fn a_marked_refusal_retries_once_on_the_local_tunnel() {
    use crate::preview_cli::{session::local_tunnel_retry, PreviewOptions};
    let opts = PreviewOptions {
        tunnel: "auto".into(),
        live: true,
        ..PreviewOptions::default()
    };
    let auto = plan_preview_tunnel("auto", None, true).unwrap();
    let (local, notice) =
        local_tunnel_retry(&mark_auto_fallback(&auto, refused(402)), &opts).expect("retry");
    assert_eq!(local.tunnel, "cloudflare");
    assert!(local.live, "every other option is kept");
    assert!(
        notice.contains("HTTP 402") && notice.contains("cloudflared"),
        "{notice}"
    );
    // The retry's own plan is the local tunnel, which never falls back again.
    assert!(!plan_preview_tunnel(&local.tunnel, None, true)
        .unwrap()
        .may_fall_back());
    assert!(
        local_tunnel_retry(&refused(402), &opts).is_none(),
        "not marked"
    );
}
