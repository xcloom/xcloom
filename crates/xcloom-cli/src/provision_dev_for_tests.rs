use super::*;
use crate::args::ProvisionArgs;
use crate::Cli;
use axum::extract::Path as AxumPath;
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine;
use clap::Parser;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};
use tempfile::TempDir;
use xcloom_asc::{AscCredentials, AscProfileType, AscUploadClient};
use xcloom_sign::der_cms::{build_self_signed_x509_cert_with_ou_der, CodeSignPrivateKey};

#[derive(Default)]
struct MockAscState {
    writes: Vec<String>,
    bundle_ids: BTreeMap<String, String>, // identifier -> id
    capabilities: BTreeMap<String, BTreeSet<String>>, // bundle_id_res -> caps
    devices: Vec<(String, String, String)>, // (id, udid, name)
    profiles: Vec<(String, String, Vec<u8>)>, // (id, name, raw_bytes)
    cert_id: String,
    cert_der: Vec<u8>,
    team_id: String,
    next_id: usize,
}

fn build_mock_dev_profile(
    team_id: &str,
    bundle_id: &str,
    cert_der: &[u8],
    udids: &[&str],
    enabled_caps: &BTreeSet<String>,
) -> Vec<u8> {
    let mut ent = plist::Dictionary::new();
    ent.insert(
        "application-identifier".into(),
        plist::Value::String(format!("{team_id}.{bundle_id}")),
    );
    ent.insert(
        "com.apple.developer.team-identifier".into(),
        plist::Value::String(team_id.to_string()),
    );
    ent.insert("get-task-allow".into(), plist::Value::Boolean(true));
    if enabled_caps.contains("PUSH_NOTIFICATIONS") {
        ent.insert(
            "aps-environment".into(),
            plist::Value::String("development".into()),
        );
    }
    if enabled_caps.contains("APP_GROUPS") {
        ent.insert(
            "com.apple.security.application-groups".into(),
            plist::Value::Array(vec![plist::Value::String("*".into())]),
        );
    }
    if enabled_caps.contains("ASSOCIATED_DOMAINS") {
        ent.insert(
            "com.apple.developer.associated-domains".into(),
            plist::Value::String("*".into()),
        );
    }
    if enabled_caps.contains("APPLE_ID_AUTH") {
        ent.insert(
            "com.apple.developer.applesignin".into(),
            plist::Value::Array(vec![plist::Value::String("Default".into())]),
        );
    }
    if enabled_caps.contains("ICLOUD") {
        ent.insert(
            "com.apple.developer.icloud-container-identifiers".into(),
            plist::Value::Array(vec![plist::Value::String("*".into())]),
        );
        ent.insert(
            "com.apple.developer.icloud-services".into(),
            plist::Value::String("*".into()),
        );
    }
    let mut pl = plist::Dictionary::new();
    pl.insert(
        "Name".into(),
        plist::Value::String(format!("XCLoom Dev {bundle_id}")),
    );
    pl.insert(
        "UUID".into(),
        plist::Value::String(format!("UUID-{bundle_id}")),
    );
    pl.insert(
        "TeamIdentifier".into(),
        plist::Value::Array(vec![plist::Value::String(team_id.to_string())]),
    );
    pl.insert("Entitlements".into(), plist::Value::Dictionary(ent));
    pl.insert(
        "DeveloperCertificates".into(),
        plist::Value::Array(vec![plist::Value::Data(cert_der.to_vec())]),
    );
    pl.insert(
        "ProvisionedDevices".into(),
        plist::Value::Array(
            udids
                .iter()
                .map(|u| plist::Value::String((*u).to_string()))
                .collect(),
        ),
    );
    let exp = SystemTime::now() + Duration::from_secs(30 * 86_400);
    pl.insert(
        "ExpirationDate".into(),
        plist::Value::Date(plist::Date::from(exp)),
    );
    let mut xml = Vec::new();
    plist::Value::Dictionary(pl)
        .to_writer_xml(&mut xml)
        .unwrap();
    xcloom_test_support::cms_signed_data(&xml)
}

async fn start_mock_asc(state: Arc<Mutex<MockAscState>>) -> String {
    let s1 = state.clone();
    let s2 = state.clone();
    let s3 = state.clone();
    let s4 = state.clone();
    let s5 = state.clone();
    let s6 = state.clone();
    let s7 = state.clone();
    let s8 = state.clone();

    let app = Router::new()
        .route(
            "/v1/certificates",
            get(move || {
                let st = s1.lock().unwrap();
                let cert_b64 = B64_STD.encode(&st.cert_der);
                let body = json!({
                    "data": [{
                        "id": st.cert_id,
                        "type": "certificates",
                        "attributes": {
                            "certificateType": "IOS_DEVELOPMENT",
                            "displayName": "Apple Development: Test",
                            "serialNumber": "01",
                            "expirationDate": "2035-01-01T00:00:00.000+0000",
                            "certificateContent": cert_b64,
                        }
                    }]
                });
                async move { Json(body) }
            }),
        )
        .route(
            "/v1/devices",
            get(move || {
                let st = s2.lock().unwrap();
                let data: Vec<Value> = st
                    .devices
                    .iter()
                    .map(|(id, udid, name)| {
                        json!({
                            "id": id,
                            "type": "devices",
                            "attributes": {
                                "name": name,
                                "udid": udid,
                                "platform": "IOS",
                                "deviceClass": "IPHONE",
                                "status": "ENABLED",
                            }
                        })
                    })
                    .collect();
                async move { Json(json!({ "data": data })) }
            })
            .post(move |Json(payload): Json<Value>| {
                let mut st = s3.lock().unwrap();
                st.writes.push("POST /v1/devices".into());
                st.next_id += 1;
                let id = format!("DEV{}", st.next_id);
                let udid = payload["data"]["attributes"]["udid"]
                    .as_str()
                    .unwrap_or("")
                    .to_string();
                let name = payload["data"]["attributes"]["name"]
                    .as_str()
                    .unwrap_or("")
                    .to_string();
                st.devices.push((id.clone(), udid.clone(), name.clone()));
                let body = json!({
                    "data": {
                        "id": id,
                        "type": "devices",
                        "attributes": {
                            "name": name,
                            "udid": udid,
                            "platform": "IOS",
                            "deviceClass": "IPHONE",
                            "status": "ENABLED",
                        }
                    }
                });
                async move { Json(body) }
            }),
        )
        .route(
            "/v1/bundleIds",
            get(move || {
                let st = s4.lock().unwrap();
                let data: Vec<Value> = st
                    .bundle_ids
                    .iter()
                    .map(|(ident, id)| {
                        json!({
                            "id": id,
                            "type": "bundleIds",
                            "attributes": {
                                "identifier": ident,
                                "name": ident,
                                "platform": "IOS",
                                "seedId": st.team_id,
                            }
                        })
                    })
                    .collect();
                async move { Json(json!({ "data": data })) }
            })
            .post(move |Json(payload): Json<Value>| {
                let mut st = s5.lock().unwrap();
                let ident = payload["data"]["attributes"]["identifier"]
                    .as_str()
                    .unwrap_or("")
                    .to_string();
                st.writes.push(format!("POST /v1/bundleIds {ident}"));
                st.next_id += 1;
                let id = format!("BID{}", st.next_id);
                let team = st.team_id.clone();
                st.bundle_ids.insert(ident.clone(), id.clone());
                let body = json!({
                    "data": {
                        "id": id,
                        "type": "bundleIds",
                        "attributes": {
                            "identifier": ident,
                            "name": ident,
                            "platform": "IOS",
                            "seedId": team,
                        }
                    }
                });
                async move { Json(body) }
            }),
        )
        .route(
            "/v1/bundleIds/{id}/bundleIdCapabilities",
            get(move |AxumPath(id): AxumPath<String>| {
                let st = s6.lock().unwrap();
                let caps: Vec<Value> = st
                    .capabilities
                    .get(&id)
                    .into_iter()
                    .flatten()
                    .map(|c| {
                        json!({
                            "id": format!("{id}_{c}"),
                            "type": "bundleIdCapabilities",
                            "attributes": { "capabilityType": c }
                        })
                    })
                    .collect();
                async move { Json(json!({ "data": caps })) }
            }),
        )
        .route(
            "/v1/bundleIdCapabilities",
            post(move |Json(payload): Json<Value>| {
                let mut st = s7.lock().unwrap();
                let bid_id = payload["data"]["relationships"]["bundleId"]["data"]["id"]
                    .as_str()
                    .unwrap_or("")
                    .to_string();
                let cap = payload["data"]["attributes"]["capabilityType"]
                    .as_str()
                    .unwrap_or("")
                    .to_string();
                st.writes
                    .push(format!("POST /v1/bundleIdCapabilities {bid_id}:{cap}"));
                st.capabilities
                    .entry(bid_id.clone())
                    .or_default()
                    .insert(cap.clone());
                let body = json!({
                    "data": {
                        "id": format!("{bid_id}_{cap}"),
                        "type": "bundleIdCapabilities",
                        "attributes": { "capabilityType": cap }
                    }
                });
                async move { Json(body) }
            }),
        )
        .route(
            "/v1/profiles",
            get(move || {
                let st = state.lock().unwrap();
                let data: Vec<Value> = st
                    .profiles
                    .iter()
                    .map(|(id, name, raw)| {
                        json!({
                            "id": id,
                            "type": "profiles",
                            "attributes": {
                                "name": name,
                                "uuid": format!("UUID-{id}"),
                                "profileType": "IOS_APP_DEVELOPMENT",
                                "profileState": "ACTIVE",
                                "profileContent": B64_STD.encode(raw),
                            }
                        })
                    })
                    .collect();
                async move { Json(json!({ "data": data })) }
            })
            .post(move |Json(payload): Json<Value>| {
                let mut st = s8.lock().unwrap();
                let name = payload["data"]["attributes"]["name"]
                    .as_str()
                    .unwrap_or("")
                    .to_string();
                let bid_id = payload["data"]["relationships"]["bundleId"]["data"]["id"]
                    .as_str()
                    .unwrap_or("")
                    .to_string();
                let ident = st
                    .bundle_ids
                    .iter()
                    .find_map(|(k, v)| (v == &bid_id).then_some(k.clone()))
                    .unwrap_or_else(|| "com.unknown".to_string());
                st.writes.push(format!("POST /v1/profiles {ident}"));
                st.next_id += 1;
                let id = format!("PROF{}", st.next_id);
                let udids: Vec<String> = st.devices.iter().map(|(_, u, _)| u.clone()).collect();
                let udid_refs: Vec<&str> = udids.iter().map(String::as_str).collect();
                let caps = st.capabilities.get(&bid_id).cloned().unwrap_or_default();
                let raw =
                    build_mock_dev_profile(&st.team_id, &ident, &st.cert_der, &udid_refs, &caps);
                st.profiles.push((id.clone(), name.clone(), raw.clone()));
                let body = json!({
                    "data": {
                        "id": id,
                        "type": "profiles",
                        "attributes": {
                            "name": name,
                            "uuid": format!("UUID-{id}"),
                            "profileType": "IOS_APP_DEVELOPMENT",
                            "profileState": "ACTIVE",
                            "profileContent": B64_STD.encode(&raw),
                        }
                    }
                });
                async move { Json(body) }
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

fn write_demo_repo(repo: &Path) {
    fs::create_dir_all(repo.join("Sources")).unwrap();
    fs::create_dir_all(repo.join("Widget")).unwrap();
    fs::write(repo.join("Sources/App.swift"), "struct SkyApp {}\n").unwrap();
    fs::write(repo.join("Widget/Widget.swift"), "struct SkyWidget {}\n").unwrap();
    fs::write(
        repo.join("App.entitlements"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>com.apple.security.application-groups</key>
  <array><string>group.com.acme.sky</string></array>
  <key>com.apple.developer.icloud-container-identifiers</key>
  <array><string>iCloud.com.acme.sky</string></array>
  <key>com.apple.developer.associated-domains</key>
  <array><string>applinks:sky.acme.com</string></array>
  <key>com.apple.developer.applesignin</key>
  <array><string>Default</string></array>
  <key>aps-environment</key>
  <string>development</string>
</dict></plist>"#,
    )
    .unwrap();
    fs::write(
        repo.join("Widget.entitlements"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>com.apple.security.application-groups</key>
  <array><string>group.com.acme.sky</string></array>
</dict></plist>"#,
    )
    .unwrap();
    fs::write(
        repo.join("project.yml"),
        r#"name: Sky
targets:
  Sky:
    type: application
    platform: iOS
    deploymentTarget: "17.0"
    sources: [Sources]
    dependencies:
      - target: SkyWidgets
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: com.acme.sky
        DEVELOPMENT_TEAM: TEAM123456
        CODE_SIGN_ENTITLEMENTS: App.entitlements
  SkyWidgets:
    type: app-extension
    platform: iOS
    deploymentTarget: "17.0"
    sources: [Widget]
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: com.acme.sky.widgets
        CODE_SIGN_ENTITLEMENTS: Widget.entitlements
"#,
    )
    .unwrap();
}

#[test]
fn provision_cli_requires_bundle_id_or_dev_for_and_defaults_profile_type() {
    let parsed_empty = Cli::try_parse_from(["xcloom", "provision"]).unwrap();
    let crate::Commands::Provision(p_empty) = parsed_empty.cmd else {
        panic!("expected Provision");
    };
    let ProvisionArgs {
        bundle_ids,
        dev_for,
        scheme,
        bundle_id_suffix,
        profile_type,
        ..
    } = *p_empty;
    let err = resolve_provision_inputs(ProvisionInputParams {
        bundle_ids,
        dev_for,
        scheme,
        bundle_id_suffix,
        profile_type,
        has_asc_api_credentials: true,
        ..Default::default()
    })
    .err()
    .expect("missing both --bundle-id and --dev-for must error");
    assert!(
        err.to_string().contains("--bundle-id") && err.to_string().contains("--dev-for"),
        "{err:#}"
    );

    // Combining --bundle-id and --dev-for is rejected cleanly.
    let err_both = resolve_provision_inputs(ProvisionInputParams {
        bundle_ids: vec!["com.acme.sky".into()],
        dev_for: Some(PathBuf::from(".")),
        has_asc_api_credentials: true,
        ..Default::default()
    })
    .err()
    .expect("combining --bundle-id and --dev-for must error");
    assert!(
        err_both.to_string().contains("cannot be combined"),
        "{err_both:#}"
    );

    // --dev-for defaults profile-type to ios-app-development.
    let td = TempDir::new().unwrap();
    write_demo_repo(td.path());
    let resolved = resolve_provision_inputs(ProvisionInputParams {
        dev_for: Some(td.path().to_path_buf()),
        has_asc_api_credentials: true,
        ..Default::default()
    })
    .unwrap();
    assert_eq!(
        resolved.prov_opts.request.profile_type,
        AscProfileType::IosAppDevelopment
    );
    assert_eq!(
        resolved.prov_opts.request.bundle_ids,
        vec!["com.acme.sky.dev", "com.acme.sky.dev.widgets"]
    );
    assert_eq!(
        resolved.prov_opts.request.team_id.as_deref(),
        Some("TEAM123456")
    );
}

#[tokio::test]
async fn provision_dev_for_dry_run_and_live_mocked_asc_sync() {
    let td = TempDir::new().unwrap();
    let repo = td.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    write_demo_repo(&repo);

    let cache_dir = td.path().join("prov-cache");
    let asc_key = CodeSignPrivateKey::generate_p256();
    let p8_path = td.path().join("AuthKey_DEV4.p8");
    fs::write(&p8_path, asc_key.to_pkcs8_pem().unwrap().as_bytes()).unwrap();
    let creds = AscCredentials {
        key_id: "DEV4".into(),
        issuer_id: "11111111-2222-3333-4444-555555555555".into(),
        p8_path,
    };

    // Fast P-256 signing key + self-signed cert with matching OU so SPKI reuse runs without RSA keygen.
    let sign_key = CodeSignPrivateKey::generate_p256();
    let key_pem_path = td.path().join("dev.key.pem");
    fs::write(&key_pem_path, sign_key.to_pkcs8_pem().unwrap().as_bytes()).unwrap();
    let cert_der = build_self_signed_x509_cert_with_ou_der(
        &sign_key,
        1,
        "Apple Development: Unit",
        "TEAM123456",
        "US",
        -3600,
        365 * 86_400,
    )
    .unwrap();

    let state = Arc::new(Mutex::new(MockAscState {
        cert_id: "CERT_DEV_1".into(),
        cert_der,
        team_id: "TEAM123456".into(),
        ..Default::default()
    }));
    let base_url = start_mock_asc(state.clone()).await;

    let resolved = resolve_provision_inputs(ProvisionInputParams {
        dev_for: Some(repo.clone()),
        devices: vec!["00008140-000A1B2C3D4E5F99:QA Phone".into()],
        keys: vec![key_pem_path.clone()],
        cache_dir: Some(cache_dir.clone()),
        has_asc_api_credentials: true,
        ..Default::default()
    })
    .unwrap();

    let client = AscUploadClient::new(creds, Some(base_url), 4).unwrap();

    // 1. Dry-run makes zero writes, plans main + .appex .dev bundle IDs, capabilities, device registration,
    //    emits the irreversible annual device quota warning, and includes all 6 manual_checklist categories.
    let mut plan = client
        .plan_signing_assets(&resolved.prov_opts)
        .await
        .unwrap();
    plan.dev_discovery = resolved.dev_discovery.clone();
    plan.manual_checklist = resolved.manual_checklist.clone();

    assert!(
        state.lock().unwrap().writes.is_empty(),
        "dry-run must perform zero ASC writes: {:?}",
        state.lock().unwrap().writes
    );
    assert!(
        !cache_dir.exists(),
        "dry-run must not create or mutate local cache directory {}",
        cache_dir.display()
    );
    assert!(plan
        .changes
        .iter()
        .any(|c| c.action == "create_bundle_id" && c.target == "com.acme.sky.dev"));
    assert!(plan
        .changes
        .iter()
        .any(|c| c.action == "create_bundle_id" && c.target == "com.acme.sky.dev.widgets"));
    for cap in [
        "com.acme.sky.dev:APP_GROUPS",
        "com.acme.sky.dev:ICLOUD",
        "com.acme.sky.dev:ASSOCIATED_DOMAINS",
        "com.acme.sky.dev:APPLE_ID_AUTH",
        "com.acme.sky.dev:PUSH_NOTIFICATIONS",
        "com.acme.sky.dev.widgets:APP_GROUPS",
    ] {
        assert!(
            plan.changes
                .iter()
                .any(|c| c.action == "enable_capability" && c.target == cap),
            "missing planned capability {cap} in {:?}",
            plan.changes
        );
    }
    assert!(plan
        .warnings
        .iter()
        .any(|w| w.contains("100 devices") && w.contains("00008140-000A1B2C3D4E5F99")));
    let plan_txt = format_provision_plan(&plan);
    assert!(
        plan_txt.contains("com.acme.sky -> com.acme.sky.dev"),
        "{plan_txt}"
    );
    assert!(plan_txt.contains("Manual checklist"), "{plan_txt}");
    assert!(plan_txt.contains("100 devices"), "{plan_txt}");

    let cats: Vec<&str> = plan
        .manual_checklist
        .iter()
        .map(|m| m.category.as_str())
        .collect();
    assert_eq!(
        cats,
        vec![
            "app_groups",
            "icloud_containers",
            "associated_domains",
            "sign_in_with_apple",
            "push_notifications",
            "free_apple_id_account",
        ]
    );

    // 2. Live sync executes ASC calls, registers device with quota warning, enables capabilities,
    //    and caches both .dev profiles under `<cache_dir>/TEAM123456/`.
    let mut assets = client
        .ensure_signing_assets_with_options(&resolved.prov_opts)
        .await
        .unwrap();
    assets.dev_discovery = resolved.dev_discovery.clone();
    assets.manual_checklist = resolved.manual_checklist.clone();

    assert_eq!(assets.team_id, "TEAM123456");
    assert!(assets.reused_existing_cert);
    assert!(assets
        .profiles_by_bundle_id
        .contains_key("com.acme.sky.dev"));
    assert!(assets
        .profiles_by_bundle_id
        .contains_key("com.acme.sky.dev.widgets"));
    assert!(assets.profiles_by_bundle_id["com.acme.sky.dev"].is_file());
    assert!(assets.profiles_by_bundle_id["com.acme.sky.dev.widgets"].is_file());
    assert!(assets
        .warnings
        .iter()
        .any(|w| w.contains("100 devices") && w.contains("00008140-000A1B2C3D4E5F99")));
    assert_eq!(
        assets.synced_capabilities_by_bundle_id["com.acme.sky.dev.widgets"],
        vec!["APP_GROUPS".to_string()]
    );
    let main_caps = &assets.synced_capabilities_by_bundle_id["com.acme.sky.dev"];
    for needed in [
        "APP_GROUPS",
        "APPLE_ID_AUTH",
        "ASSOCIATED_DOMAINS",
        "ICLOUD",
        "PUSH_NOTIFICATIONS",
    ] {
        assert!(
            main_caps.iter().any(|c| c == needed),
            "missing synced cap {needed}: {main_caps:?}"
        );
    }

    // 3. Re-running with the same inputs is idempotent: cache hit, zero new writes, zero new-device warning.
    let writes_before = state.lock().unwrap().writes.len();
    let second = client
        .ensure_signing_assets_with_options(&resolved.prov_opts)
        .await
        .unwrap();
    assert!(second.cache_hit);
    assert_eq!(state.lock().unwrap().writes.len(), writes_before);
    assert!(second.warnings.is_empty());
}

#[test]
fn provision_dev_for_macos_app_defaults_to_mac_app_development() {
    let td = TempDir::new().unwrap();
    let app = td.path().join("DesktopDemo.app");
    let contents = app.join("Contents");
    fs::create_dir_all(&contents).unwrap();
    fs::write(
        contents.join("Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>com.acme.desktop</string>
  <key>CFBundleExecutable</key><string>DesktopDemo</string>
</dict></plist>"#,
    )
    .unwrap();
    let resolved = resolve_provision_inputs(ProvisionInputParams {
        dev_for: Some(app),
        has_asc_api_credentials: true,
        ..Default::default()
    })
    .unwrap();
    assert_eq!(
        resolved.prov_opts.request.profile_type,
        AscProfileType::MacAppDevelopment
    );
    assert_eq!(
        resolved.prov_opts.request.bundle_ids,
        vec!["com.acme.desktop.dev"]
    );
}
