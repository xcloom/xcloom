use crate::{
    bump_patch_marketing_version, format_closed_train_hint, is_closed_train_error,
    is_transient_asc_error, AscUploadClient, UploadReceipt,
};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct WaitForBuildOptions {
    pub build_upload_id: Option<String>,
    pub app_id_or_bundle_id: Option<String>,
    pub short_version: Option<String>,
    pub build_version: Option<String>,
    pub timeout: Duration,
    pub poll_interval: Duration,
}

impl Default for WaitForBuildOptions {
    fn default() -> Self {
        Self {
            build_upload_id: None,
            app_id_or_bundle_id: None,
            short_version: None,
            build_version: None,
            timeout: Duration::from_secs(900),
            poll_interval: Duration::from_secs(5),
        }
    }
}

/// Release actions that make a declaration to Apple on the user's behalf.
/// Every field defaults to "do nothing"; callers set them only from explicit user input.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TestFlightReleaseOptions {
    /// Export compliance answer for `usesNonExemptEncryption` on the build. `None` leaves it
    /// unanswered (App Store Connect then asks for it before the build can be tested externally).
    pub uses_non_exempt_encryption: Option<bool>,
    /// Submit the build to TestFlight Beta App Review (`POST /v1/betaAppReviewSubmissions`).
    pub submit_beta_review: bool,
}

impl TestFlightReleaseOptions {
    /// True when any action needs the processed build id.
    pub fn needs_processed_build(&self) -> bool {
        self.uses_non_exempt_encryption.is_some() || self.submit_beta_review
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessedBuild {
    pub build_id: String,
    pub version: String,
    pub processing_state: String,
    pub upload_state: Option<String>,
    pub elapsed_ms: u128,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BetaGroupInfo {
    pub id: String,
    pub name: String,
    pub is_internal_group: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PostUploadSummary {
    pub build: ProcessedBuild,
    pub localization_id: Option<String>,
    pub assigned_beta_groups: Vec<BetaGroupInfo>,
    /// Value sent for `usesNonExemptEncryption`, if the user asked to declare it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uses_non_exempt_encryption: Option<bool>,
    /// `betaAppReviewSubmissions` id, if the user asked to submit for Beta App Review.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub beta_review_submission_id: Option<String>,
}

/// Consecutive transient poll failures (each already retried with backoff) tolerated before giving up.
const MAX_CONSECUTIVE_TRANSIENT_POLL_ERRORS: u32 = 30;

fn extract_upload_errors(state_obj: &serde_json::Value) -> String {
    let Some(errs) = state_obj["errors"].as_array() else {
        return String::new();
    };
    let parts: Vec<String> = errs
        .iter()
        .map(|e| {
            let code = e["code"].as_str().unwrap_or("ERR");
            let desc = e["description"]
                .as_str()
                .or_else(|| e["detail"].as_str())
                .unwrap_or("unknown validation failure");
            format!("[{code}] {desc}")
        })
        .collect();
    parts.join("; ")
}

#[derive(Default)]
struct PollState {
    known_build_id: Option<String>,
    inferred_build_ver: Option<String>,
    inferred_short_ver: Option<String>,
    last_upload_state: Option<String>,
}

impl AscUploadClient {
    async fn resolve_app_id(&self, app_id_or_bundle_id: &str) -> Result<String> {
        let trimmed = app_id_or_bundle_id.trim();
        if trimmed.is_empty() {
            bail!("app_id_or_bundle_id cannot be empty");
        }
        if trimmed.chars().all(|c| c.is_ascii_digit()) {
            Ok(trimmed.to_string())
        } else {
            self.lookup_app_id(trimmed).await
        }
    }

    /// Look up the most recent `builds` record for `(app_id, build_version, optional short_version)`.
    pub async fn find_build(
        &self,
        app_id_or_bundle_id: &str,
        build_version: Option<&str>,
        short_version: Option<&str>,
    ) -> Result<Option<(String, String, String)>> {
        let app_id = self.resolve_app_id(app_id_or_bundle_id).await?;
        let mut query = vec![
            ("filter[app]", app_id),
            ("sort", "-uploadedDate".to_string()),
            ("limit", "5".to_string()),
        ];
        if let Some(bv) = build_version.filter(|s| !s.is_empty()) {
            query.push(("filter[version]", bv.to_string()));
        }
        if let Some(sv) = short_version.filter(|s| !s.is_empty()) {
            query.push(("filter[preReleaseVersion.version]", sv.to_string()));
        }
        let body = self.get_json("/v1/builds", &query).await?;
        let Some(first) = body["data"].as_array().and_then(|a| a.first()) else {
            return Ok(None);
        };
        let id = first["id"].as_str().unwrap_or("").to_string();
        if id.is_empty() {
            return Ok(None);
        }
        let ver = first["attributes"]["version"]
            .as_str()
            .unwrap_or("")
            .to_string();
        let pstate = first["attributes"]["processingState"]
            .as_str()
            .unwrap_or("PROCESSING")
            .to_string();
        Ok(Some((id, ver, pstate)))
    }

    /// One poll round. `Ok(Some(_))` = processed, `Ok(None)` = keep waiting.
    async fn poll_build_once(
        &self,
        opts: &WaitForBuildOptions,
        resolved_app_id: Option<&str>,
        st: &mut PollState,
        t0: Instant,
    ) -> Result<Option<ProcessedBuild>> {
        // 1. Poll `buildUploads/{id}` until the linked `build` appears or state reaches `COMPLETE` / `FAILED`
        if st.known_build_id.is_none() {
            if let Some(ref bu_id) = opts.build_upload_id {
                let body = self
                    .get_json(
                        &format!("/v1/buildUploads/{bu_id}"),
                        &[("include", "build".to_string())],
                    )
                    .await?;
                let data = &body["data"];
                let state_obj = &data["attributes"]["state"];
                let u_state = state_obj["state"]
                    .as_str()
                    .unwrap_or("PROCESSING")
                    .to_string();
                if u_state == "FAILED" {
                    let detail = extract_upload_errors(state_obj);
                    bail!(
                        "ASC buildUpload {bu_id} failed validation: {}",
                        if detail.is_empty() {
                            state_obj.to_string()
                        } else {
                            detail
                        }
                    );
                }
                if st.inferred_build_ver.is_none() {
                    st.inferred_build_ver = data["attributes"]["cfBundleVersion"]
                        .as_str()
                        .map(|s| s.to_string());
                }
                if st.inferred_short_ver.is_none() {
                    st.inferred_short_ver = data["attributes"]["cfBundleShortVersionString"]
                        .as_str()
                        .map(|s| s.to_string());
                }
                if let Some(bid) = data["relationships"]["build"]["data"]["id"].as_str()
                    && !bid.is_empty()
                {
                    st.known_build_id = Some(bid.to_string());
                }
                st.last_upload_state = Some(u_state.clone());

                if st.known_build_id.is_none()
                    && u_state == "COMPLETE"
                    && let Some(aid) = resolved_app_id
                    && let Some((bid, _, _)) = self
                        .find_build(
                            aid,
                            st.inferred_build_ver.as_deref(),
                            st.inferred_short_ver.as_deref(),
                        )
                        .await?
                {
                    st.known_build_id = Some(bid);
                }
            } else if let Some(aid) = resolved_app_id
                && let Some((bid, ver, pstate)) = self
                    .find_build(
                        aid,
                        st.inferred_build_ver.as_deref(),
                        st.inferred_short_ver.as_deref(),
                    )
                    .await?
            {
                if pstate == "VALID" {
                    return Ok(Some(ProcessedBuild {
                        build_id: bid,
                        version: ver,
                        processing_state: pstate,
                        upload_state: st.last_upload_state.clone(),
                        elapsed_ms: t0.elapsed().as_millis(),
                    }));
                }
                if pstate == "FAILED" || pstate == "INVALID" {
                    bail!("ASC build {bid} failed processing with state {pstate}");
                }
                st.known_build_id = Some(bid);
            }
        }

        // 2. Poll `GET /v1/builds/{build_id}` until `processingState == "VALID"`
        if let Some(bid) = st.known_build_id.clone() {
            let b_body = self.get_json(&format!("/v1/builds/{bid}"), &[]).await?;
            let ver = b_body["data"]["attributes"]["version"]
                .as_str()
                .or(st.inferred_build_ver.as_deref())
                .unwrap_or("")
                .to_string();
            let pstate = b_body["data"]["attributes"]["processingState"]
                .as_str()
                .unwrap_or("PROCESSING")
                .to_string();
            match pstate.as_str() {
                "VALID" => {
                    return Ok(Some(ProcessedBuild {
                        build_id: bid,
                        version: ver,
                        processing_state: pstate,
                        upload_state: st.last_upload_state.clone(),
                        elapsed_ms: t0.elapsed().as_millis(),
                    }));
                }
                "FAILED" | "INVALID" => {
                    bail!("ASC build {bid} failed processing with state {pstate}");
                }
                _ => {}
            }
        }
        Ok(None)
    }

    /// Poll `GET /v1/buildUploads/{id}` and `GET /v1/builds/{id}` (or `/v1/builds?filter[...]`) until
    /// App Store Connect finishes processing (`processingState == "VALID"`), bailing immediately on
    /// validation failure (`FAILED` / `INVALID`). Transient failures (`429`, `5xx`, timeouts) are
    /// retried per request and then tolerated across poll rounds until the deadline.
    pub async fn wait_for_build_processing(
        &self,
        opts: &WaitForBuildOptions,
    ) -> Result<ProcessedBuild> {
        if opts.build_upload_id.is_none() && opts.app_id_or_bundle_id.is_none() {
            bail!(
                "wait_for_build_processing requires either build_upload_id or app_id_or_bundle_id"
            );
        }
        let t0 = Instant::now();
        let deadline = t0 + opts.timeout;
        let step = opts.poll_interval.max(Duration::from_millis(1));

        let resolved_app_id = match opts.app_id_or_bundle_id.as_deref() {
            Some(app_arg) if !app_arg.trim().is_empty() => {
                Some(self.resolve_app_id(app_arg).await?)
            }
            _ => None,
        };

        let mut st = PollState {
            inferred_build_ver: opts.build_version.clone(),
            inferred_short_ver: opts.short_version.clone(),
            ..Default::default()
        };
        let mut consecutive_transient = 0u32;
        let mut last_transient: Option<anyhow::Error> = None;

        loop {
            match self
                .poll_build_once(opts, resolved_app_id.as_deref(), &mut st, t0)
                .await
            {
                Ok(Some(done)) => return Ok(done),
                Ok(None) => consecutive_transient = 0,
                Err(e) if is_transient_asc_error(&e) => {
                    consecutive_transient += 1;
                    if consecutive_transient > MAX_CONSECUTIVE_TRANSIENT_POLL_ERRORS {
                        return Err(e.context(format!(
                            "giving up after {consecutive_transient} consecutive transient App Store Connect errors while waiting for build processing"
                        )));
                    }
                    last_transient = Some(e);
                }
                Err(e) => return Err(e),
            }

            let now = Instant::now();
            if now >= deadline {
                let last = last_transient
                    .map(|e| format!("; last transient error: {e:#}"))
                    .unwrap_or_default();
                bail!(
                    "timed out after {:?} waiting for App Store Connect build processing (upload_state={:?}, build_id={:?}){last}",
                    opts.timeout,
                    st.last_upload_state,
                    st.known_build_id
                );
            }
            let rem = deadline.saturating_duration_since(now);
            self.sleep(step.min(rem)).await;
        }
    }

    /// Set TestFlight "What to Test" (`whatsNew`) localization via `POST` or `PATCH /v1/betaBuildLocalizations`.
    pub async fn set_build_whats_new(
        &self,
        build_id: &str,
        locale: &str,
        whats_new: &str,
    ) -> Result<String> {
        let eff_locale = if locale.trim().is_empty() {
            "en-US"
        } else {
            locale.trim()
        };

        let existing = self
            .get_all_pages(
                "/v1/betaBuildLocalizations",
                &[
                    ("filter[build]", build_id.to_string()),
                    ("limit", "50".to_string()),
                ],
            )
            .await?;

        if let Some(found) = existing
            .iter()
            .find(|item| item["attributes"]["locale"].as_str() == Some(eff_locale))
            && let Some(loc_id) = found["id"].as_str()
        {
            let patch_payload = json!({
                "data": {
                    "type": "betaBuildLocalizations",
                    "id": loc_id,
                    "attributes": {
                        "whatsNew": whats_new,
                    }
                }
            });
            let patched = self
                .patch_json(
                    &format!("/v1/betaBuildLocalizations/{loc_id}"),
                    &patch_payload,
                )
                .await?;
            return Ok(patched["data"]["id"].as_str().unwrap_or(loc_id).to_string());
        }

        let create_payload = json!({
            "data": {
                "type": "betaBuildLocalizations",
                "attributes": {
                    "locale": eff_locale,
                    "whatsNew": whats_new,
                },
                "relationships": {
                    "build": {
                        "data": {
                            "type": "builds",
                            "id": build_id,
                        }
                    }
                }
            }
        });
        let created = self
            .post_json("/v1/betaBuildLocalizations", &create_payload)
            .await?;
        Ok(created["data"]["id"].as_str().unwrap_or("").to_string())
    }

    pub async fn list_beta_groups(&self, app_id_or_bundle_id: &str) -> Result<Vec<BetaGroupInfo>> {
        let app_id = self.resolve_app_id(app_id_or_bundle_id).await?;
        let items = self
            .get_all_pages(
                "/v1/betaGroups",
                &[("filter[app]", app_id), ("limit", "200".to_string())],
            )
            .await?;
        Ok(items
            .iter()
            .filter_map(|item| {
                let id = item["id"].as_str()?.to_string();
                let name = item["attributes"]["name"]
                    .as_str()
                    .unwrap_or("")
                    .to_string();
                let is_internal_group = item["attributes"]["isInternalGroup"]
                    .as_bool()
                    .unwrap_or(false);
                Some(BetaGroupInfo {
                    id,
                    name,
                    is_internal_group,
                })
            })
            .collect())
    }

    /// Assign a processed build to one or more TestFlight internal/external Beta Groups
    /// (`POST /v1/betaGroups/{id}/relationships/builds`). Accepts either group names or group IDs!
    pub async fn assign_build_to_beta_groups(
        &self,
        build_id: &str,
        app_id_or_bundle_id: Option<&str>,
        groups: &[String],
    ) -> Result<Vec<BetaGroupInfo>> {
        let cleaned: Vec<String> = groups
            .iter()
            .flat_map(|g| g.split(','))
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if cleaned.is_empty() {
            return Ok(Vec::new());
        }

        let catalog = if let Some(app_arg) = app_id_or_bundle_id.filter(|s| !s.trim().is_empty()) {
            self.list_beta_groups(app_arg).await?
        } else {
            Vec::new()
        };

        let mut assigned = Vec::with_capacity(cleaned.len());
        for target in &cleaned {
            let resolved = if let Some(exact) = catalog
                .iter()
                .find(|g| g.id == *target || g.name == *target)
            {
                exact.clone()
            } else if let Some(ci) = catalog.iter().find(|g| g.name.eq_ignore_ascii_case(target)) {
                ci.clone()
            } else if catalog.is_empty() {
                BetaGroupInfo {
                    id: target.clone(),
                    name: target.clone(),
                    is_internal_group: false,
                }
            } else {
                let known: Vec<&str> = catalog.iter().map(|g| g.name.as_str()).collect();
                bail!(
                    "TestFlight beta group '{}' not found (available groups: {:?})",
                    target,
                    known
                );
            };

            let payload = json!({
                "data": [
                    {
                        "type": "builds",
                        "id": build_id,
                    }
                ]
            });
            self.post_json_or_empty(
                &format!("/v1/betaGroups/{}/relationships/builds", resolved.id),
                &payload,
            )
            .await?;
            assigned.push(resolved);
        }
        Ok(assigned)
    }

    /// Answer the export compliance question for a build (`PATCH /v1/builds/{id}` with
    /// `usesNonExemptEncryption`). This is a legal declaration: call it only with a value the
    /// user explicitly provided.
    pub async fn set_uses_non_exempt_encryption(
        &self,
        build_id: &str,
        uses_encryption: bool,
    ) -> Result<()> {
        let payload = json!({
            "data": {
                "type": "builds",
                "id": build_id,
                "attributes": {
                    "usesNonExemptEncryption": uses_encryption,
                }
            }
        });
        let _ = self
            .patch_json(&format!("/v1/builds/{build_id}"), &payload)
            .await?;
        Ok(())
    }

    /// Submit a build for external TestFlight Beta App Review (`POST /v1/betaAppReviewSubmissions`).
    /// Every failure is returned to the caller.
    pub async fn submit_for_beta_review(&self, build_id: &str) -> Result<Option<String>> {
        let payload = json!({
            "data": {
                "type": "betaAppReviewSubmissions",
                "relationships": {
                    "build": {
                        "data": {
                            "type": "builds",
                            "id": build_id,
                        }
                    }
                }
            }
        });
        let body = self
            .post_json("/v1/betaAppReviewSubmissions", &payload)
            .await?;
        Ok(body["data"]["id"].as_str().map(|s| s.to_string()))
    }

    /// Complete the TestFlight post-upload pipeline: wait for `VALID` processing, then (only when
    /// requested) declare `usesNonExemptEncryption`, set `whatsNew`, assign beta groups, and (only
    /// when requested) submit for Beta App Review. Every step's error is returned.
    pub async fn complete_testflight_post_upload(
        &self,
        wait_opts: &WaitForBuildOptions,
        whats_new: Option<&str>,
        locale: &str,
        groups: &[String],
        release: &TestFlightReleaseOptions,
    ) -> Result<PostUploadSummary> {
        let build = self.wait_for_build_processing(wait_opts).await?;
        if let Some(value) = release.uses_non_exempt_encryption {
            self.set_uses_non_exempt_encryption(&build.build_id, value)
                .await
                .context("declaring usesNonExemptEncryption (export compliance)")?;
        }
        let localization_id = match whats_new.map(str::trim).filter(|s| !s.is_empty()) {
            Some(notes) => Some(
                self.set_build_whats_new(&build.build_id, locale, notes)
                    .await?,
            ),
            None => None,
        };
        let assigned_beta_groups = if !groups.is_empty() {
            self.assign_build_to_beta_groups(
                &build.build_id,
                wait_opts.app_id_or_bundle_id.as_deref(),
                groups,
            )
            .await?
        } else {
            Vec::new()
        };
        let beta_review_submission_id = if release.submit_beta_review {
            self.submit_for_beta_review(&build.build_id)
                .await
                .context("submitting the build for TestFlight Beta App Review")?
        } else {
            None
        };

        Ok(PostUploadSummary {
            build,
            localization_id,
            assigned_beta_groups,
            uses_non_exempt_encryption: release.uses_non_exempt_encryption,
            beta_review_submission_id,
        })
    }
}

/// Inputs for a single TestFlight upload (including optional post-upload processing and
/// closed-train auto-bump policy) executed by
/// [`AscUploadClient::upload_testflight_with_closed_train_retry`].
#[derive(Debug, Clone)]
pub struct TestFlightUploadInput<'a> {
    pub app_id_or_bundle_id: &'a str,
    pub short_version: &'a str,
    pub build_version: &'a str,
    pub asc_platform: &'a str,
    pub ipa_path: &'a Path,
    pub ipa_filename: &'a str,
    pub md5_hex: Option<String>,
    pub sha256_hex: Option<String>,
    pub wait_processing: bool,
    pub whats_new: Option<&'a str>,
    pub locale: &'a str,
    pub beta_groups: &'a [String],
    pub release: &'a TestFlightReleaseOptions,
    pub auto_bump_closed_train: bool,
}

impl TestFlightUploadInput<'_> {
    fn needs_post_upload(&self) -> bool {
        self.wait_processing
            || self.whats_new.is_some_and(|s| !s.trim().is_empty())
            || !self.beta_groups.is_empty()
            || self.release.needs_processed_build()
    }
}

/// Output returned by a caller's closed-train repack callback after bumping
/// `CFBundleShortVersionString`, re-signing, and re-running gates.
#[derive(Debug, Clone)]
pub struct RepackedTestFlightIpa<M = ()> {
    pub ipa_path: PathBuf,
    pub md5_hex: Option<String>,
    pub sha256_hex: Option<String>,
    pub metadata: M,
}

/// Result of [`AscUploadClient::upload_testflight_with_closed_train_retry`].
#[derive(Debug, Clone)]
pub struct TestFlightUploadOutcome<M = ()> {
    pub receipt: UploadReceipt,
    pub post_upload: Option<PostUploadSummary>,
    pub final_short_version: String,
    pub auto_bumped_short_version: Option<String>,
    pub repacked_metadata: Option<M>,
}

impl AscUploadClient {
    async fn upload_testflight_once<G>(
        &self,
        input: &TestFlightUploadInput<'_>,
        short_version: &str,
        ipa_path: &Path,
        md5_hex: Option<String>,
        _sha256_hex: Option<String>,
        on_post_upload: &mut G,
    ) -> Result<(UploadReceipt, Option<PostUploadSummary>)>
    where
        G: FnMut(),
    {
        let prep = self
            .prepare_build_upload(
                input.app_id_or_bundle_id,
                short_version,
                input.build_version,
                input.asc_platform,
            )
            .await?;
        let receipt = self
            .upload_ipa_file_with_name(&prep, ipa_path, input.ipa_filename, md5_hex)
            .await?;
        let post_upload = if input.needs_post_upload() {
            on_post_upload();
            let summary = self
                .complete_testflight_post_upload(
                    &WaitForBuildOptions {
                        build_upload_id: Some(receipt.build_upload_id.clone()),
                        app_id_or_bundle_id: Some(input.app_id_or_bundle_id.to_string()),
                        short_version: Some(short_version.to_string()),
                        build_version: Some(input.build_version.to_string()),
                        ..Default::default()
                    },
                    input.whats_new.map(str::trim).filter(|s| !s.is_empty()),
                    input.locale,
                    input.beta_groups,
                    input.release,
                )
                .await?;
            Some(summary)
        } else {
            None
        };
        Ok((receipt, post_upload))
    }

    /// Canonical TestFlight upload flow shared across local worker and remote cluster pipelines:
    /// prepares a build upload, streams the IPA, runs requested post-upload automation, and when
    /// App Store Connect rejects any stage with a closed marketing version train error, attaches
    /// the actionable hint or (when `auto_bump_closed_train` is enabled and `repack` is provided)
    /// bumps the patch version via `repack` and retries the upload once.
    pub async fn upload_testflight_with_closed_train_retry<M, F, G>(
        &self,
        input: TestFlightUploadInput<'_>,
        mut on_post_upload: G,
        repack: Option<F>,
    ) -> Result<TestFlightUploadOutcome<M>>
    where
        F: FnOnce(&str, &str) -> Result<RepackedTestFlightIpa<M>>,
        G: FnMut(),
    {
        match self
            .upload_testflight_once(
                &input,
                input.short_version,
                input.ipa_path,
                input.md5_hex.clone(),
                input.sha256_hex.clone(),
                &mut on_post_upload,
            )
            .await
        {
            Ok((receipt, post_upload)) => Ok(TestFlightUploadOutcome {
                receipt,
                post_upload,
                final_short_version: input.short_version.to_string(),
                auto_bumped_short_version: None,
                repacked_metadata: None,
            }),
            Err(err) if is_closed_train_error(&err) => {
                if !input.auto_bump_closed_train {
                    return Err(err.context(format_closed_train_hint(input.short_version)));
                }
                let Some(repack_fn) = repack else {
                    let hint = format!(
                        "cannot auto-bump closed train '{}' for a prebuilt IPA without an .xcarchive; {}",
                        input.short_version,
                        format_closed_train_hint(input.short_version)
                    );
                    return Err(err.context(hint));
                };
                let next_short =
                    bump_patch_marketing_version(input.short_version).ok_or_else(|| {
                        err.context(format!(
                            "closed App Store Connect train '{}' could not be auto-bumped; {}",
                            input.short_version,
                            format_closed_train_hint(input.short_version)
                        ))
                    })?;
                let repacked = repack_fn(input.short_version, &next_short)?;
                let (receipt, post_upload) = self
                    .upload_testflight_once(
                        &input,
                        &next_short,
                        &repacked.ipa_path,
                        repacked.md5_hex,
                        repacked.sha256_hex,
                        &mut on_post_upload,
                    )
                    .await?;
                Ok(TestFlightUploadOutcome {
                    receipt,
                    post_upload,
                    final_short_version: next_short.clone(),
                    auto_bumped_short_version: Some(next_short),
                    repacked_metadata: Some(repacked.metadata),
                })
            }
            Err(err) => Err(err),
        }
    }
}
