#!/usr/bin/env bash
set -euo pipefail

# Capture secrets into unexported shell-local variables and immediately scrub them
# from the exported environment so neither the installer nor `xcloom build --remote`
# inherits signing passwords, OTA tokens, GitHub tokens, OIDC request tokens, or raw base64 key material.
_xcloom_token="${XCLOOM_TOKEN:-}"
_oidc_req_url="${ACTIONS_ID_TOKEN_REQUEST_URL:-}"
_oidc_req_token="${ACTIONS_ID_TOKEN_REQUEST_TOKEN:-}"
_p12_password="${INPUT_PREVIEW_P12_PASSWORD:-${XCLOOM_P12_PASSWORD:-}}"
_relay_token="${INPUT_PREVIEW_RELAY_TOKEN:-}"
_github_token="${INPUT_GITHUB_TOKEN:-}"
_p12_b64="${INPUT_PREVIEW_P12_BASE64:-}"
_cert_b64="${INPUT_PREVIEW_CERT_BASE64:-}"
_key_b64="${INPUT_PREVIEW_KEY_BASE64:-}"
_profile_b64="${INPUT_PREVIEW_PROFILE_BASE64:-}"
unset XCLOOM_TOKEN ACTIONS_ID_TOKEN_REQUEST_TOKEN XCLOOM_P12_PASSWORD INPUT_PREVIEW_P12_PASSWORD \
      INPUT_PREVIEW_RELAY_TOKEN XCLOOM_OTA_UPLOAD_TOKEN INPUT_GITHUB_TOKEN \
      INPUT_PREVIEW_P12_BASE64 INPUT_PREVIEW_CERT_BASE64 \
      INPUT_PREVIEW_KEY_BASE64 INPUT_PREVIEW_PROFILE_BASE64

# Require an explicit XCLOOM_URL so direct invocations of run.sh never silently forward
# self-hosted credentials or OIDC tokens to hosted cloud. When invoked through action.yml,
# inputs.url provides the default https://cloud.xcloom.dev.
XCLOOM_URL="${XCLOOM_URL:-}"
if [[ -z "${XCLOOM_URL//[[:space:]]/}" ]]; then
  unset _xcloom_token _oidc_req_token _p12_password _relay_token _github_token \
        _p12_b64 _cert_b64 _key_b64 _profile_b64
  echo "::error::Missing required 'url' input (XCLOOM_URL is empty). Use action.yml (which defaults to https://cloud.xcloom.dev) or set XCLOOM_URL explicitly." >&2
  exit 2
fi
export XCLOOM_URL

tmp_installer=""
oidc_tmp_dir=""
work_tmp_dir=""
sign_dir=""
app_out_dir=""
cleanup_app_out_dir=0
cleanup() {
  if [[ -n "$tmp_installer" ]]; then
    rm -f "$tmp_installer"
  fi
  if [[ -n "$oidc_tmp_dir" ]]; then
    rm -rf "$oidc_tmp_dir"
  fi
  if [[ -n "$sign_dir" ]]; then
    rm -rf "$sign_dir"
  fi
  if [[ -n "$work_tmp_dir" ]]; then
    rm -rf "$work_tmp_dir"
  fi
  if [[ "$cleanup_app_out_dir" == "1" && -n "$app_out_dir" ]]; then
    rm -rf "$app_out_dir"
  fi
}
trap cleanup EXIT

case "$INPUT_MODE" in
  build|archive|testflight) ;;
  *)
    echo "::error::Invalid XCLoom mode '$INPUT_MODE' (expected: build, archive, or testflight)" >&2
    exit 2
    ;;
esac

oidc_mode="${INPUT_OIDC:-auto}"
case "$oidc_mode" in
  auto|true|false) ;;
  *)
    echo "::error::Invalid oidc '$oidc_mode' (expected: auto, true, or false)" >&2
    exit 2
    ;;
esac

preview_qr_comment="${INPUT_PREVIEW_QR_COMMENT:-true}"
case "$preview_qr_comment" in
  true|auto|false) ;;
  *)
    echo "::error::Invalid preview-qr-comment '$preview_qr_comment' (expected: true, auto, or false)" >&2
    exit 2
    ;;
esac

xray_mode="${INPUT_XRAY:-auto}"
case "$xray_mode" in
  auto|true|false) ;;
  *)
    echo "::error::Invalid xray '$xray_mode' (expected: auto, true, or false)" >&2
    exit 2
    ;;
esac

preflight_mode="${INPUT_PREFLIGHT:-auto}"
case "$preflight_mode" in
  auto|true|false) ;;
  *)
    echo "::error::Invalid preflight '$preflight_mode' (expected: auto, true, or false)" >&2
    exit 2
    ;;
esac

allow_asc_writes_mode="${INPUT_ALLOW_ASC_WRITES:-auto}"
case "$allow_asc_writes_mode" in
  auto|true|false) ;;
  *)
    echo "::error::Invalid allow-asc-writes '$allow_asc_writes_mode' (expected: auto, true, or false)" >&2
    exit 2
    ;;
esac
use_allow_asc_writes=0
if [[ "$allow_asc_writes_mode" == "true" ]]; then
  use_allow_asc_writes=1
elif [[ "$allow_asc_writes_mode" == "auto" && "$INPUT_MODE" == "testflight" ]]; then
  use_allow_asc_writes=1
fi

# Shared isolated Python helper for safe $GITHUB_OUTPUT emission (random EOF delimiters,
# newline stripping on single-line fields), concise build logging, and hardened preview
# Markdown/HTML sanitization + strict URL/QR validation.
emit_outputs_and_summary() {
  local build_json_file="$1"
  local preview_json_file="${2:-}"
  local summary_md_file="${3:-}"
  python3 -I - "$build_json_file" "$preview_json_file" "$summary_md_file" <<'PY'
import json, os, sys, urllib.parse

build_json_path, preview_json_path, summary_md_path = sys.argv[1], sys.argv[2], sys.argv[3]
gh_output = os.environ.get("GITHUB_OUTPUT", "")

def single_line(v):
    if v is None or isinstance(v, bool):
        return ""
    return str(v).replace("\r", "").replace("\n", "").replace("\x00", "")

def write_github_outputs(pairs):
    if not gh_output:
        return
    out_lines = []
    for key, raw_val in pairs:
        k = single_line(key)
        v = single_line(raw_val)
        tok = os.urandom(12).hex()
        delim = f"__XCLOOM_EOF_{tok}__"
        while delim in v:
            tok = os.urandom(12).hex()
            delim = f"__XCLOOM_EOF_{tok}__"
        out_lines.append(f"{k}<<{delim}\n{v}\n{delim}\n")
    with open(gh_output, "a", encoding="utf-8") as f:
        f.writelines(out_lines)

def sanitize_md_text(val, max_len=120):
    if not isinstance(val, str):
        val = "" if val is None else str(val)
    cleaned = "".join(
        " " if ch in ("\t", "\n", "\r")
        else ("" if (ord(ch) < 0x20 or ord(ch) == 0x7F) else ch)
        for ch in val
    )
    cleaned = " ".join(cleaned.split())
    if len(cleaned) > max_len:
        cleaned = cleaned[:max_len]
    cleaned = cleaned.replace("\\", "\\\\")
    cleaned = cleaned.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    for ch in "`[]()*_~|#":
        cleaned = cleaned.replace(ch, "\\" + ch)
    return cleaned

FORBIDDEN_URL_CHARS = set("`<>()[]\"'\\")

def validate_strict_url(raw, required_prefix, label):
    if not isinstance(raw, str) or not raw:
        raise SystemExit(f"::error::Missing required {label} in preview output")
    if not raw.startswith(required_prefix):
        raise SystemExit(
            f"::error::Invalid {label}: must start with {required_prefix!r}"
        )
    for ch in raw:
        code = ord(ch)
        if code <= 0x20 or code >= 0x7F or ch in FORBIDDEN_URL_CHARS:
            raise SystemExit(
                f"::error::Invalid {label}: contains forbidden character U+{code:04X}"
            )
    parsed = urllib.parse.urlsplit(raw)
    if required_prefix == "https://":
        if parsed.scheme != "https" or not parsed.netloc:
            raise SystemExit(f"::error::Invalid {label}: missing HTTPS host")
    elif required_prefix == "itms-services://":
        if parsed.scheme != "itms-services":
            raise SystemExit(f"::error::Invalid {label}: invalid itms-services URI")
    return raw

ALLOWED_QR_CHARS = {
    " ",
    "\n",
    "\u2580",
    "\u2584",
    "\u2588",
    "\u258c",
    "\u2590",
    "\u2591",
    "\u2592",
    "\u2593",
    "\u25a0",
    "\u25a1",
}

def validate_qr_utf8(raw):
    if not raw:
        return ""
    if not isinstance(raw, str):
        raise SystemExit("::error::Invalid qr_utf8 in preview output")
    qr = raw.rstrip("\n")
    if len(qr) > 32768:
        raise SystemExit("::error::Invalid qr_utf8: exceeds maximum length")
    for ch in qr:
        if ch not in ALLOWED_QR_CHARS:
            raise SystemExit(
                f"::error::Invalid qr_utf8: contains disallowed character U+{ord(ch):04X}"
            )
    return qr

with open(build_json_path, "r", encoding="utf-8") as f:
    bdoc = json.load(f)

build_id = single_line(bdoc.get("build_id") or "")
mac_s = bdoc.get("mac_seconds")
if mac_s is None and isinstance(bdoc.get("extra"), dict):
    mac_s = bdoc["extra"].get("mac_seconds")
hit_rate = bdoc.get("cache_hit_rate")
dl_app_path = single_line(bdoc.get("downloaded_app_path") or "")

summary_bits = [f"status={single_line(bdoc.get('status') or 'unknown')}"]
if build_id:
    summary_bits.insert(0, f"build_id={build_id}")
if isinstance(mac_s, (int, float)) and not isinstance(mac_s, bool):
    summary_bits.append(f"mac_seconds={mac_s:.2f}")
if isinstance(hit_rate, (int, float)) and not isinstance(hit_rate, bool):
    summary_bits.append(f"cache_hit_rate={hit_rate * 100:.1f}%")
if dl_app_path:
    summary_bits.append(f"downloaded_app_path={dl_app_path}")
print("xcloom: " + " ".join(summary_bits))

outputs = [
    ("build-id", build_id),
    ("mac-seconds", "" if (mac_s is None or isinstance(mac_s, bool)) else str(mac_s)),
    ("cache-hit-rate", "" if (hit_rate is None or isinstance(hit_rate, bool)) else str(hit_rate)),
    ("downloaded-app-path", dl_app_path),
]

if not preview_json_path and summary_md_path:
    status_val = single_line(bdoc.get("status") or "unknown")
    safe_status = sanitize_md_text(status_val)
    safe_bid = sanitize_md_text(build_id)
    api_base = os.environ.get("XCLOOM_URL", "").strip().rstrip("/")
    build_link = ""
    if api_base.startswith("https://") and build_id and all(c.isalnum() or c in "-_" for c in build_id):
        build_link = f"{api_base}/builds/{build_id}"
    plain_lines = [
        f"### XCLoom Build · {safe_status.capitalize() if safe_status else 'Completed'}",
        "",
        "| Metric | Value |",
        "| --- | --- |",
    ]
    if safe_bid:
        bid_cell = f"[`{safe_bid}`]({build_link})" if build_link else f"`{safe_bid}`"
        plain_lines.append(f"| Build | {bid_cell} |")
    if isinstance(mac_s, (int, float)) and not isinstance(mac_s, bool):
        plain_lines.append(f"| Mac seconds | `{mac_s:.2f}s` |")
    if isinstance(hit_rate, (int, float)) and not isinstance(hit_rate, bool):
        plain_lines.append(f"| Cache hit rate | `{hit_rate * 100:.1f}%` |")
    plain_lines.append("")
    with open(summary_md_path, "w", encoding="utf-8") as f:
        f.write("\n".join(plain_lines))

if preview_json_path:
    with open(preview_json_path, "r", encoding="utf-8") as f:
        pdoc = json.load(f)

    install_url = validate_strict_url(
        pdoc.get("install_url") or "", "https://", "install_url"
    )
    itms_url = validate_strict_url(
        pdoc.get("itms_services_url") or "", "itms-services://", "itms_url"
    )
    qr_utf8 = validate_qr_utf8(pdoc.get("qr_utf8") or "")

    outputs.extend([
        ("install-url", install_url),
        ("itms-url", itms_url),
    ])

    if summary_md_path:
        safe_display_name = sanitize_md_text(
            pdoc.get("display_name") or "iOS Preview"
        ) or "iOS Preview"
        safe_bundle_id = sanitize_md_text(pdoc.get("bundle_id") or "")
        safe_version = sanitize_md_text(pdoc.get("version") or "")
        safe_build_id = sanitize_md_text(build_id)

        lines = [
            "<!-- xcloom-preview-qr -->",
            f"### XCLoom iOS Preview: {safe_display_name}",
            "",
        ]
        meta_bits = []
        if safe_bundle_id:
            meta_bits.append(f"<code>{safe_bundle_id}</code>")
        if safe_version:
            meta_bits.append(f"v{safe_version}")
        if safe_build_id:
            meta_bits.append(f"build <code>{safe_build_id}</code>")
        if isinstance(mac_s, (int, float)) and not isinstance(mac_s, bool):
            meta_bits.append(f"mac `{mac_s:.2f}s`")
        if isinstance(hit_rate, (int, float)) and not isinstance(hit_rate, bool):
            meta_bits.append(f"cache `{hit_rate * 100:.1f}%`")
        if meta_bits:
            lines.append(" | ".join(meta_bits))
            lines.append("")
        lines.append(f"- Install page: {install_url}")
        lines.append(f"- Direct OTA link: `{itms_url}`")
        if qr_utf8:
            lines.extend(["", "```text", qr_utf8, "```"])
        lines.extend([
            "",
            "Signed locally on this GitHub Actions runner. The remote build compiled an unsigned `.app` and never received signing keys or provisioning profiles.",
            "",
        ])
        with open(summary_md_path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))

write_github_outputs(outputs)
PY
}

has_p12=0
has_cert=0
has_key=0
has_profile=0
[[ -n "$_p12_b64" ]] && has_p12=1
[[ -n "$_cert_b64" ]] && has_cert=1
[[ -n "$_key_b64" ]] && has_key=1
[[ -n "$_profile_b64" ]] && has_profile=1

pr_trust_info="$(python3 -I - <<'PY'
import json, os

event_name = os.environ.get("GITHUB_EVENT_NAME", "").strip()
repo = os.environ.get("GITHUB_REPOSITORY", "").strip()
event_path = os.environ.get("GITHUB_EVENT_PATH", "").strip()

is_pr_target = 1 if event_name == "pull_request_target" else 0
is_fork_pr = 0
head_repo = ""
pr_number = 0
pr_head_sha = ""
ev = {}

if event_path and os.path.isfile(event_path):
    try:
        with open(event_path, "r", encoding="utf-8") as fh:
            parsed = json.load(fh)
        if isinstance(parsed, dict):
            ev = parsed
    except Exception:
        ev = {}

pr = ev.get("pull_request") if isinstance(ev, dict) else None
if isinstance(pr, dict):
    raw_num = pr.get("number")
    if isinstance(raw_num, int) and not isinstance(raw_num, bool) and raw_num > 0:
        pr_number = raw_num
    pr_head = pr.get("head")
    if isinstance(pr_head, dict):
        raw_sha = str(pr_head.get("sha") or "").strip().lower()
        if len(raw_sha) == 40 and all(ch in "0123456789abcdef" for ch in raw_sha):
            pr_head_sha = raw_sha

if event_name in ("pull_request", "pull_request_target"):
    if not event_path or not os.path.isfile(event_path):
        is_fork_pr = 1
    else:
        head = pr.get("head") if isinstance(pr, dict) else None
        head_repo_obj = head.get("repo") if isinstance(head, dict) else None
        if isinstance(head_repo_obj, dict):
            head_repo = "".join(str(head_repo_obj.get("full_name") or "").split())
        if not head_repo or (repo and head_repo.lower() != repo.lower()):
            is_fork_pr = 1

print(f"{is_pr_target} {is_fork_pr} {head_repo or 'unknown'} {pr_number} {pr_head_sha or 'none'}")
PY
)"
read -r is_pr_target is_fork_pr pr_head_repo event_pr_number event_pr_head_sha <<< "$pr_trust_info"

if [[ -z "${XCLOOM_PR_NUMBER:-}" && -n "${event_pr_number:-}" && "${event_pr_number:-0}" != "0" ]]; then
  export XCLOOM_PR_NUMBER="$event_pr_number"
fi
if [[ -z "${XCLOOM_COMMIT_SHA:-}" && -n "${event_pr_head_sha:-}" && "${event_pr_head_sha}" != "none" ]]; then
  # Only bind Check Runs to pull_request.head.sha when the checked-out tree actually matches
  # it (either HEAD directly or HEAD^2 of GitHub Actions' synthetic PR merge commit), so
  # pull_request_target workflows building base never attach a green check to an unbuilt PR head.
  checked_out_head="$(git rev-parse --verify HEAD 2>/dev/null | tr '[:upper:]' '[:lower:]' || true)"
  checked_out_p2="$(git rev-parse --verify 'HEAD^2' 2>/dev/null | tr '[:upper:]' '[:lower:]' || true)"
  if [[ "$checked_out_head" == "$event_pr_head_sha" || "$checked_out_p2" == "$event_pr_head_sha" ]]; then
    export XCLOOM_COMMIT_SHA="$event_pr_head_sha"
  fi
fi

allow_fork_signing="${INPUT_ALLOW_FORK_SIGNING:-false}"
case "$allow_fork_signing" in
  true|false) ;;
  *)
    echo "::error::Invalid allow-fork-signing '$allow_fork_signing' (expected: true or false)" >&2
    exit 2
    ;;
esac

untrusted_pr_mode="${INPUT_UNTRUSTED_PR:-auto}"
case "$untrusted_pr_mode" in
  auto|"")
    use_untrusted_pr="$is_fork_pr"
    ;;
  true)
    use_untrusted_pr=1
    ;;
  false)
    use_untrusted_pr=0
    ;;
  *)
    echo "::error::Invalid untrusted-pr '$untrusted_pr_mode' (expected: auto, true, or false)" >&2
    exit 2
    ;;
esac

# Fail closed BEFORE OIDC exchange, running the installer, or decoding any certificate/key/profile
# whenever local preview signing is requested on pull_request_target or a fork PR.
if [[ "$has_p12" == "1" || "$has_cert" == "1" || "$has_key" == "1" || "$has_profile" == "1" ]]; then
  if [[ "$allow_fork_signing" != "true" ]]; then
    if [[ "$is_pr_target" == "1" ]]; then
      unset _xcloom_token _oidc_req_token _p12_password _relay_token _github_token _p12_b64 _cert_b64 _key_b64 _profile_b64
      echo "::error::Refusing local preview signing on pull_request_target to protect signing credentials. Set allow-fork-signing: 'true' only if untrusted PR code is strictly isolated." >&2
      exit 1
    fi
    if [[ "$is_fork_pr" == "1" ]]; then
      unset _xcloom_token _oidc_req_token _p12_password _relay_token _github_token _p12_b64 _cert_b64 _key_b64 _profile_b64
      echo "::error::Refusing local preview signing on fork pull request (${pr_head_repo} != ${GITHUB_REPOSITORY:-unknown}) to protect signing credentials. Set allow-fork-signing: 'true' only if you explicitly accept this risk." >&2
      exit 1
    fi
  fi
fi

_xcloom_auth_mode="token"
_oidc_untrusted_pr=0
_untrusted_pr="false"
if [[ "$use_untrusted_pr" == "1" ]]; then
  _untrusted_pr="true"
fi

is_local_http_url() {
  local u="$1"
  [[ "$u" == http://127.0.0.1:* || "$u" == http://127.0.0.1/* || "$u" == http://localhost:* || "$u" == http://localhost/* ]]
}

run_optional_xray_upload() {
  local target_path="${1:-}"
  local build_id="${2:-}"
  local already_uploaded="${3:-0}"
  local api_base="${XCLOOM_URL%/}"
  if [[ "$xray_mode" == "false" ]]; then
    return 0
  fi
  if [[ "$xray_mode" == "auto" && "$already_uploaded" == "1" ]]; then
    return 0
  fi
  if [[ -z "$target_path" || ! -e "$target_path" || -z "$build_id" || -z "$api_base" || -z "${_xcloom_token:-}" ]]; then
    return 0
  fi
  local xray_args=(xray "$target_path" --upload --build-id="$build_id" --url="$api_base" --json)
  if [[ -n "${GITHUB_BASE_REF:-}" ]]; then
    xray_args+=(--base-branch="$GITHUB_BASE_REF")
  fi
  if ! XCLOOM_TOKEN="$_xcloom_token" "$xcloom_bin" "${xray_args[@]}" >/dev/null; then
    echo "::warning::XCLoom X-Ray size upload failed (non-fatal)" >&2
  fi
}

run_optional_preflight_upload() {
  local ipa_path="${1:-}"
  local build_id="${2:-}"
  local tmp_dir="${3:-}"
  local api_base="${XCLOOM_URL%/}"
  if [[ "$preflight_mode" == "false" ]]; then
    return 0
  fi
  if [[ -z "$ipa_path" || ! -f "$ipa_path" || -z "$build_id" || -z "$api_base" || -z "${_xcloom_token:-}" || -z "$tmp_dir" ]]; then
    return 0
  fi
  local pf_raw="${tmp_dir}/preflight-raw.json"
  local pf_req="${tmp_dir}/preflight-summary.json"
  local pf_hdr="${tmp_dir}/preflight-hdr.cfg"
  local pf_resp="${tmp_dir}/preflight-resp.json"
  local pf_rc=0
  "$xcloom_bin" preflight "$ipa_path" --json > "$pf_raw" 2>/dev/null || pf_rc=$?
  if [[ ! -s "$pf_raw" ]]; then
    echo "::warning::XCLoom preflight produced no JSON output (exit ${pf_rc}; non-fatal)" >&2
    return 0
  fi
  if ! python3 -I - "$pf_raw" "$pf_req" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    doc = json.load(f)
if not isinstance(doc, dict):
    raise SystemExit(1)
summary = doc.get("summary") if isinstance(doc.get("summary"), dict) else {}
issues = doc.get("issues") if isinstance(doc.get("issues"), list) else []
def to_uint(val, default=0):
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return default
    return max(0, int(val))
passed = to_uint(summary.get("passed"), to_uint(doc.get("checks_passed"), 0))
warnings = to_uint(
    summary.get("warnings"),
    sum(1 for it in issues if isinstance(it, dict) and str(it.get("severity") or "").lower() == "warning"),
)
errors = to_uint(
    summary.get("errors"),
    sum(1 for it in issues if isinstance(it, dict) and str(it.get("severity") or "").lower() == "error"),
)
if errors > 0 or doc.get("ok") is False:
    verdict = "fail"
elif warnings > 0:
    verdict = "warn"
else:
    verdict = "pass"
top_findings = []
for it in issues[:10]:
    if not isinstance(it, dict):
        continue
    code = str(it.get("code") or "").strip()[:64]
    sev = str(it.get("severity") or "warning").strip().lower()[:24]
    msg = str(it.get("message") or "").strip()[:300]
    if code or msg:
        top_findings.append({"code": code, "severity": sev, "message": msg})
out = {
    "preflight": {
        "passed": passed,
        "warnings": warnings,
        "errors": errors,
        "verdict": verdict,
        "top_findings": top_findings,
    }
}
with open(sys.argv[2], "w", encoding="utf-8") as f:
    json.dump(out, f)
PY
  then
    echo "::warning::Could not parse XCLoom preflight JSON output (non-fatal)" >&2
    rm -f "$pf_raw" "$pf_req"
    return 0
  fi
  (
    umask 077
    CLOUD_TOK="$_xcloom_token" python3 -I - "$pf_hdr" <<'PY'
import os, sys
tok = os.environ.get("CLOUD_TOK", "")
if any(c in tok for c in ("\r", "\n", "\x00")):
    raise SystemExit("invalid bearer token")
escaped = tok.replace("\\", "\\\\").replace('"', '\\"')
with open(sys.argv[1], "w", encoding="utf-8") as f:
    f.write(f'header = "Authorization: Bearer {escaped}"\n')
os.chmod(sys.argv[1], 0o600)
PY
  )
  local summary_url="${api_base}/v1/builds/${build_id}/summary"
  local pf_curl_args=(
    -sS --connect-timeout 10 --max-time 30
    -K "$pf_hdr"
    -X PUT
    -H "Content-Type: application/json"
    --data-binary "@${pf_req}"
    -o "$pf_resp"
    -w "%{http_code}"
  )
  if [[ "${XCLOOM_ACTION_TEST_ALLOW_LOCAL_HTTP:-0}" == "1" ]] && is_local_http_url "$summary_url"; then
    :
  else
    pf_curl_args+=(--proto '=https' --tlsv1.2)
  fi
  local pf_http_rc=0
  local pf_http_code=""
  pf_http_code="$(curl "${pf_curl_args[@]}" "$summary_url" 2>/dev/null)" || pf_http_rc=$?
  rm -f "$pf_hdr" "$pf_raw" "$pf_req" "$pf_resp"
  if [[ "$pf_http_rc" -ne 0 || ! "$pf_http_code" =~ ^2[0-9][0-9]$ ]]; then
    echo "::warning::Could not upload preflight summary to XCLoom Cloud (${summary_url}, HTTP ${pf_http_code:-curl_error}; non-fatal)" >&2
  fi
}

if [[ -z "$_xcloom_token" && "$oidc_mode" != "false" ]]; then
  if [[ -n "$_oidc_req_url" && -n "$_oidc_req_token" ]]; then
    server_url="${XCLOOM_URL%/}"
    if [[ -z "$server_url" ]]; then
      unset _oidc_req_token
      echo "::error::Missing required 'url' input (XCLOOM_URL is empty)" >&2
      exit 2
    fi
    encoded_audience="$(python3 -I -c 'import sys, urllib.parse; sys.stdout.write(urllib.parse.quote(sys.argv[1], safe=""))' "$server_url")"
    if [[ "$_oidc_req_url" == *\?* ]]; then
      oidc_jwt_url="${_oidc_req_url}&audience=${encoded_audience}"
    else
      oidc_jwt_url="${_oidc_req_url}?audience=${encoded_audience}"
    fi

    oidc_tmp_dir="$(mktemp -d "${TMPDIR:-/tmp}/xcloom-oidc.XXXXXX")"
    chmod 700 "$oidc_tmp_dir"
    oidc_hdr_cfg="${oidc_tmp_dir}/oidc-hdr.cfg"
    (
      umask 077
      OIDC_REQ_TOKEN="$_oidc_req_token" python3 -I - "$oidc_hdr_cfg" <<'PY'
import os, sys
tok = os.environ.get("OIDC_REQ_TOKEN", "")
if any(c in tok for c in ("\r", "\n", "\x00")):
    raise SystemExit("::error::Invalid ACTIONS_ID_TOKEN_REQUEST_TOKEN containing control characters")
escaped = tok.replace("\\", "\\\\").replace('"', '\\"')
with open(sys.argv[1], "w", encoding="utf-8") as f:
    f.write(f'header = "Authorization: bearer {escaped}"\n')
os.chmod(sys.argv[1], 0o600)
PY
    )

    oidc_jwt_resp="${oidc_tmp_dir}/oidc-jwt.json"
    oidc_fetch_curl_args=(-fsSL --connect-timeout 10 --max-time 30 -K "$oidc_hdr_cfg")
    if [[ "${XCLOOM_ACTION_TEST_ALLOW_LOCAL_HTTP:-0}" == "1" ]] && is_local_http_url "$oidc_jwt_url"; then
      :
    else
      oidc_fetch_curl_args+=(--proto '=https' --tlsv1.2)
    fi
    if ! curl "${oidc_fetch_curl_args[@]}" "$oidc_jwt_url" -o "$oidc_jwt_resp"; then
      echo "::error::Failed to fetch GitHub Actions OIDC JWT from ACTIONS_ID_TOKEN_REQUEST_URL. Verify 'permissions: id-token: write' is configured, or pass 'token: \${{ secrets.XCLOOM_TOKEN }}'." >&2
      exit 1
    fi
    rm -f "$oidc_hdr_cfg"
    unset _oidc_req_token

    exchange_req_file="${oidc_tmp_dir}/exchange-req.json"
    (
      umask 077
      python3 -I - "$oidc_jwt_resp" "$exchange_req_file" <<'PY'
import json, os, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    doc = json.load(f)
jwt_val = doc.get("value") if isinstance(doc, dict) else None
if not isinstance(jwt_val, str) or not jwt_val.strip():
    raise SystemExit("::error::GitHub Actions OIDC response did not contain a valid 'value' JWT")
with open(sys.argv[2], "w", encoding="utf-8") as f:
    json.dump({"oidc_token": jwt_val}, f)
os.chmod(sys.argv[2], 0o600)
PY
    )
    rm -f "$oidc_jwt_resp"

    exchange_url="${server_url}/v1/auth/oidc/github"
    exchange_resp_file="${oidc_tmp_dir}/exchange-resp.json"
    exchange_curl_args=(-sS --connect-timeout 10 --max-time 30 -X POST -H "Content-Type: application/json" --data-binary "@${exchange_req_file}" -o "$exchange_resp_file" -w "%{http_code}")
    if [[ "${XCLOOM_ACTION_TEST_ALLOW_LOCAL_HTTP:-0}" == "1" ]] && is_local_http_url "$exchange_url"; then
      :
    else
      exchange_curl_args+=(--proto '=https' --tlsv1.2)
    fi
    exchange_rc=0
    exchange_http_code="$(curl "${exchange_curl_args[@]}" "$exchange_url")" || exchange_rc=$?
    rm -f "$exchange_req_file"
    if [[ "$exchange_rc" -ne 0 ]]; then
      echo "::error::Failed to reach XCLoom OIDC exchange endpoint (${exchange_url}, curl exit ${exchange_rc}). Check 'url' or pass 'token: \${{ secrets.XCLOOM_TOKEN }}'." >&2
      exit 1
    fi

    oidc_tok_file="${oidc_tmp_dir}/token.txt"
    _oidc_untrusted_pr="$(python3 -I - "$exchange_http_code" "$exchange_resp_file" "$oidc_tok_file" <<'PY'
import json, os, sys

try:
    status = int(sys.argv[1])
except ValueError:
    status = 0
resp_path, tok_out_path = sys.argv[2], sys.argv[3]
raw_body = ""
try:
    with open(resp_path, "r", encoding="utf-8", errors="replace") as f:
        raw_body = f.read()
except Exception:
    pass

doc = None
try:
    doc = json.loads(raw_body)
except Exception:
    doc = None

if status < 200 or status >= 300:
    detail = ""
    code = ""
    if isinstance(doc, dict):
        if isinstance(doc.get("code"), str):
            code = doc["code"].strip()
        if isinstance(doc.get("detail"), str):
            detail = doc["detail"].strip()
        elif isinstance(doc.get("error"), dict):
            code = code or str(doc["error"].get("code") or "").strip()
            detail = str(doc["error"].get("message") or "").strip()
        elif isinstance(doc.get("error"), str):
            code = code or doc["error"].strip()
            detail = str(doc.get("message") or doc["error"]).strip()
        elif isinstance(doc.get("message"), str):
            detail = doc["message"].strip()
    if not detail:
        detail = raw_body.strip()[:300] or f"HTTP {status}"
    label = f"{code}: {detail}" if (code and code.lower() not in detail.lower()) else detail
    combined = f"{code} {detail}".lower()
    if "repo_not_connected" in combined:
        sys.stderr.write(
            f"::error::XCLoom OIDC exchange failed (HTTP {status}: {label}). "
            "Connect this repository in XCLoom Console (Settings -> Repositories) or pass "
            "'token: ${{ secrets.XCLOOM_TOKEN }}'.\n"
        )
    else:
        sys.stderr.write(
            f"::error::XCLoom OIDC exchange failed (HTTP {status}): {label}\n"
        )
    sys.exit(1)

if not isinstance(doc, dict):
    sys.stderr.write("::error::XCLoom OIDC exchange returned a non-JSON response\n")
    sys.exit(1)

token = doc.get("token")
if not isinstance(token, str) or not token.strip() or any(c in token for c in ("\r", "\n", "\x00")):
    sys.stderr.write("::error::XCLoom OIDC exchange succeeded without a valid 'token'\n")
    sys.exit(1)

untrusted = 1 if doc.get("untrusted_pr") is True else 0
fd = os.open(tok_out_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as f:
    f.write(token + "\n")
sys.stdout.write(str(untrusted))
PY
    )"
    IFS= read -r _xcloom_token < "$oidc_tok_file"
    printf '::add-mask::%s\n' "$_xcloom_token"
    _xcloom_auth_mode="oidc"
    export _xcloom_auth_mode
    if [[ "$_oidc_untrusted_pr" == "1" ]]; then
      _untrusted_pr="true"
      use_untrusted_pr=1
    fi
    rm -rf "$oidc_tmp_dir"
    oidc_tmp_dir=""
  elif [[ "$oidc_mode" == "true" ]]; then
    unset _oidc_req_token
    echo "::error::OIDC authentication was requested (oidc: 'true') but ACTIONS_ID_TOKEN_REQUEST_URL / ACTIONS_ID_TOKEN_REQUEST_TOKEN are unavailable. Add 'permissions: id-token: write' with the XCLoom GitHub App, or pass 'token: \${{ secrets.XCLOOM_TOKEN }}'." >&2
    exit 2
  fi
fi
unset _oidc_req_token

if [[ -z "$_xcloom_token" ]]; then
  echo "::error::Missing XCLoom authentication: 'token' is empty and GitHub Actions OIDC is unavailable. Connect this repository through the XCLoom GitHub App with 'permissions: id-token: write', or pass 'token: \${{ secrets.XCLOOM_TOKEN }}' (or an --untrusted slot token for fork PRs)." >&2
  exit 2
fi

if [[ "$_oidc_untrusted_pr" == "1" ]] && [[ "$has_p12" == "1" || "$has_cert" == "1" || "$has_key" == "1" || "$has_profile" == "1" ]]; then
  if [[ "$allow_fork_signing" != "true" ]]; then
    unset _xcloom_token _p12_password _relay_token _github_token _p12_b64 _cert_b64 _key_b64 _profile_b64
    echo "::error::Refusing local preview signing on OIDC-marked untrusted pull request to protect signing credentials. Set allow-fork-signing: 'true' only if untrusted PR code is strictly isolated." >&2
    exit 1
  fi
fi

xcloom_bin=""
if command -v xcloom >/dev/null 2>&1; then
  xcloom_bin="$(command -v xcloom)"
elif [[ -x "${HOME}/.local/bin/xcloom" ]]; then
  xcloom_bin="${HOME}/.local/bin/xcloom"
else
  install_dir="${XCLOOM_INSTALL_DIR:-${HOME}/.local/bin}"
  default_install_url="https://raw.githubusercontent.com/xcloom/xcloom/main/install.sh"
  install_url="${XCLOOM_INSTALL_URL:-$default_install_url}"
  eff_version="${INPUT_VERSION:-}"
  if [[ -z "$eff_version" && "${GITHUB_ACTION_REF:-}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
    eff_version="$GITHUB_ACTION_REF"
  fi
  mkdir -p "$install_dir"
  local_installer=""
  if [[ "$install_url" == "$default_install_url" && -n "${GITHUB_ACTION_PATH:-}" ]]; then
    if [[ -f "${GITHUB_ACTION_PATH}/install.sh" ]]; then
      local_installer="${GITHUB_ACTION_PATH}/install.sh"
    elif [[ -f "${GITHUB_ACTION_PATH}/../../../install.sh" ]]; then
      local_installer="${GITHUB_ACTION_PATH}/../../../install.sh"
    fi
  fi
  if [[ -n "$local_installer" ]]; then
    if [[ -n "$eff_version" ]]; then
      XCLOOM_INSTALL_DIR="$install_dir" XCLOOM_VERSION="$eff_version" sh "$local_installer"
    else
      XCLOOM_INSTALL_DIR="$install_dir" sh "$local_installer"
    fi
  else
    tmp_installer="$(mktemp "${TMPDIR:-/tmp}/xcloom-install.XXXXXX")"
    if [[ "${XCLOOM_ALLOW_INSECURE_LOOPBACK_INSTALL:-0}" == "1" && "$install_url" == http://127.0.0.1:* ]]; then
      curl -fsSL "$install_url" -o "$tmp_installer"
    else
      curl --proto '=https' --tlsv1.2 -fsSL "$install_url" -o "$tmp_installer"
    fi
    if [[ -n "$eff_version" ]]; then
      XCLOOM_INSTALL_DIR="$install_dir" XCLOOM_VERSION="$eff_version" sh "$tmp_installer"
    else
      XCLOOM_INSTALL_DIR="$install_dir" sh "$tmp_installer"
    fi
  fi
  xcloom_bin="${install_dir}/xcloom"
fi

# Best-effort restore of bare SwiftPM repositories/ on XCLoom JIT runners where
# runner-hooks/job-started.sh exported XCLOOM_SPM_CACHE_HELPER into $GITHUB_ENV.
run_optional_spm_cache_restore() {
  local helper="${XCLOOM_SPM_CACHE_HELPER:-}"
  if [[ -z "$helper" ]]; then
    return 0
  fi
  if [[ -L "$helper" || ! -f "$helper" || ! -x "$helper" ]]; then
    echo "::warning::XCLOOM_SPM_CACHE_HELPER is set but not an executable regular file (${helper}); skipping bare SPM cache restore" >&2
    return 0
  fi
  local restore_args=(restore --workspace "$PWD")
  if [[ -n "${XCLOOM_SPM_SOURCE_PACKAGES_DIR:-}" ]]; then
    restore_args+=(--source-packages "$XCLOOM_SPM_SOURCE_PACKAGES_DIR")
  fi
  if ! "$helper" "${restore_args[@]}"; then
    echo "::warning::XCLOOM_SPM_CACHE_HELPER restore exited non-zero (non-fatal)" >&2
  fi
}

# Disable GitHub Actions workflow command parsing while streaming remote build logs so
# untrusted fork PR build scripts cannot inject ::error::, ::add-mask::, or ::stop-commands::.
run_xcloom_build_with_stop_commands() {
  local out_json="$1"
  shift
  local stop_tok
  stop_tok="$(python3 -I -c 'import os; print("xcloom-stop-" + os.urandom(16).hex())')"
  printf '::stop-commands::%s\n' "$stop_tok"
  local rc=0
  XCLOOM_PROGRESS_STDERR="${XCLOOM_PROGRESS_STDERR:-1}" XCLOOM_TOKEN="$_xcloom_token" "$xcloom_bin" "$@" > "$out_json" || rc=$?
  printf '::%s::\n' "$stop_tok"
  return "$rc"
}

run_optional_spm_cache_restore

if [[ "$has_p12" == "0" && "$has_cert" == "0" && "$has_key" == "0" && "$has_profile" == "0" ]]; then
  unset _p12_password _relay_token _github_token _p12_b64 _cert_b64 _key_b64 _profile_b64
  work_tmp_dir="$(mktemp -d "${TMPDIR:-/tmp}/xcloom-work.XXXXXX")"
  chmod 700 "$work_tmp_dir"
  args=("$INPUT_MODE" --remote --repo="$PWD" --ref="$INPUT_REF" --trigger="$INPUT_TRIGGER" --json)
  if [[ "$use_untrusted_pr" == "1" && "$INPUT_MODE" == "build" ]]; then
    args+=(--untrusted-pr)
  fi
  if [[ "$use_allow_asc_writes" == "1" && "$INPUT_MODE" != "build" ]]; then
    args+=(--allow-asc-writes)
  fi
  if [[ -n "$INPUT_SCHEME" ]]; then
    args+=(--scheme="$INPUT_SCHEME")
  fi
  if [[ -n "$INPUT_PLATFORM" ]]; then
    args+=(--platform="$INPUT_PLATFORM")
  fi
  if [[ -n "$INPUT_DOWNLOAD_APP" && "$INPUT_MODE" == "build" ]]; then
    args+=(--download-app="$INPUT_DOWNLOAD_APP")
  fi
  build_json_path="${work_tmp_dir}/build.json"
  build_rc=0
  run_xcloom_build_with_stop_commands "$build_json_path" "${args[@]}" || build_rc=$?
  if [[ "$build_rc" -eq 0 && -s "$build_json_path" ]]; then
    PLAIN_META_FILE="${work_tmp_dir}/plain-meta.env"
    if python3 -I - "$build_json_path" "$PLAIN_META_FILE" <<'PY'
import json, shlex, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    doc = json.load(f)
def clean(val):
    return str(val or "").replace("\r", "").replace("\n", "").replace("\x00", "")
dl = clean(doc.get("downloaded_app_path"))
bid = clean(doc.get("build_id"))
has_xray = "1" if isinstance(doc.get("xray"), dict) else "0"
with open(sys.argv[2], "w", encoding="utf-8") as out:
    out.write(f"DOWNLOADED_APP_PATH={shlex.quote(dl)}\n")
    out.write(f"BUILD_ID={shlex.quote(bid)}\n")
    out.write(f"HAS_WORKER_XRAY={shlex.quote(has_xray)}\n")
PY
    then
      # shellcheck disable=SC1090
      source "$PLAIN_META_FILE"
      rm -f "$PLAIN_META_FILE"
      run_optional_xray_upload "${DOWNLOADED_APP_PATH:-}" "${BUILD_ID:-}" "${HAS_WORKER_XRAY:-0}"
    fi
  fi
  unset _xcloom_token
  if [[ -s "$build_json_path" ]]; then
    plain_summary_md="${work_tmp_dir}/summary.md"
    if ! emit_outputs_and_summary "$build_json_path" "" "$plain_summary_md"; then
      cat "$build_json_path" >&2
      if [[ "$build_rc" -eq 0 ]]; then
        exit 1
      fi
    elif [[ -n "${GITHUB_STEP_SUMMARY:-}" && -s "$plain_summary_md" ]]; then
      cat "$plain_summary_md" >> "$GITHUB_STEP_SUMMARY"
    fi
  fi
  exit "$build_rc"
fi

if [[ "$INPUT_MODE" != "build" ]]; then
  echo "::error::Local preview signing requires mode=build. The remote build produces an unsigned .app and signing keys stay on this runner." >&2
  exit 2
fi
if [[ "$has_profile" != "1" ]]; then
  echo "::error::preview-profile-base64 is required when preview signing inputs are provided" >&2
  exit 2
fi
if [[ "$has_p12" != "1" && ( "$has_cert" != "1" || "$has_key" != "1" ) ]]; then
  echo "::error::Provide preview-p12-base64 or both preview-cert-base64 and preview-key-base64 for local preview signing" >&2
  exit 2
fi

sign_dir="$(mktemp -d "${TMPDIR:-/tmp}/xcloom-sign.XXXXXX")"
chmod 700 "$sign_dir"

decode_b64_to_0600() {
  local b64_value="$1"
  local dest_path="$2"
  (
    umask 077
    B64_PAYLOAD="$b64_value" python3 -I - "$dest_path" <<'PY'
import base64, os, sys
raw = os.environ.get("B64_PAYLOAD", "")
data = base64.b64decode("".join(raw.split()))
with open(sys.argv[1], "wb") as f:
    f.write(data)
os.chmod(sys.argv[1], 0o600)
PY
  )
}

profile_path="${sign_dir}/profile.mobileprovision"
decode_b64_to_0600 "$_profile_b64" "$profile_path"

preview_sign_args=(--profile="$profile_path")
if [[ "$has_p12" == "1" ]]; then
  p12_path="${sign_dir}/signing.p12"
  decode_b64_to_0600 "$_p12_b64" "$p12_path"
  preview_sign_args+=(--p12="$p12_path")
else
  cert_path="${sign_dir}/signing.cer"
  key_path="${sign_dir}/signing.key"
  decode_b64_to_0600 "$_cert_b64" "$cert_path"
  decode_b64_to_0600 "$_key_b64" "$key_path"
  preview_sign_args+=(--cert="$cert_path" --key="$key_path")
fi
unset _p12_b64 _cert_b64 _key_b64 _profile_b64

if [[ -n "$INPUT_DOWNLOAD_APP" ]]; then
  app_out_dir="$INPUT_DOWNLOAD_APP"
  mkdir -p "$app_out_dir"
else
  app_out_dir="$(mktemp -d "${TMPDIR:-/tmp}/xcloom-app.XXXXXX")"
  cleanup_app_out_dir=1
fi

eff_platform="$INPUT_PLATFORM"
if [[ -z "$eff_platform" ]]; then
  eff_platform="ios"
fi

build_args=(build --remote --repo="$PWD" --ref="$INPUT_REF" --trigger="$INPUT_TRIGGER" --platform="$eff_platform" --download-app="$app_out_dir" --json)
if [[ "$use_untrusted_pr" == "1" ]]; then
  build_args+=(--untrusted-pr)
fi
if [[ -n "$INPUT_SCHEME" ]]; then
  build_args+=(--scheme="$INPUT_SCHEME")
fi

build_json_path="${sign_dir}/build.json"
build_rc=0
run_xcloom_build_with_stop_commands "$build_json_path" "${build_args[@]}" || build_rc=$?
if [[ "$build_rc" -ne 0 ]]; then
  unset _xcloom_token _p12_password _relay_token _github_token
  if [[ -s "$build_json_path" ]]; then
    if ! emit_outputs_and_summary "$build_json_path"; then
      cat "$build_json_path" >&2
    fi
  fi
  exit "$build_rc"
fi

BUILD_META_FILE="${sign_dir}/build-meta.env"
python3 -I - "$build_json_path" "$BUILD_META_FILE" <<'PY'
import json, shlex, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    doc = json.load(f)
def clean(val):
    return str(val or "").replace("\r", "").replace("\n", "").replace("\x00", "")
dl = clean(doc.get("downloaded_app_path"))
bid = clean(doc.get("build_id"))
bnum = clean(doc.get("build_number"))
has_xray = "1" if isinstance(doc.get("xray"), dict) else "0"
with open(sys.argv[2], "w", encoding="utf-8") as out:
    out.write(f"DOWNLOADED_APP_PATH={shlex.quote(dl)}\n")
    out.write(f"BUILD_ID={shlex.quote(bid)}\n")
    out.write(f"BUILD_NUMBER={shlex.quote(bnum)}\n")
    out.write(f"HAS_WORKER_XRAY={shlex.quote(has_xray)}\n")
PY
# shellcheck disable=SC1090
source "$BUILD_META_FILE"
rm -f "$BUILD_META_FILE"

if [[ -z "$DOWNLOADED_APP_PATH" ]]; then
  echo "::error::Remote build succeeded without returning downloaded_app_path" >&2
  exit 1
fi

preview_json_path="${sign_dir}/preview.json"
server_url="${XCLOOM_URL%/}"
use_direct_cloud_preview=0
if [[ -z "${INPUT_PREVIEW_RELAY_URL:-}" && -n "$server_url" && -n "$_xcloom_token" ]]; then
  use_direct_cloud_preview=1
fi

if [[ "$use_direct_cloud_preview" == "1" ]]; then
  direct_preview_args=(
    preview
    --target="$DOWNLOADED_APP_PATH"
    --no-runtime
    --no-live
    --persist
    --bundle-id-suffix="$INPUT_PREVIEW_BUNDLE_ID_SUFFIX"
  )
  if [[ -n "$BUILD_ID" ]]; then
    direct_preview_args+=(--build-id="$BUILD_ID")
  fi
  direct_preview_args+=("${preview_sign_args[@]}" --json)
  XCLOOM_TOKEN="$_xcloom_token" \
  XCLOOM_P12_PASSWORD="$_p12_password" \
  "$xcloom_bin" "${direct_preview_args[@]}" > "$preview_json_path"
else
  eff_relay_url="${INPUT_PREVIEW_RELAY_URL:-https://relay.xcloom.dev}"
  if [[ -n "$_relay_token" ]]; then
    XCLOOM_TOKEN="$_xcloom_token" \
    XCLOOM_P12_PASSWORD="$_p12_password" \
    XCLOOM_OTA_UPLOAD_TOKEN="$_relay_token" \
    "$xcloom_bin" preview \
      --target="$DOWNLOADED_APP_PATH" \
      --no-runtime \
      --no-live \
      --relay-url="$eff_relay_url" \
      --bundle-id-suffix="$INPUT_PREVIEW_BUNDLE_ID_SUFFIX" \
      "${preview_sign_args[@]}" \
      --json > "$preview_json_path"
  else
    XCLOOM_TOKEN="$_xcloom_token" \
    XCLOOM_P12_PASSWORD="$_p12_password" \
    "$xcloom_bin" preview \
      --target="$DOWNLOADED_APP_PATH" \
      --no-runtime \
      --no-live \
      --relay-url="$eff_relay_url" \
      --bundle-id-suffix="$INPUT_PREVIEW_BUNDLE_ID_SUFFIX" \
      "${preview_sign_args[@]}" \
      --json > "$preview_json_path"
  fi
fi
unset _p12_password _relay_token

# Register the signed preview with XCLoom Cloud (`POST /v1/previews`) with `build_id`
# so `xcloom[bot]` updates its single sticky PR comment in place with the `/p/<id>` link.
# When direct Cloud preview mode (`--persist`) already uploaded directly to `${XCLOOM_URL}/v1/previews`,
# skip the redundant second upload while still resolving the local IPA for optional preflight.
cloud_preview_registered=0
cloud_ipa_file=""
if [[ -s "$preview_json_path" ]]; then
  PREVIEW_META_FILE="${sign_dir}/preview-meta.env"
  python3 -I - "$preview_json_path" "$PREVIEW_META_FILE" <<'PY'
import json, os, shlex, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    pdoc = json.load(f)
def clean(val):
    return str(val or "").replace("\r", "").replace("\n", "").replace("\x00", "").strip()
ipa_path = clean(pdoc.get("ipa_path"))
ipa_url = clean(pdoc.get("ipa_url"))
persisted = "1" if pdoc.get("persisted") is True else "0"
app_name = clean(pdoc.get("display_name") or pdoc.get("app_name"))
bundle_id = clean(pdoc.get("bundle_id"))
version = clean(pdoc.get("version"))
bnum = clean(pdoc.get("build_number"))
branch = clean(os.environ.get("GITHUB_HEAD_REF") or os.environ.get("GITHUB_REF_NAME") or "")
commit_sha = clean(os.environ.get("GITHUB_SHA") or "")
with open(sys.argv[2], "w", encoding="utf-8") as out:
    out.write(f"PREVIEW_IPA_PATH={shlex.quote(ipa_path)}\n")
    out.write(f"PREVIEW_IPA_URL={shlex.quote(ipa_url)}\n")
    out.write(f"PREVIEW_PERSISTED={shlex.quote(persisted)}\n")
    out.write(f"PREVIEW_APP_NAME={shlex.quote(app_name)}\n")
    out.write(f"PREVIEW_BUNDLE_ID={shlex.quote(bundle_id)}\n")
    out.write(f"PREVIEW_VERSION={shlex.quote(version)}\n")
    out.write(f"PREVIEW_BUILD_NUMBER={shlex.quote(bnum)}\n")
    out.write(f"PREVIEW_BRANCH={shlex.quote(branch)}\n")
    out.write(f"PREVIEW_COMMIT_SHA={shlex.quote(commit_sha)}\n")
PY
  # shellcheck disable=SC1090
  source "$PREVIEW_META_FILE"
  rm -f "$PREVIEW_META_FILE"

  if [[ -z "$PREVIEW_BUILD_NUMBER" ]]; then
    PREVIEW_BUILD_NUMBER="${BUILD_NUMBER:-}"
  fi
  if [[ -z "$PREVIEW_BRANCH" ]]; then
    PREVIEW_BRANCH="${INPUT_REF:-}"
  fi

  if [[ -n "$PREVIEW_IPA_PATH" && -f "$PREVIEW_IPA_PATH" ]]; then
    cloud_ipa_file="$PREVIEW_IPA_PATH"
  elif [[ -n "$PREVIEW_IPA_URL" ]]; then
    fetched_ipa="${sign_dir}/cloud-preview.ipa"
    fetch_ipa_curl_args=(-fsSL --connect-timeout 10 --max-time 60)
    if [[ "${XCLOOM_ACTION_TEST_ALLOW_LOCAL_HTTP:-0}" == "1" ]] && is_local_http_url "$PREVIEW_IPA_URL"; then
      :
    else
      fetch_ipa_curl_args+=(--proto '=https' --tlsv1.2)
    fi
    if curl "${fetch_ipa_curl_args[@]}" "$PREVIEW_IPA_URL" -o "$fetched_ipa" 2>/dev/null && [[ -s "$fetched_ipa" ]]; then
      cloud_ipa_file="$fetched_ipa"
    fi
  fi

  if [[ "$use_direct_cloud_preview" == "1" && "$PREVIEW_PERSISTED" == "1" ]]; then
    cloud_preview_registered=1
  elif [[ -n "$server_url" && -n "$_xcloom_token" && -n "$BUILD_ID" ]]; then
    if [[ -n "$cloud_ipa_file" && -f "$cloud_ipa_file" ]]; then
      safe_upload_ipa="${sign_dir}/upload.ipa"
      cp -- "$cloud_ipa_file" "$safe_upload_ipa"
      previews_upload_url="${server_url}/v1/previews"
      previews_hdr_cfg="${sign_dir}/previews-hdr.cfg"
      previews_resp_file="${sign_dir}/previews-resp.json"
      (
        umask 077
        CLOUD_TOK="$_xcloom_token" python3 -I - "$previews_hdr_cfg" <<'PY'
import os, sys
tok = os.environ.get("CLOUD_TOK", "")
if any(c in tok for c in ("\r", "\n", "\x00")):
    raise SystemExit("invalid bearer token")
escaped = tok.replace("\\", "\\\\").replace('"', '\\"')
with open(sys.argv[1], "w", encoding="utf-8") as f:
    f.write(f'header = "Authorization: Bearer {escaped}"\n')
os.chmod(sys.argv[1], 0o600)
PY
      )
      upload_curl_args=(
        -sS --connect-timeout 10 --max-time 60
        -K "$previews_hdr_cfg"
        -X POST
        --form-string "build_id=${BUILD_ID}"
        --form-string "app_name=${PREVIEW_APP_NAME}"
        --form-string "bundle_id=${PREVIEW_BUNDLE_ID}"
        --form-string "version=${PREVIEW_VERSION}"
        --form-string "build_number=${PREVIEW_BUILD_NUMBER}"
        --form-string "branch=${PREVIEW_BRANCH}"
        --form-string "commit_sha=${PREVIEW_COMMIT_SHA}"
        -F "ipa=@${safe_upload_ipa};type=application/octet-stream"
        -o "$previews_resp_file"
        -w "%{http_code}"
      )
      if [[ "${XCLOOM_ACTION_TEST_ALLOW_LOCAL_HTTP:-0}" == "1" ]] && is_local_http_url "$previews_upload_url"; then
        :
      else
        upload_curl_args+=(--proto '=https' --tlsv1.2)
      fi
      previews_rc=0
      previews_http_code="$(curl "${upload_curl_args[@]}" "$previews_upload_url" 2>/dev/null)" || previews_rc=$?
      rm -f "$previews_hdr_cfg"
      if [[ "$previews_rc" -eq 0 && "$previews_http_code" =~ ^2[0-9][0-9]$ ]]; then
        cloud_preview_registered=1
      else
        echo "::warning::Could not register signed preview with XCLoom Cloud (${previews_upload_url}, HTTP ${previews_http_code:-curl_error}); falling back to runner PR comment if enabled." >&2
      fi
    elif [[ "$_xcloom_auth_mode" == "oidc" && "$preview_qr_comment" == "auto" ]]; then
      echo "::warning::Signed preview IPA was not available for XCLoom Cloud registration; falling back to runner PR comment." >&2
    fi
  fi
fi
# Upload app size X-Ray report (if not already uploaded by worker) and run offline
# App Store preflight on the signed .ipa so xcloom[bot] renders both on the PR card.
xray_target="${DOWNLOADED_APP_PATH:-}"
if [[ -z "$xray_target" || ! -e "$xray_target" ]]; then
  xray_target="${cloud_ipa_file:-}"
fi
run_optional_xray_upload "$xray_target" "${BUILD_ID:-}" "${HAS_WORKER_XRAY:-0}"
run_optional_preflight_upload "${cloud_ipa_file:-}" "${BUILD_ID:-}" "$sign_dir"
unset _xcloom_token

summary_md_path="${sign_dir}/summary.md"
emit_outputs_and_summary "$build_json_path" "$preview_json_path" "$summary_md_path"

if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
  cat "$summary_md_path" >> "$GITHUB_STEP_SUMMARY"
fi

should_post_preview_comment=0
case "$preview_qr_comment" in
  true)
    should_post_preview_comment=1
    ;;
  auto)
    if [[ "$_xcloom_auth_mode" == "oidc" && "$cloud_preview_registered" == "1" ]]; then
      should_post_preview_comment=0
    else
      should_post_preview_comment=1
    fi
    ;;
  false)
    should_post_preview_comment=0
    ;;
esac

if [[ "$should_post_preview_comment" == "1" ]] \
  && [[ "${GITHUB_EVENT_NAME:-}" == "pull_request" || "${GITHUB_EVENT_NAME:-}" == "pull_request_target" ]] \
  && [[ -n "$_github_token" ]] \
  && [[ -n "${GITHUB_REPOSITORY:-}" ]] \
  && [[ -n "${GITHUB_EVENT_PATH:-}" && -f "${GITHUB_EVENT_PATH:-}" ]]; then
  INPUT_GITHUB_TOKEN="$_github_token" python3 -I - "$summary_md_path" <<'PY'
import json, os, sys, urllib.error, urllib.request

token = os.environ.get("INPUT_GITHUB_TOKEN", "").strip()
repo = os.environ.get("GITHUB_REPOSITORY", "").strip()
event_path = os.environ.get("GITHUB_EVENT_PATH", "").strip()
api_base = os.environ.get("GITHUB_API_URL", "https://api.github.com").rstrip("/")
marker = "<!-- xcloom-preview-qr -->"

with open(event_path, "r", encoding="utf-8") as f:
    event = json.load(f)
pr_number = None
if isinstance(event.get("pull_request"), dict):
    pr_number = event["pull_request"].get("number")
if pr_number is None:
    pr_number = event.get("number")
if not pr_number:
    sys.exit(0)

with open(sys.argv[1], "r", encoding="utf-8") as f:
    body_md = f.read()

headers = {
    "Authorization": f"Bearer {token}",
    "Accept": "application/vnd.github+json",
    "User-Agent": "xcloom-github-action",
    "Content-Type": "application/json",
}

existing_id = None
for page in range(1, 6):
    list_url = f"{api_base}/repos/{repo}/issues/{pr_number}/comments?per_page=100&page={page}"
    req = urllib.request.Request(list_url, headers=headers, method="GET")
    with urllib.request.urlopen(req, timeout=20) as resp:
        comments = json.loads(resp.read().decode("utf-8"))
    if not isinstance(comments, list) or not comments:
        break
    for c in comments:
        if not isinstance(c, dict):
            continue
        if marker not in (c.get("body") or ""):
            continue
        user = c.get("user") if isinstance(c.get("user"), dict) else {}
        user_login = str(user.get("login") or "")
        if user_login == "github-actions[bot]":
            existing_id = c.get("id")
            break
    if existing_id is not None or len(comments) < 100:
        break

payload = json.dumps({"body": body_md}).encode("utf-8")
post_url = f"{api_base}/repos/{repo}/issues/{pr_number}/comments"

if existing_id is not None:
    patch_url = f"{api_base}/repos/{repo}/issues/comments/{existing_id}"
    try:
        patch_req = urllib.request.Request(
            patch_url, data=payload, headers=headers, method="PATCH"
        )
        with urllib.request.urlopen(patch_req, timeout=20) as resp:
            resp.read()
        sys.exit(0)
    except urllib.error.HTTPError as e:
        if e.code not in (403, 404):
            raise

post_req = urllib.request.Request(
    post_url, data=payload, headers=headers, method="POST"
)
with urllib.request.urlopen(post_req, timeout=20) as resp:
    resp.read()
PY
fi
unset _github_token
