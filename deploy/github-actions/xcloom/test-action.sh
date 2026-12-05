#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ACTION_YML="${SCRIPT_DIR}/action.yml"

TMP_BASE="${TMPDIR:-/tmp}"
TMP_BASE="${TMP_BASE%/}"
TMP_ROOT="$(mktemp -d "${TMP_BASE}/xcloom-action-test.XXXXXX")"
MOCK_API_PID=""
cleanup() {
  if [[ -n "$MOCK_API_PID" ]]; then
    kill "$MOCK_API_PID" 2>/dev/null || true
    wait "$MOCK_API_PID" 2>/dev/null || true
  fi
  rm -rf "$TMP_ROOT"
}
trap cleanup EXIT

# Execute the real shared action runner script used by both root `action.yml` and
# `deploy/github-actions/xcloom/action.yml`.
ACTION_RUN_SH="${SCRIPT_DIR}/run.sh"
[[ -x "$ACTION_RUN_SH" ]] || { echo "missing executable ${ACTION_RUN_SH}" >&2; exit 1; }

# Build a mock `xcloom` binary that verifies argv/env security invariants, 0700/0600 permissions,
# and records every invocation as JSONL.
MOCK_BIN_DIR="${TMP_ROOT}/bin"
mkdir -p "$MOCK_BIN_DIR"
cat > "${MOCK_BIN_DIR}/xcloom" <<'PY'
#!/usr/bin/env python3
import json, os, stat, sys

log_path = os.environ["MOCK_XCLOOM_LOG"]
secret_pw = os.environ.get("MOCK_FORBIDDEN_ARGV_SECRET", "")
argv = sys.argv[1:]

if secret_pw and any(secret_pw in a for a in argv):
    sys.stderr.write("SECURITY VIOLATION: secret password appeared in argv!\n")
    sys.exit(99)

rec = {
    "argv": argv,
    "XCLOOM_URL": os.environ.get("XCLOOM_URL", ""),
    "XCLOOM_TOKEN": os.environ.get("XCLOOM_TOKEN", ""),
    "XCLOOM_PR_NUMBER": os.environ.get("XCLOOM_PR_NUMBER", ""),
    "XCLOOM_COMMIT_SHA": os.environ.get("XCLOOM_COMMIT_SHA", ""),
    "XCLOOM_PROGRESS_STDERR": os.environ.get("XCLOOM_PROGRESS_STDERR", ""),
    "ACTIONS_ID_TOKEN_REQUEST_TOKEN": os.environ.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN", ""),
    "XCLOOM_P12_PASSWORD": os.environ.get("XCLOOM_P12_PASSWORD", ""),
    "INPUT_PREVIEW_P12_PASSWORD": os.environ.get("INPUT_PREVIEW_P12_PASSWORD", ""),
    "XCLOOM_OTA_UPLOAD_TOKEN": os.environ.get("XCLOOM_OTA_UPLOAD_TOKEN", ""),
    "INPUT_PREVIEW_RELAY_TOKEN": os.environ.get("INPUT_PREVIEW_RELAY_TOKEN", ""),
    "INPUT_GITHUB_TOKEN": os.environ.get("INPUT_GITHUB_TOKEN", ""),
    "INPUT_PREVIEW_P12_BASE64": os.environ.get("INPUT_PREVIEW_P12_BASE64", ""),
    "INPUT_PREVIEW_PROFILE_BASE64": os.environ.get("INPUT_PREVIEW_PROFILE_BASE64", ""),
}

def get_flag(args, flag):
    prefix = flag + "="
    for idx, a in enumerate(args):
        if a == flag and idx + 1 < len(args):
            return args[idx + 1]
        if a.startswith(prefix):
            return a[len(prefix):]
    return None

if argv and argv[0] == "preview":
    for flag in ("--p12", "--profile"):
        p = get_flag(argv, flag)
        if p:
            st_f = os.stat(p)
            st_d = os.stat(os.path.dirname(p))
            rec[f"{flag}_path"] = p
            rec[f"{flag}_dir"] = os.path.dirname(p)
            rec[f"{flag}_mode"] = oct(stat.S_IMODE(st_f.st_mode))
            rec[f"{flag}_dir_mode"] = oct(stat.S_IMODE(st_d.st_mode))
            rec[f"{flag}_content"] = open(p, "rb").read().decode("utf-8", errors="replace")

with open(log_path, "a", encoding="utf-8") as f:
    f.write(json.dumps(rec) + "\n")

if argv and argv[0] in ("build", "archive", "testflight"):
    if os.environ.get("MOCK_BUILD_FAIL") == "1":
        if "--json" in argv:
            print(json.dumps({
                "ok": False,
                "status": "failed",
                "build_id": os.environ.get("MOCK_BUILD_ID", "bld_failed_999"),
                "error": "simulated compile error",
            }))
        sys.exit(1)
    app_dir = ""
    dl_dir = get_flag(argv, "--download-app")
    if dl_dir:
        app_dir = os.path.join(dl_dir, "DemoApp.app")
        os.makedirs(app_dir, exist_ok=True)
        with open(os.path.join(app_dir, "Info.plist"), "w", encoding="utf-8") as f:
            f.write("<plist/>")
    if "--json" in argv:
        build_id = os.environ.get(
            "MOCK_BUILD_ID",
            "bld_action_101" if dl_dir else "bld_default_1",
        )
        doc = {
            "ok": True,
            "status": "succeeded",
            "build_id": build_id,
            "mac_seconds": 1.42 if dl_dir else 0.75,
            "cache_hit_rate": 0.95 if dl_dir else 0.88,
        }
        if app_dir:
            doc["downloaded_app_path"] = app_dir
        if os.environ.get("MOCK_BUILD_HAS_XRAY") == "1":
            doc["xray"] = {"total_bytes": 14200000, "baseline_branch": "main", "top_regressions": []}
        print(json.dumps(doc))
        sys.exit(0)
    print("[OK] bld_default_1 in 2.1s")
    sys.exit(0)

if argv and argv[0] == "xray":
    if os.environ.get("MOCK_XRAY_FAIL") == "1":
        sys.stderr.write("simulated xray upload error\n")
        sys.exit(1)
    print(json.dumps({"ok": True, "cloud_upload": {"ok": True}}))
    sys.exit(0)

if argv and argv[0] == "preflight":
    pf_doc = {
        "ok": os.environ.get("MOCK_PREFLIGHT_FAIL") != "1",
        "checks_passed": 18,
        "summary": {
            "passed": 18,
            "warnings": 1,
            "errors": 1 if os.environ.get("MOCK_PREFLIGHT_FAIL") == "1" else 0,
            "deferred": 0,
        },
        "issues": [
            {
                "code": "ITMS-90035" if os.environ.get("MOCK_PREFLIGHT_FAIL") == "1" else "XCLOOM-WARN-1",
                "severity": "error" if os.environ.get("MOCK_PREFLIGHT_FAIL") == "1" else "warning",
                "message": "Simulated preflight finding",
            }
        ],
    }
    print(json.dumps(pf_doc))
    sys.exit(1 if os.environ.get("MOCK_PREFLIGHT_FAIL") == "1" else 0)

if argv and argv[0] == "preview":
    if os.environ.get("MOCK_PREVIEW_FAIL") == "1":
        sys.stderr.write("simulated preview upload error\n")
        sys.exit(1)
    if os.environ.get("MOCK_MALICIOUS_PREVIEW") == "1":
        print(json.dumps({
            "ok": True,
            "status": "uploaded",
            "display_name": "<script>alert(1)</script>](https://evil.test)`pwn`\ninjected-line",
            "bundle_id": "com.acme.<img src=x>`bad`",
            "version": "1.0\n[click](https://evil.test)",
            "install_url": "https://relay.xcloom.dev/ota/prv_safe/install",
            "itms_services_url": "itms-services://?action=download-manifest&url=https%3A%2F%2Frelay.xcloom.dev%2Fota%2Fprv_safe%2Fmanifest.plist",
            "qr_utf8": "█▀▄ \n████\n",
        }))
        sys.exit(0)
    if os.environ.get("MOCK_BAD_URL_PREVIEW") == "1":
        print(json.dumps({
            "ok": True,
            "status": "uploaded",
            "display_name": "BadURL",
            "bundle_id": "com.acme.bad",
            "version": "1.0",
            "install_url": "javascript:alert(1)",
            "itms_services_url": "itms-services://?action=download-manifest&url=https%3A%2F%2Frelay.xcloom.dev%2Fota%2Fprv%2Fmanifest.plist",
            "qr_utf8": "████\n",
        }))
        sys.exit(0)
    if os.environ.get("MOCK_BAD_QR_PREVIEW") == "1":
        print(json.dumps({
            "ok": True,
            "status": "uploaded",
            "display_name": "BadQR",
            "bundle_id": "com.acme.badqr",
            "version": "1.0",
            "install_url": "https://relay.xcloom.dev/ota/prv_ok/install",
            "itms_services_url": "itms-services://?action=download-manifest&url=https%3A%2F%2Frelay.xcloom.dev%2Fota%2Fprv_ok%2Fmanifest.plist",
            "qr_utf8": "████\n```\n<script>alert(1)</script>\n```",
        }))
        sys.exit(0)
    ipa_url_val = os.environ.get("MOCK_IPA_URL", "http://127.0.0.1:1/ota/prv_deadbeef/app.ipa")
    is_persist = "--persist" in argv
    out_doc = {
        "ok": True,
        "status": "persisted" if is_persist else "uploaded",
        "persisted": is_persist,
        "display_name": "DemoApp Dev",
        "bundle_id": "com.acme.demo.dev",
        "version": "1.2.3",
        "build_number": "42",
        "install_url": "https://cloud.xcloom.dev/p/prv_direct1" if is_persist else "https://relay.xcloom.dev/ota/prv_deadbeef/install",
        "manifest_url": "https://cloud.xcloom.dev/p/prv_direct1/manifest.plist" if is_persist else "https://relay.xcloom.dev/ota/prv_deadbeef/manifest.plist",
        "ipa_url": ipa_url_val,
        "itms_services_url": "itms-services://?action=download-manifest&url=https%3A%2F%2Fcloud.xcloom.dev%2Fp%2Fprv_direct1%2Fmanifest.plist" if is_persist else "itms-services://?action=download-manifest&url=https%3A%2F%2Frelay.xcloom.dev%2Fota%2Fprv_deadbeef%2Fmanifest.plist",
        "qr_utf8": "████\n█  █\n████\n",
        "qr_svg": "<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>",
    }
    mock_ipa_path = os.environ.get("MOCK_IPA_PATH", "")
    if mock_ipa_path:
        out_doc["ipa_path"] = mock_ipa_path
    print(json.dumps(out_doc))
    sys.exit(0)

sys.stderr.write(f"unexpected mock xcloom invocation: {argv}\n")
sys.exit(2)
PY
chmod +x "${MOCK_BIN_DIR}/xcloom"

# Start a local mock GitHub API + installer server supporting:
# - GET/POST/PATCH PR comments with user.type / user.login, pagination, and optional 403 on PATCH
# - GET /install.sh serving a mock installer that records its full process environment
GH_API_LOG="${TMP_ROOT}/gh-api.jsonl"
GH_API_PORT_FILE="${TMP_ROOT}/gh-api.port"
INSTALLER_ENV_LOG="${TMP_ROOT}/installer-env.json"
python3 - "$GH_API_LOG" "$GH_API_PORT_FILE" "$MOCK_BIN_DIR/xcloom" "$INSTALLER_ENV_LOG" <<'PY' &
import http.server, json, shlex, sys, urllib.parse

log_path = sys.argv[1]
port_file = sys.argv[2]
mock_xcloom_src = sys.argv[3]
installer_env_log = sys.argv[4]

# Per-PR comment state:
# PR 42: seeded with a NON-BOT user comment AND an unrelated third-party Bot comment
#        containing the sticky marker (both must be ignored; only github-actions[bot] matches!)
# PR 43: seeded with a github-actions[bot] comment whose PATCH returns 403 (triggers POST fallback!)
pr_comments = {
    42: [
        {
            "id": 7777,
            "body": "<!-- xcloom-preview-qr -->\nHijacked by attacker!",
            "user": {"login": "evil-contributor", "type": "User"},
        },
        {
            "id": 7778,
            "body": "<!-- xcloom-preview-qr -->\nUnrelated bot comment!",
            "user": {"login": "other-bot[bot]", "type": "Bot"},
        },
    ],
    43: [
        {
            "id": 8888,
            "body": "<!-- xcloom-preview-qr -->\nOld bot comment (403 on PATCH)",
            "user": {"login": "github-actions[bot]", "type": "Bot"},
        }
    ],
}
next_id = [9001]

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _record(self, body_obj):
        with open(log_path, "a", encoding="utf-8") as f:
            f.write(json.dumps({
                "method": self.command,
                "path": self.path,
                "auth": self.headers.get("Authorization", ""),
                "body": body_obj,
            }) + "\n")

    def do_GET(self):
        if self.path == "/install.sh":
            script = (
                "#!/bin/sh\n"
                "set -eu\n"
                "python3 -c 'import json, os, sys; open(sys.argv[1], \"w\").write(json.dumps(dict(os.environ)))' "
                + shlex.quote(installer_env_log)
                + "\n"
                + f"cp {shlex.quote(mock_xcloom_src)} \"$XCLOOM_INSTALL_DIR/xcloom\"\n"
                + "chmod +x \"$XCLOOM_INSTALL_DIR/xcloom\"\n"
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(script)))
            self.end_headers()
            self.wfile.write(script)
            return

        self._record(None)
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path == "/oidc/token":
            if self.headers.get("Authorization") != "bearer mock-gh-oidc-req-tok":
                payload = json.dumps({"error": "invalid_oidc_request_token"}).encode("utf-8")
                self.send_response(401)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            qs = urllib.parse.parse_qs(parsed.query)
            case = qs.get("case", ["ok_untrusted"])[0]
            aud = qs.get("audience", [""])[0]
            jwt_val = f"jwt:{case}:{aud}"
            payload = json.dumps({"count": 1, "value": jwt_val}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return

        if parsed.path == "/ota/prv_oidc/app.ipa":
            ipa_bytes = b"PK\x03\x04mock-fetched-relay-ipa"
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(ipa_bytes)))
            self.end_headers()
            self.wfile.write(ipa_bytes)
            return

        for pr_num, items in pr_comments.items():
            if parsed.path == f"/repos/acme/demo/issues/{pr_num}/comments":
                qs = urllib.parse.parse_qs(parsed.query)
                page = int(qs.get("page", ["1"])[0])
                per_page = int(qs.get("per_page", ["100"])[0])
                start = (page - 1) * per_page
                slice_items = items[start : start + per_page]
                payload = json.dumps(slice_items).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
        self.send_response(404)
        self.end_headers()

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(n)
        if self.path == "/v1/previews":
            ct = self.headers.get("Content-Type", "")
            fields = {}
            ipa_len = 0
            if "boundary=" in ct:
                boundary = ct.split("boundary=", 1)[1].strip().strip('"').encode("utf-8")
                for part in raw.split(b"--" + boundary)[1:]:
                    if part.startswith(b"--") or b"\r\n\r\n" not in part:
                        continue
                    hdr_blob, content = part.split(b"\r\n\r\n", 1)
                    if content.endswith(b"\r\n"):
                        content = content[:-2]
                    hdr_text = hdr_blob.decode("utf-8", errors="replace")
                    if 'name="' in hdr_text:
                        fname = hdr_text.split('name="', 1)[1].split('"', 1)[0]
                        if fname == "ipa":
                            ipa_len = len(content)
                        else:
                            fields[fname] = content.decode("utf-8", errors="replace")
            self._record({"multipart_fields": fields, "ipa_len": ipa_len})
            if fields.get("build_id") == "bld_cloud_preview_fail":
                payload = json.dumps({"detail": "simulated cloud preview error"}).encode("utf-8")
                self.send_response(500)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            payload = json.dumps({
                "id": "prv_cloud_901",
                "build_id": fields.get("build_id", ""),
                "url": "https://xcloom.dev/p/prv_cloud_901",
            }).encode("utf-8")
            self.send_response(201)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        body = json.loads(raw.decode("utf-8"))
        self._record(body)
        if self.path == "/v1/auth/oidc/github":
            oidc_tok = str(body.get("oidc_token") or "")
            if oidc_tok.startswith("jwt:ok_trusted:"):
                payload = json.dumps({
                    "token": "tok_test_oidc_trusted",
                    "untrusted_pr": False,
                }).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            if oidc_tok.startswith("jwt:ok_untrusted:"):
                payload = json.dumps({
                    "token": "tok_test_aaaa1111",
                    "untrusted_pr": True,
                }).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            if oidc_tok.startswith("jwt:repo_not_connected:"):
                payload = json.dumps({
                    "code": "repo_not_connected",
                    "detail": "Repository 'acme/demo' is not connected to an XCLoom workspace. Connect it in Settings -> Repositories.",
                }).encode("utf-8")
                self.send_response(403)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            payload = json.dumps({"detail": "invalid_oidc_token"}).encode("utf-8")
            self.send_response(401)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        for pr_num, items in pr_comments.items():
            if self.path == f"/repos/acme/demo/issues/{pr_num}/comments":
                cid = next_id[0]
                next_id[0] += 1
                item = {
                    "id": cid,
                    "body": body["body"],
                    "user": {"login": "github-actions[bot]", "type": "Bot"},
                }
                items.append(item)
                payload = json.dumps(item).encode("utf-8")
                self.send_response(201)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
        self.send_response(404)
        self.end_headers()

    def do_PUT(self):
        n = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(n)
        body = json.loads(raw.decode("utf-8")) if raw else {}
        self._record(body)
        if self.path.startswith("/v1/builds/") and self.path.endswith("/summary"):
            bid = self.path[len("/v1/builds/"):-len("/summary")]
            payload = json.dumps({
                "ok": True,
                "build_id": bid,
                "preflight": body.get("preflight"),
                "test_summary": body.get("test_summary"),
            }).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        self.send_response(404)
        self.end_headers()

    def do_PATCH(self):
        n = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(n).decode("utf-8"))
        self._record(body)
        prefix = "/repos/acme/demo/issues/comments/"
        if self.path.startswith(prefix):
            cid = int(self.path[len(prefix):])
            if cid == 8888:
                payload = b'{"message":"Forbidden"}'
                self.send_response(403)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            for items in pr_comments.values():
                for item in items:
                    if item["id"] == cid:
                        item["body"] = body["body"]
                        payload = json.dumps(item).encode("utf-8")
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(payload)))
                        self.end_headers()
                        self.wfile.write(payload)
                        return
        self.send_response(404)
        self.end_headers()

srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
with open(port_file, "w", encoding="utf-8") as f:
    f.write(str(srv.server_address[1]))
srv.serve_forever()
PY
MOCK_API_PID=$!

for _ in $(seq 1 50); do
  if [[ -s "$GH_API_PORT_FILE" ]]; then break; fi
  sleep 0.05
done
GH_API_PORT="$(cat "$GH_API_PORT_FILE")"
GH_API_URL="http://127.0.0.1:${GH_API_PORT}"

EVENT_JSON="${TMP_ROOT}/event.json"
echo '{"pull_request":{"number":42,"head":{"repo":{"full_name":"acme/demo"}}}}' > "$EVENT_JSON"
EVENT_JSON_43="${TMP_ROOT}/event43.json"
echo '{"pull_request":{"number":43,"head":{"repo":{"full_name":"acme/demo"}}}}' > "$EVENT_JSON_43"
EVENT_JSON_FORK="${TMP_ROOT}/event_fork.json"
echo '{"pull_request":{"number":44,"head":{"repo":{"full_name":"fork-attacker/demo"}}}}' > "$EVENT_JSON_FORK"

# Shared helper module to parse GitHub Actions `key<<DELIM\nval\nDELIM` outputs cleanly.
cat > "${TMP_ROOT}/gh_out_helper.py" <<'PY'
def parse_gh_output(path):
    raw = open(path, encoding="utf-8").read().splitlines()
    out = {}
    delims = {}
    i = 0
    while i < len(raw):
        line = raw[i]
        assert "<<" in line, f"expected EOF delimiter syntax in GITHUB_OUTPUT, got: {line!r}"
        k, delim = line.split("<<", 1)
        assert delim.startswith("__XCLOOM_EOF_") and delim.endswith("__"), f"bad delimiter: {delim!r}"
        i += 1
        vals = []
        while i < len(raw) and raw[i] != delim:
            vals.append(raw[i])
            i += 1
        assert i < len(raw) and raw[i] == delim, f"unterminated delimiter {delim!r}"
        out[k] = "\n".join(vals)
        delims[k] = delim
        i += 1
    return out, delims
PY

# --- Case 1 (P1-2): Plain mode=build (no preview signing inputs) emits declared outputs to $GITHUB_OUTPUT ---
LOG1="${TMP_ROOT}/case1.jsonl"
OUT1="${TMP_ROOT}/out1.txt"
DL1="${TMP_ROOT}/dl1"
PATH="${MOCK_BIN_DIR}:${PATH}" \
MOCK_XCLOOM_LOG="$LOG1" \
XCLOOM_URL="https://api.xcloom.dev" \
XCLOOM_TOKEN="tok_slot_1" \
INPUT_MODE="build" \
INPUT_REF="HEAD" \
INPUT_TRIGGER="github-actions" \
INPUT_SCHEME="" \
INPUT_PLATFORM="" \
INPUT_DOWNLOAD_APP="$DL1" \
INPUT_PREVIEW_P12_BASE64="" \
INPUT_PREVIEW_P12_PASSWORD="" \
INPUT_PREVIEW_CERT_BASE64="" \
INPUT_PREVIEW_KEY_BASE64="" \
INPUT_PREVIEW_PROFILE_BASE64="" \
INPUT_PREVIEW_RELAY_URL="https://relay.xcloom.dev" \
INPUT_PREVIEW_RELAY_TOKEN="" \
INPUT_PREVIEW_BUNDLE_ID_SUFFIX=".dev" \
INPUT_PREVIEW_QR_COMMENT="true" \
INPUT_GITHUB_TOKEN="" \
GITHUB_OUTPUT="$OUT1" \
bash "$ACTION_RUN_SH"

PYTHONPATH="$TMP_ROOT" python3 - "$LOG1" "$OUT1" <<'PY'
import json, sys
from gh_out_helper import parse_gh_output
recs = [json.loads(line) for line in open(sys.argv[1], encoding="utf-8")]
assert len(recs) == 2, f"expected build + auto xray calls, got {recs}"
argv = recs[0]["argv"]
assert argv[:2] == ["build", "--remote"] and any(a.startswith("--repo=") for a in argv), argv
assert "--json" in argv, argv
assert any(a.startswith("--download-app=") for a in argv), argv
assert not any(a == "--platform" or a.startswith("--platform=") for a in argv), argv
assert recs[0]["XCLOOM_TOKEN"] == "tok_slot_1"
assert recs[1]["argv"][0] == "xray", recs[1]
assert "--upload" in recs[1]["argv"] and any(a.startswith("--build-id=") for a in recs[1]["argv"]), recs[1]
assert recs[1]["XCLOOM_TOKEN"] == "tok_slot_1", recs[1]
outputs, delims = parse_gh_output(sys.argv[2])
assert outputs["build-id"] == "bld_action_101", outputs
assert outputs["mac-seconds"] == "1.42", outputs
assert outputs["cache-hit-rate"] == "0.95", outputs
assert outputs["downloaded-app-path"].endswith("DemoApp.app"), outputs
assert len(set(delims.values())) == len(delims), "each output should use a fresh random EOF delimiter"
PY

# --- Case 2 (P1-3 + P2): First PR run ignores non-bot hijack comment (POSTs new bot comment) AND scopes secret env ---
LOG2="${TMP_ROOT}/case2.jsonl"
OUT2="${TMP_ROOT}/out2.txt"
SUM2="${TMP_ROOT}/sum2.md"
P12_B64="$(printf 'FAKE-P12-BYTES' | base64 | tr -d '\n')"
PROF_B64="$(printf 'FAKE-PROFILE-BYTES' | base64 | tr -d '\n')"
SECRET_PW="super-secret-p12-pass-98765"
RELAY_TOK="secret-relay-token-444"
GH_TOK="ghs_test_token_123"

# Run with an isolated HOME + PATH lacking xcloom so the real installer path executes and logs its env!
ISO_HOME="${TMP_ROOT}/iso-home"
ISO_INSTALL_DIR="${ISO_HOME}/.local/bin"
mkdir -p "$ISO_HOME"
CLEAN_PATH="/usr/bin:/bin:/usr/sbin:/sbin"
if [[ -d /opt/homebrew/bin && ! -x /opt/homebrew/bin/xcloom ]]; then CLEAN_PATH="${CLEAN_PATH}:/opt/homebrew/bin"; fi
if [[ -d /usr/local/bin && ! -x /usr/local/bin/xcloom ]]; then CLEAN_PATH="${CLEAN_PATH}:/usr/local/bin"; fi

HOME="$ISO_HOME" \
PATH="$CLEAN_PATH" \
XCLOOM_INSTALL_DIR="$ISO_INSTALL_DIR" \
XCLOOM_INSTALL_URL="${GH_API_URL}/install.sh" \
XCLOOM_ALLOW_INSECURE_LOOPBACK_INSTALL="1" \
INPUT_VERSION="v0.10.0" \
MOCK_XCLOOM_LOG="$LOG2" \
MOCK_FORBIDDEN_ARGV_SECRET="$SECRET_PW" \
XCLOOM_URL="https://api.xcloom.dev" \
XCLOOM_TOKEN="tok_slot_1" \
INPUT_MODE="build" \
INPUT_REF="pr-42" \
INPUT_TRIGGER="pr-preview" \
INPUT_SCHEME="DemoApp" \
INPUT_PLATFORM="" \
INPUT_DOWNLOAD_APP="" \
INPUT_PREVIEW_P12_BASE64="$P12_B64" \
INPUT_PREVIEW_P12_PASSWORD="$SECRET_PW" \
INPUT_PREVIEW_CERT_BASE64="" \
INPUT_PREVIEW_KEY_BASE64="" \
INPUT_PREVIEW_PROFILE_BASE64="$PROF_B64" \
INPUT_PREVIEW_RELAY_URL="https://relay.xcloom.dev" \
INPUT_PREVIEW_RELAY_TOKEN="$RELAY_TOK" \
INPUT_PREVIEW_BUNDLE_ID_SUFFIX=".dev" \
INPUT_PREVIEW_QR_COMMENT="true" \
INPUT_GITHUB_TOKEN="$GH_TOK" \
GITHUB_EVENT_NAME="pull_request" \
GITHUB_EVENT_PATH="$EVENT_JSON" \
GITHUB_REPOSITORY="acme/demo" \
GITHUB_API_URL="$GH_API_URL" \
GITHUB_OUTPUT="$OUT2" \
GITHUB_STEP_SUMMARY="$SUM2" \
bash "$ACTION_RUN_SH"

PYTHONPATH="$TMP_ROOT" python3 - "$LOG2" "$OUT2" "$SUM2" "$GH_API_LOG" "$SECRET_PW" "$RELAY_TOK" "$INSTALLER_ENV_LOG" <<'PY'
import json, os, sys
from gh_out_helper import parse_gh_output

# Verify installer received ZERO secrets in its environment and got XCLOOM_VERSION!
inst_env = json.load(open(sys.argv[7], encoding="utf-8"))
assert inst_env.get("XCLOOM_VERSION") == "v0.10.0", f"expected XCLOOM_VERSION=v0.10.0, got {inst_env.get('XCLOOM_VERSION')!r}"
for forbidden in (
    "XCLOOM_TOKEN",
    "XCLOOM_P12_PASSWORD",
    "INPUT_PREVIEW_P12_PASSWORD",
    "XCLOOM_OTA_UPLOAD_TOKEN",
    "INPUT_PREVIEW_RELAY_TOKEN",
    "INPUT_GITHUB_TOKEN",
    "INPUT_PREVIEW_P12_BASE64",
    "INPUT_PREVIEW_PROFILE_BASE64",
):
    assert not inst_env.get(forbidden), f"installer leaked {forbidden} in env!"

recs = [json.loads(l) for l in open(sys.argv[1], encoding="utf-8")]
assert len(recs) == 3, f"expected build + preview + auto xray, got {recs}"
assert recs[2]["argv"][0] == "xray", recs[2]
for forbidden in (
    "XCLOOM_P12_PASSWORD",
    "INPUT_PREVIEW_P12_PASSWORD",
    "XCLOOM_OTA_UPLOAD_TOKEN",
    "INPUT_PREVIEW_RELAY_TOKEN",
    "INPUT_GITHUB_TOKEN",
    "INPUT_PREVIEW_P12_BASE64",
    "INPUT_PREVIEW_PROFILE_BASE64",
):
    assert recs[2][forbidden] == "", f"xcloom xray leaked {forbidden}: {recs[2]}"

# Verify `xcloom build --remote` received XCLOOM_TOKEN but ZERO signing/relay/github secrets!
b_rec = recs[0]
b_argv = b_rec["argv"]
assert b_argv[0] == "build"
assert "--remote" in b_argv
assert "--platform=ios" in b_argv, b_argv
assert any(a.startswith("--download-app=") for a in b_argv), b_argv
assert "--json" in b_argv
assert b_rec["XCLOOM_TOKEN"] == "tok_slot_1"
for forbidden in (
    "XCLOOM_P12_PASSWORD",
    "INPUT_PREVIEW_P12_PASSWORD",
    "XCLOOM_OTA_UPLOAD_TOKEN",
    "INPUT_PREVIEW_RELAY_TOKEN",
    "INPUT_GITHUB_TOKEN",
    "INPUT_PREVIEW_P12_BASE64",
    "INPUT_PREVIEW_PROFILE_BASE64",
):
    assert b_rec[forbidden] == "", f"xcloom build --remote leaked {forbidden}: {b_rec}"

# Verify `xcloom preview` received scoped signing password + relay token, NOT github token or raw b64!
p_rec = recs[1]
p_argv = p_rec["argv"]
assert p_argv[0] == "preview"
assert "--no-runtime" in p_argv
assert "--no-live" in p_argv
assert "--json" in p_argv
assert "--relay-url=https://relay.xcloom.dev" in p_argv, p_argv
assert p_rec["XCLOOM_P12_PASSWORD"] == sys.argv[5]
assert p_rec["XCLOOM_OTA_UPLOAD_TOKEN"] == sys.argv[6]
assert p_rec["INPUT_GITHUB_TOKEN"] == ""
assert p_rec["INPUT_PREVIEW_P12_BASE64"] == ""
assert p_rec["INPUT_PREVIEW_PROFILE_BASE64"] == ""
assert p_rec["--p12_mode"] == "0o600", p_rec
assert p_rec["--profile_mode"] == "0o600", p_rec
assert p_rec["--p12_dir_mode"] == "0o700", p_rec
assert p_rec["--p12_content"] == "FAKE-P12-BYTES"
assert p_rec["--profile_content"] == "FAKE-PROFILE-BYTES"
assert not os.path.exists(p_rec["--p12_dir"]), "0700 signing dir must be deleted on exit"

outputs, _ = parse_gh_output(sys.argv[2])
assert outputs["build-id"] == "bld_action_101", outputs
assert outputs["mac-seconds"] == "1.42", outputs
assert outputs["cache-hit-rate"] == "0.95", outputs
assert outputs["install-url"] == "https://relay.xcloom.dev/ota/prv_deadbeef/install", outputs
assert outputs["itms-url"].startswith("itms-services://?action=download-manifest&url="), outputs
assert outputs["downloaded-app-path"].endswith("DemoApp.app"), outputs

summary = open(sys.argv[3], encoding="utf-8").read()
assert "<!-- xcloom-preview-qr -->" in summary
assert "https://relay.xcloom.dev/ota/prv_deadbeef/install" in summary
assert "itms-services://" in summary
assert "████" in summary
assert "mac `1.42s`" in summary
assert "cache `95.0%`" in summary
assert "Signed locally on this GitHub Actions runner" in summary

# PR 42 had non-bot attacker comment id=7777 with marker -> MUST NOT PATCH 7777; MUST POST new comment!
gh_calls = [json.loads(l) for l in open(sys.argv[4], encoding="utf-8")]
methods = [(c["method"], c["path"]) for c in gh_calls]
assert methods == [
    ("GET", "/repos/acme/demo/issues/42/comments?per_page=100&page=1"),
    ("POST", "/repos/acme/demo/issues/42/comments"),
], methods
assert gh_calls[1]["auth"] == "Bearer ghs_test_token_123"
assert "<!-- xcloom-preview-qr -->" in gh_calls[1]["body"]["body"]
PY

# --- Case 3 (P1-3): Second PR run updates bot's own sticky comment (id=9001) via PATCH ---
LOG3="${TMP_ROOT}/case3.jsonl"
PATH="${MOCK_BIN_DIR}:${PATH}" \
MOCK_XCLOOM_LOG="$LOG3" \
MOCK_FORBIDDEN_ARGV_SECRET="$SECRET_PW" \
XCLOOM_URL="https://api.xcloom.dev" \
XCLOOM_TOKEN="tok_slot_1" \
INPUT_MODE="build" \
INPUT_REF="pr-42-v2" \
INPUT_TRIGGER="pr-preview" \
INPUT_SCHEME="DemoApp" \
INPUT_PLATFORM="" \
INPUT_DOWNLOAD_APP="" \
INPUT_PREVIEW_P12_BASE64="$P12_B64" \
INPUT_PREVIEW_P12_PASSWORD="$SECRET_PW" \
INPUT_PREVIEW_CERT_BASE64="" \
INPUT_PREVIEW_KEY_BASE64="" \
INPUT_PREVIEW_PROFILE_BASE64="$PROF_B64" \
INPUT_PREVIEW_RELAY_URL="https://relay.xcloom.dev" \
INPUT_PREVIEW_RELAY_TOKEN="" \
INPUT_PREVIEW_BUNDLE_ID_SUFFIX=".dev" \
INPUT_PREVIEW_QR_COMMENT="true" \
INPUT_GITHUB_TOKEN="$GH_TOK" \
GITHUB_EVENT_NAME="pull_request" \
GITHUB_EVENT_PATH="$EVENT_JSON" \
GITHUB_REPOSITORY="acme/demo" \
GITHUB_API_URL="$GH_API_URL" \
bash "$ACTION_RUN_SH"

python3 - "$GH_API_LOG" <<'PY'
import json, sys
gh_calls = [json.loads(l) for l in open(sys.argv[1], encoding="utf-8")]
methods = [(c["method"], c["path"]) for c in gh_calls]
assert methods == [
    ("GET", "/repos/acme/demo/issues/42/comments?per_page=100&page=1"),
    ("POST", "/repos/acme/demo/issues/42/comments"),
    ("GET", "/repos/acme/demo/issues/42/comments?per_page=100&page=1"),
    ("PATCH", "/repos/acme/demo/issues/comments/9001"),
], methods
PY

# --- Case 4 (P1-3): PATCH returning 403 on bot comment gracefully falls back to POST ---
LOG4_403="${TMP_ROOT}/case4_403.jsonl"
PATH="${MOCK_BIN_DIR}:${PATH}" \
MOCK_XCLOOM_LOG="$LOG4_403" \
MOCK_FORBIDDEN_ARGV_SECRET="$SECRET_PW" \
XCLOOM_URL="https://api.xcloom.dev" \
XCLOOM_TOKEN="tok_slot_1" \
INPUT_MODE="build" \
INPUT_REF="pr-43" \
INPUT_TRIGGER="pr-preview" \
INPUT_SCHEME="DemoApp" \
INPUT_PLATFORM="" \
INPUT_DOWNLOAD_APP="" \
INPUT_PREVIEW_P12_BASE64="$P12_B64" \
INPUT_PREVIEW_P12_PASSWORD="$SECRET_PW" \
INPUT_PREVIEW_CERT_BASE64="" \
INPUT_PREVIEW_KEY_BASE64="" \
INPUT_PREVIEW_PROFILE_BASE64="$PROF_B64" \
INPUT_PREVIEW_RELAY_URL="https://relay.xcloom.dev" \
INPUT_PREVIEW_RELAY_TOKEN="" \
INPUT_PREVIEW_BUNDLE_ID_SUFFIX=".dev" \
INPUT_PREVIEW_QR_COMMENT="true" \
INPUT_GITHUB_TOKEN="$GH_TOK" \
GITHUB_EVENT_NAME="pull_request" \
GITHUB_EVENT_PATH="$EVENT_JSON_43" \
GITHUB_REPOSITORY="acme/demo" \
GITHUB_API_URL="$GH_API_URL" \
bash "$ACTION_RUN_SH"

python3 - "$GH_API_LOG" <<'PY'
import json, sys
gh_calls = [json.loads(l) for l in open(sys.argv[1], encoding="utf-8")]
tail = [(c["method"], c["path"]) for c in gh_calls[-3:]]
assert tail == [
    ("GET", "/repos/acme/demo/issues/43/comments?per_page=100&page=1"),
    ("PATCH", "/repos/acme/demo/issues/comments/8888"),
    ("POST", "/repos/acme/demo/issues/43/comments"),
], tail
PY

# --- Case 5 (P0-4): Malicious Info.plist fields escaped in summary & PR comment, no $GITHUB_OUTPUT newline injection ---
LOG5="${TMP_ROOT}/case5.jsonl"
OUT5="${TMP_ROOT}/out5.txt"
SUM5="${TMP_ROOT}/sum5.md"
PATH="${MOCK_BIN_DIR}:${PATH}" \
MOCK_XCLOOM_LOG="$LOG5" \
MOCK_MALICIOUS_PREVIEW="1" \
MOCK_BUILD_ID=$'bld_ok\nmalicious-key=injected' \
MOCK_FORBIDDEN_ARGV_SECRET="$SECRET_PW" \
XCLOOM_URL="https://api.xcloom.dev" \
XCLOOM_TOKEN="tok_slot_1" \
INPUT_MODE="build" \
INPUT_REF="pr-42-xss" \
INPUT_TRIGGER="pr-preview" \
INPUT_SCHEME="DemoApp" \
INPUT_PLATFORM="" \
INPUT_DOWNLOAD_APP="" \
INPUT_PREVIEW_P12_BASE64="$P12_B64" \
INPUT_PREVIEW_P12_PASSWORD="$SECRET_PW" \
INPUT_PREVIEW_CERT_BASE64="" \
INPUT_PREVIEW_KEY_BASE64="" \
INPUT_PREVIEW_PROFILE_BASE64="$PROF_B64" \
INPUT_PREVIEW_RELAY_URL="https://relay.xcloom.dev" \
INPUT_PREVIEW_RELAY_TOKEN="" \
INPUT_PREVIEW_BUNDLE_ID_SUFFIX=".dev" \
INPUT_PREVIEW_QR_COMMENT="true" \
INPUT_GITHUB_TOKEN="$GH_TOK" \
GITHUB_EVENT_NAME="pull_request" \
GITHUB_EVENT_PATH="$EVENT_JSON" \
GITHUB_REPOSITORY="acme/demo" \
GITHUB_API_URL="$GH_API_URL" \
GITHUB_OUTPUT="$OUT5" \
GITHUB_STEP_SUMMARY="$SUM5" \
bash "$ACTION_RUN_SH"

PYTHONPATH="$TMP_ROOT" python3 - "$OUT5" "$SUM5" "$GH_API_LOG" <<'PY'
import json, sys
from gh_out_helper import parse_gh_output

outputs, _ = parse_gh_output(sys.argv[1])
assert "malicious-key" not in outputs, f"GITHUB_OUTPUT newline injection occurred: {outputs}"
assert "\n" not in outputs["build-id"] and "\r" not in outputs["build-id"], outputs

summary = open(sys.argv[2], encoding="utf-8").read()
gh_calls = [json.loads(l) for l in open(sys.argv[3], encoding="utf-8")]
comment_body = gh_calls[-1]["body"]["body"]
for text in (summary, comment_body):
    assert "<script>" not in text, f"raw <script> leaked: {text}"
    assert "<img" not in text, f"raw <img> leaked: {text}"
    assert "](https://evil.test)" not in text, f"unescaped markdown link leaked: {text}"
    assert "&lt;script&gt;" in text, f"expected HTML-escaped script tag: {text}"
    assert r"\]\(https://evil.test\)" in text, f"expected escaped markdown link: {text}"
    assert r"\`pwn\`" in text, f"expected escaped backticks: {text}"
    # Title line must remain single-line (no raw newline injection from display_name)
    title_lines = [l for l in text.splitlines() if l.startswith("### XCLoom iOS Preview:")]
    assert len(title_lines) == 1 and "injected-line" in title_lines[0], title_lines
PY

# --- Case 6 (P0-4): Fail closed on invalid install_url and invalid qr_utf8 ---
for bad_env in "MOCK_BAD_URL_PREVIEW=1" "MOCK_BAD_QR_PREVIEW=1"; do
  LOG_BAD="${TMP_ROOT}/case6_${bad_env%%=*}.jsonl"
  set +e
  env "$bad_env" \
    PATH="${MOCK_BIN_DIR}:${PATH}" \
    MOCK_XCLOOM_LOG="$LOG_BAD" \
    XCLOOM_URL="https://api.xcloom.dev" \
    XCLOOM_TOKEN="tok_slot_1" \
    INPUT_MODE="build" \
    INPUT_REF="pr-bad" \
    INPUT_TRIGGER="pr-preview" \
    INPUT_SCHEME="DemoApp" \
    INPUT_PLATFORM="" \
    INPUT_DOWNLOAD_APP="" \
    INPUT_PREVIEW_P12_BASE64="$P12_B64" \
    INPUT_PREVIEW_P12_PASSWORD="$SECRET_PW" \
    INPUT_PREVIEW_CERT_BASE64="" \
    INPUT_PREVIEW_KEY_BASE64="" \
    INPUT_PREVIEW_PROFILE_BASE64="$PROF_B64" \
    INPUT_PREVIEW_RELAY_URL="https://relay.xcloom.dev" \
    INPUT_PREVIEW_RELAY_TOKEN="" \
    INPUT_PREVIEW_BUNDLE_ID_SUFFIX=".dev" \
    INPUT_PREVIEW_QR_COMMENT="false" \
    INPUT_GITHUB_TOKEN="" \
    bash "$ACTION_RUN_SH" 2>/dev/null
  rc=$?
  set -e
  if [[ "$rc" -eq 0 ]]; then
    echo "expected non-zero exit for ${bad_env}" >&2
    exit 1
  fi
done

# --- Case 7: Preview error still deletes the 0700 signing directory via EXIT trap ---
LOG7="${TMP_ROOT}/case7.jsonl"
set +e
PATH="${MOCK_BIN_DIR}:${PATH}" \
MOCK_XCLOOM_LOG="$LOG7" \
MOCK_PREVIEW_FAIL="1" \
MOCK_FORBIDDEN_ARGV_SECRET="$SECRET_PW" \
XCLOOM_URL="https://api.xcloom.dev" \
XCLOOM_TOKEN="tok_slot_1" \
INPUT_MODE="build" \
INPUT_REF="pr-42-err" \
INPUT_TRIGGER="pr-preview" \
INPUT_SCHEME="DemoApp" \
INPUT_PLATFORM="" \
INPUT_DOWNLOAD_APP="" \
INPUT_PREVIEW_P12_BASE64="$P12_B64" \
INPUT_PREVIEW_P12_PASSWORD="$SECRET_PW" \
INPUT_PREVIEW_CERT_BASE64="" \
INPUT_PREVIEW_KEY_BASE64="" \
INPUT_PREVIEW_PROFILE_BASE64="$PROF_B64" \
INPUT_PREVIEW_RELAY_URL="https://relay.xcloom.dev" \
INPUT_PREVIEW_RELAY_TOKEN="" \
INPUT_PREVIEW_BUNDLE_ID_SUFFIX=".dev" \
INPUT_PREVIEW_QR_COMMENT="false" \
INPUT_GITHUB_TOKEN="" \
bash "$ACTION_RUN_SH"
rc=$?
set -e
if [[ "$rc" -eq 0 ]]; then
  echo "expected non-zero exit code when preview fails" >&2
  exit 1
fi

python3 - "$LOG7" <<'PY'
import json, os, sys
recs = [json.loads(l) for l in open(sys.argv[1], encoding="utf-8")]
assert len(recs) == 2
assert not os.path.exists(recs[1]["--p12_dir"]), "0700 signing dir must be deleted even on error"
PY

# --- Case 8 (P0-5): Fork PR refuses preview signing BEFORE decoding credentials or invoking xcloom ---
LOG8="${TMP_ROOT}/case8_fork_sign.jsonl"
ERR8="${TMP_ROOT}/case8_fork_sign.err"
TMP8="${TMP_ROOT}/case8_tmp"
mkdir -p "$TMP8"
set +e
TMPDIR="$TMP8" \
PATH="${MOCK_BIN_DIR}:${PATH}" \
MOCK_XCLOOM_LOG="$LOG8" \
XCLOOM_URL="https://api.xcloom.dev" \
XCLOOM_TOKEN="tok_slot_1" \
INPUT_MODE="build" \
INPUT_REF="pr-44" \
INPUT_TRIGGER="pr-preview" \
INPUT_SCHEME="DemoApp" \
INPUT_PLATFORM="" \
INPUT_DOWNLOAD_APP="" \
INPUT_PREVIEW_P12_BASE64="NOT-VALID-BASE64!!!" \
INPUT_PREVIEW_P12_PASSWORD="$SECRET_PW" \
INPUT_PREVIEW_CERT_BASE64="" \
INPUT_PREVIEW_KEY_BASE64="" \
INPUT_PREVIEW_PROFILE_BASE64="NOT-VALID-BASE64!!!" \
INPUT_PREVIEW_RELAY_URL="https://relay.xcloom.dev" \
INPUT_PREVIEW_RELAY_TOKEN="" \
INPUT_PREVIEW_BUNDLE_ID_SUFFIX=".dev" \
INPUT_PREVIEW_QR_COMMENT="false" \
INPUT_GITHUB_TOKEN="" \
GITHUB_EVENT_NAME="pull_request" \
GITHUB_EVENT_PATH="$EVENT_JSON_FORK" \
GITHUB_REPOSITORY="acme/demo" \
bash "$ACTION_RUN_SH" 2>"$ERR8"
rc=$?
set -e
[[ "$rc" -ne 0 ]] || { echo "expected non-zero exit for fork PR preview signing" >&2; exit 1; }
grep -q "Refusing local preview signing on fork pull request" "$ERR8" || { echo "expected fork PR signing refusal diagnostic, got: $(cat "$ERR8")" >&2; exit 1; }
[[ ! -s "$LOG8" ]] || { echo "xcloom must NOT be invoked when fork PR preview signing is refused" >&2; exit 1; }
[[ -z "$(ls -A "$TMP8")" ]] || { echo "no signing temp dir should be created when fork PR preview signing is refused" >&2; exit 1; }

# --- Case 9 (P0-5): pull_request_target refuses preview signing even for same-repo PR unless allow-fork-signing=true ---
LOG9="${TMP_ROOT}/case9_prt_sign.jsonl"
ERR9="${TMP_ROOT}/case9_prt_sign.err"
set +e
PATH="${MOCK_BIN_DIR}:${PATH}" \
MOCK_XCLOOM_LOG="$LOG9" \
XCLOOM_URL="https://api.xcloom.dev" \
XCLOOM_TOKEN="tok_slot_1" \
INPUT_MODE="build" \
INPUT_REF="pr-42" \
INPUT_TRIGGER="pr-preview" \
INPUT_SCHEME="DemoApp" \
INPUT_PLATFORM="" \
INPUT_DOWNLOAD_APP="" \
INPUT_PREVIEW_P12_BASE64="$P12_B64" \
INPUT_PREVIEW_P12_PASSWORD="$SECRET_PW" \
INPUT_PREVIEW_CERT_BASE64="" \
INPUT_PREVIEW_KEY_BASE64="" \
INPUT_PREVIEW_PROFILE_BASE64="$PROF_B64" \
INPUT_PREVIEW_RELAY_URL="https://relay.xcloom.dev" \
INPUT_PREVIEW_RELAY_TOKEN="" \
INPUT_PREVIEW_BUNDLE_ID_SUFFIX=".dev" \
INPUT_PREVIEW_QR_COMMENT="false" \
INPUT_GITHUB_TOKEN="" \
GITHUB_EVENT_NAME="pull_request_target" \
GITHUB_EVENT_PATH="$EVENT_JSON" \
GITHUB_REPOSITORY="acme/demo" \
bash "$ACTION_RUN_SH" 2>"$ERR9"
rc=$?
set -e
[[ "$rc" -ne 0 ]] || { echo "expected non-zero exit for pull_request_target preview signing" >&2; exit 1; }
grep -q "Refusing local preview signing on pull_request_target" "$ERR9" || { echo "expected pull_request_target refusal diagnostic, got: $(cat "$ERR9")" >&2; exit 1; }
[[ ! -s "$LOG9" ]] || { echo "xcloom must NOT be invoked when pull_request_target signing is refused" >&2; exit 1; }

# Explicit allow-fork-signing='true' permits preview signing when operator opts in.
LOG9B="${TMP_ROOT}/case9b_prt_optin.jsonl"
PATH="${MOCK_BIN_DIR}:${PATH}" \
MOCK_XCLOOM_LOG="$LOG9B" \
XCLOOM_URL="https://api.xcloom.dev" \
XCLOOM_TOKEN="tok_slot_1" \
INPUT_MODE="build" \
INPUT_REF="pr-42" \
INPUT_TRIGGER="pr-preview" \
INPUT_SCHEME="DemoApp" \
INPUT_PLATFORM="" \
INPUT_DOWNLOAD_APP="" \
INPUT_ALLOW_FORK_SIGNING="true" \
INPUT_PREVIEW_P12_BASE64="$P12_B64" \
INPUT_PREVIEW_P12_PASSWORD="$SECRET_PW" \
INPUT_PREVIEW_CERT_BASE64="" \
INPUT_PREVIEW_KEY_BASE64="" \
INPUT_PREVIEW_PROFILE_BASE64="$PROF_B64" \
INPUT_PREVIEW_RELAY_URL="https://relay.xcloom.dev" \
INPUT_PREVIEW_RELAY_TOKEN="" \
INPUT_PREVIEW_BUNDLE_ID_SUFFIX=".dev" \
INPUT_PREVIEW_QR_COMMENT="false" \
INPUT_GITHUB_TOKEN="" \
GITHUB_EVENT_NAME="pull_request_target" \
GITHUB_EVENT_PATH="$EVENT_JSON" \
GITHUB_REPOSITORY="acme/demo" \
bash "$ACTION_RUN_SH" >/dev/null
python3 - "$LOG9B" <<'PY'
import json, sys
recs = [json.loads(l) for l in open(sys.argv[1], encoding="utf-8")]
assert len(recs) == 3 and recs[1]["argv"][0] == "preview" and recs[2]["argv"][0] == "xray", recs
PY

# --- Case 10: Fork PR without preview signing auto-passes --untrusted-pr to xcloom build --remote ---
LOG10="${TMP_ROOT}/case10_fork_untrusted.jsonl"
PATH="${MOCK_BIN_DIR}:${PATH}" \
MOCK_XCLOOM_LOG="$LOG10" \
XCLOOM_URL="https://api.xcloom.dev" \
XCLOOM_TOKEN="tok_untrusted_slot" \
INPUT_MODE="build" \
INPUT_REF="pr-44" \
INPUT_TRIGGER="github-actions" \
INPUT_SCHEME="" \
INPUT_PLATFORM="" \
INPUT_DOWNLOAD_APP="" \
INPUT_PREVIEW_P12_BASE64="" \
INPUT_PREVIEW_P12_PASSWORD="" \
INPUT_PREVIEW_CERT_BASE64="" \
INPUT_PREVIEW_KEY_BASE64="" \
INPUT_PREVIEW_PROFILE_BASE64="" \
INPUT_PREVIEW_RELAY_URL="https://relay.xcloom.dev" \
INPUT_PREVIEW_RELAY_TOKEN="" \
INPUT_PREVIEW_BUNDLE_ID_SUFFIX=".dev" \
INPUT_PREVIEW_QR_COMMENT="false" \
INPUT_GITHUB_TOKEN="" \
GITHUB_EVENT_NAME="pull_request" \
GITHUB_EVENT_PATH="$EVENT_JSON_FORK" \
GITHUB_REPOSITORY="acme/demo" \
bash "$ACTION_RUN_SH" >/dev/null
python3 - "$LOG10" <<'PY'
import json, sys
recs = [json.loads(l) for l in open(sys.argv[1], encoding="utf-8")]
assert len(recs) == 1, recs
assert "--untrusted-pr" in recs[0]["argv"], f"expected --untrusted-pr auto-added on fork PR: {recs[0]['argv']}"
PY

# --- Case 11: Empty token with no OIDC env fails closed with clear actionable error mentioning OIDC and token ---
ERR11="${TMP_ROOT}/case11_empty_tok.err"
set +e
PATH="${MOCK_BIN_DIR}:${PATH}" \
XCLOOM_URL="https://api.xcloom.dev" \
XCLOOM_TOKEN="" \
ACTIONS_ID_TOKEN_REQUEST_URL="" \
ACTIONS_ID_TOKEN_REQUEST_TOKEN="" \
INPUT_OIDC="auto" \
INPUT_MODE="build" \
INPUT_REF="HEAD" \
INPUT_TRIGGER="github-actions" \
INPUT_SCHEME="" \
INPUT_PLATFORM="" \
INPUT_DOWNLOAD_APP="" \
bash "$ACTION_RUN_SH" 2>"$ERR11"
rc=$?
set -e
[[ "$rc" -eq 2 ]] || { echo "expected exit 2 for empty token, got $rc" >&2; exit 1; }
grep -q "id-token: write" "$ERR11" || { echo "expected OIDC id-token: write guidance, got: $(cat "$ERR11")" >&2; exit 1; }
grep -q "secrets.XCLOOM_TOKEN" "$ERR11" || { echo "expected secrets.XCLOOM_TOKEN guidance, got: $(cat "$ERR11")" >&2; exit 1; }

# --- Case 12: Preview-signing branch build failure still emits build-id output and diagnostics ---
LOG12="${TMP_ROOT}/case12_build_fail.jsonl"
OUT12="${TMP_ROOT}/out12.txt"
set +e
PATH="${MOCK_BIN_DIR}:${PATH}" \
MOCK_XCLOOM_LOG="$LOG12" \
MOCK_BUILD_FAIL="1" \
MOCK_BUILD_ID="bld_preview_fail_77" \
XCLOOM_URL="https://api.xcloom.dev" \
XCLOOM_TOKEN="tok_slot_1" \
INPUT_MODE="build" \
INPUT_REF="pr-42-fail" \
INPUT_TRIGGER="pr-preview" \
INPUT_SCHEME="DemoApp" \
INPUT_PLATFORM="" \
INPUT_DOWNLOAD_APP="" \
INPUT_PREVIEW_P12_BASE64="$P12_B64" \
INPUT_PREVIEW_P12_PASSWORD="$SECRET_PW" \
INPUT_PREVIEW_CERT_BASE64="" \
INPUT_PREVIEW_KEY_BASE64="" \
INPUT_PREVIEW_PROFILE_BASE64="$PROF_B64" \
INPUT_PREVIEW_RELAY_URL="https://relay.xcloom.dev" \
INPUT_PREVIEW_RELAY_TOKEN="" \
INPUT_PREVIEW_BUNDLE_ID_SUFFIX=".dev" \
INPUT_PREVIEW_QR_COMMENT="false" \
INPUT_GITHUB_TOKEN="" \
GITHUB_EVENT_NAME="pull_request" \
GITHUB_EVENT_PATH="$EVENT_JSON" \
GITHUB_REPOSITORY="acme/demo" \
GITHUB_OUTPUT="$OUT12" \
bash "$ACTION_RUN_SH" >/dev/null 2>&1
rc=$?
set -e
[[ "$rc" -ne 0 ]] || { echo "expected non-zero exit on remote build failure in preview branch" >&2; exit 1; }
PYTHONPATH="$TMP_ROOT" python3 - "$OUT12" <<'PY'
import sys
from gh_out_helper import parse_gh_output
outputs, _ = parse_gh_output(sys.argv[1])
assert outputs["build-id"] == "bld_preview_fail_77", outputs
PY

# --- Case 13: Non-HTTPS installer URL is rejected by curl --proto '=https' --tlsv1.2 ---
ISO_HOME_HTTP="${TMP_ROOT}/iso-home-http"
mkdir -p "$ISO_HOME_HTTP"
set +e
HOME="$ISO_HOME_HTTP" \
PATH="$CLEAN_PATH" \
XCLOOM_INSTALL_DIR="${ISO_HOME_HTTP}/.local/bin" \
XCLOOM_INSTALL_URL="${GH_API_URL}/install.sh" \
XCLOOM_URL="https://api.xcloom.dev" \
XCLOOM_TOKEN="tok_slot_1" \
INPUT_MODE="build" \
INPUT_REF="HEAD" \
INPUT_TRIGGER="github-actions" \
INPUT_SCHEME="" \
INPUT_PLATFORM="" \
INPUT_DOWNLOAD_APP="" \
bash "$ACTION_RUN_SH" >/dev/null 2>&1
rc=$?
set -e
[[ "$rc" -ne 0 ]] || { echo "expected curl --proto '=https' to reject http:// installer URL" >&2; exit 1; }

# --- Case 14: Zero-secret OIDC flow masks token, forwards exchanged token + XCLOOM_PR_NUMBER, and propagates untrusted_pr ---
LOG14="${TMP_ROOT}/case14_oidc.jsonl"
OUT14="${TMP_ROOT}/out14.txt"
STDOUT14="${TMP_ROOT}/stdout14.txt"
PATH="${MOCK_BIN_DIR}:${PATH}" \
MOCK_XCLOOM_LOG="$LOG14" \
XCLOOM_URL="${GH_API_URL}" \
XCLOOM_TOKEN="" \
XCLOOM_ACTION_TEST_ALLOW_LOCAL_HTTP="1" \
ACTIONS_ID_TOKEN_REQUEST_URL="${GH_API_URL}/oidc/token?api-version=2.0&case=ok_untrusted" \
ACTIONS_ID_TOKEN_REQUEST_TOKEN="mock-gh-oidc-req-tok" \
INPUT_OIDC="auto" \
INPUT_UNTRUSTED_PR="false" \
INPUT_MODE="build" \
INPUT_REF="HEAD" \
INPUT_TRIGGER="github-actions" \
INPUT_SCHEME="" \
INPUT_PLATFORM="" \
INPUT_DOWNLOAD_APP="" \
INPUT_PREVIEW_P12_BASE64="" \
INPUT_PREVIEW_P12_PASSWORD="" \
INPUT_PREVIEW_CERT_BASE64="" \
INPUT_PREVIEW_KEY_BASE64="" \
INPUT_PREVIEW_PROFILE_BASE64="" \
INPUT_PREVIEW_RELAY_URL="https://relay.xcloom.dev" \
INPUT_PREVIEW_RELAY_TOKEN="" \
INPUT_PREVIEW_BUNDLE_ID_SUFFIX=".dev" \
INPUT_PREVIEW_QR_COMMENT="auto" \
INPUT_GITHUB_TOKEN="" \
GITHUB_EVENT_NAME="pull_request" \
GITHUB_EVENT_PATH="$EVENT_JSON" \
GITHUB_REPOSITORY="acme/demo" \
GITHUB_OUTPUT="$OUT14" \
bash "$ACTION_RUN_SH" >"$STDOUT14"

PYTHONPATH="$TMP_ROOT" python3 - "$LOG14" "$STDOUT14" "$GH_API_LOG" "$GH_API_URL" <<'PY'
import json, sys

recs = [json.loads(l) for l in open(sys.argv[1], encoding="utf-8")]
assert len(recs) == 1, f"expected 1 xcloom call, got {recs}"
rec = recs[0]
assert rec["XCLOOM_TOKEN"] == "tok_test_aaaa1111", rec
assert rec["XCLOOM_PR_NUMBER"] == "42", rec
assert rec["ACTIONS_ID_TOKEN_REQUEST_TOKEN"] == "", f"OIDC request token leaked to xcloom: {rec}"
assert "--untrusted-pr" in rec["argv"], f"expected OIDC untrusted_pr=true to force --untrusted-pr: {rec['argv']}"

stdout_lines = open(sys.argv[2], encoding="utf-8").read().splitlines()
assert "::add-mask::tok_test_aaaa1111" in stdout_lines, f"expected ::add-mask:: for OIDC token: {stdout_lines}"

gh_calls = [json.loads(l) for l in open(sys.argv[3], encoding="utf-8")]
exchange_calls = [c for c in gh_calls if c["method"] == "POST" and c["path"] == "/v1/auth/oidc/github"]
assert exchange_calls, "expected POST /v1/auth/oidc/github call"
assert exchange_calls[-1]["body"]["oidc_token"] == f"jwt:ok_untrusted:{sys.argv[4]}", exchange_calls[-1]
PY

# --- Case 15: OIDC 403 repo_not_connected fails non-zero with actionable Console/token error ---
LOG15="${TMP_ROOT}/case15_oidc_403.jsonl"
ERR15="${TMP_ROOT}/case15_oidc_403.err"
set +e
PATH="${MOCK_BIN_DIR}:${PATH}" \
MOCK_XCLOOM_LOG="$LOG15" \
XCLOOM_URL="${GH_API_URL}" \
XCLOOM_TOKEN="" \
XCLOOM_ACTION_TEST_ALLOW_LOCAL_HTTP="1" \
ACTIONS_ID_TOKEN_REQUEST_URL="${GH_API_URL}/oidc/token?api-version=2.0&case=repo_not_connected" \
ACTIONS_ID_TOKEN_REQUEST_TOKEN="mock-gh-oidc-req-tok" \
INPUT_OIDC="auto" \
INPUT_MODE="build" \
INPUT_REF="HEAD" \
INPUT_TRIGGER="github-actions" \
INPUT_SCHEME="" \
INPUT_PLATFORM="" \
INPUT_DOWNLOAD_APP="" \
bash "$ACTION_RUN_SH" 2>"$ERR15"
rc=$?
set -e
[[ "$rc" -ne 0 ]] || { echo "expected non-zero exit on OIDC 403 repo_not_connected" >&2; exit 1; }
grep -q "repo_not_connected" "$ERR15" || { echo "expected repo_not_connected detail, got: $(cat "$ERR15")" >&2; exit 1; }
grep -q "XCLoom Console" "$ERR15" || { echo "expected XCLoom Console hint, got: $(cat "$ERR15")" >&2; exit 1; }
grep -q "secrets.XCLOOM_TOKEN" "$ERR15" || { echo "expected secrets.XCLOOM_TOKEN fallback hint, got: $(cat "$ERR15")" >&2; exit 1; }
[[ ! -s "$LOG15" ]] || { echo "xcloom must NOT be invoked when OIDC exchange fails" >&2; exit 1; }

# --- Case 16: Empty token with oidc=false fails closed (exit 2) mentioning both OIDC and token, and local HTTP OIDC without test flag is rejected ---
LOG16="${TMP_ROOT}/case16_oidc_off.jsonl"
ERR16="${TMP_ROOT}/case16_oidc_off.err"
set +e
PATH="${MOCK_BIN_DIR}:${PATH}" \
MOCK_XCLOOM_LOG="$LOG16" \
XCLOOM_URL="${GH_API_URL}" \
XCLOOM_TOKEN="" \
ACTIONS_ID_TOKEN_REQUEST_URL="${GH_API_URL}/oidc/token?api-version=2.0&case=ok_untrusted" \
ACTIONS_ID_TOKEN_REQUEST_TOKEN="mock-gh-oidc-req-tok" \
INPUT_OIDC="false" \
INPUT_MODE="build" \
INPUT_REF="HEAD" \
INPUT_TRIGGER="github-actions" \
INPUT_SCHEME="" \
INPUT_PLATFORM="" \
INPUT_DOWNLOAD_APP="" \
bash "$ACTION_RUN_SH" 2>"$ERR16"
rc=$?
set -e
[[ "$rc" -eq 2 ]] || { echo "expected exit 2 when token is empty and oidc=false, got $rc" >&2; exit 1; }
grep -q "id-token: write" "$ERR16" || { echo "expected OIDC option in error, got: $(cat "$ERR16")" >&2; exit 1; }
grep -q "secrets.XCLOOM_TOKEN" "$ERR16" || { echo "expected token option in error, got: $(cat "$ERR16")" >&2; exit 1; }
[[ ! -s "$LOG16" ]] || { echo "xcloom must NOT be invoked when auth is missing" >&2; exit 1; }

# Without XCLOOM_ACTION_TEST_ALLOW_LOCAL_HTTP=1, curl --proto '=https' must reject local HTTP OIDC endpoint.
set +e
PATH="${MOCK_BIN_DIR}:${PATH}" \
MOCK_XCLOOM_LOG="$LOG16" \
XCLOOM_URL="${GH_API_URL}" \
XCLOOM_TOKEN="" \
ACTIONS_ID_TOKEN_REQUEST_URL="${GH_API_URL}/oidc/token?api-version=2.0&case=ok_untrusted" \
ACTIONS_ID_TOKEN_REQUEST_TOKEN="mock-gh-oidc-req-tok" \
INPUT_OIDC="auto" \
INPUT_MODE="build" \
INPUT_REF="HEAD" \
INPUT_TRIGGER="github-actions" \
INPUT_SCHEME="" \
INPUT_PLATFORM="" \
INPUT_DOWNLOAD_APP="" \
bash "$ACTION_RUN_SH" >/dev/null 2>&1
rc=$?
set -e
[[ "$rc" -ne 0 ]] || { echo "expected curl --proto '=https' to reject http:// OIDC URL without XCLOOM_ACTION_TEST_ALLOW_LOCAL_HTTP=1" >&2; exit 1; }
[[ ! -s "$LOG16" ]] || { echo "xcloom must NOT be invoked when OIDC HTTPS check fails" >&2; exit 1; }

# --- Case 17: OIDC + preview signing uploads signed IPA to POST /v1/previews with build_id and suppresses duplicate github-actions[bot] comment in auto mode ---
LOG17="${TMP_ROOT}/case17_oidc_preview.jsonl"
OUT17="${TMP_ROOT}/out17.txt"
MOCK_IPA_17="${TMP_ROOT}/signed-17.ipa"
printf 'PK\x03\x04local-signed-ipa-17' > "$MOCK_IPA_17"
GH_LOG_BEFORE_17="$(wc -l < "$GH_API_LOG")"
PATH="${MOCK_BIN_DIR}:${PATH}" \
MOCK_XCLOOM_LOG="$LOG17" \
MOCK_BUILD_ID="bld_oidc_preview_17" \
MOCK_IPA_PATH="$MOCK_IPA_17" \
MOCK_FORBIDDEN_ARGV_SECRET="$SECRET_PW" \
XCLOOM_URL="${GH_API_URL}" \
XCLOOM_TOKEN="" \
XCLOOM_ACTION_TEST_ALLOW_LOCAL_HTTP="1" \
ACTIONS_ID_TOKEN_REQUEST_URL="${GH_API_URL}/oidc/token?api-version=2.0&case=ok_trusted" \
ACTIONS_ID_TOKEN_REQUEST_TOKEN="mock-gh-oidc-req-tok" \
INPUT_OIDC="auto" \
INPUT_MODE="build" \
INPUT_REF="feat/pr-42" \
INPUT_TRIGGER="pr-preview" \
INPUT_SCHEME="DemoApp" \
INPUT_PLATFORM="" \
INPUT_DOWNLOAD_APP="" \
INPUT_PREVIEW_P12_BASE64="$P12_B64" \
INPUT_PREVIEW_P12_PASSWORD="$SECRET_PW" \
INPUT_PREVIEW_CERT_BASE64="" \
INPUT_PREVIEW_KEY_BASE64="" \
INPUT_PREVIEW_PROFILE_BASE64="$PROF_B64" \
INPUT_PREVIEW_RELAY_URL="https://relay.xcloom.dev" \
INPUT_PREVIEW_RELAY_TOKEN="" \
INPUT_PREVIEW_BUNDLE_ID_SUFFIX=".dev" \
INPUT_PREVIEW_QR_COMMENT="auto" \
INPUT_GITHUB_TOKEN="$GH_TOK" \
GITHUB_EVENT_NAME="pull_request" \
GITHUB_EVENT_PATH="$EVENT_JSON" \
GITHUB_REPOSITORY="acme/demo" \
GITHUB_HEAD_REF="feat/pr-42" \
GITHUB_SHA="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" \
GITHUB_API_URL="$GH_API_URL" \
GITHUB_OUTPUT="$OUT17" \
bash "$ACTION_RUN_SH" >/dev/null

python3 - "$GH_API_LOG" "$GH_LOG_BEFORE_17" <<'PY'
import json, sys
all_calls = [json.loads(l) for l in open(sys.argv[1], encoding="utf-8")]
new_calls = all_calls[int(sys.argv[2]):]
prev_calls = [c for c in new_calls if c["method"] == "POST" and c["path"] == "/v1/previews"]
assert len(prev_calls) == 1, f"expected 1 POST /v1/previews call, got {new_calls}"
pc = prev_calls[0]
assert pc["auth"] == "Bearer tok_test_oidc_trusted", pc
fields = pc["body"]["multipart_fields"]
assert fields["build_id"] == "bld_oidc_preview_17", fields
assert fields["app_name"] == "DemoApp Dev", fields
assert fields["bundle_id"] == "com.acme.demo.dev", fields
assert fields["version"] == "1.2.3", fields
assert fields["build_number"] == "42", fields
assert fields["branch"] == "feat/pr-42", fields
assert fields["commit_sha"] == "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", fields
assert pc["body"]["ipa_len"] > 0, pc
comment_calls = [c for c in new_calls if "/issues/" in c["path"]]
assert not comment_calls, f"auto mode must suppress github-actions[bot] comment when OIDC /v1/previews succeeds: {comment_calls}"
PY

# --- Case 18: OIDC + preview signing fetches ipa_url when ipa_path is already cleaned up, uploads to /v1/previews, and suppresses duplicate comment ---
LOG18="${TMP_ROOT}/case18_oidc_fetch_ipa.jsonl"
GH_LOG_BEFORE_18="$(wc -l < "$GH_API_LOG")"
PATH="${MOCK_BIN_DIR}:${PATH}" \
MOCK_XCLOOM_LOG="$LOG18" \
MOCK_BUILD_ID="bld_oidc_preview_18" \
MOCK_IPA_PATH="${TMP_ROOT}/deleted-temp-ipa.ipa" \
MOCK_IPA_URL="${GH_API_URL}/ota/prv_oidc/app.ipa" \
MOCK_FORBIDDEN_ARGV_SECRET="$SECRET_PW" \
XCLOOM_URL="${GH_API_URL}" \
XCLOOM_TOKEN="" \
XCLOOM_ACTION_TEST_ALLOW_LOCAL_HTTP="1" \
ACTIONS_ID_TOKEN_REQUEST_URL="${GH_API_URL}/oidc/token?api-version=2.0&case=ok_trusted" \
ACTIONS_ID_TOKEN_REQUEST_TOKEN="mock-gh-oidc-req-tok" \
INPUT_OIDC="auto" \
INPUT_MODE="build" \
INPUT_REF="feat/pr-42" \
INPUT_TRIGGER="pr-preview" \
INPUT_SCHEME="DemoApp" \
INPUT_PLATFORM="" \
INPUT_DOWNLOAD_APP="" \
INPUT_PREVIEW_P12_BASE64="$P12_B64" \
INPUT_PREVIEW_P12_PASSWORD="$SECRET_PW" \
INPUT_PREVIEW_CERT_BASE64="" \
INPUT_PREVIEW_KEY_BASE64="" \
INPUT_PREVIEW_PROFILE_BASE64="$PROF_B64" \
INPUT_PREVIEW_RELAY_URL="https://relay.xcloom.dev" \
INPUT_PREVIEW_RELAY_TOKEN="" \
INPUT_PREVIEW_BUNDLE_ID_SUFFIX=".dev" \
INPUT_PREVIEW_QR_COMMENT="auto" \
INPUT_GITHUB_TOKEN="$GH_TOK" \
GITHUB_EVENT_NAME="pull_request" \
GITHUB_EVENT_PATH="$EVENT_JSON" \
GITHUB_REPOSITORY="acme/demo" \
GITHUB_HEAD_REF="feat/pr-42" \
GITHUB_SHA="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" \
GITHUB_API_URL="$GH_API_URL" \
bash "$ACTION_RUN_SH" >/dev/null

python3 - "$GH_API_LOG" "$GH_LOG_BEFORE_18" <<'PY'
import json, sys
all_calls = [json.loads(l) for l in open(sys.argv[1], encoding="utf-8")]
new_calls = all_calls[int(sys.argv[2]):]
prev_calls = [c for c in new_calls if c["method"] == "POST" and c["path"] == "/v1/previews"]
assert len(prev_calls) == 1, f"expected 1 POST /v1/previews call after fetching ipa_url, got {new_calls}"
assert prev_calls[0]["body"]["multipart_fields"]["build_id"] == "bld_oidc_preview_18"
assert prev_calls[0]["body"]["ipa_len"] == len(b"PK\x03\x04mock-fetched-relay-ipa"), prev_calls[0]
comment_calls = [c for c in new_calls if "/issues/" in c["path"]]
assert not comment_calls, f"auto mode must suppress github-actions[bot] comment when fetched IPA /v1/previews succeeds: {comment_calls}"
PY

# --- Case 19: OIDC + preview signing falls back to github-actions[bot] PR comment when POST /v1/previews fails (never silent QR blackout) ---
LOG19="${TMP_ROOT}/case19_oidc_fallback.jsonl"
ERR19="${TMP_ROOT}/case19_oidc_fallback.err"
GH_LOG_BEFORE_19="$(wc -l < "$GH_API_LOG")"
PATH="${MOCK_BIN_DIR}:${PATH}" \
MOCK_XCLOOM_LOG="$LOG19" \
MOCK_BUILD_ID="bld_cloud_preview_fail" \
MOCK_IPA_PATH="$MOCK_IPA_17" \
MOCK_FORBIDDEN_ARGV_SECRET="$SECRET_PW" \
XCLOOM_URL="${GH_API_URL}" \
XCLOOM_TOKEN="" \
XCLOOM_ACTION_TEST_ALLOW_LOCAL_HTTP="1" \
ACTIONS_ID_TOKEN_REQUEST_URL="${GH_API_URL}/oidc/token?api-version=2.0&case=ok_trusted" \
ACTIONS_ID_TOKEN_REQUEST_TOKEN="mock-gh-oidc-req-tok" \
INPUT_OIDC="auto" \
INPUT_MODE="build" \
INPUT_REF="feat/pr-42" \
INPUT_TRIGGER="pr-preview" \
INPUT_SCHEME="DemoApp" \
INPUT_PLATFORM="" \
INPUT_DOWNLOAD_APP="" \
INPUT_PREVIEW_P12_BASE64="$P12_B64" \
INPUT_PREVIEW_P12_PASSWORD="$SECRET_PW" \
INPUT_PREVIEW_CERT_BASE64="" \
INPUT_PREVIEW_KEY_BASE64="" \
INPUT_PREVIEW_PROFILE_BASE64="$PROF_B64" \
INPUT_PREVIEW_RELAY_URL="https://relay.xcloom.dev" \
INPUT_PREVIEW_RELAY_TOKEN="" \
INPUT_PREVIEW_BUNDLE_ID_SUFFIX=".dev" \
INPUT_PREVIEW_QR_COMMENT="auto" \
INPUT_GITHUB_TOKEN="$GH_TOK" \
GITHUB_EVENT_NAME="pull_request" \
GITHUB_EVENT_PATH="$EVENT_JSON" \
GITHUB_REPOSITORY="acme/demo" \
GITHUB_HEAD_REF="feat/pr-42" \
GITHUB_SHA="cccccccccccccccccccccccccccccccccccccccc" \
GITHUB_API_URL="$GH_API_URL" \
bash "$ACTION_RUN_SH" >/dev/null 2>"$ERR19"

python3 - "$GH_API_LOG" "$GH_LOG_BEFORE_19" <<'PY'
import json, sys
all_calls = [json.loads(l) for l in open(sys.argv[1], encoding="utf-8")]
new_calls = all_calls[int(sys.argv[2]):]
prev_calls = [c for c in new_calls if c["method"] == "POST" and c["path"] == "/v1/previews"]
assert len(prev_calls) == 1, f"expected attempted POST /v1/previews, got {new_calls}"
comment_writes = [c for c in new_calls if c["method"] in ("POST", "PATCH") and "/issues/" in c["path"]]
assert len(comment_writes) == 1, f"expected fallback github-actions[bot] PR comment when /v1/previews fails, got {new_calls}"
assert "<!-- xcloom-preview-qr -->" in comment_writes[0]["body"]["body"]
PY

# --- Case 20: xray=auto skips when worker already uploaded xray or xray=false; xray=true forces upload ---
LOG20A="${TMP_ROOT}/case20a.jsonl"
DL20="${TMP_ROOT}/dl20"
PATH="${MOCK_BIN_DIR}:${PATH}" \
MOCK_XCLOOM_LOG="$LOG20A" \
MOCK_BUILD_HAS_XRAY="1" \
XCLOOM_URL="${GH_API_URL}" \
XCLOOM_TOKEN="tok_slot_20" \
XCLOOM_ACTION_TEST_ALLOW_LOCAL_HTTP="1" \
INPUT_MODE="build" \
INPUT_REF="HEAD" \
INPUT_TRIGGER="github-actions" \
INPUT_SCHEME="" \
INPUT_PLATFORM="" \
INPUT_DOWNLOAD_APP="$DL20" \
INPUT_XRAY="auto" \
INPUT_PREFLIGHT="auto" \
bash "$ACTION_RUN_SH" >/dev/null

LOG20B="${TMP_ROOT}/case20b.jsonl"
PATH="${MOCK_BIN_DIR}:${PATH}" \
MOCK_XCLOOM_LOG="$LOG20B" \
XCLOOM_URL="${GH_API_URL}" \
XCLOOM_TOKEN="tok_slot_20" \
XCLOOM_ACTION_TEST_ALLOW_LOCAL_HTTP="1" \
INPUT_MODE="build" \
INPUT_REF="HEAD" \
INPUT_TRIGGER="github-actions" \
INPUT_SCHEME="" \
INPUT_PLATFORM="" \
INPUT_DOWNLOAD_APP="$DL20" \
INPUT_XRAY="false" \
INPUT_PREFLIGHT="auto" \
bash "$ACTION_RUN_SH" >/dev/null

LOG20C="${TMP_ROOT}/case20c.jsonl"
PATH="${MOCK_BIN_DIR}:${PATH}" \
MOCK_XCLOOM_LOG="$LOG20C" \
MOCK_BUILD_HAS_XRAY="1" \
XCLOOM_URL="${GH_API_URL}" \
XCLOOM_TOKEN="tok_slot_20" \
XCLOOM_ACTION_TEST_ALLOW_LOCAL_HTTP="1" \
INPUT_MODE="build" \
INPUT_REF="HEAD" \
INPUT_TRIGGER="github-actions" \
INPUT_SCHEME="" \
INPUT_PLATFORM="" \
INPUT_DOWNLOAD_APP="$DL20" \
INPUT_XRAY="true" \
INPUT_PREFLIGHT="auto" \
GITHUB_BASE_REF="release/2.0" \
bash "$ACTION_RUN_SH" >/dev/null

python3 - "$LOG20A" "$LOG20B" "$LOG20C" <<'PY'
import json, sys
recs_a = [json.loads(l) for l in open(sys.argv[1], encoding="utf-8")]
recs_b = [json.loads(l) for l in open(sys.argv[2], encoding="utf-8")]
recs_c = [json.loads(l) for l in open(sys.argv[3], encoding="utf-8")]
assert len(recs_a) == 1, f"xray=auto must skip when worker already uploaded xray: {recs_a}"
assert len(recs_b) == 1, f"xray=false must skip xray upload: {recs_b}"
assert len(recs_c) == 2 and recs_c[1]["argv"][0] == "xray", f"xray=true must run even when worker xray exists: {recs_c}"
x_argv = recs_c[1]["argv"]
assert "--base-branch=release/2.0" in x_argv, x_argv
PY

# --- Case 21: xray failure emits warning without failing an otherwise green build ---
LOG21="${TMP_ROOT}/case21.jsonl"
ERR21="${TMP_ROOT}/case21.err"
PATH="${MOCK_BIN_DIR}:${PATH}" \
MOCK_XCLOOM_LOG="$LOG21" \
MOCK_XRAY_FAIL="1" \
XCLOOM_URL="${GH_API_URL}" \
XCLOOM_TOKEN="tok_slot_21" \
XCLOOM_ACTION_TEST_ALLOW_LOCAL_HTTP="1" \
INPUT_MODE="build" \
INPUT_REF="HEAD" \
INPUT_TRIGGER="github-actions" \
INPUT_SCHEME="" \
INPUT_PLATFORM="" \
INPUT_DOWNLOAD_APP="${TMP_ROOT}/dl21" \
INPUT_XRAY="auto" \
INPUT_PREFLIGHT="auto" \
bash "$ACTION_RUN_SH" >/dev/null 2>"$ERR21"
grep -q "::warning::XCLoom X-Ray size upload failed" "$ERR21" || { echo "expected non-fatal xray warning, got: $(cat "$ERR21")" >&2; exit 1; }

# --- Case 22: preflight=auto runs xcloom preflight --json on signed IPA and PUTs /v1/builds/<id>/summary; preflight=false skips ---
LOG22="${TMP_ROOT}/case22_preflight.jsonl"
GH_LOG_BEFORE_22="$(wc -l < "$GH_API_LOG")"
PATH="${MOCK_BIN_DIR}:${PATH}" \
MOCK_XCLOOM_LOG="$LOG22" \
MOCK_BUILD_ID="bld_pf_22" \
MOCK_IPA_PATH="$MOCK_IPA_17" \
MOCK_PREFLIGHT_FAIL="1" \
MOCK_FORBIDDEN_ARGV_SECRET="$SECRET_PW" \
XCLOOM_URL="${GH_API_URL}" \
XCLOOM_TOKEN="tok_pf_22" \
XCLOOM_ACTION_TEST_ALLOW_LOCAL_HTTP="1" \
INPUT_MODE="build" \
INPUT_REF="feat/pf" \
INPUT_TRIGGER="pr-preview" \
INPUT_SCHEME="DemoApp" \
INPUT_PLATFORM="" \
INPUT_DOWNLOAD_APP="" \
INPUT_PREVIEW_P12_BASE64="$P12_B64" \
INPUT_PREVIEW_P12_PASSWORD="$SECRET_PW" \
INPUT_PREVIEW_CERT_BASE64="" \
INPUT_PREVIEW_KEY_BASE64="" \
INPUT_PREVIEW_PROFILE_BASE64="$PROF_B64" \
INPUT_PREVIEW_RELAY_URL="https://relay.xcloom.dev" \
INPUT_PREVIEW_RELAY_TOKEN="" \
INPUT_PREVIEW_BUNDLE_ID_SUFFIX=".dev" \
INPUT_PREVIEW_QR_COMMENT="false" \
INPUT_GITHUB_TOKEN="" \
INPUT_XRAY="false" \
INPUT_PREFLIGHT="auto" \
GITHUB_EVENT_NAME="pull_request" \
GITHUB_EVENT_PATH="$EVENT_JSON" \
GITHUB_REPOSITORY="acme/demo" \
bash "$ACTION_RUN_SH" >/dev/null

LOG22_OFF="${TMP_ROOT}/case22_off.jsonl"
GH_LOG_BEFORE_22_OFF="$(wc -l < "$GH_API_LOG")"
PATH="${MOCK_BIN_DIR}:${PATH}" \
MOCK_XCLOOM_LOG="$LOG22_OFF" \
MOCK_BUILD_ID="bld_pf_22_off" \
MOCK_IPA_PATH="$MOCK_IPA_17" \
MOCK_FORBIDDEN_ARGV_SECRET="$SECRET_PW" \
XCLOOM_URL="${GH_API_URL}" \
XCLOOM_TOKEN="tok_pf_22" \
XCLOOM_ACTION_TEST_ALLOW_LOCAL_HTTP="1" \
INPUT_MODE="build" \
INPUT_REF="feat/pf" \
INPUT_TRIGGER="pr-preview" \
INPUT_SCHEME="DemoApp" \
INPUT_PLATFORM="" \
INPUT_DOWNLOAD_APP="" \
INPUT_PREVIEW_P12_BASE64="$P12_B64" \
INPUT_PREVIEW_P12_PASSWORD="$SECRET_PW" \
INPUT_PREVIEW_CERT_BASE64="" \
INPUT_PREVIEW_KEY_BASE64="" \
INPUT_PREVIEW_PROFILE_BASE64="$PROF_B64" \
INPUT_PREVIEW_RELAY_URL="https://relay.xcloom.dev" \
INPUT_PREVIEW_RELAY_TOKEN="" \
INPUT_PREVIEW_BUNDLE_ID_SUFFIX=".dev" \
INPUT_PREVIEW_QR_COMMENT="false" \
INPUT_GITHUB_TOKEN="" \
INPUT_XRAY="false" \
INPUT_PREFLIGHT="false" \
GITHUB_EVENT_NAME="pull_request" \
GITHUB_EVENT_PATH="$EVENT_JSON" \
GITHUB_REPOSITORY="acme/demo" \
bash "$ACTION_RUN_SH" >/dev/null

python3 - "$LOG22" "$GH_API_LOG" "$GH_LOG_BEFORE_22" "$LOG22_OFF" "$GH_LOG_BEFORE_22_OFF" <<'PY'
import json, sys
recs = [json.loads(l) for l in open(sys.argv[1], encoding="utf-8")]
pf_recs = [r for r in recs if r["argv"] and r["argv"][0] == "preflight"]
assert len(pf_recs) == 1, f"expected 1 preflight invocation, got {recs}"
assert pf_recs[0]["XCLOOM_TOKEN"] == "", f"preflight CLI must not receive XCLOOM_TOKEN: {pf_recs[0]}"
assert pf_recs[0]["XCLOOM_P12_PASSWORD"] == "", f"preflight CLI leaked signing password: {pf_recs[0]}"
all_calls = [json.loads(l) for l in open(sys.argv[2], encoding="utf-8")]
calls_on = all_calls[int(sys.argv[3]):int(sys.argv[5])]
sum_calls = [c for c in calls_on if c["method"] == "PUT" and c["path"] == "/v1/builds/bld_pf_22/summary"]
assert len(sum_calls) == 1, f"expected PUT /v1/builds/bld_pf_22/summary, got {calls_on}"
assert sum_calls[0]["auth"] == "Bearer tok_pf_22", sum_calls[0]
pf = sum_calls[0]["body"]["preflight"]
assert pf["passed"] == 18 and pf["warnings"] == 1 and pf["errors"] == 1 and pf["verdict"] == "fail", pf
assert pf["top_findings"][0]["code"] == "ITMS-90035", pf

recs_off = [json.loads(l) for l in open(sys.argv[4], encoding="utf-8")]
assert not any(r["argv"] and r["argv"][0] == "preflight" for r in recs_off), recs_off
calls_off = all_calls[int(sys.argv[5]):]
assert not any(c["path"].endswith("/summary") for c in calls_off), calls_off
PY

# --- Case 23: Invalid xray, preflight, or allow-asc-writes input fails closed with exit 2 ---
for bad_var in "INPUT_XRAY=bogus" "INPUT_PREFLIGHT=bogus" "INPUT_ALLOW_ASC_WRITES=bogus"; do
  set +e
  env "$bad_var" \
    PATH="${MOCK_BIN_DIR}:${PATH}" \
    XCLOOM_URL="https://api.xcloom.dev" \
    XCLOOM_TOKEN="tok_23" \
    INPUT_MODE="build" \
    INPUT_REF="HEAD" \
    INPUT_TRIGGER="github-actions" \
    INPUT_SCHEME="" \
    INPUT_PLATFORM="" \
    INPUT_DOWNLOAD_APP="" \
    bash "$ACTION_RUN_SH" >/dev/null 2>&1
  rc=$?
  set -e
  [[ "$rc" -eq 2 ]] || { echo "expected exit 2 for ${bad_var}, got $rc" >&2; exit 1; }
done

# --- Case 24 (P0-5): Checked-out local install.sh + GITHUB_ACTION_REF version pin ---
LOCAL_TREE="${TMP_ROOT}/action-checkout"
LOCAL_ACTION_DIR="${LOCAL_TREE}/deploy/github-actions/xcloom"
mkdir -p "$LOCAL_ACTION_DIR"
LOCAL_INST_LOG="${TMP_ROOT}/local-installer-env.json"
cat > "${LOCAL_TREE}/install.sh" <<SH
#!/bin/sh
set -eu
python3 - "${LOCAL_INST_LOG}" <<'PY'
import json, os, sys
open(sys.argv[1], "w", encoding="utf-8").write(json.dumps(dict(os.environ)))
PY
mkdir -p "\$XCLOOM_INSTALL_DIR"
cp "${MOCK_BIN_DIR}/xcloom" "\${XCLOOM_INSTALL_DIR}/xcloom"
chmod +x "\${XCLOOM_INSTALL_DIR}/xcloom"
SH
chmod +x "${LOCAL_TREE}/install.sh"

LOG24="${TMP_ROOT}/case24.jsonl"
ISO_HOME24="${TMP_ROOT}/iso-home-24"
ISO_BIN24="${ISO_HOME24}/.local/bin"
mkdir -p "$ISO_HOME24"
HOME="$ISO_HOME24" \
PATH="$CLEAN_PATH" \
XCLOOM_INSTALL_DIR="$ISO_BIN24" \
XCLOOM_INSTALL_URL="https://raw.githubusercontent.com/xcloom/xcloom/main/install.sh" \
GITHUB_ACTION_PATH="$LOCAL_ACTION_DIR" \
GITHUB_ACTION_REF="v0.10.0" \
INPUT_VERSION="" \
MOCK_XCLOOM_LOG="$LOG24" \
XCLOOM_URL="https://api.xcloom.dev" \
XCLOOM_TOKEN="tok_24" \
INPUT_MODE="build" \
INPUT_REF="HEAD" \
INPUT_TRIGGER="github-actions" \
INPUT_SCHEME="" \
INPUT_PLATFORM="" \
INPUT_DOWNLOAD_APP="" \
bash "$ACTION_RUN_SH" >/dev/null

python3 - "$LOCAL_INST_LOG" <<'PY'
import json, sys
env = json.load(open(sys.argv[1], encoding="utf-8"))
assert env.get("XCLOOM_VERSION") == "v0.10.0", f"expected GITHUB_ACTION_REF pin v0.10.0, got {env.get('XCLOOM_VERSION')!r}"
assert not env.get("XCLOOM_TOKEN"), "local installer must not receive XCLOOM_TOKEN"
PY

# --- Case 25 (P0-5): Direct Cloud preview (--persist) when preview-relay-url is empty + Cloud token present ---
LOG25="${TMP_ROOT}/case25.jsonl"
OUT25="${TMP_ROOT}/out25.txt"
GH_LOG_BEFORE_25="$(wc -l < "$GH_API_LOG")"
PATH="${MOCK_BIN_DIR}:${PATH}" \
MOCK_XCLOOM_LOG="$LOG25" \
MOCK_BUILD_ID="bld_direct_25" \
MOCK_FORBIDDEN_ARGV_SECRET="$SECRET_PW" \
XCLOOM_URL="${GH_API_URL}" \
XCLOOM_TOKEN="tok_25" \
XCLOOM_ACTION_TEST_ALLOW_LOCAL_HTTP="1" \
INPUT_MODE="build" \
INPUT_REF="feat/direct" \
INPUT_TRIGGER="pr-preview" \
INPUT_SCHEME="DemoApp" \
INPUT_PLATFORM="" \
INPUT_DOWNLOAD_APP="" \
INPUT_PREVIEW_P12_BASE64="$P12_B64" \
INPUT_PREVIEW_P12_PASSWORD="$SECRET_PW" \
INPUT_PREVIEW_CERT_BASE64="" \
INPUT_PREVIEW_KEY_BASE64="" \
INPUT_PREVIEW_PROFILE_BASE64="$PROF_B64" \
INPUT_PREVIEW_RELAY_URL="" \
INPUT_PREVIEW_RELAY_TOKEN="" \
INPUT_PREVIEW_BUNDLE_ID_SUFFIX=".dev" \
INPUT_PREVIEW_QR_COMMENT="false" \
INPUT_GITHUB_TOKEN="" \
INPUT_XRAY="false" \
INPUT_PREFLIGHT="false" \
GITHUB_EVENT_NAME="pull_request" \
GITHUB_EVENT_PATH="$EVENT_JSON" \
GITHUB_REPOSITORY="acme/demo" \
GITHUB_OUTPUT="$OUT25" \
bash "$ACTION_RUN_SH" >/dev/null

PYTHONPATH="$TMP_ROOT" python3 - "$LOG25" "$OUT25" "$GH_API_LOG" "$GH_LOG_BEFORE_25" <<'PY'
import json, sys
from gh_out_helper import parse_gh_output
recs = [json.loads(l) for l in open(sys.argv[1], encoding="utf-8")]
p_rec = [r for r in recs if r["argv"] and r["argv"][0] == "preview"][0]
p_argv = p_rec["argv"]
assert "--persist" in p_argv, f"expected direct Cloud --persist mode, got {p_argv}"
assert "--build-id=bld_direct_25" in p_argv, p_argv
assert not any(a == "--relay-url" or a.startswith("--relay-url=") for a in p_argv), f"must not call relay.xcloom.dev in direct Cloud mode: {p_argv}"
calls = [json.loads(l) for l in open(sys.argv[3], encoding="utf-8")][int(sys.argv[4]):]
assert not any(c["path"] == "/v1/previews" for c in calls), f"direct --persist must not double-upload to /v1/previews: {calls}"
outputs, _ = parse_gh_output(sys.argv[2])
assert outputs["install-url"] == "https://cloud.xcloom.dev/p/prv_direct1", outputs
PY

# --- Case 26 (P0-5): mode=testflight allow-asc-writes auto / false / true ---
LOG26A="${TMP_ROOT}/case26a.jsonl"
LOG26B="${TMP_ROOT}/case26b.jsonl"
PATH="${MOCK_BIN_DIR}:${PATH}" \
MOCK_XCLOOM_LOG="$LOG26A" \
XCLOOM_URL="https://api.xcloom.dev" \
XCLOOM_TOKEN="tok_26" \
INPUT_MODE="testflight" \
INPUT_REF="HEAD" \
INPUT_TRIGGER="release" \
INPUT_SCHEME="DemoApp" \
INPUT_PLATFORM="ios" \
INPUT_DOWNLOAD_APP="" \
INPUT_ALLOW_ASC_WRITES="auto" \
bash "$ACTION_RUN_SH" >/dev/null

PATH="${MOCK_BIN_DIR}:${PATH}" \
MOCK_XCLOOM_LOG="$LOG26B" \
XCLOOM_URL="https://api.xcloom.dev" \
XCLOOM_TOKEN="tok_26" \
INPUT_MODE="testflight" \
INPUT_REF="HEAD" \
INPUT_TRIGGER="release" \
INPUT_SCHEME="DemoApp" \
INPUT_PLATFORM="ios" \
INPUT_DOWNLOAD_APP="" \
INPUT_ALLOW_ASC_WRITES="false" \
bash "$ACTION_RUN_SH" >/dev/null

python3 - "$LOG26A" "$LOG26B" <<'PY'
import json, sys
a = json.loads(open(sys.argv[1]).readline())["argv"]
b = json.loads(open(sys.argv[2]).readline())["argv"]
assert a[0] == "testflight" and "--allow-asc-writes" in a, a
assert b[0] == "testflight" and "--allow-asc-writes" not in b, b
PY

# --- Case 27 (P0-5): Option injection (--flag=val) and curl -F safe temp IPA path ---
LOG27="${TMP_ROOT}/case27.jsonl"
WEIRD_IPA="${TMP_ROOT}/evil;filename=pwn,extra=1.ipa"
printf 'PK\x03\x04safe-ipa-bytes' > "$WEIRD_IPA"
GH_LOG_BEFORE_27="$(wc -l < "$GH_API_LOG")"
PATH="${MOCK_BIN_DIR}:${PATH}" \
MOCK_XCLOOM_LOG="$LOG27" \
MOCK_BUILD_ID="bld_inj_27" \
MOCK_IPA_PATH="$WEIRD_IPA" \
MOCK_FORBIDDEN_ARGV_SECRET="$SECRET_PW" \
XCLOOM_URL="${GH_API_URL}" \
XCLOOM_TOKEN="tok_27" \
XCLOOM_ACTION_TEST_ALLOW_LOCAL_HTTP="1" \
INPUT_MODE="build" \
INPUT_REF="--injected-ref" \
INPUT_TRIGGER="--injected-trig" \
INPUT_SCHEME="-evil-scheme" \
INPUT_PLATFORM="" \
INPUT_DOWNLOAD_APP="" \
INPUT_PREVIEW_P12_BASE64="$P12_B64" \
INPUT_PREVIEW_P12_PASSWORD="$SECRET_PW" \
INPUT_PREVIEW_CERT_BASE64="" \
INPUT_PREVIEW_KEY_BASE64="" \
INPUT_PREVIEW_PROFILE_BASE64="$PROF_B64" \
INPUT_PREVIEW_RELAY_URL="https://relay.xcloom.dev" \
INPUT_PREVIEW_RELAY_TOKEN="" \
INPUT_PREVIEW_BUNDLE_ID_SUFFIX=".dev" \
INPUT_PREVIEW_QR_COMMENT="false" \
INPUT_GITHUB_TOKEN="" \
INPUT_XRAY="false" \
INPUT_PREFLIGHT="false" \
GITHUB_EVENT_NAME="pull_request" \
GITHUB_EVENT_PATH="$EVENT_JSON" \
GITHUB_REPOSITORY="acme/demo" \
bash "$ACTION_RUN_SH" >/dev/null

python3 - "$LOG27" "$GH_API_LOG" "$GH_LOG_BEFORE_27" <<'PY'
import json, sys
recs = [json.loads(l) for l in open(sys.argv[1], encoding="utf-8")]
b_argv = recs[0]["argv"]
assert "--ref=--injected-ref" in b_argv, b_argv
assert "--trigger=--injected-trig" in b_argv, b_argv
assert "--scheme=-evil-scheme" in b_argv, b_argv
calls = [json.loads(l) for l in open(sys.argv[2], encoding="utf-8")][int(sys.argv[3]):]
prev_calls = [c for c in calls if c["method"] == "POST" and c["path"] == "/v1/previews"]
assert len(prev_calls) == 1, f"expected clean upload via safe temp upload.ipa, got {calls}"
PY

# --- Case 28 (P1-3): mode=build ignores allow-asc-writes=true; mode=archive honors allow-asc-writes=true ---
LOG28A="${TMP_ROOT}/case28a.jsonl"
LOG28B="${TMP_ROOT}/case28b.jsonl"
PATH="${MOCK_BIN_DIR}:${PATH}" \
MOCK_XCLOOM_LOG="$LOG28A" \
XCLOOM_URL="https://api.xcloom.dev" \
XCLOOM_TOKEN="tok_28" \
INPUT_MODE="build" \
INPUT_REF="HEAD" \
INPUT_TRIGGER="github-actions" \
INPUT_SCHEME="DemoApp" \
INPUT_PLATFORM="ios" \
INPUT_DOWNLOAD_APP="" \
INPUT_ALLOW_ASC_WRITES="true" \
bash "$ACTION_RUN_SH" >/dev/null

PATH="${MOCK_BIN_DIR}:${PATH}" \
MOCK_XCLOOM_LOG="$LOG28B" \
XCLOOM_URL="https://api.xcloom.dev" \
XCLOOM_TOKEN="tok_28" \
INPUT_MODE="archive" \
INPUT_REF="HEAD" \
INPUT_TRIGGER="release" \
INPUT_SCHEME="DemoApp" \
INPUT_PLATFORM="ios" \
INPUT_DOWNLOAD_APP="" \
INPUT_ALLOW_ASC_WRITES="true" \
bash "$ACTION_RUN_SH" >/dev/null

python3 - "$LOG28A" "$LOG28B" <<'PY'
import json, sys
a = json.loads(open(sys.argv[1]).readline())["argv"]
b = json.loads(open(sys.argv[2]).readline())["argv"]
assert a[0] == "build" and "--allow-asc-writes" not in a, f"mode=build must never pass --allow-asc-writes: {a}"
assert b[0] == "archive" and "--allow-asc-writes" in b, f"mode=archive with allow-asc-writes=true should pass --allow-asc-writes: {b}"
PY

# --- Case 29 (P1-3): Moving major/minor GITHUB_ACTION_REF (@v0, @v0.10) does not pin XCLOOM_VERSION ---
for moving_ref in "v0" "v0.10"; do
  LOG29="${TMP_ROOT}/case29_${moving_ref}.jsonl"
  ISO_HOME29="${TMP_ROOT}/iso-home-29-${moving_ref}"
  ISO_BIN29="${ISO_HOME29}/.local/bin"
  mkdir -p "$ISO_HOME29"
  rm -f "$LOCAL_INST_LOG"
  HOME="$ISO_HOME29" \
  PATH="$CLEAN_PATH" \
  XCLOOM_INSTALL_DIR="$ISO_BIN29" \
  XCLOOM_INSTALL_URL="https://raw.githubusercontent.com/xcloom/xcloom/main/install.sh" \
  GITHUB_ACTION_PATH="$LOCAL_ACTION_DIR" \
  GITHUB_ACTION_REF="$moving_ref" \
  INPUT_VERSION="" \
  MOCK_XCLOOM_LOG="$LOG29" \
  XCLOOM_URL="https://api.xcloom.dev" \
  XCLOOM_TOKEN="tok_29" \
  INPUT_MODE="build" \
  INPUT_REF="HEAD" \
  INPUT_TRIGGER="github-actions" \
  INPUT_SCHEME="" \
  INPUT_PLATFORM="" \
  INPUT_DOWNLOAD_APP="" \
  bash "$ACTION_RUN_SH" >/dev/null

  python3 - "$LOCAL_INST_LOG" "$moving_ref" <<'PY'
import json, sys
env = json.load(open(sys.argv[1], encoding="utf-8"))
ref = sys.argv[2]
assert not env.get("XCLOOM_VERSION"), f"moving ref {ref!r} must not set XCLOOM_VERSION, got {env.get('XCLOOM_VERSION')!r}"
PY
done

# --- Case 30: Root action.yml parity + default url=https://cloud.xcloom.dev ---
ROOT_ACTION_YML="${SCRIPT_DIR}/../../../action.yml"
python3 - "$ACTION_YML" "$ROOT_ACTION_YML" <<'PY'
import sys

nested = open(sys.argv[1], encoding="utf-8").read()
root = open(sys.argv[2], encoding="utf-8").read()
assert 'default: "https://cloud.xcloom.dev"' in nested, "nested action.yml must default url to https://cloud.xcloom.dev"
assert 'default: "https://cloud.xcloom.dev"' in root, "root action.yml must default url to https://cloud.xcloom.dev"
assert 'run: bash "${{ github.action_path }}/run.sh"' in nested
assert 'run: bash "${{ github.action_path }}/deploy/github-actions/xcloom/run.sh"' in root
# Everything before `run:` must be byte-for-byte identical between root and nested manifests.
n_head = nested.split("      run:", 1)[0]
r_head = root.split("      run:", 1)[0]
assert n_head == r_head, "root action.yml inputs/outputs/env drifted from deploy/github-actions/xcloom/action.yml"
PY

# --- Case 31: action.yml default URL + matching git HEAD/HEAD^2 -> XCLOOM_COMMIT_SHA + live stderr + plain Job Summary ---
ACTION_DEFAULT_URL="$(python3 - "$ROOT_ACTION_YML" "$ACTION_YML" <<'PY'
import re, sys
vals = []
for path in sys.argv[1:]:
    txt = open(path, encoding="utf-8").read()
    m = re.search(r'(?ms)^  url:\n(?:    [^\n]+\n)*?    default:\s*"([^"]+)"', txt)
    assert m, f"missing inputs.url.default in {path}"
    vals.append(m.group(1))
assert vals[0] == vals[1] == "https://cloud.xcloom.dev", vals
print(vals[0])
PY
)"
GIT_REPO_31="${TMP_ROOT}/repo31"
mkdir -p "$GIT_REPO_31"
(
  cd "$GIT_REPO_31"
  git init -q -b main
  git config user.email "ci@test.local"
  git config user.name "CI Test"
  echo "base" > file.txt
  git add file.txt
  git commit -q -m "base"
  git checkout -q -b pr-branch
  echo "pr" >> file.txt
  git commit -q -am "pr head"
  PR_HEAD_SHA="$(git rev-parse HEAD)"
  git checkout -q main
  echo "main-move" > other.txt
  git add other.txt
  git commit -q -m "main move"
  git merge -q --no-ff -m "synthetic merge" pr-branch
  MERGE_HEAD_SHA="$(git rev-parse HEAD)"
  echo "$PR_HEAD_SHA" > "${TMP_ROOT}/pr31_head.sha"
  echo "$MERGE_HEAD_SHA" > "${TMP_ROOT}/pr31_merge.sha"
)
PR_HEAD_SHA="$(cat "${TMP_ROOT}/pr31_head.sha")"
EVENT_JSON_SHA="${TMP_ROOT}/event-pr-sha.json"
cat > "$EVENT_JSON_SHA" <<JSON
{
  "pull_request": {
    "number": 77,
    "head": {
      "sha": "${PR_HEAD_SHA}",
      "repo": { "full_name": "acme/demo" }
    }
  }
}
JSON
LOG31="${TMP_ROOT}/case31.jsonl"
SUM31="${TMP_ROOT}/sum31.md"
STDOUT31="${TMP_ROOT}/out31.stdout"
(
  cd "$GIT_REPO_31"
  PATH="${MOCK_BIN_DIR}:${PATH}" \
  MOCK_XCLOOM_LOG="$LOG31" \
  MOCK_BUILD_ID="bld_plain_31" \
  XCLOOM_URL="$ACTION_DEFAULT_URL" \
  XCLOOM_TOKEN="tok_31" \
  INPUT_MODE="build" \
  INPUT_REF="HEAD" \
  INPUT_TRIGGER="github-actions" \
  INPUT_SCHEME="" \
  INPUT_PLATFORM="" \
  INPUT_DOWNLOAD_APP="" \
  GITHUB_EVENT_NAME="pull_request" \
  GITHUB_EVENT_PATH="$EVENT_JSON_SHA" \
  GITHUB_REPOSITORY="acme/demo" \
  GITHUB_STEP_SUMMARY="$SUM31" \
  bash "$ACTION_RUN_SH" >"$STDOUT31"
)

python3 - "$LOG31" "$SUM31" "$PR_HEAD_SHA" "$STDOUT31" <<'PY'
import json, re, sys
rec = json.loads(open(sys.argv[1], encoding="utf-8").readline())
assert rec["XCLOOM_URL"] == "https://cloud.xcloom.dev", f"expected action.yml default cloud URL, got {rec['XCLOOM_URL']!r}"
assert rec["XCLOOM_PR_NUMBER"] == "77", rec
assert rec["XCLOOM_COMMIT_SHA"] == sys.argv[3], f"expected PR head sha via HEAD^2 merge match, got {rec['XCLOOM_COMMIT_SHA']!r}"
assert rec["XCLOOM_PROGRESS_STDERR"] == "1", f"expected XCLOOM_PROGRESS_STDERR=1, got {rec['XCLOOM_PROGRESS_STDERR']!r}"
summary = open(sys.argv[2], encoding="utf-8").read()
assert "https://cloud.xcloom.dev/builds/bld_plain_31" in summary, summary
assert "Mac seconds" in summary and "Cache hit rate" in summary, summary
stdout_txt = open(sys.argv[4], encoding="utf-8").read()
m_start = re.search(r'^::stop-commands::(xcloom-stop-[0-9a-f]{32})$', stdout_txt, re.M)
assert m_start, f"missing ::stop-commands:: wrapper in stdout: {stdout_txt!r}"
tok = m_start.group(1)
m_end = re.search(rf'^::{re.escape(tok)}::$', stdout_txt, re.M)
assert m_end and m_end.start() > m_start.end(), f"missing matching ::{tok}:: re-enable marker: {stdout_txt!r}"
PY

# --- Case 32: Root GITHUB_ACTION_PATH resolves checked-out install.sh ---
LOG32="${TMP_ROOT}/case32.jsonl"
ISO_HOME32="${TMP_ROOT}/iso-home-32"
ISO_BIN32="${ISO_HOME32}/.local/bin"
mkdir -p "$ISO_HOME32"
rm -f "$LOCAL_INST_LOG"
HOME="$ISO_HOME32" \
PATH="$CLEAN_PATH" \
XCLOOM_INSTALL_DIR="$ISO_BIN32" \
XCLOOM_INSTALL_URL="https://raw.githubusercontent.com/xcloom/xcloom/main/install.sh" \
GITHUB_ACTION_PATH="$LOCAL_TREE" \
GITHUB_ACTION_REF="v0.10.2" \
INPUT_VERSION="" \
MOCK_XCLOOM_LOG="$LOG32" \
XCLOOM_URL="https://cloud.xcloom.dev" \
XCLOOM_TOKEN="tok_32" \
INPUT_MODE="build" \
INPUT_REF="HEAD" \
INPUT_TRIGGER="github-actions" \
INPUT_SCHEME="" \
INPUT_PLATFORM="" \
INPUT_DOWNLOAD_APP="" \
bash "$ACTION_RUN_SH" >/dev/null

python3 - "$LOCAL_INST_LOG" <<'PY'
import json, sys
env = json.load(open(sys.argv[1], encoding="utf-8"))
assert env.get("XCLOOM_VERSION") == "v0.10.2", env.get("XCLOOM_VERSION")
PY

# --- Case 33 (C7): Direct run.sh with empty XCLOOM_URL fails closed without any network or CLI call ---
LOG33="${TMP_ROOT}/case33.jsonl"
ERR33="${TMP_ROOT}/case33.err"
GH_LOG_BEFORE_33="$(wc -l < "$GH_API_LOG")"
set +e
PATH="${MOCK_BIN_DIR}:${PATH}" \
MOCK_XCLOOM_LOG="$LOG33" \
XCLOOM_URL="" \
XCLOOM_TOKEN="" \
ACTIONS_ID_TOKEN_REQUEST_URL="${GH_API_URL}/oidc-should-never-be-called" \
ACTIONS_ID_TOKEN_REQUEST_TOKEN="oidc_secret_33" \
XCLOOM_ACTION_TEST_ALLOW_LOCAL_HTTP="1" \
INPUT_MODE="build" \
INPUT_REF="HEAD" \
INPUT_TRIGGER="github-actions" \
INPUT_SCHEME="" \
INPUT_PLATFORM="" \
INPUT_DOWNLOAD_APP="" \
bash "$ACTION_RUN_SH" >/dev/null 2>"$ERR33"
rc33=$?
set -e
[[ "$rc33" -ne 0 ]] || { echo "expected non-zero exit when direct run.sh is called with empty XCLOOM_URL" >&2; exit 1; }
grep -q "XCLOOM_URL is empty" "$ERR33" || { echo "expected empty XCLOOM_URL diagnostic, got: $(cat "$ERR33")" >&2; exit 1; }
[[ ! -s "$LOG33" ]] || { echo "xcloom must NOT be invoked when XCLOOM_URL is empty" >&2; exit 1; }
GH_LOG_AFTER_33="$(wc -l < "$GH_API_LOG")"
[[ "$GH_LOG_BEFORE_33" == "$GH_LOG_AFTER_33" ]] || { echo "network request was made despite empty XCLOOM_URL!" >&2; exit 1; }

# --- Case 34 (C4): ::stop-commands:: re-enables even on build failure and wraps preview-signing builds too ---
LOG34A="${TMP_ROOT}/case34a.jsonl"
STDOUT34A="${TMP_ROOT}/out34a.stdout"
set +e
PATH="${MOCK_BIN_DIR}:${PATH}" \
MOCK_XCLOOM_LOG="$LOG34A" \
MOCK_BUILD_FAIL="1" \
XCLOOM_URL="https://api.xcloom.dev" \
XCLOOM_TOKEN="tok_34a" \
INPUT_MODE="build" \
INPUT_REF="HEAD" \
INPUT_TRIGGER="github-actions" \
INPUT_SCHEME="" \
INPUT_PLATFORM="" \
INPUT_DOWNLOAD_APP="" \
bash "$ACTION_RUN_SH" >"$STDOUT34A" 2>/dev/null
rc34a=$?
set -e
[[ "$rc34a" -ne 0 ]] || { echo "expected non-zero exit on MOCK_BUILD_FAIL" >&2; exit 1; }

LOG34B="${TMP_ROOT}/case34b.jsonl"
STDOUT34B="${TMP_ROOT}/out34b.stdout"
PATH="${MOCK_BIN_DIR}:${PATH}" \
MOCK_XCLOOM_LOG="$LOG34B" \
MOCK_FORBIDDEN_ARGV_SECRET="$SECRET_PW" \
XCLOOM_URL="https://api.xcloom.dev" \
XCLOOM_TOKEN="tok_34b" \
INPUT_MODE="build" \
INPUT_REF="pr-42" \
INPUT_TRIGGER="pr-preview" \
INPUT_SCHEME="DemoApp" \
INPUT_PLATFORM="" \
INPUT_DOWNLOAD_APP="" \
INPUT_PREVIEW_P12_BASE64="$P12_B64" \
INPUT_PREVIEW_P12_PASSWORD="$SECRET_PW" \
INPUT_PREVIEW_CERT_BASE64="" \
INPUT_PREVIEW_KEY_BASE64="" \
INPUT_PREVIEW_PROFILE_BASE64="$PROF_B64" \
INPUT_PREVIEW_RELAY_URL="https://relay.xcloom.dev" \
INPUT_PREVIEW_RELAY_TOKEN="" \
INPUT_PREVIEW_BUNDLE_ID_SUFFIX=".dev" \
INPUT_PREVIEW_QR_COMMENT="false" \
INPUT_GITHUB_TOKEN="" \
bash "$ACTION_RUN_SH" >"$STDOUT34B"

python3 - "$STDOUT34A" "$STDOUT34B" <<'PY'
import re, sys
tokens = []
for p in sys.argv[1:]:
    txt = open(p, encoding="utf-8").read()
    m1 = re.search(r'^::stop-commands::(xcloom-stop-[0-9a-f]{32})$', txt, re.M)
    assert m1, f"missing ::stop-commands:: in {p}: {txt!r}"
    tok = m1.group(1)
    m2 = re.search(rf'^::{re.escape(tok)}::$', txt, re.M)
    assert m2 and m2.start() > m1.end(), f"missing matching ::{tok}:: in {p}: {txt!r}"
    tokens.append(tok)
assert tokens[0] != tokens[1], f"expected fresh random stop-commands tokens per run, got {tokens}"
PY

# --- Case 35 (C5): pull_request_target checked out on base MUST NOT export PR head XCLOOM_COMMIT_SHA ---
LOG35="${TMP_ROOT}/case35.jsonl"
(
  cd "$GIT_REPO_31"
  git checkout -q HEAD^1
  PATH="${MOCK_BIN_DIR}:${PATH}" \
  MOCK_XCLOOM_LOG="$LOG35" \
  XCLOOM_URL="https://cloud.xcloom.dev" \
  XCLOOM_TOKEN="tok_35" \
  INPUT_MODE="build" \
  INPUT_REF="HEAD" \
  INPUT_TRIGGER="github-actions" \
  INPUT_SCHEME="" \
  INPUT_PLATFORM="" \
  INPUT_DOWNLOAD_APP="" \
  GITHUB_EVENT_NAME="pull_request_target" \
  GITHUB_EVENT_PATH="$EVENT_JSON_SHA" \
  GITHUB_REPOSITORY="acme/demo" \
  bash "$ACTION_RUN_SH" >/dev/null
)

python3 - "$LOG35" <<'PY'
import json, sys
rec = json.loads(open(sys.argv[1], encoding="utf-8").readline())
assert rec["XCLOOM_COMMIT_SHA"] == "", f"mismatched checkout on pull_request_target must not export PR head SHA, got {rec['XCLOOM_COMMIT_SHA']!r}"
PY

# --- Case 36 (05-P0-2): XCLOOM_SPM_CACHE_HELPER restore is invoked before build ---
LOG36="${TMP_ROOT}/case36.jsonl"
SPM_LOG36="${TMP_ROOT}/case36-spm.log"
SPM_HELPER36="${TMP_ROOT}/spm-cache-helper.sh"
cat > "$SPM_HELPER36" <<'SH'
#!/bin/sh
printf '%s\n' "$*" >> "$MOCK_SPM_LOG"
exit 0
SH
chmod +x "$SPM_HELPER36"
(
  cd "$TMP_ROOT"
  PATH="${MOCK_BIN_DIR}:${PATH}" \
  MOCK_XCLOOM_LOG="$LOG36" \
  MOCK_SPM_LOG="$SPM_LOG36" \
  XCLOOM_SPM_CACHE_HELPER="$SPM_HELPER36" \
  XCLOOM_SPM_SOURCE_PACKAGES_DIR="${TMP_ROOT}/custom-sp" \
  XCLOOM_URL="https://cloud.xcloom.dev" \
  XCLOOM_TOKEN="tok_36" \
  INPUT_MODE="build" \
  INPUT_REF="main" \
  INPUT_TRIGGER="github-actions" \
  INPUT_SCHEME="" \
  INPUT_PLATFORM="" \
  INPUT_DOWNLOAD_APP="" \
  bash "$ACTION_RUN_SH" >/dev/null
)
grep -Fxq "restore --workspace ${TMP_ROOT} --source-packages ${TMP_ROOT}/custom-sp" "$SPM_LOG36" \
  || { echo "FAIL Case 36: XCLOOM_SPM_CACHE_HELPER restore not called with expected args: $(cat "$SPM_LOG36" 2>/dev/null)" >&2; exit 1; }

echo "PASS: deploy/github-actions/xcloom/test-action.sh (36/36 cases)"
