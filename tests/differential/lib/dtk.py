"""Shared plumbing for the differential checks (stdlib only, Python 3.9+).

Every check compares an Apple-tool result ("apple") with an XCLoom result ("xcloom") for the
same input and records each difference through `Report.diff`. A difference fails the check
unless it matches an entry of `approved-differences.json` (each entry carries the reason it is
harmless). Entries of `known-defects.json` only *label* differences that map to an already
reported defect; they never make a check pass.

Output contract (shared by every check, aligned with the tiered test entry points):
  - stdout gets one summary line: `PASS ...`, `ERROR <check> <input>: <reason> ...` or
    `SKIP <check>: <reason>`;
  - the full detail goes to `<log-dir>/<check>[-<tag>].log` and `.json`, whose path is printed.
Exit codes: 0 = pass, 1 = differences/failure, 3 = skipped (only when the platform cannot run it).
"""
import json
import os
import re
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SUITE = os.path.dirname(HERE)
APPROVED_PATH = os.path.join(SUITE, "approved-differences.json")
KNOWN_PATH = os.path.join(SUITE, "known-defects.json")


def _load(path):
    with open(path) as fh:
        return json.load(fh)


def short(v, n=160):
    s = v if isinstance(v, str) else json.dumps(v, sort_keys=True, default=str)
    s = s.replace("\n", "\\n")
    return s if len(s) <= n else s[: n - 3] + "..."


class Report:
    def __init__(self, check, target, log_dir, tag=None):
        self.check = check
        self.target = target
        self.tag = tag
        self.log_dir = log_dir
        os.makedirs(log_dir, exist_ok=True)
        stem = check if not tag else "%s-%s" % (check, re.sub(r"[^A-Za-z0-9_.-]", "_", tag))
        self.log_path = os.path.join(log_dir, stem + ".log")
        self.json_path = os.path.join(log_dir, stem + ".json")
        self.diffs = []
        self.approved = []
        self.normalizations = []
        self.notes = []
        self.errors = []
        self.skipped = None
        self.started = time.time()
        self._approved_rules = [r for r in _load(APPROVED_PATH)["approved"] if r["check"] == check]
        self._known = [k for k in _load(KNOWN_PATH)["defects"] if check in k["checks"]]
        self._log = open(self.log_path, "w")
        self.log("check=%s target=%s" % (check, target))

    # ---- logging -----------------------------------------------------------------------
    def log(self, msg):
        self._log.write(msg.rstrip("\n") + "\n")
        self._log.flush()

    def note(self, msg):
        self.notes.append(msg)
        self.log("NOTE " + msg)

    def normalize(self, rule_id, description):
        """Declare a normalisation rule applied before comparing (listed in the report)."""
        if rule_id not in [n["id"] for n in self.normalizations]:
            self.normalizations.append({"id": rule_id, "description": description})
            self.log("NORMALIZE %s: %s" % (rule_id, description))

    def error(self, msg):
        """A failure that is not an apple/xcloom difference (tool crashed, input unusable)."""
        self.errors.append(msg)
        self.log("ERROR " + msg)

    def skip(self, reason):
        self.skipped = reason
        self.log("SKIP " + reason)

    # ---- differences -------------------------------------------------------------------
    def _match(self, rule, key, field, apple, xcloom):
        def m(pat, val):
            if pat is None:
                return True
            return re.search(pat, val if isinstance(val, str) else json.dumps(val, sort_keys=True,
                                                                                default=str)) is not None
        return (m(rule.get("key"), key) and m(rule.get("field"), field)
                and m(rule.get("apple"), apple) and m(rule.get("xcloom"), xcloom))

    def diff(self, key, field, apple, xcloom, detail=""):
        rec = {"key": key, "field": field, "apple": apple, "xcloom": xcloom}
        if detail:
            rec["detail"] = detail
        for rule in self._approved_rules:
            if self._match(rule, key, field, apple, xcloom):
                rec["approved_by"] = rule["id"]
                self.approved.append(rec)
                self.log("APPROVED[%s] %s %s: apple=%s xcloom=%s" % (
                    rule["id"], key, field, short(apple), short(xcloom)))
                return
        labels = [k["id"] for k in self._known if self._match(k, key, field, apple, xcloom)]
        if labels:
            rec["known_defect"] = labels
        self.diffs.append(rec)
        self.log("DIFF %s %s: apple=%s xcloom=%s%s%s" % (
            key, field, short(apple, 400), short(xcloom, 400),
            (" (" + detail + ")") if detail else "",
            (" [known: " + ",".join(labels) + "]") if labels else ""))

    def compare(self, key, field, apple, xcloom, detail=""):
        if apple != xcloom:
            self.diff(key, field, apple, xcloom, detail)
            return False
        return True

    # ---- finish ------------------------------------------------------------------------
    def finish(self):
        status = "pass"
        if self.skipped is not None:
            status = "skip"
        elif self.diffs or self.errors:
            status = "fail"
        out = {
            "check": self.check,
            "target": self.target,
            "tag": self.tag,
            "status": status,
            "elapsed_s": round(time.time() - self.started, 2),
            "differences": self.diffs,
            "approved_differences": self.approved,
            "normalizations": self.normalizations,
            "errors": self.errors,
            "notes": self.notes,
            "skip_reason": self.skipped,
        }
        with open(self.json_path, "w") as fh:
            json.dump(out, fh, indent=2, sort_keys=True, default=str)
        label = self.check + ("[" + self.tag + "]" if self.tag else "")
        if status == "skip":
            line = "SKIP %s: %s" % (label, self.skipped)
            code = 3
        elif status == "fail":
            first = ""
            if self.errors:
                first = self.errors[0]
            elif self.diffs:
                d = self.diffs[0]
                first = "%s %s: apple=%s xcloom=%s" % (d["key"], d["field"], short(d["apple"], 60),
                                                       short(d["xcloom"], 60))
            known = sorted({x for d in self.diffs for x in d.get("known_defect", [])})
            line = "ERROR %s %s: %d difference(s), %d error(s); first: %s%s log=%s" % (
                label, self.target, len(self.diffs), len(self.errors), first,
                (" known=" + ",".join(known)) if known else "", self.log_path)
            code = 1
        else:
            line = "PASS %s %s (%d approved difference(s)) log=%s" % (
                label, self.target, len(self.approved), self.log_path)
            code = 0
        self.log(line)
        self._log.close()
        print(line)
        return code


# ---- process helpers -----------------------------------------------------------------------
def run(cmd, report=None, check=False, cwd=None, env=None, timeout=1800, input_bytes=None):
    """Run a command, log it, return CompletedProcess (text mode, stdout+stderr captured)."""
    if report:
        report.log("$ " + " ".join(cmd))
    p = subprocess.run(cmd, cwd=cwd, env=env, timeout=timeout, input=input_bytes,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    out = p.stdout.decode("utf-8", "replace")
    err = p.stderr.decode("utf-8", "replace")
    if report and (p.returncode != 0 or os.environ.get("DIFF_VERBOSE")):
        report.log("  exit=%d\n  stdout: %s\n  stderr: %s" % (p.returncode, out[-4000:], err[-4000:]))
    p.out, p.err = out, err
    if check and p.returncode != 0:
        raise RuntimeError("%s failed (exit %d): %s" % (cmd[0], p.returncode, (err or out).strip()[-400:]))
    return p


def require_tools(report, tools):
    """On macOS every oracle tool is mandatory: a missing tool is a failure, never a pass."""
    missing = [t for t in tools if shutil.which(t) is None and not os.path.exists(t)]
    for t in missing:
        report.error("required oracle tool not found: %s" % t)
    return not missing


def platform_gate(report):
    if sys.platform != "darwin":
        report.skip("Apple oracle tools only exist on macOS (platform=%s)" % sys.platform)
        return False
    return True


def xcloom_bin():
    b = os.environ.get("XCLOOM_BIN")
    if b and os.path.exists(b):
        return b
    return shutil.which("xcloom")


def copy_tree(src, dst):
    """Exact copy (symlinks, modes, xattrs) via ditto."""
    if os.path.exists(dst):
        shutil.rmtree(dst)
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    subprocess.run(["/usr/bin/ditto", src, dst], check=True)
