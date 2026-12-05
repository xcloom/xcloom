// Records how the Cloudflare Worker answers pair-code requests, for the Rust relay's
// `worker_recorded_vectors_give_the_same_status_and_error` test. Run from the repository root:
//   node crates/xcloom-edge-relay/protocol/record-pair-code-vectors.mjs
// (Node 23.6 or newer; it imports deploy/cloudflare-relay read-only and writes
// crates/xcloom-edge-relay/protocol/pair-code-worker-vectors.json).
import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
const root = new URL("../../../", import.meta.url).pathname.replace(/\/$/, "");
const worker = (await import(`${root}/deploy/cloudflare-relay/src/worker.ts`)).default;
const { createMockEnv } = await import(`${root}/deploy/cloudflare-relay/test/helpers.mjs`);
const kp = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
let key = Buffer.from(new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey))).toString("base64");
while (!key.includes("+")) {
  const k2 = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  key = Buffer.from(new Uint8Array(await crypto.subtle.exportKey("raw", k2.publicKey))).toString("base64");
}
const e = encodeURIComponent;
const url = (relay, hp = key, extra = "") => `xcloom://edge-pair?relay=${e(relay)}&room=rm_1&host_pub=${e(hp)}${extra}`;
const claim = (n) => "pcl_" + n.toString(16).padStart(32, "0");
const pairUrls = [
  url("https://r.example"), url("https://r.example", key.replace(/\+/g, "-").replace(/\//g, "_")),
  `xcloom://edge-pair?relay=${e("https://r.example")}&host_pub=${key}`,
  " \ufeff" + url("https://r.example") + "\n", url("https://r.example", key, "&x=a\u00a0b"),
  url("https://r.example", key, "&x=a\u0085b"), url("https://r.example", key, "&x=a\u2028b"),
  url("http://127.0.0.1:9"), url("http://localhost"), url("http://[::1]:1"), url("http://r.example"),
  url("https://u@r.example"), url("https://:@r.example"), url("https://:p@r.example"),
  url("https:r.example"), url(" https://r.example "), url("HTTPS://R.EXAMPLE"), url("ftp://r"),
  url("https://r.example", key.slice(0, -1)), url("https://r.example", key.replace(/=$/, "")),
  url("https://r.example", "BA" + "A".repeat(85)), url("https://r.example", "YW J j Z GVm"),
  url("https://r.example") + "&p=" + "a".repeat(2048 - url("https://r.example").length - 3),
  url("https://r.example") + "&p=" + "a".repeat(2048 - url("https://r.example").length - 2),
  url("https://r.example") + "&p=" + "\u00e9".repeat(500),
  `xcloom://edge-pair?host_pub=${e(key)}&relay=${e("https://a")}&relay=${e("http://b")}`,
  `xcloom://edge-pair?relay=${e("http://b")}&relay=${e("https://a")}&host_pub=${e(key)}`,
  `xcloom://edge-pair?relay=https%3A%2F%2Fa%ZZ&host_pub=${e(key)}`,
  "xcloom://edge-pair?", 42, null,
];
const bodies = [];
pairUrls.forEach((pu, i) => bodies.push(JSON.stringify({ claim_id: claim(i + 1), code: "123456", pair_url: pu })));
for (const ttl of [undefined, null, 0, -5, 59.9, 120.9, 600.9, 1e12, "60", true, [60], {}]) {
  bodies.push(JSON.stringify({ claim_id: claim(500), code: "123456", pair_url: url("https://r.example"), ttl_secs: ttl }));
}
for (const c of ["pcl_" + "a".repeat(23), "pcl_" + "a".repeat(24), "pcl_" + "a".repeat(64), "pcl_" + "a".repeat(65), "pcl_" + "A".repeat(32), 7]) {
  bodies.push(JSON.stringify({ claim_id: c, code: "123456", pair_url: url("https://r.example") }));
}
for (const code of ["12345", "1234567", "123 456", "\u0661\u0662\u0663\u0664\u0665\u0666", 123456, "\uff11\uff12\uff13\uff14\uff15\uff16"]) {
  bodies.push(JSON.stringify({ claim_id: claim(600), code, pair_url: url("https://r.example") }));
}
// Host slots: the signed registrations xcloom-core recorded, then each with one part changed.
const slotVectors = JSON.parse(
  readFileSync(`${root}/crates/xcloom-edge-relay/protocol/host-pair-slot-vectors.json`, "utf8"),
);
for (const r of slotVectors.registrations) {
  const reg = { claim_id: r.claim_id, code: r.code, pair_url: r.pair_url, host_sig: r.host_sig };
  const other = slotVectors.registrations.find((o) => o.claim_id !== r.claim_id);
  const urlSig = Buffer.from(r.host_sig, "base64").toString("base64url");
  for (const v of [
    reg, { ...reg, host_sig: urlSig }, { ...reg, host_sig: undefined }, { ...reg, host_sig: 7 },
    { ...reg, host_sig: "" }, { ...reg, host_sig: r.host_sig.slice(0, 84) }, { ...reg, code: "999999" },
    { ...reg, pair_url: r.pair_url.replace("rm_vector", "rm_other") }, { ...reg, pair_url: other.pair_url },
    { ...reg, host_sig: other.host_sig }, { ...reg, claim_id: other.claim_id },
    { ...reg, claim_id: r.claim_id.slice(0, -1) }, { ...reg, claim_id: r.claim_id + "0" },
    { ...reg, claim_id: r.claim_id.toUpperCase().replace("PCLH_", "pclh_") },
    { ...reg, claim_id: r.claim_id.replace("pclh_", "pcl_") },
  ]) {
    bodies.push(JSON.stringify(v));
  }
}
bodies.push("[]", "{", "", "\ufeff{}", '{"claim_id":"x","claim_id":"' + claim(700) + '","code":"123456","pair_url":"' + url("https://r.example") + '"}');
/** JSON with every non-ASCII character escaped, so the file stays plain ASCII. */
function asciiJson(value) {
  const text = JSON.stringify(value, null, 1).replace(
    /[\u007f-\uffff]/g,
    (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"),
  );
  return text + "\n";
}

const commit = execFileSync("git", ["-C", root, "log", "-1", "--format=%h", "--", "deploy/cloudflare-relay/src"])
  .toString()
  .trim();
const out = {
  comment: "Status and error of the Cloudflare Worker for these request bodies, recorded by record-pair-code-vectors.mjs. Re-record after changing deploy/cloudflare-relay/src/pair_code.ts or the pair-code handlers in worker.ts.",
  recorded_from: { worker_commit: commit, node: process.version },
  create: [],
  exchange: [],
};
for (const raw of bodies) {
  const { env } = createMockEnv({ EDGE_ROOM_CREATE_TOKEN: "tok" });
  const res = await worker.fetch(new Request("https://relay.x/v1/edge/pair-codes", { method: "POST", headers: { authorization: "Bearer tok" }, body: raw }), env);
  const b = await res.json();
  out.create.push({ raw, status: res.status, error: b.error ?? null });
}
const codes = [" 482-915 ", "48\t29\r\n15", "482915" + " ".repeat(58), "482915" + " ".repeat(59), "48_915", "\uff14\uff18\uff12\uff19\uff11\uff15", 482915, null, "12-34", "482915\u00a0", "-4-8-2-9-1-5-"];
for (const code of codes) {
  const { env } = createMockEnv({ EDGE_ROOM_CREATE_TOKEN: "tok" });
  const res = await worker.fetch(new Request(`https://relay.x/v1/edge/pair-codes/${claim(1)}/exchange`, { method: "POST", body: JSON.stringify({ code }) }), env);
  const b = await res.json();
  out.exchange.push({ raw: JSON.stringify({ code }), status: res.status, error: b.error ?? null });
}
writeFileSync(`${root}/crates/xcloom-edge-relay/protocol/pair-code-worker-vectors.json`, asciiJson(out));
console.log(`worker vectors: create=${out.create.length} exchange=${out.exchange.length}`);
