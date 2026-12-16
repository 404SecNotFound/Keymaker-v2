import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

export const sha = (bytes, encoding = "hex") => createHash("sha256").update(bytes).digest(encoding);
export const policy = script =>
  "default-src 'none'; base-uri 'none'; form-action 'none'; object-src 'none'; connect-src 'none'; " +
  "worker-src blob:; img-src data:; font-src data:; style-src 'unsafe-inline'; " +
  "script-src 'wasm-unsafe-eval' 'sha256-" + sha(script, "base64") + "'";

export const version = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")).version;
export function sourceMeta(revision) {
  assert.match(revision, /^[a-f0-9]{40}$/, "full source revision required");
  assert.match(version, /^\d+\.\d+\.\d+$/, "expected numeric app version");
  return '<meta name="keymaker-offline" content="v' + version + '@' + revision + '">';
}

// Can run in the comparison job without installing or executing the build toolchain.
export function checkHTML(html) {
  const first = '<!doctype html><html lang="en" class="dark"><head><meta http-equiv="Content-Security-Policy" content="';
  assert.ok(html.startsWith(first), "policy must precede all content");
  const meta = html.slice(first.length, html.indexOf('">', first.length));
  // Only the policy and encoding declaration may precede the single
  // parser-blocking script. No style, markup or other script can move ahead.
  const prefix = first + meta + '"><meta charset="utf-8">';
  assert.ok(html.startsWith(prefix + "<script>"), "startup must be first after policy and charset");
  const start = prefix.length + "<script>".length;
  const end = html.indexOf("</script>", start);
  assert.ok(end > start, "missing script terminator");
  const js = html.slice(start, end);
  const tail = html.slice(end + "</script>".length);
  assert.ok(!/<\/?script\b/i.test(tail), "extra script tag");
  const revision = /^<meta name="keymaker-offline" content="[^"]+@([a-f0-9]{40})">/.exec(tail)?.[1];
  assert.ok(revision && tail.startsWith(sourceMeta(revision)), "missing or invalid offline source");
  assert.ok(js.includes('revision:"' + revision + '"'), "embedded revision differs from source");
  const shell = prefix + tail.slice(sourceMeta(revision).length);
  assert.ok(shell.endsWith("</body></html>\n"), "unexpected trailing markup");
  assert.ok(js.includes('"beforescriptexecute"'), "missing pre-execution guard");
  assert.ok(js.includes('document.write("<noscript id=offline-shell>")'), "missing inert shell guard");
  assert.equal(js.split("document.write(").length, 2, "expected one fixed parser write");
  assert.ok(!/<\/noscript|\r|\0/i.test(tail), "unsafe raw text delimiter");
  assert.ok(js.includes('"' + sha(tail) + '"'), "offline shell hash mismatch");
  assert.ok(!/<\/script|<!--|\r|\0/i.test(js), "unsafe inline script delimiter");
  assert.ok(!/\bTURBOPACK\b|__next_f\.push/.test(js), "runtime chunks");
  assert.equal(meta, policy(js), "policy or executable hash mismatch");
  assert.equal((shell.match(/<\/style/gi) ?? []).length, 1, "CSS delimiter");
  const markup = shell.replace(/<style>[\s\S]*?<\/style>/, "<style></style>");
  assert.deepEqual([...markup.matchAll(/<([a-z0-9-]+)/gi)].map(m => m[1]),
    ["html","head","meta","meta","meta","meta","meta","title","style","body","div","p"],
    "unexpected element or second policy");
  assert.ok(!/\s(?:src|href|on\w+)\s*=|@import|<!--/i.test(shell), "external resource or event");
  const urls = [...shell.matchAll(/url\(([^)]*)\)/gi)].map(m => m[1]);
  assert.ok(urls.length > 0 && urls.every(u => /^data:font\/woff2;base64,[A-Za-z0-9+/=]+$/.test(u)), "non-inline CSS URL");
  const pin = /const ARGON2_WASM_SHA256 = '([a-f0-9]{64})'/.exec(readFileSync(new URL("../scripts/check-argon2-blob.mjs", import.meta.url),"utf8"))?.[1];
  const wasm = [...js.matchAll(/AGFzbQ[A-Za-z0-9+/=]+/g)].map(m => m[0]).find(b => sha(b) === pin);
  assert.ok(wasm && js.split(wasm).length === 3, "pinned WASM must occur in worker and page");
  return { hash: sha(html), bytes: Buffer.byteLength(html), revision, version, argon2: pin, fonts: urls.length };
}

export function check(html, worker) {
  const report = checkHTML(html);
  assert.ok([...worker.matchAll(/AGFzbQ[A-Za-z0-9+/=]+/g)].some(m => sha(m[0]) === report.argon2),
    "missing pinned worker WASM");
  return { ...report, worker: sha(worker) };
}
