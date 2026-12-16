// Build directly from the shared React entry and the canonical worker.
// No Next runtime, hydration payload, or chunk rewriting on the file path.
import { build } from "esbuild";
import ts from "typescript";
import postcss from "postcss";
import tailwind from "@tailwindcss/postcss";
import { execFileSync } from "node:child_process";
import { lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, renameSync, rmdirSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { check, policy, sha, sourceMeta, version } from "./gates.mjs";

process.chdir(fileURLToPath(new URL("..", import.meta.url)));
const out = resolve("offline/dist");
const text = f => readFileSync(f, "utf8");
const uri = (mime, f) => "data:" + mime + ";base64," + readFileSync(f).toString("base64");
const revision = process.env.KEYMAKER_BUILD_ID || execFileSync("git", ["rev-parse", "HEAD"], {encoding:"utf8"}).trim();
if (!/^[0-9a-f]{40}$/.test(revision)) throw Error("Provide the full base revision in KEYMAKER_BUILD_ID.");
for (const script of ["build-crypto-worker", "build-recovery-kit", "check-argon2-blob"]) {
  execFileSync(process.execPath, ["scripts/" + script + ".mjs"], { stdio: "inherit" });
}
const worker = text("public/crypto-worker.js");
const assets = { "logo.svg": uri("image/svg+xml", "public/logo.svg") };
for (const name of ["circuit", "cipher-field", "container-blueprint", "key-shards"]) {
  const path = "art-" + name + ".webp";
  assets[path] = uri("image/webp", "public/" + path);
}
for (const file of ["keym2.py", "keym.py", "requirements.txt", "RECOVERY.md"]) {
  assets["recovery/" + file] = uri("application/octet-stream", "public/recovery/" + file);
}
// Avoid Tailwind scanning other studies, generated reports or the user's files.
const from = resolve("src/app/globals.css");
const source = text(from).replace("@import 'tailwindcss';",
  "@import 'tailwindcss' source(none);\n@source '../';\n@source '../../offline/main.tsx';");
if (!source.includes("source(none)")) throw Error("Tailwind input changed");
const compiled = await postcss([tailwind({base: process.cwd(), optimize:false})]).process(source, {from});
let css = compiled.css.replace(/url\(([^)]+\.woff2)\)/g, (_, url) => {
  const font = /(?:^|\/)(@fontsource-variable\/(?:spline-sans|jetbrains-mono)\/files\/[\w-]+\.woff2)$/.exec(url);
  if (!font) throw Error("Unexpected font");
  return "url(" + uri("font/woff2", "node_modules/" + font[1]) + ")";
});
for (const face of ["spline-sans","jetbrains-mono"]) {
  const license = text("node_modules/@fontsource-variable/" + face + "/LICENSE");
  css += "\n/* " + license.replaceAll("*/", "* /") + " */";
}
const shell = sourceMeta(revision) +
  '<meta name="referrer" content="no-referrer">' +
  '<meta name="viewport" content="width=device-width, initial-scale=1"><meta name="theme-color" content="#090a0c">' +
  '<title>Keymaker Offline · Local prototype</title><style>' + css +
  '</style></head><body class="font-body antialiased"><div id="root"><p role="status" class="p-6">Keymaker needs JavaScript. If this message stays here, check your copy before retrying.</p></div>' +
  '</body></html>\n';

const result = await build({
  entryPoints: ["offline/entry.ts"], bundle: true, write: false, metafile: true,
  platform: "browser", format: "iife", target: "es2022", minify: true, jsx: "automatic",
  legalComments: "inline", supported: { "inline-script": true },
  define: {
    __OFFLINE_SHELL_SHA256__: JSON.stringify(sha(shell)),
    __OFFLINE_SOURCE__: JSON.stringify("v" + version + "@" + revision),
    "process.env.NODE_ENV": '"production"',
    "process.env.KEYMAKER_BASE_PATH": '""',
    "process.env.KEYMAKER_RELEASE_CHANNEL": '"development"',
    "process.env.KEYMAKER_APP_VERSION": JSON.stringify(version),
    "process.env.KEYMAKER_WORKER_BUILD": JSON.stringify(text(".crypto-worker-build-id").trim()),
  },
  plugins: [{
    name: "inline-portable-assets",
    setup(builder) {
      builder.onLoad({filter: /portable-assets\.ts$/}, ({path}) => {
        if (path !== resolve("src/lib/portable-assets.ts")) throw Error("Unexpected asset module");
        return { loader:"js", contents:"export const portable = " + JSON.stringify({assets, worker, revision}) };
      });
    },
  }],
});
if (result.outputFiles.length !== 1 || Object.values(result.metafile.outputs).some(o => o.imports.length)) {
  throw Error("Expected one JS bundle with no imports");
}
// esbuild escapes closing tags. Escape comment openers only where the
// parser proves they are cooked string data (self-extract marker text).
function inlineJS(source) {
  const tree = ts.createSourceFile("app.js", source, ts.ScriptTarget.ESNext, true, ts.ScriptKind.JS);
  if (tree.parseDiagnostics.length) throw Error("Invalid script");
  const starts = [];
  function visit(node) {
    if (node.kind === ts.SyntaxKind.ImportKeyword || ts.isImportDeclaration(node)) throw Error("Unbundled import");
    if (ts.isStringLiteral(node)) {
      for (const match of node.getText(tree).matchAll(/<!--/g)) starts.push(node.getStart(tree) + match.index);
    } else ts.forEachChild(node, visit);
  }
  visit(tree);
  for (const pos of starts.reverse()) source = source.slice(0, pos) + "\\x3c" + source.slice(pos + 1);
  return source;
}
const js = inlineJS(result.outputFiles[0].text);
const html = '<!doctype html><html lang="en" class="dark"><head><meta http-equiv="Content-Security-Policy" content="' +
  policy(js) + '"><meta charset="utf-8"><script>' + js + '</script>' + shell;

const report = check(html, worker);
mkdirSync(out, { recursive:true });
// Refuse a stale signature or unexpected output. Rename fresh files instead
// of writing through any existing link. The manifest is installed last.
if (!lstatSync(out).isDirectory()) throw Error("Expected an offline output directory");
const files = { "keymaker.html":html, SHA256SUMS:report.hash + "  keymaker.html\n" };
for (const file of readdirSync(out)) {
  if (!Object.hasOwn(files, file) || !lstatSync(out + "/" + file).isFile()) {
    throw Error("Unexpected offline output: " + file);
  }
}
const staging = mkdtempSync(out + "/.build-");
for (const [file, bytes] of Object.entries(files)) {
  writeFileSync(staging + "/" + file, bytes, {flag:"wx"});
  renameSync(staging + "/" + file, out + "/" + file);
}
rmdirSync(staging);
console.log(report);
