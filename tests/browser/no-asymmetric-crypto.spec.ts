import { test, expect } from "@playwright/test";
import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { basename, dirname, join, relative, resolve } from "node:path";
import ts from "typescript";

/**
 * The README's quantum section rests on one factual claim: there is no
 * public-key cryptography anywhere in the container path. This file checks
 * that claim by pattern matching. It is a tripwire, not a proof: it looks for
 * the names, imports and markers that asymmetric code would very likely carry,
 * and the limits are listed at the end of this comment.
 *
 * The claim is what makes the rest of that section true. No key exchange means
 * nothing in the container file for Shor's algorithm to break and nothing in
 * the file for harvest-now-decrypt-later to harvest, which is why the honest
 * answer to "is this post-quantum?" is "the question does not arise" for the
 * file at rest. That statement covers the container file only. It does not
 * cover the passkey channel: the authenticator's own signatures, transport and
 * sync are outside this repository, and the README carries its own caveat for
 * them. If someone later adds an ECDH recipient slot (a reasonable feature,
 * and one the README explicitly describes as the thing that *would* change the
 * answer) the documentation silently becomes false. A sentence in a README
 * cannot notice that. This can.
 *
 * Five checks, each shown to fail when the thing it guards is violated:
 *
 *  1. The module set is derived from the import graph, starting at the app's
 *     entry points (every Next.js route file under src/app, plus each worker
 *     script the graph constructs), not from a hand list. A module the app
 *     reaches by a static import, `import()`, a re-export, a type-only import
 *     or `new Worker(...)` is scanned without anyone listing it.
 *  2. Every module in that set is scanned for asymmetric and post-quantum
 *     names, case-insensitively, with comments and JSX text removed.
 *  3. The token list covers the classical families (RSA, DSA, ECDH, ECDSA,
 *     EdDSA, X25519/Ed25519, X448/Ed448, NIST and secp curves), the
 *     post-quantum ones (ML-KEM/Kyber, ML-DSA/Dilithium, SLH-DSA/SPHINCS+,
 *     Falcon, X-Wing, hybrids), the WebCrypto and Node key-pair entry points
 *     and key formats, and the libraries that provide them.
 *  4. The built output (`out/` JS chunks, the workers and the shipped Python
 *     decryptor) is scanned for markers that survive minification. The Python
 *     files are scanned for asymmetric imports and calls.
 *  5. `@noble/curves` and `@noble/post-quantum` stay out of the production
 *     dependency closure, computed by walking package-lock.json from the
 *     production dependencies. `@noble/post-quantum` is a devDependency on
 *     purpose (scripts/verify-pq-signature.mjs uses it, and it pulls in
 *     `@noble/curves`); that remains allowed.
 *
 * WebAuthn. `webauthn-prf.ts` is reached by the graph and scanned like the
 * rest. A passkey credential is signed with ECDSA or EdDSA by the
 * authenticator, but none of that reaches the file. What the slot stores is a
 * salt and a wrapped key (FORMAT-V2-DESIGN section 4.7). The 32-byte PRF
 * output, from which the key that unwraps it is derived, is computed by the
 * authenticator on each use and never stored. Scanning the module confirms the
 * part this repository controls: `webauthn-prf.ts` itself performs no
 * asymmetric operation. Its COSE algorithm ids (-7, -257) are bare numbers and
 * are deliberately not tokens.
 *
 * What this does NOT catch, stated plainly:
 *  - An algorithm name assembled at runtime (`"EC" + "DH"`), read from data,
 *    or encoded. Nothing static can.
 *  - A hand-written implementation of an asymmetric primitive under neutral
 *    names, in source or in WebAssembly.
 *  - Asymmetric code inside a third-party package other than the two named
 *    ones, unless it carries one of the bundle markers below. A new package
 *    imported by the app fails the bare-import allowlist until reviewed.
 *  - A name that appears only in JSX text. That text is removed before the
 *    source scan because it is rendered prose and no API can read it.
 *  - Code in `out/` HTML inline scripts (they are the framework bootstrap and
 *    the RSC payload; JS chunks are scanned).
 *  - A stale `out/`: the bundle check reads whatever `npm run build` last
 *    produced. Run it after a build of the tree under test, as CI does.
 *  - Hand-written JavaScript under `public/` and any WebAssembly file. Neither
 *    is in the import graph. The bundle scan reads `.js` files in `out/` and
 *    does not read `.wasm`.
 *  - A module under src/ that nothing imports is not scanned. It fails the
 *    graph test instead, so it cannot sit there unnoticed.
 */

const ROOT = process.cwd();
const SRC = resolve(ROOT, "src");
const APP_DIR = join(SRC, "app");
const LIB = join(SRC, "lib");

/**
 * Next.js App Router entry files. Every match under src/app is a graph root,
 * found by walking the directory, so a new route is scanned without an edit
 * here.
 */
const ROUTE_FILE = /^(page|layout|template|loading|error|global-error|not-found|default|route)\.(tsx|ts|jsx|js)$/;

/**
 * A floor, not the scan list. These are the seven files the old hand list
 * named, plus the paper, audio, printout and passkey encodings of container
 * bytes. The derived graph must contain all of them, so it cannot silently
 * shrink: a broken resolver or a moved entry point fails here instead of
 * passing by scanning less. Modules the graph reaches beyond these are
 * scanned too.
 */
const MUST_REACH = [
  "keym-v2.ts",
  "keym-v2-shamir.ts",
  "keym-v2-selfextract.ts",
  "keymaker-crypto.ts",
  "crypto.ts",
  "crypto-client.ts",
  "crypto-worker.ts",
  "keym-v2-paper.ts",
  "audio-stego.ts",
  "printout-check.ts",
  "webauthn-prf.ts",
];

/**
 * Third-party packages the app may import, by package name. Each was reviewed
 * and provides no public-key cryptography: the two crypto libraries are
 * symmetric only (hash-wasm: hashes and Argon2id; @noble/ciphers: the
 * ChaCha20-Poly1305 family), and the rest are UI, QR and styling code. A new
 * bare import fails until someone reviews it and adds it here, which is the
 * point: a library such as tweetnacl or node-forge would otherwise enter
 * unnoticed. What these packages actually ship is covered by the bundle scan.
 */
const ALLOWED_PACKAGES = new Set([
  "hash-wasm",
  "@noble/ciphers",
  "next",
  "react",
  "react-dom",
  "@radix-ui/react-dialog",
  "@radix-ui/react-label",
  "@radix-ui/react-slot",
  "@radix-ui/react-switch",
  "@radix-ui/react-tabs",
  "@radix-ui/react-toast",
  "@radix-ui/react-tooltip",
  "class-variance-authority",
  "clsx",
  "jsqr",
  "lucide-react",
  "qrcode.react",
  "tailwind-merge",
]);

/** Never allowed into the app, in the graph, the build or the production closure. */
const FORBIDDEN_PACKAGES = ["@noble/curves", "@noble/post-quantum"];

/**
 * Imports that resolve to a stylesheet, or to JSON data (the published vectors
 * the startup self-test runs), are assets, not code: neither can carry an
 * import or a call.
 */
const ASSET_FILE = /\.(css|json)$/;
const CODE_FILE = /\.(tsx?|mts|jsx?|mjs)$/;

/**
 * `new Worker(".../<name>.js")` maps to `src/lib/<name>.ts`, which is how
 * scripts/build-crypto-worker.mjs builds `public/crypto-worker.js`. A worker
 * script that does not map to a file fails the graph test.
 */
const WORKER_SCRIPT = /\/([\w-]+)\.js\b/;

type Token = { name: string; re: RegExp };

/**
 * Matched case-insensitively against each module's code with comments and JSX
 * text removed. String literals are kept: WebCrypto takes algorithm names as
 * strings and normalises their case, so `{ name: "eCdH" }` is an ECDH call.
 * JSX text is rendered prose (`<p>No RSA, no ECDH</p>`) and no API can read
 * it. A leading `\b` keeps a token from matching inside a longer word; trailing
 * guards allow the digit and underscore suffixes the libraries use
 * (`ml_kem768`, `p256_hasher`).
 */
const CODE_TOKENS: Token[] = [
  // No boundary: also catches Node's createECDH and noble's ecdsa/eddsa helpers.
  // No symmetric API or wordlist word contains these letter runs.
  { name: "ecdh/ecdsa/eddsa", re: /(ecdh|ecdsa|eddsa)/i },
  { name: "ecies/hpke", re: /\b(ecies|hpke)/i },
  { name: "rsa", re: /\brsa(?![a-z0-9])|\brsassa/i },
  { name: "dsa", re: /\bdsa(?![a-z0-9])/i },
  { name: "x25519/ed25519/x448/ed448", re: /\b(x|ed|curve)(25519|448)(?![0-9])/i },
  { name: "nist curves", re: /\bp-?(256|384|521)(?![0-9a-z])|\bnistp\d|\bprime256v1/i },
  { name: "secp/brainpool", re: /\bsecp\d+[kr]\d|\bbrainpool/i },
  { name: "pairing/other curves", re: /\b(bls12|bn254|schnorr|elgamal)/i },
  {
    name: "post-quantum",
    re: /\b(ml[-_]?kem|ml[-_]?dsa|slh[-_]?dsa|kyber|dilithium|sphincs|x-?wing|ntru|mceliece|frodokem|falcon\d)/i,
  },
  {
    name: "key-pair api",
    re: /\b(generateKeyPair|key_?pair|privateKey|getPublicKey|getSharedSecret|scalarMult|namedCurve|encapsulate|decapsulate|createSign|createVerify|publicEncrypt|privateDecrypt|privateEncrypt|publicDecrypt|createDiffieHellman|getDiffieHellman|diffieHellman|createPublicKey|createPrivateKey)/i,
  },
  { name: "libsodium box/sign/kx", re: /\bcrypto_(box|sign|kx|scalarmult)/i },
  { name: "asymmetric library", re: /@noble\/(curves|post-quantum)|\b(tweetnacl|libsodium|openpgp|jsencrypt|node-forge)/i },
  // A superset of importKey("spki"): also catches the format passed in a variable.
  { name: "spki/pkcs8 key format", re: /["'`](spki|pkcs8)["'`]/i },
  { name: "asymmetric jwk", re: /\bkty["']?\s*:\s*["'`](ec|okp|rsa)["'`]/i },
];

/**
 * Matched against identifier names only (substring, case-insensitive). Each is
 * a dictionary word that appears as an entry in the passphrase wordlists
 * (`hybrid` in eff-wordlist.ts and bip39.ts, `falcon` and `elliptic` in
 * eff-wordlist.ts), so as a string token it would fail on every build. As an
 * identifier in app code (`hybridKem`, `falcon`, `ellipticCurve`) none has a
 * symmetric meaning. The string forms that matter are covered elsewhere:
 * noble's hybrid module is reachable only by its package path and exports
 * names like `ml_kem768_x25519`, and Falcon's exports carry a digit suffix.
 */
const IDENTIFIER_TOKENS: Token[] = [
  { name: "hybrid (identifier)", re: /hybrid/i },
  { name: "falcon (identifier)", re: /falcon/i },
  { name: "elliptic (identifier)", re: /elliptic/i },
];

// Deliberately NOT listed, each because a symmetric primitive uses it:
//  - `deriveKey`: WebCrypto's entry point for PBKDF2 as much as for ECDH;
//    `crypto.subtle.deriveKey({ name: 'PBKDF2' }, ...)` in crypto.ts is a
//    passphrase stretch. An ECDH deriveKey still fails, on its algorithm name.
//  - `deriveBits` (HKDF, PBKDF2), `sign`/`verify` (HMAC), `wrapKey` (AES-KW),
//    `generateKey` (AES, HMAC).
//  - `publicKey` and `PublicKeyCredential`: the WebAuthn API's own names
//    (`navigator.credentials.create({ publicKey })`), used by webauthn-prf.ts
//    to request a PRF output. A WebCrypto key pair is still caught by
//    `privateKey`, `generateKeyPair` and the algorithm names.
// A token that fails on the presence of a symmetric primitive is noise that
// trains the next person to widen the list rather than read it.

// ---------------------------------------------------------------------------
// Import graph
// ---------------------------------------------------------------------------

type Graph = {
  roots: string[];
  modules: Map<string, ts.SourceFile>; // absolute path -> parsed source
  bare: { from: string; spec: string }[];
  unresolved: string[];
  nonLiteral: string[];
  workers: string[];
};

const rel = (p: string) => relative(ROOT, p);

function walk(dir: string, keep: (p: string) => boolean, out: string[] = []): string[] {
  for (const name of readdirSync(dir).sort()) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) walk(p, keep, out);
    else if (keep(p)) out.push(p);
  }
  return out;
}

function parse(file: string): ts.SourceFile {
  const kind = /\.[jt]sx$/.test(file) ? ts.ScriptKind.TSX : ts.ScriptKind.TS;
  return ts.createSourceFile(file, readFileSync(file, "utf8"), ts.ScriptTarget.Latest, true, kind);
}

function resolveRelative(fromFile: string, spec: string): string | null {
  const base = spec.startsWith("@/") ? join(SRC, spec.slice(2)) : resolve(dirname(fromFile), spec);
  const stem = base.replace(/\.(m?js|jsx)$/, "");
  const candidates = [base, `${stem}.ts`, `${stem}.tsx`, `${stem}.mts`, join(base, "index.ts"), join(base, "index.tsx")];
  return candidates.find((c) => existsSync(c) && statSync(c).isFile()) ?? null;
}

function packageName(spec: string): string {
  const parts = spec.split("/");
  return spec.startsWith("@") ? parts.slice(0, 2).join("/") : parts[0]!;
}

function buildGraph(): Graph {
  const roots = walk(APP_DIR, (p) => ROUTE_FILE.test(basename(p)));
  const g: Graph = { roots, modules: new Map(), bare: [], unresolved: [], nonLiteral: [], workers: [] };
  const queue = [...roots];
  while (queue.length > 0) {
    const file = queue.shift()!;
    if (g.modules.has(file)) continue;
    const sf = parse(file);
    g.modules.set(file, sf);

    // Specifiers come from the AST, not ts.preProcessFile. That scanner does
    // not report `export * as ns from "..."`, and a backtick inside a regex
    // literal (`= /`/g`) desynchronises it until the next backtick, so an
    // `import()` in between is silently dropped.
    const specs: string[] = [];
    const visit = (node: ts.Node): void => {
      if ((ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) && node.moduleSpecifier && ts.isStringLiteralLike(node.moduleSpecifier)) {
        specs.push(node.moduleSpecifier.text);
      } else if (ts.isImportEqualsDeclaration(node) && ts.isExternalModuleReference(node.moduleReference) && ts.isStringLiteralLike(node.moduleReference.expression)) {
        specs.push(node.moduleReference.expression.text);
      } else if (ts.isImportTypeNode(node) && ts.isLiteralTypeNode(node.argument) && ts.isStringLiteral(node.argument.literal)) {
        specs.push(node.argument.literal.text);
      }
      if (ts.isCallExpression(node)) {
        const callee = node.expression;
        const isImport = callee.kind === ts.SyntaxKind.ImportKeyword;
        const isRequire = ts.isIdentifier(callee) && callee.text === "require";
        if (isImport || isRequire) {
          const arg = node.arguments[0];
          if (arg && ts.isStringLiteralLike(arg)) specs.push(arg.text);
          else g.nonLiteral.push(`${rel(file)}: ${node.getText(sf).slice(0, 80)}`);
        }
        if (ts.isIdentifier(callee) && callee.text === "importScripts") {
          g.workers.push(`${rel(file)}: ${node.getText(sf).slice(0, 80)}`);
        }
      }
      // `new Worker`, and `new globalThis.Worker` / `new window.Worker`.
      const ctor = ts.isNewExpression(node) ? node.expression : undefined;
      const ctorName = ctor && (ts.isIdentifier(ctor) ? ctor.text : ts.isPropertyAccessExpression(ctor) ? ctor.name.text : "");
      if (ctor && ctorName && /^(Shared)?Worker$/.test(ctorName)) {
        const script = ((node as ts.NewExpression).arguments?.[0]?.getText(sf) ?? "").match(WORKER_SCRIPT)?.[1];
        const entry = script ? join(LIB, `${script}.ts`) : null;
        if (entry && existsSync(entry)) queue.push(entry);
        else g.workers.push(`${rel(file)}: ${node.getText(sf).slice(0, 80)}`);
      }
      ts.forEachChild(node, visit);
    };
    visit(sf);
    for (const spec of specs) {
      if (spec.startsWith(".") || spec.startsWith("@/")) {
        const target = resolveRelative(file, spec);
        if (target && CODE_FILE.test(target)) queue.push(target);
        else if (!(target && ASSET_FILE.test(target))) g.unresolved.push(`${rel(file)}: ${spec}`);
      } else {
        g.bare.push({ from: rel(file), spec });
      }
    }
  }
  return g;
}

/**
 * The module's code with comments and JSX text removed. The printer re-emits
 * the AST and keeps literal text as written. A regex comment stripper cannot
 * tell `"/*"` in a string from a comment opener, and so could delete real code
 * between two such strings.
 */
function scannableCode(sf: ts.SourceFile): string {
  const dropJsxText: ts.TransformerFactory<ts.SourceFile> = (ctx) => (root) => {
    const visit = (node: ts.Node): ts.Node =>
      ts.isJsxText(node) ? ts.factory.createJsxText("") : ts.visitEachChild(node, visit, ctx);
    return ts.visitNode(root, visit) as ts.SourceFile;
  };
  const result = ts.transform(sf, [dropJsxText]);
  try {
    return ts.createPrinter({ removeComments: true }).printFile(result.transformed[0]!);
  } finally {
    result.dispose();
  }
}

function identifierNames(sf: ts.SourceFile): Set<string> {
  const names = new Set<string>();
  const visit = (node: ts.Node): void => {
    if (ts.isIdentifier(node) || ts.isPrivateIdentifier(node)) names.add(node.text);
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return names;
}

test("the scanned module set is derived from the app's import graph and is resolvable", () => {
  const g = buildGraph();
  const reached = [...g.modules.keys()].map(rel).sort();
  console.log(`entry points: ${g.roots.map(rel).join(", ")}`);
  console.log(`import graph: ${reached.length} modules\n  ${reached.join("\n  ")}`);
  console.log(`bare imports: ${[...new Set(g.bare.map((b) => b.spec))].sort().join(", ")}`);

  expect(g.roots.length, "no Next.js route files found under src/app; the graph has no entry point").toBeGreaterThan(0);
  const floorMissing = MUST_REACH.filter((f) => !g.modules.has(join(LIB, f)));
  expect(floorMissing, "the derived graph lost a container-path module; the resolver or an entry point is broken").toEqual([]);

  // Every module under src/ must be reached. A file the walk misses (an entry
  // point outside src/app such as instrumentation-client.ts, a worker built by
  // a script, or an import form the walk cannot see) is a hole, not dead code.
  const orphans = walk(SRC, (p) => CODE_FILE.test(p) && !p.endsWith(".d.ts")).filter((p) => !g.modules.has(p)).map(rel);
  expect(orphans, "a module under src/ is not reached by the import graph, so it is not scanned; add its entry point").toEqual([]);

  expect(g.unresolved, "an import in the app graph does not resolve to a file, so it would go unscanned").toEqual([]);
  expect(g.nonLiteral, "a dynamic import or require with a non-literal specifier cannot be followed; use a string literal").toEqual([]);
  expect(g.workers, "a worker script does not map to a module in src/lib, so it is outside the graph").toEqual([]);

  const forbidden = g.bare.filter((b) => FORBIDDEN_PACKAGES.includes(packageName(b.spec))).map((b) => `${b.from}: ${b.spec}`);
  expect(forbidden, "an asymmetric library is imported by the app").toEqual([]);

  const unreviewed = g.bare.filter((b) => !ALLOWED_PACKAGES.has(packageName(b.spec))).map((b) => `${b.from}: ${b.spec}`);
  expect(unreviewed, "a new third-party package entered the app graph; review it for public-key crypto, then add it to ALLOWED_PACKAGES").toEqual([]);
});

test("no public-key cryptography in the source the app reaches", () => {
  const g = buildGraph();
  expect(g.modules.size, "the graph is too small, so this scan would pass by scanning nothing").toBeGreaterThanOrEqual(MUST_REACH.length);

  const offenders: string[] = [];
  for (const [file, sf] of g.modules) {
    const code = scannableCode(sf);
    for (const t of CODE_TOKENS) {
      const m = code.match(t.re);
      if (m) offenders.push(`${rel(file)}: ${t.name} ("${m[0]}")`);
    }
    const names = [...identifierNames(sf)];
    for (const t of IDENTIFIER_TOKENS) {
      const hit = names.find((n) => t.re.test(n));
      if (hit) offenders.push(`${rel(file)}: ${t.name} ("${hit}")`);
    }
  }

  expect(
    offenders,
    "asymmetric cryptography entered the app. README's quantum section is now wrong " +
      "and needs a hybrid KEM story before this ships"
  ).toEqual([]);
});

// ---------------------------------------------------------------------------
// Built output
// ---------------------------------------------------------------------------

/**
 * Minification renames local identifiers but cannot touch string literals,
 * the property names WebCrypto and library APIs are called by, or error
 * strings, so the bundle check uses those. All matching is case-insensitive.
 *
 * (a) A WebCrypto or JOSE asymmetric algorithm, curve or key format as a
 *     *whole* string literal, e.g. `name:"ECDH"`, `"spki"`, `"P-256"`. UI
 *     prose that mentions these names sits inside a longer string ("...no ECDH
 *     key exchange...") and does not match. A JSX text node that is exactly
 *     the word (`<code>X25519</code>` compiles to `children:"X25519"`) is
 *     skipped by its `children:` prefix; WebCrypto never reads a `children`
 *     property. The WebAuthn code ships `type:"public-key"` and
 *     `alg:-7`/`alg:-257`, none of which is a marker.
 * (b) A key-pair API name as a whole word: `namedCurve`, `privateKey`,
 *     `getSharedSecret`, `getPublicKey`, `generateKeyPair`, `encapsulate`,
 *     `decapsulate`, `publicEncrypt`, `privateDecrypt`. These are property or
 *     method names on objects the platform or a library defines, so they
 *     survive minification. `publicKey` is left out for the same reason as in
 *     the source scan: the WebAuthn options object is keyed by it.
 * (c) Error strings and domain tags from the shared layers of @noble/curves
 *     and @noble/post-quantum. They are chosen from the modules every curve
 *     or scheme pulls in (montgomery, edwards, weierstrass, modular, each
 *     scheme's core), so tree-shaking an import down to one function still
 *     leaves one. Checked with a minified, tree-shaken esbuild bundle of each
 *     of x25519, ed25519, x448, ed448, p256, p384, secp256k1, ml_kem768,
 *     ml_dsa65, slh_dsa_sha2_128f, falcon512, ml_kem768_x25519 and
 *     ml_kem768_p256: every one leaves at least two markers and at least one
 *     (b) name. Each marker is first checked against the installed package
 *     source, so an upgrade that rewords a message fails loudly here instead
 *     of quietly turning the marker into a no-op.
 *
 * Long base64 runs (the inlined Argon2id WebAssembly) are removed before (b),
 * so a chance letter run inside them is not a hit.
 *
 * Proves: no shipped JS chunk or worker contains a WebCrypto asymmetric
 * algorithm/format literal, a key-pair API name, or code from the two named
 * noble packages. Does not prove: absence of other asymmetric libraries that
 * avoid all three, or of names assembled at runtime.
 */
const BUNDLE_LITERAL =
  /(children:\s*)?(["'`])(ecdh|ecdh-es[\w+]*|ecdsa|eddsa|ed25519|x25519|ed448|x448|rsa-oaep[-\w]*|rsa-pss|rsassa-pkcs1-v1_5|rsa1_5|[ers]s(256|384|512)|spki|pkcs8|p-256|p-384|p-521|secp256k1|secp384r1|secp521r1|prime256v1|ml-kem-\d+|ml-dsa-\d+|slh-dsa[-\w]*|kyber\d*|dilithium\d*|falcon-?\d+|x-?wing)\2/gi;

const BUNDLE_API =
  /\b(namedCurve|privateKey|getSharedSecret|getPublicKey|generateKeyPair|encapsulate|decapsulate|publicEncrypt|privateDecrypt)\b/gi;

const BASE64_RUN = /[A-Za-z0-9+/]{200,}={0,2}/g;

const NOBLE_MARKERS: { pkg: string; file: string; marker: string }[] = [
  { pkg: "@noble/curves", file: "abstract/montgomery.js", marker: "invalid private or public key received" },
  { pkg: "@noble/curves", file: "abstract/edwards.js", marker: "bad point: invalid y coordinate" },
  { pkg: "@noble/curves", file: "abstract/edwards.js", marker: "EdwardsPoint expected" },
  { pkg: "@noble/curves", file: "abstract/weierstrass.js", marker: "Weierstrass Point expected" },
  { pkg: "@noble/curves", file: "abstract/weierstrass.js", marker: "bad point: is not on curve" },
  { pkg: "@noble/curves", file: "abstract/modular.js", marker: "Cannot find square root" },
  { pkg: "@noble/curves", file: "abstract/modular.js", marker: "invalid field element: outside of range 0..ORDER" },
  { pkg: "@noble/post-quantum", file: "ml-kem.js", marker: "SampleNTT: unaligned block" },
  { pkg: "@noble/post-quantum", file: "ml-kem.js", marker: "invalid secretKey: hash check failed" },
  { pkg: "@noble/post-quantum", file: "ml-dsa.js", marker: "RejNTTPoly: unaligned block" },
  { pkg: "@noble/post-quantum", file: "ml-dsa.js", marker: "internal-ml-dsa" },
  { pkg: "@noble/post-quantum", file: "slh-dsa.js", marker: "Unsupported Winternitz parameter" },
  { pkg: "@noble/post-quantum", file: "slh-dsa.js", marker: "internal-slh-dsa" },
  { pkg: "@noble/post-quantum", file: "falcon.js", marker: "COMPLEX_ROOTS mismatch" },
  { pkg: "@noble/post-quantum", file: "falcon.js", marker: "Array length must be even to pair real and imaginary parts." },
  { pkg: "@noble/post-quantum", file: "hybrid.js", marker: "allowZeroKey requires a Weierstrass curve" },
];

/** Imports a shipped Python decryptor must never make. */
const PY_ASYMMETRIC_IMPORT =
  /^\s*(from|import)\s+[^\n]*(asymmetric|\bnacl\b|\becdsa\b|PublicKey|x25519|ed25519|x448|ed448|\brsa\b|\bpqcrypto\b|\boqs\b|kyber|load_pem_public_key|load_der_public_key|\bserialization\b|load_(pem|der|ssh)_private_key)/im;

/** Asymmetric calls anywhere in a shipped Python decryptor. `priv.exchange(pub)` needs no asymmetric import. */
const PY_ASYMMETRIC_CALL =
  /\.exchange\(|\bload_(pem|der|ssh)_(private|public)_key\b|\.(generate_private_key|from_private_bytes|from_public_bytes)\(|\bpadding\.OAEP\b|\bec\.ECDH\(/;

test("no public-key cryptography markers in the built output", () => {
  // Same directory playwright.config.ts serves (`static-server.mjs out ...`),
  // so this reads the build the rest of the suite is testing.
  const outDir = resolve(ROOT, "out");
  const chunksDir = join(outDir, "_next", "static", "chunks");
  const workerSrc = resolve(ROOT, "public", "crypto-worker.js");
  expect(existsSync(chunksDir), `${rel(chunksDir)} is missing: run \`npm run build\` before this suite`).toBe(true);
  expect(existsSync(workerSrc), `${rel(workerSrc)} is missing: run \`npm run build\` before this suite`).toBe(true);

  for (const m of NOBLE_MARKERS) {
    // Inside a string literal, not a comment: only literals survive minification.
    const src = join(ROOT, "node_modules", m.pkg, m.file);
    const inLiteral = new RegExp(`["'\`][^"'\`\n]*${m.marker.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}`);
    expect(existsSync(src) && inLiteral.test(readFileSync(src, "utf8")), `marker "${m.marker}" is no longer a string in ${m.pkg}/${m.file}; pick a new one`).toBe(true);
  }

  const jsFiles = [...walk(outDir, (p) => /\.m?js$/.test(p)), workerSrc];
  expect(jsFiles.length, "no JS found in out/; the build is incomplete").toBeGreaterThan(5);

  const hits: string[] = [];
  for (const file of jsFiles) {
    const text = readFileSync(file, "utf8");
    for (const m of text.matchAll(BUNDLE_LITERAL)) {
      if (m[1]) continue; // JSX text node, see (a)
      hits.push(`${rel(file)}: literal ${m[0]}`);
    }
    for (const m of text.replace(BASE64_RUN, " ").matchAll(BUNDLE_API)) {
      hits.push(`${rel(file)}: api ${m[0]}`);
    }
    for (const n of NOBLE_MARKERS) {
      if (text.toLowerCase().includes(n.marker.toLowerCase())) hits.push(`${rel(file)}: ${n.pkg} marker "${n.marker}"`);
    }
  }

  const pyFiles = walk(outDir, (p) => p.endsWith(".py"));
  expect(pyFiles.length, "out/ ships no Python decryptor; the recovery kit step did not run").toBeGreaterThan(0);
  for (const file of pyFiles) {
    const py = readFileSync(file, "utf8");
    const m = py.match(PY_ASYMMETRIC_IMPORT);
    if (m) hits.push(`${rel(file)}: python import "${m[0].trim()}"`);
    const c = py.match(PY_ASYMMETRIC_CALL);
    if (c) hits.push(`${rel(file)}: python call "${c[0]}"`);
  }

  expect(hits, "public-key cryptography reached the built output").toEqual([]);
});

// ---------------------------------------------------------------------------
// Dependency closure
// ---------------------------------------------------------------------------

type LockEntry = {
  name?: string; // set for an `npm:` alias: the real package name
  dev?: boolean;
  devOptional?: boolean;
  link?: boolean;
  resolved?: string;
  dependencies?: Record<string, string>;
  optionalDependencies?: Record<string, string>;
  peerDependencies?: Record<string, string>;
  peerDependenciesMeta?: Record<string, { optional?: boolean }>;
};

/** Node's lookup: the nearest `node_modules/<name>` at or above `from`. */
function resolveInLock(packages: Record<string, LockEntry>, from: string, name: string): string | null {
  let base = from;
  for (;;) {
    const candidate = base ? `${base}/node_modules/${name}` : `node_modules/${name}`;
    const entry = packages[candidate];
    if (entry) return entry.link && entry.resolved ? entry.resolved : candidate;
    if (!base) return null;
    const cut = base.lastIndexOf("/node_modules/");
    base = cut >= 0 ? base.slice(0, cut) : "";
  }
}

test("@noble/curves and @noble/post-quantum stay out of the production dependency closure", () => {
  // Walked from the lockfile rather than `npm ls --omit=dev`: it works
  // offline, does not depend on what happens to be in node_modules, and is
  // exactly what `npm ci` installs. The walk does not trust npm's `dev` flags;
  // it follows the edges itself, then checks that npm agrees.
  const pkg = JSON.parse(readFileSync(resolve(ROOT, "package.json"), "utf8"));
  const lock = JSON.parse(readFileSync(resolve(ROOT, "package-lock.json"), "utf8"));
  expect(lock.lockfileVersion, "lockfile v2+ is needed for the packages map").toBeGreaterThanOrEqual(2);
  const packages: Record<string, LockEntry> = lock.packages ?? {};
  const PROD_FIELDS = ["dependencies", "optionalDependencies", "peerDependencies"] as const;

  const problems: string[] = [];
  for (const field of PROD_FIELDS) {
    for (const name of FORBIDDEN_PACKAGES) {
      if (pkg[field]?.[name]) problems.push(`package.json ${field}: ${name}`);
    }
  }

  // Breadth-first from the root's production edges, optional and peer edges
  // included: anything a production install could put on disk counts. An
  // optional or peer edge the lockfile does not contain was not installed and
  // is skipped; a missing required edge is a lockfile out of step with
  // package.json.
  const closure = new Set<string>();
  const unresolved: string[] = [];
  const queue: string[] = [""];
  while (queue.length > 0) {
    const at = queue.shift()!;
    const entry = packages[at];
    if (!entry) continue;
    for (const field of PROD_FIELDS) {
      for (const name of Object.keys(entry[field] ?? {})) {
        const target = resolveInLock(packages, at, name);
        if (target === null) {
          if (field === "dependencies") unresolved.push(`${at || "(root)"} -> ${name}`);
          continue;
        }
        if (!closure.has(target)) {
          closure.add(target);
          queue.push(target);
        }
      }
    }
  }
  expect(unresolved, "a production dependency is missing from package-lock.json; run npm install").toEqual([]);
  expect(closure.size, "the production closure is empty, so this check would pass by walking nothing").toBeGreaterThan(10);

  // Both sources are asked: the walk, and npm's own flag on the entry.
  // By the entry's real name: an `npm:` alias installs at node_modules/<alias>.
  const realName = (path: string) => packages[path]?.name ?? path.slice(path.lastIndexOf("node_modules/") + "node_modules/".length);
  const isForbidden = (path: string) => FORBIDDEN_PACKAGES.includes(realName(path));
  for (const path of closure) {
    if (isForbidden(path)) problems.push(`package-lock.json ${path}: in the production closure`);
  }
  for (const [path, entry] of Object.entries(packages)) {
    if (isForbidden(path) && entry.dev !== true) problems.push(`package-lock.json ${path}: npm does not mark it dev-only`);
  }

  expect(problems, "an asymmetric library entered the production dependency closure").toEqual([]);

  // The dev-only use stays allowed. If this changes, the verifier moved.
  expect(pkg.devDependencies?.["@noble/post-quantum"], "@noble/post-quantum is expected as a devDependency").toBeTruthy();

  // Cross-check against npm's own bookkeeping. npm marks `dev: true` every
  // package reachable only through devDependencies. A package that is also
  // reachable from production through an optional edge (sharp's helpers, an
  // optional peer such as @types/react) is `devOptional` instead, and counts
  // as production here, as it does in the walk. The two must describe the
  // same set; if they do not, either the walk above is wrong or the lockfile
  // was edited by hand.
  const npmProd = new Set(Object.keys(packages).filter((p) => p !== "" && !packages[p]!.dev));
  const disagree = [
    ...[...closure].filter((p) => !npmProd.has(p)).map((p) => `${p}: walked as production, npm marks it dev`),
    ...[...npmProd].filter((p) => !closure.has(p)).map((p) => `${p}: npm marks it production, the walk does not reach it`),
  ];
  expect(disagree, "the production closure walk and npm's dev flags disagree").toEqual([]);
});
