/**
 * esbuild runner for bridge.mts.
 *
 * Same reason as scripts/keymaker-test.mjs: the crypto core lazy-imports
 * hash-wasm and @noble/ciphers, which needs real ESM semantics, so the entry
 * point is bundled to a single ESM file and executed.
 */
import { build } from "esbuild";
import { createRequire } from "node:module";
import { pathToFileURL, fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const HERE = dirname(fileURLToPath(import.meta.url));
const outfile = join(HERE, ".bridge.build.mjs");
const REAL_HASH_WASM = createRequire(import.meta.url).resolve("hash-wasm");

/**
 * The one hook the bridge builds in: hash-wasm's `argon2id` behind a switch.
 *
 * `bridge kdfmemory` (FORMAT-V2-DESIGN.md section 6.2) has to make the Argon2id
 * allocation fail on demand, because the real allocator cannot be told to, and
 * the conformance question is whether the two implementations classify the same
 * failure the same way. The switch is `globalThis.__keymakerArgon2Fault`, a
 * function returning the error to throw, and nothing sets it except that one
 * subcommand, so every other command runs the real library untouched. It is
 * applied only to parameters the library would accept, because the library
 * validates before it allocates: a pair it refuses (memory below 8 x
 * parallelism) must still reach its own refusal, or the "refused slot is not a
 * lack of memory" case would test nothing.
 */
const faultableArgon2 = {
  name: "faultable-argon2",
  setup(b) {
    b.onResolve({ filter: /^hash-wasm$/ }, () => ({ path: "hash-wasm-faultable", namespace: "shim" }));
    b.onLoad({ filter: /.*/, namespace: "shim" }, () => ({
      contents:
        `import * as real from ${JSON.stringify(REAL_HASH_WASM)};\n` +
        `export * from ${JSON.stringify(REAL_HASH_WASM)};\n` +
        `export async function argon2id(options) {\n` +
        `  const make = globalThis.__keymakerArgon2Fault;\n` +
        `  if (make && options.memorySize >= 8 * options.parallelism) throw make();\n` +
        `  return real.argon2id(options);\n` +
        `}\n`,
      resolveDir: HERE,
      loader: "js",
    }));
  },
};

await build({
  entryPoints: [join(HERE, "bridge.mts")],
  outfile,
  bundle: true,
  platform: "node",
  format: "esm",
  target: "node20",
  logLevel: "warning",
  plugins: [faultableArgon2],
});

await import(pathToFileURL(outfile).href);
