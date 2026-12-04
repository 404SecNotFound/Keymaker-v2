import type { Metadata } from "next";

/**
 * Roadmap 6.3 — "Verify this build", in the app rather than only in a document.
 *
 * The infrastructure has been complete for a while: a signed manifest, a
 * reproducible build, an independent reference implementation. None of it was
 * reachable from the thing a user actually opens. This page is the missing
 * step, and its job is narrow on purpose.
 *
 * ## What this page deliberately is not
 *
 * It is **not a button that says "verified"**. It cannot be. Everything on this
 * page arrived from the same server as the JavaScript in question, so a page
 * asserting its own integrity is asserting exactly the thing under doubt. That
 * is the KM-02 failure class — a reassuring claim the software is not entitled
 * to make — and this project has already fixed it once in the password-strength
 * meter. It would be worse here, because the whole point of the page is to be
 * believed about trust.
 *
 * So the page states what the build *claims*, hands over the commands that
 * check the claim, and gets out of the way.
 *
 * ## Why there is no manifest digest printed here
 *
 * The obvious thing to show — sha256 of SHA256SUMS — cannot be shown honestly:
 *
 * - **Baking it is circular.** `SHA256SUMS` covers this page, so writing the
 *   digest into the page changes the page, which changes the manifest, which
 *   changes the digest. There is no fixed point.
 * - **Fetching it needs `connect-src 'self'`.** The policy is `connect-src
 *   'none'`, which KM-07 was raised specifically to obtain and
 *   `platform.spec.ts` exists to keep. Trading a zero-egress guarantee for a
 *   convenience is a bad trade in a tool whose pitch is zero egress.
 * - **It would prove nothing.** A digest served by the same host as the bundle
 *   is a number that host chose.
 *
 * The commit is different: it is an *input* to the build, it is already baked
 * into every asset path, and checking it is the first step of the procedure
 * rather than a substitute for it.
 *
 * There is one honest way to show the digest, and it lives in the app rather
 * than here: the service worker holds a copy of the manifest beside the build
 * it caches, and the container inspector's sealed status reads it back from
 * the Cache API — not baked, not fetched — hashes the cached files against
 * it, and prints sha256 of the manifest it used. That number is what
 * `sha256sum SHA256SUMS` on a mirror should equal, which makes it the bridge
 * between the in-page check and the procedure below. See
 * src/components/sealed-status.tsx.
 */

export const metadata: Metadata = {
  title: "Verify this build",
  description:
    "Check that the Keymaker you are running is the artifact this repository's CI produced, and that it was built from the published source.",
};

const BASE = process.env.KEYMAKER_BASE_PATH || "";
const COMMIT = process.env.KEYMAKER_COMMIT || "unknown";
const APP_VERSION = process.env.KEYMAKER_APP_VERSION || "unknown";

// Extracted from docs/VERIFYING.md at build time by next.config.js, so this
// page cannot print a command that has drifted from the document. See
// scripts/verifying-doc.cjs.
const FETCH = process.env.KEYMAKER_VERIFY_FETCH || "";
const COSIGN = process.env.KEYMAKER_VERIFY_COSIGN || "";
const SHA256SUM = process.env.KEYMAKER_VERIFY_SHA256SUM || "";

const REPO = "https://github.com/404SecNotFound/Keymaker-v2";

/** A commit SHA is 40 hex characters; anything else is a local or untracked build. */
const isCommit = /^[0-9a-f]{40}$/.test(COMMIT);

function Command({ children }: { children: string }) {
  return (
    <pre className="overflow-x-auto rounded-lg border border-border bg-background p-4 text-[0.78125rem] leading-relaxed text-foreground">
      <code>{children}</code>
    </pre>
  );
}

export default function VerifyBuild() {
  return (
    <main className="mx-auto min-h-screen w-full max-w-3xl px-5 py-10 sm:py-14">
      {/*
        A plain anchor rather than next/link. The export is served by whatever
        static host it lands on, under a base path that is a build-time
        constant — one fewer router assumption between a visitor and the page
        that is supposed to make them less trusting, not more.
      */}
      <p className="text-[0.8125rem]">
        <a href={`${BASE}/`} className="text-muted-foreground hover:text-foreground hover:underline">
          ← Back to Keymaker
        </a>
      </p>

      <h1 className="mt-6 text-2xl font-normal tracking-tight sm:text-3xl">Verify this build</h1>

      <p className="mt-4 text-[0.9375rem] leading-relaxed text-muted-foreground">
        Keymaker runs entirely in your browser, which means{" "}
        <strong className="text-foreground">whoever served you this page is the trust anchor</strong>.
        Reading the source on GitHub tells you nothing about the JavaScript that arrived here. That
        is true of every web app and it matters more here, because this one is asked to hold seed
        phrases.
      </p>

      <p className="mt-4 text-[0.9375rem] leading-relaxed text-muted-foreground">
        This page will not tell you it has verified itself. It cannot: everything on it came from
        the same place as the code you are questioning. What it can do is tell you exactly what this
        build claims to be, and give you the commands that check the claim from outside.
      </p>

      {/* ---- What this build says it is ---- */}

      <h2 className="mt-10 text-lg font-medium tracking-tight">What this build claims</h2>

      <dl className="mt-4 divide-y divide-border rounded-xl border border-border">
        <div className="flex flex-col gap-1 px-4 py-3 sm:flex-row sm:items-baseline sm:gap-4">
          <dt className="w-40 shrink-0 text-[0.8125rem] text-muted-foreground">Application version</dt>
          <dd className="font-mono text-[0.8125rem]" data-testid="verify-app-version">
            {APP_VERSION}
          </dd>
        </div>
        <div className="flex flex-col gap-1 px-4 py-3 sm:flex-row sm:items-baseline sm:gap-4">
          <dt className="w-40 shrink-0 text-[0.8125rem] text-muted-foreground">Container format</dt>
          {/* Written out rather than read from KEYM2_VERSION, and the test is
              why that is safe. Importing the constant would pull the whole
              crypto core into this route's bundle, and this is the one page
              whose job is to be small enough to read. version.spec.ts asserts
              this string against the footer's, which *is* derived from the
              constant — so the two cannot drift, which is exactly how this one
              came to say v2 while the app wrote v3. */}
          <dd className="font-mono text-[0.8125rem]" data-testid="verify-format">KEYM v3</dd>
        </div>
        <div className="flex flex-col gap-1 px-4 py-3 sm:flex-row sm:items-baseline sm:gap-4">
          <dt className="w-40 shrink-0 text-[0.8125rem] text-muted-foreground">Source commit</dt>
          <dd className="min-w-0 break-all font-mono text-[0.8125rem]" data-testid="verify-commit">
            {isCommit ? (
              <a
                className="hover:underline"
                href={`${REPO}/commit/${COMMIT}`}
                target="_blank"
                rel="noopener noreferrer"
              >
                {COMMIT}
              </a>
            ) : (
              COMMIT
            )}
          </dd>
        </div>
      </dl>

      <p className="mt-3 text-[0.8125rem] leading-relaxed text-muted-foreground">
        {isCommit ? (
          <>
            That commit is also baked into every asset path under{" "}
            <code className="font-mono">_next/static/</code>, so it is not a label that can be
            changed without changing the build. It is still a <em>claim</em> — the checks below are
            what turn it into a fact.
          </>
        ) : (
          <>
            This build was not made from a git checkout, so it names no commit and cannot be
            reproduced or verified. That is expected for a local <code className="font-mono">npm
            run build</code>, and it should never appear on a deployment.
          </>
        )}
      </p>

      {/* ---- Check 1 ----

          The order is the point. The manifest is written by the site being
          checked and the mirror step turns each of its lines into a path to
          write to, so the signature is checked before any path from it is
          used. The recipe also refuses unsafe paths on its own, because a site
          can sign its own manifest (see the identity note below). */}

      <h2 className="mt-10 text-lg font-medium tracking-tight">
        1. Who signed the manifest?
      </h2>

      <p className="mt-3 text-[0.9375rem] leading-relaxed text-muted-foreground">
        Every deployment publishes a{" "}
        <a className="underline hover:no-underline" href={`${BASE}/SHA256SUMS`}>
          SHA256SUMS
        </a>{" "}
        manifest and a{" "}
        <a className="underline hover:no-underline" href={`${BASE}/SHA256SUMS.sigstore`}>
          Sigstore bundle
        </a>{" "}
        signing it. Fetch those two and nothing else yet:
      </p>

      <div className="mt-3">
        <Command>{FETCH}</Command>
      </div>

      <p className="mt-3 text-[0.9375rem] leading-relaxed text-muted-foreground">
        Check who signed the manifest before you use anything in it. The next check turns every
        line of it into a file name on your disk, and the site you are checking wrote those lines.
        With <a className="underline hover:no-underline" href="https://docs.sigstore.dev/" target="_blank" rel="noopener noreferrer">cosign</a>:
      </p>

      <div className="mt-3">
        <Command>{COSIGN}</Command>
      </div>

      <p className="mt-3 text-[0.8125rem] leading-relaxed text-muted-foreground">
        Keyless signing, so there is no published key to obtain and no key distribution to get
        wrong. The check is not &ldquo;signed by a key we told you about&rdquo; — it is{" "}
        <em>signed by this workflow, in this repository</em>, and{" "}
        <code className="font-mono">--certificate-identity</code> is the flag that makes it so.
        Without that flag <code className="font-mono">cosign verify-blob</code> accepts a signature
        from anybody and still prints <span className="font-mono">Verified OK</span>.
      </p>

      <p className="mt-3 rounded-lg border border-warning/25 bg-warning/6 p-3 text-[0.8125rem] leading-relaxed text-muted-foreground">
        <strong className="text-foreground">Get that identity from somewhere other than this page.</strong>{" "}
        It is the one value the whole check rests on, and it reached you from the origin you are
        checking. Sigstore signing is open to any GitHub repository, so a tampered copy of this page
        can name <em>its own</em> workflow, sign its own manifest with it, and every command here
        will genuinely pass. Read the string out of{" "}
        <a
          className="underline hover:no-underline"
          href={`${REPO}/blob/main/docs/VERIFYING.md`}
          target="_blank"
          rel="noopener noreferrer"
        >
          docs/VERIFYING.md
        </a>{" "}
        in the repository, or skip it entirely and run{" "}
        <code className="font-mono">node scripts/verify-manifest.mjs</code> from a clone, never from
        inside the mirrored folder — that script carries the identity in its own source and takes
        nothing from the site under test.
      </p>

      {/* ---- Check 2 ---- */}

      <h2 className="mt-10 text-lg font-medium tracking-tight">
        2. Are these the files CI produced?
      </h2>

      <p className="mt-3 text-[0.9375rem] leading-relaxed text-muted-foreground">
        Fetch exactly the files the manifest names and check them against it, in the same shell and
        folder. The command refuses any manifest line that is not a SHA-256 and a plain relative
        path, before it fetches anything:
      </p>

      <div className="mt-3">
        <Command>{SHA256SUM}</Command>
      </div>

      <p className="mt-3 text-[0.8125rem] leading-relaxed text-muted-foreground">
        <code className="font-mono">sha256sum</code> is on every Unix machine and has nothing to do
        with this project, which is the point: that step needs no software you have to trust us
        about.
      </p>

      <p className="mt-3 text-[0.8125rem] leading-relaxed text-muted-foreground">
        The app can tell you which manifest it is running against. In the container inspector,
        open the footer line <em>sealed · runs in this tab</em> and press <em>Check now</em>: it
        hashes the files its service worker holds against the manifest cached beside them and
        prints that manifest&rsquo;s sha256 — read back from the cache, not from this page. The
        number should equal <code className="font-mono">sha256sum SHA256SUMS</code> on your
        mirror. It proves the running set is consistent, not who made it; the commands here are
        what settle that.
      </p>

      {/* ---- Check 3 ---- */}

      <h2 className="mt-10 text-lg font-medium tracking-tight">
        3. Does that artifact match the source?
      </h2>

      <p className="mt-3 text-[0.9375rem] leading-relaxed text-muted-foreground">
        The first two checks show that this repository&apos;s workflow built <em>something</em>, and
        that the copy you downloaded is it, as long as the signer identity came from somewhere other
        than this page. They
        say nothing about whether that something matches the code you can read. The build is
        reproducible — two clean builds of one commit produce identical bytes, and CI enforces it on
        every change — so you can settle that yourself by rebuilding{" "}
        {isCommit ? <span className="font-mono break-all">{COMMIT.slice(0, 12)}</span> : "the commit above"}{" "}
        and diffing the manifests.
      </p>

      <p className="mt-3 text-[0.9375rem] leading-relaxed text-muted-foreground">
        The full procedure, including what these checks do <em>not</em> prove, is in{" "}
        <a
          className="underline hover:no-underline"
          href={`${REPO}/blob/main/docs/VERIFYING.md`}
          target="_blank"
          rel="noopener noreferrer"
        >
          docs/VERIFYING.md
        </a>
        . The commands above are generated from that document at build time rather than copied
        beside it, so the two cannot drift.
      </p>

      {/* ---- The honest limits ---- */}

      <h2 className="mt-10 text-lg font-medium tracking-tight">What none of this proves</h2>

      <ul className="mt-3 space-y-2 text-[0.875rem] leading-relaxed text-muted-foreground">
        <li>
          <strong className="text-foreground">Not the identity in that command.</strong> A hostile
          origin serves a hostile page, and the certificate identity printed above is the trust root
          of the entire procedure. Substituting it is not forgery and does not fail any check — the
          attacker&rsquo;s signature over the attacker&rsquo;s manifest is real, and{" "}
          <code className="font-mono">cosign</code> will say so. This is not something a better page
          could fix; a page cannot establish its own provenance. It is why the string has to come
          from the repository rather than from here.
        </li>
        <li>
          <strong className="text-foreground">Not that the code is correct.</strong> Verification
          says the files you downloaded and checked match the source in the repository. Whether that
          source is any good is what review, the test suites and the independent Python
          implementation are for, and the review on record does not cover the current format.
        </li>
        <li>
          <strong className="text-foreground">Not that the repository is honest.</strong> Anyone who
          can push to <span className="font-mono">main</span> gets a valid signature over whatever
          they built. What catches that is the history being public and the diff reviewable.
        </li>
        <li>
          <strong className="text-foreground">Not your machine.</strong> A browser extension, a
          compromised device or a hostile TLS path after you verified are all outside what a
          signature can reach.
        </li>
        <li>
          <strong className="text-foreground">Not this page.</strong> If the bundle were replaced,
          this page would be replaced with it — and a tampered copy would happily print reassuring
          text. Run the commands; do not take the page&rsquo;s word for anything.
        </li>
      </ul>

      <p className="mt-8 border-t border-border pt-6 text-[0.8125rem] leading-relaxed text-muted-foreground">
        Your encrypted files do not depend on any of this. A{" "}
        <span className="font-mono">.keym</span> container is decryptable with{" "}
        <a
          className="underline hover:no-underline"
          href={`${REPO}/blob/main/reference/keym2.py`}
          target="_blank"
          rel="noopener noreferrer"
        >
          reference/keym2.py
        </a>{" "}
        and no browser at all — a copy ships with this app, under{" "}
        <a className="underline hover:no-underline" href={`${BASE}/recovery/keym2.py`}>
          /recovery/
        </a>
        .
      </p>
    </main>
  );
}
