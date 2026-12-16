"use client";

/**
 * The startup self-test's gate (roadmap 10.2, docs/design/STARTUP-SELF-TESTS.md).
 *
 * The tool is rendered from the first paint, so the prerendered page is the
 * same as before, but it is `inert` until this page's own run of the published
 * primitive vectors has passed: nothing in it can be clicked, focused or typed
 * into. Every operation that reaches crypto-client.ts also waits for that run.
 * A failure in the page, or later in the crypto worker's own run, replaces the
 * tool with a refusal that names the failed check. A refusal that looks like a
 * broken site is its own kind of misleading error, so it says what was
 * checked, which check failed, what that means for the person's backups and
 * what to do next.
 */
import { useEffect, useState, type ReactNode } from "react";
import { ShieldAlert } from "lucide-react";
import {
  describeSelfTestFailure,
  onSelfTestState,
  runPageSelfTests,
  selfTestState,
  type SelfTestState,
} from "@/lib/self-test";

const ISSUES = "https://github.com/404SecNotFound/Keymaker-v2/issues";

export function SelfTestGate({ children }: { children: ReactNode }) {
  // Hosted rendering starts at "checking". Offline startup has already
  // settled before mounting. Never mount the tool even briefly on refusal.
  const [state, setState] = useState<SelfTestState>(selfTestState);

  useEffect(() => {
    const off = onSelfTestState(setState);
    setState(selfTestState());
    // What the page ran, by vector id, and how long it took, on the root
    // element: a browser test compares the ids with docs/vectors/primitives.json,
    // which is how the built page is held to the published pack rather than to
    // a copy of it, and the time is what the design note's cost figure reads.
    void runPageSelfTests().then((report) => {
      document.documentElement.dataset.selfTestRan = report.ran.join(" ");
      document.documentElement.dataset.selfTestMs = String(report.ms);
    });
    return off;
  }, []);

  if (state.status !== "failed") {
    // One element in both states, so passing does not remount the tool.
    const checking = state.status === "checking";
    return (
      <div
        className="contents"
        data-testid="self-test-gate"
        data-self-test={state.status}
        inert={checking}
        aria-busy={checking || undefined}
      >
        {children}
      </div>
    );
  }

  const first = state.failures[0]!;
  return (
    <div className="flex min-h-screen items-center justify-center p-6">
      <section
        role="alert"
        data-testid="self-test-refusal"
        data-failed-check={first.check}
        data-failed-realm={state.realm}
        className="max-w-xl space-y-4 rounded-lg border border-border bg-card p-6 text-sm leading-relaxed"
      >
        <h1 className="flex items-center gap-2 text-base font-semibold">
          <ShieldAlert className="h-5 w-5 text-destructive" aria-hidden="true" />
          Keymaker will not run in this browser
        </h1>
        <p>
          Keymaker checks this browser&rsquo;s encryption against published test values. It couldn&rsquo;t confirm
          that every required check passed. A backup made here might not open elsewhere, so Keymaker has stopped
          encryption and decryption for this session.
        </p>
        <div>
          <p className="font-medium">
            {state.failures.length === 1 ? "Failed check" : `Failed checks (${state.failures.length})`}
          </p>
          <ul className="mt-1 list-disc pl-5">
            {state.failures.map((f) => (
              <li key={`${f.check}-${f.reason}`}>
                <code data-testid="self-test-failed-check" className="break-words">
                  {describeSelfTestFailure(f, state.realm)}
                </code>
              </li>
            ))}
          </ul>
        </div>
        <p>
          This check used public test data. It didn&rsquo;t change your existing backups.
        </p>
        <p>
          Try another browser or device, or update this one. If it happens again, please{" "}
          <a href={ISSUES} className="underline underline-offset-2">
            report the failed check
          </a>{" "}
          with your browser and device.
        </p>
      </section>
    </div>
  );
}
