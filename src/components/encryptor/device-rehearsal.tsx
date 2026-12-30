"use client";

import { useLayoutEffect, useRef, useState } from "react";
import { Check, Download, FileCheck2, FolderOpen, MonitorSmartphone, ShieldCheck } from "lucide-react";
import { Button } from "@/components/ui/button";
import { decryptViaWorker, verifyViaWorker } from "@/lib/crypto-client";
import { isUserFacingError, secureErase } from "@/lib/keymaker-crypto";
import { portable } from "@/lib/portable";
import { useEncryptorContext } from "./context";
import { triggerDownload } from "./shared";
import itinerary from "./itinerary-sample.json";

// Public, reproducible example from reference/blue_sample_test.py. Neither
// credentials nor settings can come from a real backup or from the form.
const sample = Uint8Array.from(itinerary.original.match(/../g)!, pair => Number.parseInt(pair, 16));
const password = "Public itinerary original 184!";
const note = new TextEncoder().encode("Train 184 / Seat 12A / 09:40 UTC");

function matches(bytes: ArrayBuffer, expected: Uint8Array) {
  return bytes.byteLength === expected.length && new Uint8Array(bytes).every((b, i) => b === expected[i]);
}

type Stage =
  | { phase: "idle" | "checking" }
  | { phase: "verified"; copy: ArrayBuffer; inWorker: boolean }
  | { phase: "restoring" }
  | { phase: "restored"; text: string }
  | { phase: "failed"; message: string };

export function DeviceRehearsal() {
  const { operationToken, isCurrentOperation, passkeySupported, isLoading, pendingSave,
    calibrating, rehearsal, saveCommitting } = useEncryptorContext();
  const picker = useRef<HTMLInputElement>(null);
  const generation = useRef(0);
  const [stage, setStage] = useState<Stage>({ phase: "idle" });
  const busy = stage.phase === "checking" || stage.phase === "restoring";
  const blocked = isLoading || !!pendingSave || calibrating || saveCommitting || rehearsal.kind === "running";

  // Leaving Recovery or wiping the session invalidates any outstanding read.
  // Never cancel another job, change the user's workflow or record a receipt.
  useLayoutEffect(() => () => { generation.current++; }, []);

  async function run(input: File | ArrayBuffer) {
    if (blocked || busy) return;
    const id = ++generation.current;
    const token = operationToken();
    const current = () => id === generation.current && isCurrentOperation(token);
    let data: ArrayBuffer | undefined;
    try {
      if (input instanceof File) {
        setStage({ phase: "checking" });
        if (input.size === sample.length) data = await input.arrayBuffer();
        if (!current()) return;
        if (!data || !matches(data, sample)) {
          setStage({ phase: "failed", message: "Choose the original Keymaker practice file. Open personal backups in Decrypt." });
          return;
        }
        // The worker takes ownership. Keep only an exact public sample for
        // the separate restore action, never the File or a second disk read.
        const copy = data.slice(0);
        const result = await verifyViaWorker(data, password, null);
        if (!current()) return;
        if (result.bytes !== note.length || result.slotTable !== "authentic") throw new Error("Unexpected sample");
        setStage({ phase: "verified", copy, inWorker: result.inWorker });
      } else {
        setStage({ phase: "restoring" });
        const restored = await decryptViaWorker(input, password, null);
        data = restored.data;
        if (!current()) return;
        if (!restored.slotTableAuthentic || !matches(data, note)) throw new Error("Unexpected restore");
        setStage({ phase: "restored", text: new TextDecoder().decode(data) });
      }
    } catch (error) {
      if (current()) setStage({ phase: "failed", message:
        isUserFacingError(error) && error.code === "kdf-memory-unavailable"
          ? "This browser could not reserve 64 MiB for the sample. Close other apps or try another device. Settings were unchanged."
          : "The practice run did not finish. Choose the sample again or try another device." });
    } finally {
      secureErase(data);
      if (generation.current === id && !isCurrentOperation(token)) setStage({ phase: "idle" });
    }
  }

  const verified = stage.phase === "verified" || stage.phase === "restoring" || stage.phase === "restored";
  const complete = stage.phase === "restored";
  return (
    <section aria-labelledby="practice-title" className="rh-panel km-device" data-testid="device-rehearsal">
      <div className="rh-summary">
        <div className="rh-eyebrow km-device-label"><MonitorSmartphone size={16} aria-hidden="true"/>Public sample</div>
        <h2 id="practice-title">Try recovery on another device</h2>
        <p>Download the practice file and move it to the device you’d use for recovery. Open Keymaker there, go to Recovery and choose the file. No personal backup or password needed.</p>
        <Button type="button" variant="outline" onClick={() =>
          triggerDownload(new Blob([sample], {type:"application/octet-stream"}), "Keymaker-practice.keym")}>
          <Download size={16} aria-hidden="true"/>Download sample
        </Button>
        <p className="km-device-spec">KEYM v3 · Argon2id · 64 MiB · <span className="whitespace-nowrap">AES-256-GCM</span></p>
      </div>
      <div className="rh-copies">
        <h3>On this device</h3>
        <ol className="rh-circuit" aria-busy={busy} aria-label="Practice progress">
          {[
            {label:"Verify", icon:ShieldCheck, done:verified},
            {label:"Restore", icon:FolderOpen, done:complete},
            {label:"Compare", icon:FileCheck2, done:complete},
          ].map(({label,icon:Icon,done}) => (
            <li key={label} data-done={done}><span>{done ? <Check size={20} aria-hidden="true"/> : <Icon size={20} aria-hidden="true"/>}</span>
              <strong>{label}<span className="sr-only">{done ? " complete" : " pending"}</span></strong>
            </li>
          ))}
        </ol>
        <input ref={picker} type="file" hidden data-testid="practice-file" aria-label="Practice file" onChange={e => {
          const file = e.currentTarget.files?.[0];
          e.currentTarget.value = "";
          if (file) void run(file);
        }}/>
        <div className="km-device-actions">
          {stage.phase === "verified"
            ? <Button type="button" disabled={blocked} onClick={() => void run(stage.copy)}>Restore sample</Button>
            : complete
            ? <Button type="button" variant="outline" onClick={() =>
                triggerDownload(new Blob([stage.text], {type:"text/plain"}), "Practice-itinerary.txt")}>
                <Download size={16} aria-hidden="true"/>Save restored note
              </Button>
            : <Button type="button" disabled={blocked} aria-disabled={busy || blocked}
                onClick={() => { if (!busy) picker.current?.click(); }}>
                {busy ? stage.phase === "checking" ? "Verifying…" : "Restoring…" : "Choose sample to verify"}
              </Button>}
          {verified && !busy && <Button type="button" variant="ghost" onClick={() => setStage({phase:"idle"})}>Reset practice</Button>}
        </div>
        <div role="status" data-testid="practice-status" data-phase={stage.phase}>
          {stage.phase === "idle" && (blocked ? "Finish your current operation first." : "Only the public practice file is accepted.")}
          {stage.phase === "checking" && "Checking the file and verifying the sample…"}
          {stage.phase === "failed" && stage.message}
          {stage.phase === "verified" && <>Sample verified. Restore it to compare the contents.
            {!stage.inWorker && " Verification ran in this page because the background worker was unavailable."}</>}
          {stage.phase === "restoring" && "Opening the verified sample and comparing its contents…"}
          {complete && <><strong>Sample restored · all {note.length} bytes match</strong><code>{stage.text}</code></>}
        </div>
      </div>
      <footer>
        <p><strong>Memory</strong> This sample uses 64 MiB for Argon2id on this device. A larger file or higher memory setting may still fail.</p>
        <p><strong>Passkeys</strong> {portable ? "Unavailable in the offline file." : passkeySupported
          ? "This browser offers passkeys. Your authenticator and passkey are untested."
          : "This browser hasn’t reported passkey support."} This sample uses a public password.</p>
      </footer>
    </section>
  );
}
