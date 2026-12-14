"use client";

import { lazy, memo, Suspense, useEffect, useRef, useState, type ReactNode, type RefObject } from "react";
import { ChevronDown, Maximize2, Minimize2, Pause, Play, X } from "lucide-react";
import { CircuitPanel, type CircuitProbe, type CircuitLight } from "./circuit-panel";
import type { WriteStage } from "@/lib/keym-v2";
import type { InspectorPlan } from "../container-inspector";
import type { Receipt } from "./shared";
import type { FilePickerHandle } from "./shared-ui";
import type { JourneyScene } from "./file-journey";

const SamplePlayer = lazy(() => import("./sample-player").catch(() => ({
  default: () => <p role="status">The sample could not be loaded. You can still choose a file.</p>,
})));

const reader: CircuitProbe[] = [
  { name: "Read header", pin: "File format", spec: "", detail: "Keymaker reads the beginning of the selected file." },
  { name: "Unlock", pin: "Credentials", spec: "", detail: "Keymaker tests the access method you supplied." },
  { name: "Authenticate", pin: "Verify only", spec: "", detail: "Keymaker checks the file and discards the decrypted contents." },
  { name: "Compare copy", pin: "SHA-256", spec: "", detail: "The encrypted file matches the copy created in this session." },
];

interface ShowcaseProps {
  scene: JourneyScene;
  status: string;
  plan: InspectorPlan | null;
  receipt: Receipt | null;
  padded: boolean;
  verify: boolean;
  activity: WriteStage | "assembling" | "verifying" | null;
  headerRead: boolean;
  progress: number | null;
  comparing: boolean;
  pickerRef: RefObject<FilePickerHandle | null> | null;
  children?: ReactNode;
}

const stages = { deriving: 0, wrapping: 1, sealing: 2, assembling: 3 } as const;
const verbs = ["Deriving the slot key", "Wrapping the master key", "Encrypting the file", "Finishing the backup"];

/** A later boundary also proves the earlier steps ran, even when React batches
 * two signals into one paint. The reader gives a single all-or-nothing answer.
 * Never infer a credential match or a saved file from elapsed time. */
function liveLights({ scene, activity, verify, headerRead }: ShowcaseProps): CircuitLight[] {
  if (scene === "warning") return ["idle", "idle", "idle", "idle"];
  if (verify) {
    if (scene === "matched") return ["done", "done", "done", "done"];
    if (scene === "opened") return ["done", "done", "done", "idle"];
    if (scene === "checking" && activity === "verifying") return ["done", "active", "active", "idle"];
    if (headerRead && (scene === "insert" || scene === "checking")) return ["done", "idle", "idle", "idle"];
  } else {
    if (scene === "saved") return ["done", "done", "done", "done"];
    if (scene === "encrypt" && activity && activity !== "verifying") {
      const current = stages[activity];
      return [0, 1, 2, 3].map(i => i === current ? "active" : i < current ? "done" : "idle");
    }
  }
  return ["idle", "idle", "idle", "idle"];
}

function LiveCircuit(props: ShowcaseProps & { moving: boolean }) {
  const { scene, status, plan, receipt, padded, verify, moving, pickerRef, progress, comparing } = props;
  const saved = scene === "saved" ? receipt : null;
  const cipher = saved?.cipher ?? plan?.cipherLabel ?? "";
  const kdf = saved?.kdf ?? plan?.kdfLabel ?? "";
  const count = saved?.waysIn.length ?? plan?.waysIn.length ?? 1;
  const slots = `${count} access ${count === 1 ? "slot" : "slots"}`;
  const format = saved ? `${saved.bytes.toLocaleString("en-US")} bytes` : `KEYM v${padded ? "4" : "3"}`;
  const writer: CircuitProbe[] = [
    { name: "Key derivation", pin: kdf.split(" · ")[0]!, spec: kdf, detail: "A fresh salt and your passphrase are used to derive the slot key." },
    { name: "Key wrapping", pin: "256-bit key", spec: slots, detail: "Each access slot protects a copy of the same randomly generated master key." },
    { name: "Payload cipher", pin: cipher.includes("+") ? "AES + ChaCha" : cipher, spec: cipher, detail: "Keymaker encrypts each chunk and adds an authentication tag." },
    { name: "Assembly", pin: format, spec: format, detail: "The file header, access slots and encrypted chunks form one backup." },
  ];
  const probes = verify ? reader : writer;
  const lights = liveLights(props);
  const stage = lights.lastIndexOf("active");
  let description = {
    name: "Encryption circuit", spec: "",
    detail: "The circuit lights up automatically as Keymaker encrypts your file.",
  };
  if (scene === "encrypt" && stage === -1) {
    description = { name: "Preparing your file", spec: "", detail: "Waiting for the encryption engine to start." };
  }
  if (verify) {
    description = { name: "Verification circuit", spec: "",
      detail: comparing ? "Keymaker checks that this file opens and matches the encrypted copy you created." : "Keymaker checks that the backup opens without saving its contents." };
    if (scene === "checking" && stage === -1) {
      description = { name: "Reading the saved copy", spec: "", detail: "Preparing the selected file for verification." };
    }
    if (stage === 2) description = { name: "Unlocking and authenticating", spec: "Verify only", detail: reader[2]!.detail };
    if (scene === "matched") description = { name: "All four checks passed", spec: "", detail: "No decrypted file was saved. Keep your credentials separate from the backup." };
    if (scene === "opened") description = { name: "Contents authenticated", spec: "", detail: "No original copy is available in this session for comparison." };
    if (scene === "warning") description = { name: "No decrypted file saved", spec: "", detail: "Keep your original and any backup copies while you check." };
  } else if (scene === "warning") {
    description = { name: "Save incomplete", spec: "", detail: "Only use a backup after it has finished saving and you’ve checked it." };
  } else if (scene === "selected" || scene === "slot" || scene === "layers") {
    description = { name: "Planned protection", spec: cipher, detail: "Encryption starts when you select Encrypt & save." };
  } else if (stage !== -1) {
    description = { ...writer[stage]!, name: verbs[stage]! };
  } else if (saved) {
    description = { name: "Encryption complete", spec: format, detail: "Open the saved copy to confirm it matches the file Keymaker created." };
  }
  const caption = stage === 2 && !verify && progress !== null ? `Writing file · ${Math.round(progress * 100)}%` : status;
  return <CircuitPanel probes={probes} mode={verify ? "verify" : "encrypt"} description={description}
    status={caption} stage={stage} lights={lights} moving={moving} pickerRef={pickerRef}/>;
}

export const CircuitShowcase = memo(function CircuitShowcase({ children, ...props }: ShowcaseProps) {
  const [sampleOpen, setSampleOpen] = useState(false);
  const busy = props.scene === "encrypt" || props.scene === "checking";
  // A sample cannot cover an operation or its result.
  useEffect(() => { if (busy) setSampleOpen(false); }, [busy]);
  const replay = sampleOpen && !busy;
  const [moving, setMoving] = useState(true);
  const board = useRef<HTMLElement>(null);
  const [canExpand, setCanExpand] = useState(false);
  const [expanded, setExpanded] = useState(false);
  useEffect(() => {
    setCanExpand(document.fullscreenEnabled);
    const sync = () => setExpanded(document.fullscreenElement === board.current);
    document.addEventListener("fullscreenchange", sync);
    return () => document.removeEventListener("fullscreenchange", sync);
  }, []);
  async function expand() {
    try {
      if (document.fullscreenElement === board.current) await document.exitFullscreen();
      else await board.current?.requestFullscreen();
    } catch { setCanExpand(false); }
  }
  const motionLabel = moving ? "Pause circuit motion" : "Resume circuit motion";
  const sizeLabel = expanded ? "Exit full screen" : "Expand circuit";
  return <section ref={board} className="kc-showcase" aria-label="Cryptography circuit"
    data-testid="file-journey-scene" data-scene={props.scene}>
    <div className="kc-view">
      <div className="kc-tools">
        <button type="button" disabled={busy} aria-expanded={replay} onClick={() => setSampleOpen(open => !open)}>
          {replay ? <X size={16}/> : <Play size={14} fill="currentColor"/>}How encryption works
        </button>
        {!replay && <button className="kc-motion" type="button" onClick={() => setMoving(m => !m)}
          aria-label={motionLabel} title={motionLabel}>{moving ? <Pause size={14}/> : <Play size={14}/>}</button>}
        {canExpand && <button type="button" onClick={expand} aria-label={sizeLabel}
          title={sizeLabel}>{expanded ? <Minimize2 size={16}/> : <Maximize2 size={16}/>}</button>}
      </div>
      {replay ? <Suspense fallback={<p role="status">Loading the public sample…</p>}><SamplePlayer/></Suspense>
        : <LiveCircuit {...props} moving={moving}/>}
      <details className="kf-details kc-inspector">
        <summary>Container details <ChevronDown size={16} aria-hidden="true"/></summary>
        {children}
      </details>
    </div>
  </section>;
});
