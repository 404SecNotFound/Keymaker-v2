"use client";

import { useState, type ReactNode, type RefObject } from "react";
import { Check, ChevronDown, Layers, RotateCcw } from "lucide-react";
import type { EncryptorContextValue } from "./context";
import type { FilePickerHandle } from "./shared-ui";
import type { StepId } from "@/lib/backup-workflow";

type Scene = "tray" | "selected" | "slot" | "layers" | "encrypt" | "saved" | "reader" | "insert" | "checking" | "matched" | "opened" | "warning";

interface Screen {
  step: StepId;
  scene: Scene;
  heading: string;
  instruction: string;
  caption: string;
}

function screen(step: StepId, scene: Scene, heading: string, instruction: string, caption: string): Screen {
  return { step, scene, heading, instruction, caption };
}

/** This is a projection of the active form and the most recent check.
 * A historical match in workflow.verified cannot attest to the currently selected file. */
export function fileJourneyScreen(state: EncryptorContextValue): Screen | null {
  const { guided, workspacePage, inputType, mode, guideScreen, file, isLoading, verifyOnly, verifyResult, verifyDiffers } = state;
  if (!guided || workspacePage !== "workbench" || inputType !== "file") return null;

  if (mode === "decrypt" && verifyOnly) {
    if (isLoading) return screen("recovery", "checking", "Testing the saved copy.", "Keymaker is checking the selected backup with the supplied credentials.", "Verification in progress");
    if (guideScreen === "review" && state.processError?.mode === "decrypt") return screen("recovery", "warning", "The check didn’t finish.", "See the reason below. Check the file and its access rule, then try again.", "Check unsuccessful");
    if (guideScreen === "review" && verifyResult && !verifyDiffers) {
      if (state.slotTableWarning) return screen("recovery", "warning", "Review the recovery options.", "The contents opened, but the recovery options have changed. Review the warning below.", "Recovery options changed");
      if (verifyResult.copyMatch === "same") return screen("recovery", "matched", "Saved backup verified.", "This file matches the backup you created in this session and opened with the tested credentials.", "Saved copy matched and opened");
      if (verifyResult.copyMatch === "different") return screen("recovery", "warning", "A different backup opened.", "This file opens, but its bytes differ from the backup you created. Choose the intended saved copy to check it.", "Different backup");
      return screen("recovery", "opened", "This backup opens.", "Its contents were authenticated. There is no original backup in this session to compare it with.", "File opened");
    }
    if (guideScreen === "access") return screen("recovery", "insert", "Unlock the saved copy.", "Provide one of the access methods used when the file was encrypted.", "Saved copy selected");
    if (guideScreen === "review") return screen("recovery", "insert", "Test your backup.", "Verify the selected copy without displaying or saving its contents.", "Ready to verify");
    return screen("recovery", file ? "insert" : "reader", "Open the saved file.", "Choose the encrypted copy from disk. Keymaker will read it back and test whether it opens.", file ? "Saved copy selected" : "Waiting for a saved copy");
  }

  if (mode !== "encrypt") return null;
  if (isLoading) return screen("create", "encrypt", state.saveCommitting ? "Finishing the save." : "Encrypting your file.", "Keep this tab open while Keymaker creates your encrypted copy.", state.saveCommitting ? "Committing the file" : "Encryption in progress");
  switch (guideScreen) {
    case "access": return screen("access", "slot", "Set the passphrase.", "Keep the passphrase somewhere safe. You’ll need it to test your saved backup.", "Set the access rule");
    case "review": return screen("review", "layers", "Ready to encrypt?", "Check the file and how it will open before creating the backup.", "Planned container");
    case "saved-copy": return state.exportsStarted.save
      ? screen("saved-copy", "saved", "Your backup was saved.", "Keymaker finished writing to the file you chose. Open it again to test the saved copy.", "File written to disk")
      : screen("saved-copy", "saved", "Download started.", "Find the encrypted file in your downloads, then open that copy to test it.", "Encrypted copy ready");
    case "recovery": return screen("recovery", "reader", "Test the saved backup.", "Read the file back from disk using the access method you want to check.", "Waiting for a saved copy");
    case "content": return screen("content", file ? "selected" : "tray", file ? "File selected." : "Choose a file.", "Drop a file or browse this device. The original stays where it is.", file ? "File ready for protection" : "Waiting for a file");
  }
}

const milestones: readonly [StepId, string][] = [
  ["content", "File"], ["access", "Access"], ["review", "Review"], ["create", "Encrypt"], ["saved-copy", "Save"], ["recovery", "Test"],
];

export function FileJourneySteps({ view, state }: { view: Screen; state: EncryptorContextValue }) {
  // A standalone verify has no creation history to show.
  const visible = state.mode === "decrypt" && !state.createdDigest ? milestones.slice(-1) : milestones;
  return <ol className="kf-steps" aria-label="File backup progress">
    {visible.map(([id, label], index) => {
      const current = id === view.step;
      const evidence = state.steps.find(s => s.id === id);
      const complete = current ? view.scene === "matched" : evidence?.state === "done";
      return <li key={id} aria-current={current ? "step" : undefined} data-done={complete}>
        <span className="kf-step-index" aria-hidden="true">{complete ? <Check size={14}/> : index + 1}</span>
        <span>{label}</span>{complete && <span className="sr-only"> complete</span>}
      </li>;
    })}
  </ol>;
}

function FileTray({ scene }: { scene: "tray" | "selected" | "saved" }) {
  return <g transform="translate(175 132) rotate(-4)">
    <path d="M-98-27l10-12h50l10 10H92l8 10v79l-8 8H-92l-6-8z" fill="#29528d" stroke="#7299cf"/>
    {scene === "tray" ? <g fill="none" stroke="#94b6df" strokeWidth="1.5">
      <rect x="-60" y="-68" width="120" height="53" rx="4" strokeDasharray="4 5"/>
      <path d="M0-52v26m-7-8 7 8 7-8"/>
    </g> : <g className="kf-document"><rect x="-65" y="-56" width="130" height="92" rx="4" fill="#dce4ef"/>
      <text x="-51" y="-35" className="kf-doc-caption">{scene === "saved" ? "ENCRYPTED BACKUP" : "SOURCE FILE"}</text>
      <path d="M-51-21h88m-88 7h75m-75 7h81" stroke="#97a6ba" strokeWidth="2"/>
    </g>}
    <path d="M-106-3h32l9 8H102L94 60l-5 6H-92z" fill="#4c8dff" stroke="#8eb9ff"/>
    <path d="M-103 0h28l9 8h165" fill="none" stroke="#bed8ff"/>
    <text x="-80" y="34" className="kf-folder-type">{scene === "saved" ? "KEYM" : "Keymaker"}</text>
    <text x="-79" y="51" className="kf-folder-caption">{scene === "saved" ? "SEALED CONTAINER" : "FILE TRAY"}</text>
    {[0,1,2,3,4,5,6,7].map(n=><rect key={n} x={42+n*4} y="29" width={n%3===0?2.7:1.4} height="17" fill="#254a80"/>)}
  </g>;
}

const layers = [
  { name: "Payload", fill: "#65768a", side: "#344354", label: "PAYLOAD" },
  { name: "Access slot", fill: "#4c8dff", side: "#284e89", label: "ACCESS SLOT" },
  { name: "Header", fill: "#b0bfd1", side: "#617086", label: "HEADER" },
];

function ContainerLayers({ focus }: { focus?: number }) {
  return <g transform="translate(51 120)">
    {layers.map((layer, index) => <g key={layer.name} transform={`translate(0 ${47-index*43})`}>
      <g className="kf-layer" opacity={focus === undefined || focus === index ? 1 : .53}>
        <path d="m0 0 121-25 32 20L32 21z" fill={layer.fill}/>
        <path d="m0 0 32 21v6L0 6zm32 21 121-26v6L32 27z" fill={layer.side}/>
        <text x="20" y="3" transform="rotate(-12 20 3)" className="kf-layer-type">{layer.label}</text>
        <path d="M164-4h26" stroke="#55667e"/>
        <text x="197" y="0" className="kf-callout">{layer.name}</text>
      </g>
    </g>)}
  </g>;
}

const readerLabels: Partial<Record<Scene, string>> = {
  matched: "COPY MATCHED", opened: "FILE OPENS", warning: "CHECK RESULT", checking: "VERIFYING",
};

function BackupReader({ scene }: { scene: Scene }) {
  const empty = scene === "reader";
  const label = readerLabels[scene] ?? "FILE LOADED";
  return <g transform="translate(52 48)">
    <rect width="247" height="16" rx="5" fill="#445163"/><rect x="6" y="5" width="235" height="6" rx="3" fill="#0a0e14"/>
    {empty ? <g fill="none" stroke="#62758e"><rect x="12" y="26" width="223" height="113" rx="5" strokeDasharray="5 5"/><path d="M124 56v49m-10-10 10 10 10-10"/></g>
      : <g className="kf-ticket"><rect x="9" y="12" width="229" height="132" rx="5" fill="#1b232f" stroke="#50617a"/>
        <path d="M13 15h221" stroke="#4c8dff" strokeWidth="2"/>
        <text x="25" y="45" className="kf-ticket-title">Recovery check</text>
        <path d="M25 61h165m-165 9h115m-115 9h146" stroke="#475975" strokeWidth="3"/>
        <g className="kf-scan"><path d="M24 95h196" stroke="#84b9ff" strokeWidth="2"/></g>
        <circle cx="29" cy="119" r="4" fill={scene==="matched"?"#69dbaa":scene==="warning"?"#d9a23f":"#4c8dff"}/>
        <text x="41" y="122" className="kf-ticket-stamp">{label}</text>
      </g>}
  </g>;
}

const chapters = [
  { name: "Derive slot key", text: "The passphrase and salt go through the configured key derivation function.", layer: 1 },
  { name: "Wrap master key", text: "The access slot holds an encrypted copy of the master key.", layer: 1 },
  { name: "Encrypt payload", text: "Keys derived from the master key protect the file contents and authenticate them.", layer: 0 },
  { name: "Assemble container", text: "The header, access information and encrypted payload travel together in the backup.", layer: 2 },
] as const;

function Trace() {
  const [chapter, setChapter] = useState(0);
  const selected = chapters[chapter]!;
  return <details className="kf-details"><summary><Layers size={16}/>How encryption works<ChevronDown size={16}/></summary>
    <div className="kf-trace"><p className="kf-label">Passphrase example · illustrated trace</p>
      <svg key={chapter} viewBox="0 0 350 220" aria-hidden="true"><ContainerLayers focus={selected.layer}/></svg>
      <strong>{selected.name}</strong><p>{selected.text}</p>
      <div className="kf-chapters" role="group" aria-label="Encryption chapters">
        {chapters.map((item,i)=><button type="button" key={item.name} aria-pressed={i===chapter} onClick={()=>setChapter(i)}>{i+1}. {item.name}</button>)}
      </div>
    </div></details>;
}

export function FileJourneyScene({ view, pickerRef, children }: {
  view: Screen;
  pickerRef: RefObject<FilePickerHandle | null> | null;
  children: ReactNode;
}) {
  const s = view.scene;
  const tray = s === "tray" || s === "selected" || s === "saved";
  const stack = s === "slot" || s === "layers" || s === "encrypt";
  const [replay, setReplay] = useState(0);
  const illustration = (
    <svg key={s + replay} className="kf-art" viewBox="0 0 350 225" aria-hidden="true">
      {tray ? <FileTray scene={s}/> : stack ? <ContainerLayers {...(s === "slot" ? { focus: 1 } : {})}/> : <BackupReader scene={s}/>}
    </svg>
  );
  return <aside className="kf-aside" aria-label="File backup illustration">
    <figure className="kf-figure" data-scene={s} data-testid="file-journey-scene">
      <div className="kf-figure-head"><span>{tray ? "File tray" : stack ? "Container anatomy" : "Backup reader"}</span>
        <button type="button" onClick={()=>setReplay(r=>r+1)} aria-label="Replay illustration" title="Replay illustration"><RotateCcw size={16}/></button>
      </div>
      {pickerRef ? (
        <button type="button" className="kf-tray-picker"
          aria-label={tray ? "Choose a file for backup" : "Choose a saved backup"}
          onClick={() => pickerRef.current?.open()}
          onDragOver={event => event.preventDefault()}
          onDrop={event => pickerRef.current?.drop(event)}>
          {illustration}
        </button>
      ) : illustration}
      <figcaption><i aria-hidden="true"/>{view.caption}</figcaption>
    </figure>
    <Trace/>
    <details className="kf-details"><summary><Layers size={16}/>Container details<ChevronDown size={16}/></summary>{children}</details>
  </aside>;
}
