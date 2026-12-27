"use client";

import { Check } from "lucide-react";
import { MAX_PLAINTEXT_SIZE } from "@/lib/keymaker-crypto";
import type { EncryptorContextValue } from "./context";
import type { StepId } from "@/lib/backup-workflow";

export type JourneyScene = "tray" | "selected" | "slot" | "layers" | "encrypt" | "saved" | "reader" | "insert" | "checking" | "matched" | "opened" | "warning";

interface Screen {
  step: StepId;
  scene: JourneyScene;
  heading: string;
  instruction: string;
  caption: string;
}

function screen(step: StepId, scene: JourneyScene, heading: string, instruction: string, caption: string): Screen {
  return { step, scene, heading, instruction, caption };
}

/** This is a projection of the active form and the most recent check.
 * A historical match in workflow.verified cannot attest to the currently selected file. */
export function fileJourneyScreen(state: EncryptorContextValue): Screen | null {
  const { guided, workspacePage, inputType, mode, guideScreen, file, isLoading, verifyOnly, verifyResult, verifyDiffers } = state;
  if (!guided || workspacePage !== "workbench" || inputType !== "file") return null;

  if (mode === "decrypt" && verifyOnly) {
    if (isLoading) return screen("recovery", "checking", "Testing the saved copy.", "Keymaker is checking the selected backup with the supplied credentials.", "Verification in progress");
    if (guideScreen === "review" && state.processError?.mode === "decrypt") return screen("recovery", "warning", "Couldn’t verify this file.", "Check your unlock details or try another saved copy.", "Verification incomplete");
    if (guideScreen === "review" && verifyResult && !verifyDiffers) {
      if (state.slotTableWarning) return screen("recovery", "warning", "Review the recovery options.", "The file opened, but its recovery options have changed. Review the warning below.", "Recovery options changed");
      if (verifyResult.copyMatch === "same") return screen("recovery", "matched", "Saved backup verified.", "Your saved copy is an exact match.", "Exact copy verified");
      if (verifyResult.copyMatch === "embedded") return screen("recovery", "opened", "This backup opens.", "The encrypted backup inside this file matches. Check the original .keym file to compare spares.", "Backup authenticated");
      if (verifyResult.copyMatch === "different") return screen("recovery", "warning", "A different backup opened.", "Choose the original download, even if both files have the same name.", "Different backup");
      return screen("recovery", "opened", "This backup opens.", "Its contents were authenticated. There is no original backup in this session to compare it with.", "File opened");
    }
    if (state.checkingSavedFile && guideScreen === "content" && file) {
      return screen("recovery", "insert", "Unlock the saved copy.", "Use the same passphrase or recovery method.", "Saved copy selected");
    }
    if (guideScreen === "access") return screen("recovery", "insert", "Unlock the saved copy.", "Use the same passphrase or recovery method you used to protect this file.", "Saved copy selected");
    if (guideScreen === "review") return screen("recovery", "insert", "Ready to verify?", "Keymaker will check the file without displaying or saving its contents.", "Ready to verify");
    return screen("recovery", file ? "insert" : "reader", file ? "Saved copy selected." : "Open the saved file.", file ? "Choose how you want to unlock this copy." : "Choose the encrypted .keym file you saved on this device.", file ? "Saved copy selected" : "Waiting for a saved copy");
  }

  if (mode !== "encrypt") return null;
  if (isLoading) return screen("create", "encrypt", state.saveCommitting ? "Finishing the save." : "Encrypting your file.", "Keep this tab open while Keymaker creates your encrypted copy.", state.saveCommitting ? "Committing the file" : "Encryption in progress");
  if (guideScreen === "review" && state.processError?.mode === "encrypt") {
    return screen("review", "warning", "Backup interrupted.", "Keep your original file. Review the details below before retrying.", "Backup incomplete");
  }
  switch (guideScreen) {
    case "access": return screen("access", "slot", "Set a passphrase.", "Keep it somewhere safe. You’ll need it to open and verify your backup.", "Configure protection");
    case "review": return screen("review", "layers", "Ready to encrypt?", (file && file.size > MAX_PLAINTEXT_SIZE ? "Choose where to save the encrypted copy in the next dialog." : "Your browser will download an encrypted copy. The original stays unchanged."), "Ready to encrypt");
    case "saved-copy": return state.exportsStarted.save
      ? screen("saved-copy", "saved", "Your backup was saved.", "Open the file you just saved to confirm it works.", "File written to disk")
      : screen("saved-copy", "saved", "Download started.", "Find the .keym file in your downloads. Open that copy to make sure it works.", "Encrypted copy ready");
    case "recovery": return screen("recovery", "reader", "Test the saved backup.", "Read the file back from disk using the access method you want to check.", "Waiting for a saved copy");
    case "content": return screen("content", file ? "selected" : "tray", file ? "File selected." : "Choose a file.", file ? "Choose how to protect this file." : "Create an encrypted backup on this device.", file ? "File ready for protection" : "Waiting for a file");
  }
}

const milestones: readonly [StepId, string][] = [
  ["content", "File"], ["access", "Access"], ["review", "Review"], ["create", "Encrypt"], ["saved-copy", "Save"], ["recovery", "Verify"],
];

export function FileJourneySteps({ view, state }: { view: Screen; state: EncryptorContextValue }) {
  // A standalone verify has no creation history to show.
  const visible = state.mode === "decrypt" && !state.createdDigest ? milestones.slice(-1) : milestones;
  return <ol className="kf-steps" aria-label="File backup progress">
    {visible.map(([id, label], index) => {
      const current = id === view.step;
      const evidence = state.steps.find(s => s.id === id);
      // The current reader verdict is stronger than a deferred workflow update.
      const complete = view.scene === "matched" || (!current && evidence?.state === "done");
      return <li key={id} aria-current={current ? "step" : undefined} data-done={complete}>
        <span className="kf-step-index" aria-hidden="true">{complete ? <Check size={14}/> : index + 1}</span>
        <span>{label}</span>{complete && <span className="sr-only"> complete</span>}
      </li>;
    })}
  </ol>;
}
