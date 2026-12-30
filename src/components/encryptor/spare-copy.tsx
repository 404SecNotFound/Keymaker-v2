"use client";

import { SessionDialogContent } from "./shared-ui";
import { useLayoutEffect, useRef, useState } from "react";
import { Check, Copy, Download, FileLock2, FolderOpen, HardDrive } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Dialog, DialogClose, DialogDescription, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import { loadHashWasm, MAX_CONTAINER_SIZE, secureErase } from "@/lib/keymaker-crypto";
import { sha256Hex } from "@/lib/verify-evidence";
import { useEncryptorContext } from "./context";
import { formatBytes, randomFilenameSuffix, triggerDownload } from "./shared";

// Read untrusted selections in bounded slices, including files that are too
// large to decrypt in memory. A comparison never runs the decrypt worker.
export async function matches(file: File, digest: string, current: () => boolean, progress: (n: number) => void) {
  const chunk = 1024 * 1024;
  if (file.size <= chunk) {
    const bytes = new Uint8Array(await file.arrayBuffer());
    try {
      return current() && await sha256Hex(bytes) === digest;
    } finally {
      secureErase(bytes);
    }
  }
  const { createSHA256 } = await loadHashWasm();
  const hash = await createSHA256();
  hash.init();
  for (let offset = 0; offset < file.size; offset += chunk) {
    if (!current()) return false;
    const bytes = new Uint8Array(await file.slice(offset, offset + chunk).arrayBuffer());
    try {
      if (!current()) return false;
      hash.update(bytes);
      progress(Math.floor(100 * (offset + bytes.byteLength) / file.size));
    } finally {
      secureErase(bytes);
    }
  }
  return hash.digest("hex") === digest;
}

type Phase = "start" | "preparing" | "requested" | "reading" | "match" | "different" | "failed" | "source-failed";

export function SpareCopy({ source, digest }: { source: File; digest: string }) {
  const { operationToken, isCurrentOperation, workflow, dispatchWorkflow } = useEncryptorContext();
  const [open, setOpen] = useState(false);
  const [phase, setPhase] = useState<Phase>("start");
  const [progress, setProgress] = useState(0);
  const [comparedName, setComparedName] = useState("");
  const input = useRef<HTMLInputElement>(null);
  const opener = useRef<HTMLButtonElement>(null);
  const generation = useRef(0);
  const busy = phase === "reading" || phase === "preparing";
  const manual = source.size > MAX_CONTAINER_SIZE;
  const close = () => {
    generation.current++;
    setOpen(false);
    setComparedName("");
    setPhase("start");
  };
  useLayoutEffect(() => () => { generation.current++; }, [source, digest]);

  async function run(file: File, download: boolean) {
    const id = ++generation.current;
    const token = operationToken();
    const current = () => generation.current === id && isCurrentOperation(token);
    const record = (result: "unchecked" | "match" | "different" | "failed") => {
      if (!download && workflow.phase === "created") {
        dispatchWorkflow({type:"copy-plan", job:workflow.job, event:{type:"compare", slot:"first", result}});
      }
    };
    record("unchecked");
    setComparedName(download ? "" : file.name);
    setProgress(0);
    setPhase(download ? "preparing" : "reading");
    try {
      const same = file.size === source.size && await matches(file, digest, current, setProgress);
      if (!current()) return;
      if (!download) {
        record(same ? "match" : "different");
        setPhase(same ? "match" : "different");
      } else if (!same) {
        setPhase("source-failed");
      } else {
        // Use the exact File snapshot we read. No path, original filename,
        // password, or new access policy is needed to copy ciphertext.
        triggerDownload(source.slice(0, source.size, "application/octet-stream"),
          "keymaker-spare-" + randomFilenameSuffix() + ".keym");
        setPhase("requested");
      }
    } catch {
      if (current()) {
        record("failed");
        setPhase(download ? "source-failed" : "failed");
      }
    }
  }

  const status: Record<Phase, string> = {
    start: "Choose the spare from its new location to compare the encrypted files.",
    preparing: "Checking the source before copying…",
    requested: "Download requested. Once it finishes, choose the saved copy below.",
    reading: "Comparing the full encrypted file…",
    match: "File matches the verified backup. Size and SHA-256 match.",
    different: "This file differs. Keep the original and choose the spare again.",
    failed: "Couldn’t read the selected file. Check that it is available and try again.",
    "source-failed": "Couldn’t copy the verified file. Check your original or copy it with your file manager.",
  };
  return <Dialog open={open} onOpenChange={value => value ? setOpen(true) : close()}>
    <DialogTrigger asChild>
      <Button ref={opener} aria-label="Make a spare copy" variant="outline" type="button" size="sm">
        <Copy size={16} aria-hidden="true"/><span>Make a spare<span className="km-copy-suffix"> copy</span></span>
      </Button>
    </DialogTrigger>
    <SessionDialogContent className="km-spare" data-phase={phase} onCloseAutoFocus={event => {
      // A pointer click in WebKit need not focus the trigger. Its previous
      // focus can still be the heading that announced the verified result.
      if (opener.current?.isConnected && opener.current.getClientRects().length) {
        event.preventDefault();
        opener.current.focus({ preventScroll: true });
      }
    }}>
      <DialogHeader>
        <DialogTitle>Make a spare copy</DialogTitle>
        <DialogDescription>Keep a second copy on a different drive. Your backup stays encrypted.</DialogDescription>
      </DialogHeader>
      <div className="km-spare-path" aria-hidden="true">
        <FileLock2/><span/>{phase === "match" ? <Check/> : <HardDrive/>}
      </div>
      <div className="grid min-w-0 gap-1">
        <bdi className="text-sm font-medium [overflow-wrap:anywhere]">{source.name}</bdi>
        <span className="text-xs text-muted-foreground">{formatBytes(source.size)} · Verified source</span>
      </div>
      {manual ? <p className="text-sm">For this large backup, copy the original .keym file to another drive with your file manager.</p>
        : <Button type="button" variant={phase === "start" ? "default" : "outline"} disabled={busy}
            onClick={() => void run(source, true)}><Download size={16} aria-hidden="true"/>Download spare</Button>}
      <div role="status" className="km-spare-note" data-testid="spare-status">
        {comparedName && <bdi className="block font-medium [overflow-wrap:anywhere]">{comparedName}</bdi>}
        {status[phase]}
        {busy && <progress aria-label="File comparison" max={100} value={progress}/>}
      </div>
      <input type="file" hidden ref={input} aria-label="Choose spare file" data-testid="spare-input"
        onChange={e => {
          const file = e.currentTarget.files?.[0];
          e.currentTarget.value = "";
          if (file) void run(file, false);
        }}/>
      <div className="km-spare-check">
        <Button type="button" disabled={busy}
          variant={phase === "match" || (phase === "start" && !manual) ? "outline" : "default"}
          onClick={() => input.current?.click()}><FolderOpen size={16} aria-hidden="true"/>
          {phase === "match" ? "Check another" : "Check saved copy"}
        </Button>
        {phase === "match" && <DialogClose asChild><Button type="button">Done</Button></DialogClose>}
      </div>
      <p className="text-xs leading-relaxed text-muted-foreground">
        Choosing the original file also gives a match. Only you can confirm where the copy is stored.
      </p>
    </SessionDialogContent>
  </Dialog>;
}
