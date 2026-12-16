"use client";

import { useLayoutEffect, useRef, useState } from "react";
import { Camera, ImagePlus, ScanLine, ShieldCheck } from "lucide-react";
import { Button } from "@/components/ui/button";
import { SessionDialogContent } from "./shared-ui";
import { Dialog, DialogDescription, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import { useQrCamera } from "@/components/camera-scan";
import { readSingleQr, QrDecodeError } from "@/lib/qr-decode";
import type { SeedQrFormat, SeedQrResult } from "@/lib/bip39";
import { useEncryptorContext } from "./context";
import { SeedDeviceWarning } from "./seed-device-warning";

export function SeedQrImport({ warningId }: { warningId: string }) {
  const { seedDialog, setSeedDialog, operationToken, bip39, isLoading } = useEncryptorContext();
  const seedImportToken = seedDialog?.kind === "qr" ? seedDialog.token : null;
  const opener = useRef<HTMLButtonElement>(null);
  return (
    <Dialog open={seedImportToken !== null}
      onOpenChange={open => setSeedDialog(open ? { kind: "qr", token: operationToken() } : null)}>
      <DialogTrigger asChild>
        <Button ref={opener} type="button" variant="outline" className="h-11 w-full bg-inset px-1 text-[0.8125rem] sm:text-sm"
          aria-describedby={warningId} disabled={isLoading || !bip39}>
          <ScanLine aria-hidden="true" /> Import SeedQR
        </Button>
      </DialogTrigger>
      {seedImportToken !== null && <SeedReader token={seedImportToken} returnFocus={() => opener.current?.focus({ preventScroll: true })} />}
    </Dialog>
  );
}

// Unmount on every close, including a lock. Never keep a file, QR payload
// or a second copy of the words in form state. Only the count is rendered.
function SeedReader({ token, returnFocus }: { token: number; returnFocus: () => void }) {
  const { bip39, cameraAvailable, isCurrentOperation, setSeedDialog, replacingSeed, handleTextSecretChange } = useEncryptorContext();
  const [format, setFormat] = useState<SeedQrFormat>("standard");
  const [camera, setCamera] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [count, setCount] = useState(0);
  const file = useRef<HTMLInputElement>(null);
  const pending = useRef<string[] | null>(null);
  const job = useRef<AbortController | null>(null);
  const confirm = useRef<HTMLButtonElement>(null);
  const close = () => setSeedDialog(null);
  const compact = format === "compact";

  useLayoutEffect(() => () => {
    job.current?.abort();
    pending.current?.fill("");
    pending.current = null;
  }, []);
  useLayoutEffect(() => {
    if (count) confirm.current?.focus();
  }, [count]);

  useLayoutEffect(() => {
    if (!camera) return;
    const hide = () => {
      if (document.hidden) setCamera(false);
    };
    document.addEventListener("visibilitychange", hide);
    return () => document.removeEventListener("visibilitychange", hide);
  }, [camera]);

  async function read(source: File | HTMLVideoElement, signal: AbortSignal) {
    if (!bip39 || signal.aborted || pending.current) return;
    const stale = () => signal.aborted || !isCurrentOperation(token);
    const still = source instanceof File;
    if (still) setBusy(true);
    setError("");
    try {
      const result = await readSingleQr<SeedQrResult>(source, async (bytes, byteMode) => {
        if (compact && !byteMode) return { error: "Compact requires one binary QR code. Try Standard for digits." };
        return bip39.readSeedQR(bytes, format);
      }, signal);
      if (stale()) {
        if (result && "words" in result) result.words.fill("");
        return;
      }
      if (!result && !still) return; // An empty frame is normal.
      setCamera(false);
      if (!result) setError("No QR code found. Crop the image to a single code and try again.");
      else if ("error" in result) setError(result.error);
      else {
        pending.current = result.words;
        setCount(result.words.length);
      }
    } catch (e) {
      if (stale()) return;
      setCamera(false);
      setError(e instanceof QrDecodeError ? e.message : "Could not read this code. Try another image or enter the words manually.");
    } finally {
      if (still && !stale()) setBusy(false);
    }
  }

  const { videoRef, starting, error: cameraError } = useQrCamera(camera, read);
  const useWords = () => {
    const words = pending.current;
    if (!words || !isCurrentOperation(token)) return;
    pending.current = null; // Transfer ownership to the same editor as typed words.
    void handleTextSecretChange({ kind: "seedqr", words, token, compact });
    close();
  };

  return (
    <SessionDialogContent className="max-w-md gap-2.5 p-4 text-sm sm:gap-4 sm:p-6" onCloseAutoFocus={event => {
      // WebKit need not focus a clicked button. Never return to a word
      // cell (which would reveal it) or take focus from the command menu.
      if (document.querySelector('[role="dialog"][data-state="open"]')) return;
      event.preventDefault();
      returnFocus();
    }}>
      <DialogHeader>
        <DialogTitle>Import SeedQR</DialogTitle>
        <DialogDescription className="space-y-3">
          <span className="block">Keep your screen private. Anyone with this QR image can read your seed.</span>
          <SeedDeviceWarning />
        </DialogDescription>
      </DialogHeader>
      {count ? (
        <>
          <div role="status" className="space-y-2 rounded-xl border border-border bg-inset p-4">
            <p className="flex items-center gap-2 font-medium">
              {compact ? <ScanLine aria-hidden="true" size={18} /> : <ShieldCheck aria-hidden="true" size={18} />}
              {count} English words
            </p>
            <p className={compact ? "text-warning" : "text-muted-foreground"}>
              {compact
                ? "Compact has no checksum to verify. Any binary code of this size can produce words. Compare them with your original before encrypting."
                : "Standard SeedQR checksum matches. Check the words against your original before encrypting."}
            </p>
            {replacingSeed && <p className="text-warning">This will replace your current entry.</p>}
          </div>
          <Button type="button" ref={confirm} onClick={useWords}>
            {replacingSeed ? "Replace with" : "Use"} {count} words
          </Button>
        </>
      ) : camera ? (
        <>
          {cameraError ? <p role="alert" className="text-warning">{cameraError}</p> : (
            <>
              <video ref={videoRef} muted playsInline aria-label="SeedQR camera preview"
                className="aspect-video w-full rounded-xl bg-inset object-contain" />
              <p role="status">{starting ? "Opening camera…" : "Hold one SeedQR in view."}</p>
            </>
          )}
          <Button type="button" variant="outline" onClick={() => setCamera(false)}>Back to import</Button>
        </>
      ) : (
        <>
          <fieldset className="grid grid-cols-2 gap-2" disabled={busy}>
            <legend className="sr-only">SeedQR format</legend>
            {(["standard", "compact"] as const).map(f => (
              <label key={f} className="flex cursor-pointer items-center justify-center gap-2 rounded-lg border border-border bg-inset py-3 has-checked:border-signal">
                <input type="radio" name="seedqr-format" checked={format === f}
                  onChange={() => { setFormat(f); setError(""); }} />
                {f === "standard" ? "Standard" : "Compact"}
              </label>
            ))}
          </fieldset>
          <p className={compact ? "text-warning" : "text-muted-foreground"}>
            {compact
              ? "Only choose Compact for a known 12- or 24-word binary SeedQR. It has no built-in checksum."
              : "Scan one code for 12, 15, 18, 21 or 24 English BIP-39 words. Keymaker exports this format."}
          </p>
          <input ref={file} type="file" hidden accept="image/png,image/jpeg,image/webp" data-testid="seedqr-image"
            onChange={event => {
              const image = event.currentTarget.files?.[0];
              event.currentTarget.value = "";
              if (!image || busy) return;
              job.current?.abort();
              job.current = new AbortController();
              void read(image, job.current.signal);
            }} />
          {cameraAvailable && (
            <Button type="button" disabled={busy} onClick={() => { setError(""); setCamera(true); }}>
              <Camera aria-hidden="true" /> Scan with camera
            </Button>
          )}
          <Button type="button" disabled={busy} variant={cameraAvailable ? "outline" : "default"}
            onClick={() => file.current?.click()}>
            <ImagePlus aria-hidden="true" /> {busy ? "Reading image…" : "Choose image"}
          </Button>
          {error && <p role="alert" className="text-warning">{error}</p>}
        </>
      )}
      <Button type="button" variant="ghost" onClick={close}>Cancel</Button>
    </SessionDialogContent>
  );
}
