"use client";

import { SessionDialogContent } from "./encryptor/shared-ui";
import { HardDrive } from "lucide-react";
import { Dialog, DialogDescription, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import { OFFLINE_RELEASE_URL } from "@/lib/offline-links";
import { portable } from "@/lib/portable";
import { APP_VERSION } from "./encryptor/shared";

export function PortableDetails() {
  if (!portable) return null;
  return <Dialog>
    <DialogTrigger asChild>
      <button id="portable-details" type="button" className="km-command km-offline" aria-label="Offline build details">
        <HardDrive className="h-4 w-4 text-action" aria-hidden="true" /><span>Offline build</span>
      </button>
    </DialogTrigger>
    <SessionDialogContent>
      <DialogHeader>
        <DialogTitle>Keymaker Offline</DialogTitle>
        <DialogDescription>Local prototype · based on v{APP_VERSION} · {portable.revision.slice(0, 12)}</DialogDescription>
      </DialogHeader>
      <div className="space-y-4 text-sm leading-relaxed text-muted-foreground">
        <p>The app, its crypto worker and the recovery kit are inside this file. No server is needed. The device itself may still be online.</p>
        <PortableFileCheck />
        <p>Passkeys are unavailable here. Use an existing password or recovery method. Use only sample data in this prototype.</p>
        <p>This copy never checks for updates. <a className="underline text-action" href={OFFLINE_RELEASE_URL} target="_blank" rel="noopener noreferrer">View releases online</a></p>
      </div>
    </SessionDialogContent>
  </Dialog>;
}

export function PortableFileCheck() {
  return (
    <div className="rounded-xl border border-border bg-inset p-4 space-y-2">
      <p className="font-medium text-foreground">Check the app before opening it</p>
      <p>Compare the SHA-256 of keymaker.html with a trusted copy of its checksum kept separately. On macOS, run this in the file’s folder.</p>
      <code className="block break-words text-xs text-foreground">shasum -a 256 keymaker.html</code>
      <p>This prototype is unsigned. Startup tests check calculations. Backup verification checks only the selected backup.</p>
      <p>If the checksum differs, close the file and get a trusted copy. Startup checks cannot authenticate a modified app.</p>
    </div>
  );
}
