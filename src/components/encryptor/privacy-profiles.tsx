"use client";

import { useRef, useState } from "react";
import { ShieldCheck, TriangleAlert } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Dialog, DialogDescription, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import { PRIVACY_PROFILES, type PrivacyProfile } from "@/lib/privacy-profile";
import { useEncryptorContext } from "./context";
import { SessionDialogContent } from "./shared-ui";

export function PrivacyProfiles() {
  const { privacyProfile, applyPrivacyProfile, clipboardBusy } = useEncryptorContext();
  const selected = useRef<HTMLInputElement>(null);
  const [open, setOpen] = useState(false);
  const [choice, setChoice] = useState(privacyProfile);
  const title = `Privacy profile: ${privacyProfile}`;
  return (
    <Dialog open={open} onOpenChange={show => {
      if (show) setChoice(privacyProfile);
      setOpen(show);
    }}>
      <DialogTrigger asChild>
        <button type="button" className="km-command km-privacy" data-active={privacyProfile !== "Standard"}
          title={title} aria-label={title}>
          <ShieldCheck className="h-4 w-4" aria-hidden="true" />
          <span>Privacy<span> profile: {privacyProfile}</span></span>
        </button>
      </DialogTrigger>
      <SessionDialogContent
        className="w-[calc(100%-1.5rem)] max-w-md gap-3 rounded-2xl p-4 sm:gap-4 sm:p-6"
        onOpenAutoFocus={event => {
          event.preventDefault();
          selected.current?.focus({ preventScroll: true });
        }}
        actions={
          <div className="flex shrink-0 justify-end gap-2">
            <Button type="button" variant="outline" onClick={() => setOpen(false)}>Cancel</Button>
            <Button type="button" disabled={clipboardBusy || choice === privacyProfile} onClick={() => {
              applyPrivacyProfile(choice);
              setOpen(false);
            }}>Apply profile</Button>
          </div>
        }
      >
        <div className="grid gap-1.5">
          <DialogTitle className="flex items-center gap-2 pr-6">
            <ShieldCheck className="h-5 w-5 text-action" aria-hidden="true" />
            Privacy profile
          </DialogTitle>
          <DialogDescription>
            Timers apply to this tab. Reloading resets them to Standard.
          </DialogDescription>
        </div>
        <fieldset className="grid min-w-0 gap-2" onKeyDown={event => {
          // Keep native navigation within the group. WebKit stops at the ends.
          const items = event.currentTarget.querySelectorAll("input");
          const first = items[0];
          const last = items[items.length - 1];
          const target = event.target === first && ["ArrowUp", "ArrowLeft"].includes(event.key)
            ? last : event.target === last && ["ArrowDown", "ArrowRight"].includes(event.key)
              ? first : null;
          if (target) {
            event.preventDefault();
            target.focus();
            target.click();
          }
        }}>
          <legend className="sr-only">Session timers</legend>
          {(Object.keys(PRIVACY_PROFILES) as PrivacyProfile[]).map(name => {
            const { idleMinutes, clipboardSeconds } = PRIVACY_PROFILES[name];
            return (
              <label className="km-profile-choice" key={name}>
                <input type="radio" name="privacy-profile" checked={choice === name}
                  ref={choice === name ? selected : undefined}
                  onChange={() => setChoice(name)} />
                <span>
                  <strong className="block text-sm font-medium">{name}</strong>
                  <span className="text-xs text-muted-foreground">Lock after {idleMinutes} min idle · Clipboard {clipboardSeconds}s</span>
                </span>
              </label>
            );
          })}
        </fieldset>
        <p className="text-xs leading-relaxed text-muted-foreground">
          Drafts clear after a 30-second warning. Issued recovery shares stay visible until dismissed.
        </p>
        <div className="flex gap-2 rounded-lg border border-warning/40 bg-warning/10 p-3 text-xs leading-relaxed">
          <TriangleAlert className="mt-0.5 h-4 w-4 shrink-0 text-warning" aria-hidden="true" />
          <p>Keymaker tries to clear the clipboard. It may fail or erase a newer copy. It can’t clear clipboard history or synced copies.</p>
        </div>
        {clipboardBusy && <p role="status" className="text-xs">Waiting for a clipboard write to finish.</p>}
      </SessionDialogContent>
    </Dialog>
  );
}
