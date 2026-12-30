"use client";

/**
 * S-06. The question asked before an input switch on the Encrypt tab throws
 * away a backup that has not been downloaded as a .keym file or printed. After
 * a Text or Seed phrase seal the text and the password are gone, so that backup
 * is the only copy there is.
 *
 * Keeping is the default in every way it can be chosen: the focus starts on
 * it, and Escape, a click outside and the corner X all keep. Only the one
 * button that says what it does switches. Either way, focus goes back to the
 * control that was pressed, because the dialog was opened by state and not by
 * a trigger, and a press that is not a click (the keyboard, Safari) does not
 * always leave the button focused for the shared focus return to find.
 */
import { SessionDialogContent } from "./shared-ui";
import { useEffect, useRef } from "react";
import { TriangleAlert } from "lucide-react";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogDescription,
  DialogHeader,
  DialogTitle,
  withFocusReturn,
} from "@/components/ui/dialog";
import { useEncryptorContext } from "./context";

export function InputSwitchDialog() {
  const { inputSwitchAsk, confirmInputSwitch, cancelInputSwitch } = useEncryptorContext();
  const keepRef = useRef<HTMLButtonElement>(null);
  // The ask is gone by the time focus is returned, so the opener is kept here.
  const openerRef = useRef<HTMLElement | null>(null);
  // The same goes for the label: the description is still on screen while the
  // dialog closes, and must keep saying where the switch was going.
  const labelRef = useRef<string | null>(null);
  useEffect(() => {
    if (inputSwitchAsk) {
      openerRef.current = inputSwitchAsk.opener;
      labelRef.current = inputSwitchAsk.label;
    }
  }, [inputSwitchAsk]);

  return (
    <Dialog
      open={inputSwitchAsk !== null}
      onOpenChange={(open) => {
        if (!open) cancelInputSwitch();
      }}
    >
      <SessionDialogContent
        // A question that interrupts a destructive act, so it is announced as
        // one. The description is what a screen reader reads first.
        role="alertdialog"
        data-testid="input-switch-dialog"
        onOpenAutoFocus={(e) => {
          e.preventDefault();
          keepRef.current?.focus();
        }}
        onCloseAutoFocus={withFocusReturn(
          (e) => {
            const opener = openerRef.current;
            openerRef.current = null;
            if (opener?.isConnected) {
              e.preventDefault();
              opener.focus({ preventScroll: true });
            }
          },
          // A door pressed on the Workspace page is unmounted once the page
          // returns to the workbench, so the opener is gone after a switch.
          // The pill now pressed is the input the switch went to.
          () =>
            Array.from(document.querySelectorAll<HTMLElement>('.km-input-choice[aria-pressed="true"]')).find(
              (el) => el.getClientRects().length > 0,
            ) ?? null,
        )}
      >
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <TriangleAlert className="h-4 w-4 text-warning" aria-hidden="true" />
            Switch and lose this backup?
          </DialogTitle>
          <DialogDescription>
            This backup has not been downloaded as a .keym file or printed from this page. Switching to{" "}
            {inputSwitchAsk?.label ?? labelRef.current ?? "another input"} clears it from the page. The text and
            the password were cleared when it was sealed, so it may be the only copy. It
            cannot be brought back.
          </DialogDescription>
        </DialogHeader>
        <div className="flex flex-col-reverse gap-2 sm:flex-row sm:justify-end">
          <Button
            type="button"
            variant="outline"
            onClick={confirmInputSwitch}
            data-testid="input-switch-confirm"
          >
            Switch and lose it
          </Button>
          <Button
            ref={keepRef}
            type="button"
            onClick={cancelInputSwitch}
            data-testid="input-switch-keep"
          >
            Keep the backup
          </Button>
        </div>
      </SessionDialogContent>
    </Dialog>
  );
}
