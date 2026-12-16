import { useRef } from "react";
import { ChevronRight, ShieldCheck, TriangleAlert } from "lucide-react";
import { SessionDialogContent } from "./shared-ui";
import { Dialog, DialogDescription, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import { PortableFileCheck } from "@/components/portable-details";
import { portable } from "@/lib/portable";
import { OfflineLinks } from "./offline-download";

// Connection status cannot establish that a computer is isolated or trusted.
export function SeedDeviceWarning({ id, preparation = false }: { id?: string; preparation?: boolean }) {
  return (
    <span
      role="note"
      data-testid="seed-device-warning"
      className="flex items-start gap-2.5 rounded-xl border border-destructive/40 bg-destructive/5 px-3 py-2.5 text-left text-[0.8125rem] leading-snug text-destructive"
    >
      <TriangleAlert aria-hidden="true" className="mt-0.5 size-4 shrink-0" />
      <span>
        <span id={id}>
          <strong className="mb-1 block font-semibold">
            <span className="sr-only">Warning. </span>Use an air-gapped computer
          </strong>
          Boot from a clean, verified system image (a “golden image”). Unplug Ethernet and turn off Wi-Fi and Bluetooth.
        </span>
        {preparation && <Preparation />}
      </span>
    </span>
  );
}

// Keep this outside the scanner. Following setup instructions should never
// leave an active camera or a pending import behind a second dialog.
function Preparation() {
  const trigger = useRef<HTMLButtonElement>(null);
  return (
    <Dialog>
      <DialogTrigger asChild>
        <button ref={trigger} type="button"
          className="mt-1 flex min-h-8 items-center gap-1 rounded-md font-medium text-action hover:underline focus-visible:ring-2 focus-visible:ring-ring">
          {portable ? "How to check this file" : "How to prepare offline"}
          <ChevronRight aria-hidden="true" className="h-4 w-4" />
        </button>
      </DialogTrigger>
      <SessionDialogContent className="max-h-[98dvh] max-w-md gap-2 p-3 text-sm leading-snug text-muted-foreground sm:gap-3 sm:p-6 sm:leading-relaxed"
        onCloseAutoFocus={event => {
          if (document.querySelector('[role="dialog"][data-state="open"]')) return;
          event.preventDefault();
          trigger.current?.focus({ preventScroll: true });
        }}>
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2 pr-5 text-foreground">
            <ShieldCheck aria-hidden="true" className="size-5 shrink-0 text-action" />
            {portable ? "Check the offline file" : "Prepare for offline use"}
          </DialogTitle>
          <DialogDescription>
            {portable
              ? "Use only sample data in this unsigned prototype. A local file can still run on a connected device."
              : "A verified local copy lets you enter words without relying on a live website. Prepare it before typing or scanning."}
          </DialogDescription>
        </DialogHeader>
        {portable ? (
          <PortableFileCheck />
        ) : (
          <>
            <ol className="list-decimal space-y-2 pl-5 marker:font-semibold marker:text-action">
              <li>On a separate connected device, download the release archive and unpack it into a new, empty folder.</li>
              <li>Check the files against <code>SHA256SUMS</code> and verify its signature using the release notes. Stop if any check fails.</li>
              <li>Transfer that folder to the isolated computer. Recheck its files against the trusted list and serve the checked copy on localhost.</li>
            </ol>
            <p className="text-[0.8125rem]">These links open GitHub in a new tab. Keep your seed off the connected device.</p>
            <OfflineLinks />
          </>
        )}
        <p>Keymaker cannot check whether your computer is isolated or free of malware.</p>
      </SessionDialogContent>
    </Dialog>
  );
}
