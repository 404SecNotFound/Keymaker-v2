import { TriangleAlert } from "lucide-react";

// Connection status cannot establish that a computer is isolated or trusted.
export function SeedDeviceWarning({ id }: { id?: string }) {
  return (
    <span
      id={id}
      role="note"
      data-testid="seed-device-warning"
      className="flex items-start gap-2.5 rounded-xl border border-destructive/40 bg-destructive/5 px-3 py-2.5 text-left text-[0.8125rem] leading-snug text-destructive"
    >
      <TriangleAlert aria-hidden="true" className="mt-0.5 size-4 shrink-0" />
      <span>
        <strong className="mb-1 block font-semibold">
          <span className="sr-only">Warning. </span>Use an air-gapped computer
        </strong>
        Boot from a clean, verified system image (a “golden image”). Unplug Ethernet and turn off Wi-Fi and Bluetooth.
      </span>
    </span>
  );
}
