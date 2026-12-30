"use client";

/**
 * "Download for offline use", in the top bar.
 *
 * Deliberately not a download button. What a visitor can fetch is a release
 * tarball that has to be checked and then served from a local web server (it
 * does not open from `file://`; see the README's "Three ways to run this"), so
 * a control that promised one click would be the overstatement this project
 * tries not to make. The dialog says what the files are and sends the reader
 * to the release and to the steps that check it.
 *
 * Plain links only. Nothing is fetched by the page itself, which is what
 * `connect-src 'none'` requires, and none of the targets is a path under this
 * app's base path, so the control behaves the same hosted and served locally.
 * No version number appears here: `/releases/latest` is the redirect that
 * follows it.
 */
import { SessionDialogContent } from "./shared-ui";
import { Download } from "lucide-react";
import {
  Dialog,
  DialogDescription,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { OFFLINE_RELEASE_URL, OFFLINE_SERVE_URL, OFFLINE_VERIFY_URL } from "@/lib/offline-links";

const linkClass =
  "block rounded-lg border border-border px-3 py-2 text-[0.8125rem] font-medium text-foreground transition-colors hover:border-border-strong focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:ring-offset-card";

export function OfflineDownload() {
  // `km-offline` collapses to an icon at 900px, not the 760px the other two
  // use, because this label is long: between 761 and about 850px the three
  // together did not fit the bar and it wrapped onto two lines.
  return (
    <Dialog>
      <DialogTrigger asChild>
        <button type="button" data-testid="offline-open" className="km-command km-offline">
          <Download className="h-4 w-4" aria-hidden="true" />
          <span>Download for offline use</span>
        </button>
      </DialogTrigger>
      <SessionDialogContent data-testid="offline-dialog">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <Download className="h-4 w-4 text-muted-foreground" aria-hidden="true" />
            Download for offline use
          </DialogTitle>
          <DialogDescription>
            Run your own copy instead of trusting whoever serves this page on every visit.
          </DialogDescription>
        </DialogHeader>

        <p className="text-[0.8125rem] leading-relaxed text-muted-foreground">
          It is not a one-click app. Unpack the release tarball into an empty folder. Check the files against the signed <code className="rounded bg-inset px-1 py-0.5 text-[0.75rem]">SHA256SUMS</code> list and verify its signature.
          Serve the checked folder from a local web server. It does not open from a <code className="rounded bg-inset px-1 py-0.5 text-[0.75rem]">file://</code> address.
        </p>

        <OfflineLinks />
      </SessionDialogContent>
    </Dialog>
  );
}

export function OfflineLinks() {
  return (
    <div className="space-y-2">
      <a href={OFFLINE_RELEASE_URL} target="_blank" rel="noopener noreferrer" data-testid="offline-release" className={linkClass}>
        Latest release on GitHub
      </a>
      <a href={OFFLINE_VERIFY_URL} target="_blank" rel="noopener noreferrer" data-testid="offline-verify" className={linkClass}>
        How to verify it
      </a>
      <a href={OFFLINE_SERVE_URL} target="_blank" rel="noopener noreferrer" data-testid="offline-serve" className={linkClass}>
        How to serve it locally
      </a>
    </div>
  );
}
