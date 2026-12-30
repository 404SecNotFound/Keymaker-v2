"use client";

/**
 * Presentational components shared by more than one Encryptor tab module.
 * Each one is a leaf: props in, JSX out, no access to the tool's own state.
 *
 * Moved verbatim out of `encryptor-tool.tsx` as part of the module split —
 * see `shared.ts`'s header for why. Behaviour is unchanged.
 */
import { type ComponentProps, type ChangeEvent, type DragEvent, type ReactNode, type RefObject, useCallback, useImperativeHandle, useRef, useState } from "react";
import { QRCodeCanvas } from "qrcode.react";
import { TriangleAlert, Timer, X, Eye, EyeOff, Download, QrCode, Info, Copy, ArrowUp, FolderOpen } from "lucide-react";
import { DialogContent } from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { useEncryptorContext } from "./context";
import { cn } from "@/lib/utils";
import { OFFSCREEN_STYLE, formatBytes } from "./shared";

/**
 * The imminent-lock warning, and the control that answers it.
 *
 * A component rather than JSX written once, because it has to render in several
 * places. Radix marks everything outside an open dialog `aria-hidden` and
 * covers it with an overlay, so while a dialog is up the page's copy of this
 * banner is neither clickable nor announced — a `role="alert"` inside an
 * aria-hidden subtree reaches nobody.
 *
 * That turned the one screen showing secrets which exist exactly once into the
 * one screen where the warning could not be acted on. Freshly issued shares are
 * read slowly onto paper, reading is not activity, and the idle deadline only
 * moves on pointer and key events — so the idle lock fires mid
 * transcription and the Keep open button is behind the overlay.
 */
export function LockWarning({
  secondsLeft,
  onKeepOpen,
  sharesVisible = false,
}: {
  secondsLeft: number;
  onKeepOpen: () => void;
  sharesVisible?: boolean;
}) {
  // The visible count ticks every second; the announcement does not. A live
  // region around the whole banner re-read "Locking in 29s", "28s", ... thirty
  // times over, which buries the one thing a screen-reader user needs from
  // it: that there is a Keep open button. So the live text changes twice,
  // when the warning appears and at ten seconds.
  const remaining = secondsLeft > 10 ? 30 : 10;
  const announcement = `The session will lock in ${remaining} seconds or less unless you choose Keep open. ` +
    (sharesVisible ? "Drafts clear. Recovery shares stay visible. Secure them before dismissal." : "Drafts and passwords will be cleared.");
  return (
    <div
      className="flex items-center justify-between gap-3 rounded-xl border border-warning/40 bg-warning/10 px-3 py-2 text-[0.75rem]"
    >
      <span role="alert" className="sr-only" data-testid="lock-announcement">
        {announcement}
      </span>
      <span className="flex min-w-0 items-center gap-1.5 text-warning">
        <TriangleAlert className="h-3.5 w-3.5 shrink-0" />
        <span>
          Locking in <span className="tabular-nums font-medium">{secondsLeft}s</span> — {sharesVisible ? "shares stay visible" : "drafts and passwords clear"}
        </span>
      </span>
      <button
        type="button"
        onClick={onKeepOpen}
        className="min-h-11 shrink-0 cursor-pointer rounded-lg border border-warning/40 px-2.5 py-1 font-medium text-warning transition-colors hover:bg-warning/15"
      >
        Keep open
      </button>
    </div>
  );
}

export function ClipboardNotice() {
  const { clipboardSecondsLeft, clipboardClearPending, clearClipboardNow } = useEncryptorContext();
  if (clipboardSecondsLeft === null && !clipboardClearPending) return null;
  return (
    <div className="flex items-center justify-between gap-3 rounded-xl border border-border bg-inset px-3 py-2 text-[0.75rem]">
      <span role="status" className="sr-only" data-testid="clipboard-announcement">
        {clipboardClearPending
          ? "Clipboard not cleared. Choose Clear now to retry."
          : "Clipboard timer running. Choose Clear now to try clearing it early. Clipboard history and synced copies may remain."}
      </span>
      <span className="flex min-w-0 items-center gap-1.5 text-muted-foreground">
        {clipboardClearPending ? (
          <>
            <TriangleAlert className="h-3.5 w-3.5 shrink-0" />
            <span>The clipboard could not be cleared. Choose Clear now to retry.</span>
          </>
        ) : (
          <>
            <Timer className="h-3.5 w-3.5 shrink-0" />
            <span>Clear attempt in <span className="tabular-nums font-medium text-foreground">{clipboardSecondsLeft}s</span></span>
          </>
        )}
      </span>
      <button type="button" onClick={clearClipboardNow}
        className="min-h-11 shrink-0 cursor-pointer rounded-lg border border-border px-2.5 py-1 font-medium text-muted-foreground transition-colors hover:border-border-strong hover:text-foreground">
        Clear now
      </button>
    </div>
  );
}

// The modal traps focus. Give the warning its own row so it cannot cover
// an action on a short screen. The contents above it scroll independently.
export function SessionDialogContent({ children, className, actions, showClipboard, ...props }:
  ComponentProps<typeof DialogContent> & { actions?: ReactNode; showClipboard?: boolean }) {
  const { lockSecondsLeft, keepOpen, issuedShares } = useEncryptorContext();
  return (
    <DialogContent {...props} className={cn(
      className, "flex flex-col overflow-hidden",
      lockSecondsLeft !== null && "max-h-[98dvh] gap-1 p-2 sm:gap-3 sm:p-5",
    )}>
      <div className="-m-1 grid min-h-0 gap-[inherit] overflow-y-auto p-1">
        {children}
      </div>
      {actions}
      {showClipboard && <ClipboardNotice />}
      {lockSecondsLeft !== null && <LockWarning secondsLeft={lockSecondsLeft} onKeepOpen={keepOpen} sharesVisible={!!issuedShares} />}
    </DialogContent>
  );
}

export interface FilePickerHandle {
  drop: (event: DragEvent<HTMLElement>) => void;
}

interface FileSelectorProps {
  guidedFile?: boolean;
  pickerRef?: RefObject<FilePickerHandle | null>;
  id: string;
  onFileChange: (event: ChangeEvent<HTMLInputElement> | DragEvent<HTMLElement>) => void;
  onClear: () => void;
  selectedFile: File | null;
  icon: React.ReactNode;
  label: string;
  description: string;
  /**
   * For a file the page made itself: a way to download it again and a line
   * saying what depends on that copy. Both are drawn only beside a selected
   * file.
   */
  onDownloadAgain?: (() => void) | undefined;
  note?: string | undefined;
}

// Not memoized: callers pass fresh inline callbacks/icon each render, so
// React.memo could never bail out — it would only add a comparison cost.
export const FileSelector = ({
  guidedFile = false,
  pickerRef,
  id,
  onFileChange,
  onClear,
  selectedFile,
  icon,
  label,
  description,
  onDownloadAgain,
  note,
}: FileSelectorProps) => {
  const inputRef = useRef<HTMLInputElement>(null);
  const [isDragging, setIsDragging] = useState(false);
  // U22. A drop that carried no files was swallowed: the dashed border lit up,
  // then went dark, and nothing happened. Indistinguishable from a bug in the
  // page — dragging a selection out of a text editor, or a folder, both land
  // here.
  //
  // An inline notice rather than a toast, for the reason the U4 gate records:
  // a toast is gone in a second, leaving someone staring at a dropzone that
  // quietly did not take what they dropped.
  const [dropRejected, setDropRejected] = useState<string | null>(null);

  const handleContainerClick = useCallback(() => {
    inputRef.current?.click();
  }, []);

  const handleDragEnter = useCallback((e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    setIsDragging(true);
  }, []);

  const handleDragLeave = useCallback((e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    setIsDragging(false);
  }, []);

  const handleDragOver = useCallback((e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
  }, []);

  const handleDrop = useCallback((e: DragEvent<HTMLElement>) => {
    e.preventDefault();
    e.stopPropagation();
    setIsDragging(false);
    if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
      setDropRejected(null);
      onFileChange(e);
      return;
    }
    // A directory drop reports zero files in every browser here, so the two
    // cases are named together rather than guessed apart — claiming "that was
    // a folder" about a dragged text selection would be worse than vague.
    setDropRejected(
      e.dataTransfer.items && e.dataTransfer.items.length > 0
        ? "That drop carried no file — a folder or a text selection, most likely. Drop a single file, or click to browse."
        : "Nothing was dropped. Drop a file, or click to browse."
    );
  }, [onFileChange]);

  useImperativeHandle(pickerRef, () => ({ drop: handleDrop }), [handleDrop]);

  return (
    <div>
      {selectedFile ? (
        <>
        <div className="km-selected-file" data-testid="selected-file" onDrop={handleDrop} onDragOver={handleDragOver}>
          <span className="km-file-icon">{icon}</span>
          <div className="km-file-name"><span title={selectedFile.name}>{selectedFile.name}</span><small>{formatBytes(selectedFile.size)}</small></div>
          {onDownloadAgain && (
            <Button type="button" variant="ghost" size="sm" className="km-action" onClick={onDownloadAgain}>Download again</Button>
          )}
          <Button type="button" variant="ghost" size="sm" className="km-action" onClick={handleContainerClick}>Replace</Button>
          <Button type="button" variant="ghost" size="icon" onClick={onClear} aria-label="Remove file"><X className="h-4 w-4" /></Button>
        </div>
        {note && (
          <p data-testid="selected-file-note" className="mt-1.5 text-[0.75rem] leading-snug text-muted-foreground">{note}</p>
        )}
        </>
      ) : (
      <div
        className={cn(
          // Three states that have to read as three: resting is the plain
          // hairline, hover firms it, and a drag in flight firms it *and*
          // fills. The mechanical token mapping had all three landing on
          // border-strong, which left the hover and drag affordances
          // invisible on the one control the whole encrypt flow starts at.
          "km-dropzone relative flex w-full cursor-pointer flex-col items-center justify-center rounded-xl border border-dashed border-border px-6 py-10 text-center transition-colors duration-200 hover:border-border-strong hover:bg-inset",
          { 'border-border-strong bg-inset': isDragging }
        )}
        onClick={handleContainerClick}
        onDrop={handleDrop}
        onDragOver={handleDragOver}
        onDragEnter={handleDragEnter}
        onDragLeave={handleDragLeave}
        data-dragging={isDragging}
        role="button"
        tabIndex={0}
        onKeyDown={(e) => {
          // U18. `role="button"` promises Space activates it as well as Enter —
          // that is what a native button does and what a keyboard user will
          // try. Space also scrolls the page by default while this has focus,
          // so preventing it is part of the fix rather than a flourish:
          // otherwise it opens the picker *and* jumps the view.
          if (e.key === "Enter" || e.key === " ") {
            e.preventDefault();
            handleContainerClick();
          }
        }}
      >
        {guidedFile ? (
          <span className="kf-file-art" aria-hidden="true">
            <i/><i/><span><ArrowUp size={20}/></span>
          </span>
        ) : (
          <div className="km-upload-icon mb-3 grid h-12 w-12 place-items-center rounded-xl border border-border bg-inset">
            {icon}
          </div>
        )}
        <div className="w-full overflow-hidden">
          {/*
            U18. The only headings on the page are the hero h1 and this one, so
            h3 skipped a level — a screen-reader user navigating by heading
            hears a gap and reasonably assumes they have missed something.
            Visual weight is set by the class, not the tag, so this changes
            nothing on screen.
          */}
          <p className="km-upload-label text-[0.875rem] font-medium">{label}</p>
          {/* A selected file name truncates; the hint wraps. Truncated, the
              hint lost its size limit ("100 MB max") on a phone. */}
          <p className={cn(
            "mt-1 w-full text-[0.8125rem]",
            selectedFile ? "overflow-hidden truncate font-medium text-foreground" : "text-balance text-muted-foreground"
          )}>
            {description}
          </p>
        </div>
        {guidedFile && <span className="kf-browse"><FolderOpen size={16} aria-hidden="true"/><span>Browse files</span></span>}
      </div>
      )}
      {dropRejected && (
        <p role="status" className="mt-2 text-[0.75rem] leading-snug text-warning">
          {dropRejected}
        </p>
      )}
      <Input
        id={id}
        ref={inputRef}
        type="file"
        className="hidden"
        onChange={(e) => {
          // Clear the drop notice once a file arrives by any route, or it
          // outlives the problem it describes.
          setDropRejected(null);
          onFileChange(e);
        }}
      />
    </div>
  );
};
FileSelector.displayName = "FileSelector";

// Blurred-by-default QR with a reveal gate and PNG download, shared by the
// decrypted-secret modal's seed and plain-text branches so the reveal/blur
// security behavior has a single source of truth.
//
// Security-relevant invariants (must not regress):
//  - The live QR canvas is only MOUNTED while revealed. A CSS blur alone
//    would leave the sharp QR in the DOM (devtools, extensions,
//    canvas.toDataURL). While hidden, only a neutral placeholder renders.
//  - `getValue` is invoked only inside the revealed branch, so the encoded
//    secret is never computed (or held) while the QR is hidden.
//  - Download is disabled until revealed.
interface RevealableQrProps {
  getValue: () => string;
  revealed: boolean;
  onToggleReveal: () => void;
  onDownload: () => void;
  // Nullable element type: React 19's `useRef<T>(null)` yields
  // RefObject<T | null>. Written this way it type-checks under both the
  // React 18 and 19 type definitions.
  hiResRef: RefObject<HTMLDivElement | null>;
  warning: string;
  caption?: ReactNode;
  /**
   * U28. Optional, and only the SeedQR branch supplies it.
   *
   * A Standard SeedQR *is* a digit string, and an air-gapped workflow often
   * cannot scan — the device holding the seed is the one with no camera, which
   * is rather the point of it being air-gapped. Without this the only routes
   * off the screen are photographing a QR code or reading 48 digits aloud.
   *
   * Gated on `revealed` for the same reason Download is: it invokes
   * `getValue`, and the invariant above is that the encoded secret is never
   * computed while the QR is hidden.
   */
  onCopyDigits?: (() => void) | undefined;
}

export function RevealableQr({
  getValue,
  revealed,
  onToggleReveal,
  onDownload,
  hiResRef,
  warning,
  caption,
  onCopyDigits,
}: RevealableQrProps) {
  return (
    <>
      {revealed ? (
        <>
          <div className="rounded-lg bg-white p-4">
            <QRCodeCanvas value={getValue()} size={256} level="L" marginSize={0} />
          </div>
          <div ref={hiResRef} style={OFFSCREEN_STYLE}>
            {/* marginSize={4} is the QR-spec quiet zone. Do not lower it —
                the exported PNG is printed as a seed backup, and scanners
                need the full 4-module margin to acquire the code. */}
            <QRCodeCanvas value={getValue()} size={1024} level="L" marginSize={4} />
          </div>
        </>
      ) : (
        <div className="flex h-[288px] w-[288px] items-center justify-center rounded-lg bg-inset">
          <QrCode className="h-16 w-16 text-muted-foreground/40" />
        </div>
      )}
      {caption && (
        <p className="text-center text-xs text-muted-foreground">{caption}</p>
      )}
      <p className="rounded-md bg-warning/10 px-3 py-2 text-center text-xs text-warning">
        {warning}
      </p>
      <div className="flex items-center gap-2">
        <Button
          type="button"
          variant="ghost"
          size="sm"
          onClick={onToggleReveal}
          className="w-32 text-muted-foreground hover:text-foreground"
        >
          {revealed ? <EyeOff className="mr-2 h-3.5 w-3.5" /> : <Eye className="mr-2 h-3.5 w-3.5" />}
          {revealed ? 'Hide QR' : 'Reveal QR'}
        </Button>
        <Button
          type="button"
          variant="ghost"
          size="sm"
          disabled={!revealed}
          onClick={onDownload}
          className="w-32 text-muted-foreground hover:text-foreground"
        >
          <Download className="mr-2 h-3.5 w-3.5" />
          Download PNG
        </Button>
      </div>
      {onCopyDigits && (
        <Button
          type="button"
          variant="ghost"
          size="sm"
          disabled={!revealed}
          onClick={onCopyDigits}
          className="w-[264px] text-muted-foreground hover:text-foreground"
        >
          <Copy className="mr-2 h-3.5 w-3.5" />
          Copy digits
        </Button>
      )}
    </>
  );
}

/**
 * The little ⓘ next to a setting.
 *
 * Three copies of this existed inline, and all three shared two defects that
 * axe reports as critical:
 *
 *  1. **No accessible name.** An icon-only `<button>` with an SVG inside is
 *     announced as "button" and nothing else. These are the controls that
 *     explain the key file, the password policy and filename privacy — the
 *     security-relevant choices — so "button" is the least useful thing a
 *     screen reader could say about them.
 *  2. **`focus:outline-hidden`.** The focus ring was removed and nothing put
 *     back, so a keyboard user tabbing through the form simply loses track of
 *     where they are. That is WCAG 2.4.7, and it is invisible to anyone who
 *     drives the page with a mouse — which is why it survived this long.
 *
 * Radix wires the tooltip content up as `aria-describedby` while it is open,
 * so `label` is the short name and the tooltip carries the detail.
 */
export function InfoTip({ label, children }: { label: string; children: ReactNode }) {
  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <button
          type="button"
          aria-label={label}
          // U8. The icon stays 14x14; the *target* grows to 26x26 via padding
          // pulled straight back out with a negative margin, so nothing moves
          // on screen and no neighbouring text reflows. WCAG 2.5.8 measures the
          // target, not the glyph.
          className="-m-1.5 rounded-sm p-1.5 text-subtle-foreground transition-colors hover:text-muted-foreground focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring"
        >
          <Info className="h-3.5 w-3.5" aria-hidden="true" />
        </button>
      </TooltipTrigger>
      <TooltipContent>{children}</TooltipContent>
    </Tooltip>
  );
}
