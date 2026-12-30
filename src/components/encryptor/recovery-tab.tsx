"use client";

import { asset } from "@/lib/portable";

/**
 * The Recovery workspace page: the current session's backup, a way to test
 * it, and a way to check a printout. Moved verbatim out of
 * `encryptor-tool.tsx`'s `TabsContent value="recovery"` block.
 */
import { Download, Printer, ShieldCheck, KeyRound, QrCode, TriangleAlert, CheckCircle2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { TabsContent } from "@/components/ui/tabs";
import { EmergencyChecklist } from "../emergency-checklist";
import { DeviceRehearsal } from "./device-rehearsal";
import { RecoveryHealth } from "./recovery-health";
import { PaperPreview, PrinterTest } from "./paper-preview";
import { BASE_PATH, formatBytes } from "./shared";
import { useEncryptorContext } from "./context";
import { recoveryCheck, openedWith } from "@/lib/backup-workflow";
import { atDetail } from "@/lib/detail-level";

export function RecoveryTab() {
  const {
    receipt, rehearsal, wipeGeneration, downloadContainer, printPaperVault,
    handleModeChange, returnToBackupTest, printoutInputRef, checkPrintout,
    printoutBusy, printoutFindings, setIsRecoveryOpen, openInheritance,
    exportsStarted, backupDiffers, formatDetail, workflow, savedRule, steps,
  } = useEncryptorContext();
  // Section 06e. Verifies that opened this exact backup, on either tab.
  const verified = workflow.phase === "created" ? workflow.verified : [];
  const durable = recoveryCheck(verified);
  const fromDisk = verified.find((v) => v.fromFile);
  const password = openedWith("passphrase", savedRule.keyFile);
  const shareMethod = savedRule.combined ? password + " and recovery shares" : "recovery shares";
  // Local time, to the minute: when the page asked, not when anything was kept.
  const when = (iso: string) =>
    new Date(iso).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });

  return (
    <TabsContent value="recovery" className="mt-0" tabIndex={-1}>
      <div className="km-recovery-grid">
        <RecoveryHealth/>
        <section className="km-form-section" aria-labelledby="recovery-current-title">
          <div className="km-section-heading"><span className="km-section-number">01</span><h2 id="recovery-current-title">Current backup</h2></div>
          {receipt ? (
            <>
              <p className="text-sm text-foreground">Container created · {formatBytes(receipt.bytes)}</p>
              <p className="mt-2 text-[0.8125rem] leading-relaxed text-muted-foreground">{receipt.cipher} · {atDetail(receipt.kdf, formatDetail)}</p>
              {backupDiffers && (
                <p data-testid="recovery-stale" className="mt-2 text-[0.78125rem] leading-snug text-warning">
                  The form on the Encrypt tab has changed since this backup was made ({backupDiffers.join(", ")}).
                  Everything here describes the backup that was made.
                </p>
              )}
              <dl className="km-recovery-facts">
                <div><dt>Recovery shares</dt><dd>{receipt.shares ? `${receipt.shares.threshold} of ${receipt.shares.count} needed` : "Not included"}</dd></div>
                <div><dt>Saved copy</dt><dd data-testid="recovery-saved-copy" className="km-fact-sentence">{
                  fromDisk
                    ? `A saved file was loaded at ${when(fromDisk.at)}, matched this backup byte for byte, and opened with ${openedWith(fromDisk.how, savedRule.keyFile)}.`
                    : !receipt.onScreen && exportsStarted.save
                    ? `Saved to the file you chose at ${when(exportsStarted.save)}. Load it on the Decrypt tab and verify it to check it`
                    : !receipt.onScreen
                    ? "Downloaded when encryption finished. Check your downloads folder"
                    : exportsStarted.download || exportsStarted.print
                      ? [
                          exportsStarted.download && `Download started at ${when(exportsStarted.download)}`,
                          exportsStarted.print && `Paper vault sent to print at ${when(exportsStarted.print)}`,
                        ].filter(Boolean).join(" · ") +
                        ". The browser does not tell this page whether the file was kept or the sheet printed, so check that it was."
                      : "Not saved yet. It is on screen: download it or print the paper backup"
                }</dd></div>
                <div><dt>Recovery test</dt><dd data-testid="recovery-test" className="km-fact-sentence">
                  {rehearsal.kind === "ok" ? (
                    <>
                      Rehearsed on {rehearsal.on}
                      {rehearsal.strips.length > 0 && ` with strips ${rehearsal.strips.join(" and ")}`}
                      {savedRule.combined && ` and ${password}`}
                    </>
                  ) : durable ? `Verified with ${openedWith(durable.how, savedRule.keyFile)} at ${when(durable.at)}`
                    : verified.length ? steps.find((s) => s.id === "recovery")?.detail : "Not tested yet in this session"}
                </dd></div>
              </dl>
              {receipt.onScreen && <PaperPreview bytes={receipt.bytes}/>}
              {receipt.onScreen ? (
                <div className="km-action-row">
                  <Button onClick={downloadContainer}><Download className="h-4 w-4" />Download container</Button>
                  <Button variant="outline" onClick={() => void printPaperVault()}><Printer className="h-4 w-4" />Paper backup</Button>
                </div>
              ) : <p className="km-help">{exportsStarted.save
                  ? "The file was saved where you chose when encryption finished. Keymaker kept only its header; load your saved file to test it."
                  : "The file download was requested when encryption finished. Keymaker kept only its header; load your saved file to test it."}</p>}
            </>
          ) : (
            <>
              <p className="text-[0.8125rem] leading-relaxed text-muted-foreground">No newly created backup in this session. Encrypt content to prepare a paper backup, or test a container you have already saved.</p>
              <Button className="mt-5" onClick={() => handleModeChange("encrypt")}>Go to Encrypt</Button>
            </>
          )}
        </section>
        <section className="km-form-section" aria-labelledby="recovery-test-title">
          <div className="km-section-heading"><span className="km-section-number">02</span><h2 id="recovery-test-title">Test a way back in</h2></div>
          <p className="text-[0.8125rem] leading-relaxed text-muted-foreground">Verification checks whether your backup opens. It does not display or download the decrypted contents.</p>
          <div className="km-recovery-options">
            {!savedRule.combined && (
              <Button variant="outline" onClick={() => returnToBackupTest(false)} className="h-auto min-h-10 whitespace-normal py-2 text-left">
                <ShieldCheck className="h-4 w-4" />Verify with password{savedRule.keyFile && " and key file"}
              </Button>
            )}
            {(!receipt || savedRule.shares) && (
              <Button variant="outline" onClick={() => returnToBackupTest(true)} className="h-auto min-h-10 whitespace-normal py-2 text-left">
                <KeyRound className="h-4 w-4" />Verify with {shareMethod}
              </Button>
            )}
          </div>
          <p className="km-help">{savedRule.combined
            ? "Use all the required items together to test this backup."
            : "Test each method you plan to rely on. A successful password test does not prove that your shares work."}</p>
          {/*
            "Check this printout": the step before a rehearsal. It needs
            no password and no strips beyond the one in the photo, and
            it opens nothing, so it can be run on every sheet the moment
            it comes out of the printer.
          */}
          <EmergencyChecklist heading="h3"/>
          <PrinterTest/>
          <div className="km-printout-check" data-testid="printout-check">
            <h3 id="printout-check-title" className="text-[0.8125rem] font-medium text-foreground">Check a printout</h3>
            <p className="km-help">
              Photograph printed recovery strips or container symbols, one at a time or a whole sheet at once. Keymaker confirms each code reads back intact
              {receipt
                ? " and belongs to the backup created in this session."
                : ". There is no backup from this session to compare it with, so it cannot say which backup it belongs to."}{" "}
              Nothing is opened and no password is needed.
            </p>
            <input
              ref={printoutInputRef}
              id="printout-check-input"
              type="file"
              accept="image/png,image/jpeg,image/webp"
              multiple
              className="hidden"
              aria-labelledby="printout-check-title"
              onChange={(e) => {
                const files = Array.from(e.target.files ?? []);
                e.target.value = "";
                void checkPrintout(files);
              }}
            />
            <Button variant="outline" disabled={printoutBusy} onClick={() => printoutInputRef.current?.click()} className="h-auto min-h-10 whitespace-normal py-2 text-left">
              <QrCode className="h-4 w-4" />
              {printoutBusy ? "Reading photos…" : "Choose photos of the printout"}
            </Button>
            {printoutFindings ? (
              <ul className="km-printout-results" data-testid="printout-results" aria-live="polite">
                {printoutFindings.map((r, i) => (
                  <li key={`${i}-${r.file}`} data-problem={r.problem ? "true" : "false"}>
                    {r.problem ? (
                      <TriangleAlert className="h-4 w-4 text-warning" aria-hidden="true" />
                    ) : (
                      <CheckCircle2 className="h-4 w-4 text-success" aria-hidden="true" />
                    )}
                    <span>
                      <span className="km-printout-file">{r.file}</span> {r.text}
                    </span>
                  </li>
                ))}
              </ul>
            ) : null}
          </div>
        </section>
        <DeviceRehearsal key={wipeGeneration}/>
        <figure className="km-art km-art-wide">
          <img src={asset(BASE_PATH, "art-key-shards.webp")} alt="A key broken into three shards on separate plates, hairline paths leading back to a keyhole, a folded printed sheet beside one shard" width={2100} height={900} loading="lazy" decoding="async" />
        </figure>
        <section className="km-form-section km-recovery-reference" aria-labelledby="recovery-offline-title">
          <div><h2 id="recovery-offline-title">Recovery without this app</h2><p>The standalone recovery kit and an inheritance plan help you prepare for someone else opening your backup.</p></div>
          <div className="km-action-row">
            <Button variant="outline" onClick={() => setIsRecoveryOpen(true)}>Open recovery kit</Button>
            <Button variant="outline" onClick={openInheritance}>Set up inheritance</Button>
          </div>
        </section>
      </div>
    </TabsContent>
  );
}
