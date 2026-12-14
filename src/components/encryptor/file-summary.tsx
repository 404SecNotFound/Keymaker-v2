"use client";

import { Check, FileLock2, FileText, ShieldCheck, TriangleAlert } from "lucide-react";
import { atDetail } from "@/lib/detail-level";
import { useEncryptorContext } from "./context";
import { formatBytes, type Receipt, type VerifyResult } from "./shared";

function FileIdentity({ name, bytes, kind = "Encrypted backup" }: {
  name: string; bytes: number; kind?: "Encrypted backup" | "Original file" | "Selected file";
}) {
  const Icon = kind === "Selected file" ? TriangleAlert : kind === "Encrypted backup" ? FileLock2 : FileText;
  return (
    <div className="kf-identity">
      <span aria-hidden="true"><Icon size={20}/></span>
      <div><strong><bdi>{name}</bdi></strong><small>{formatBytes(bytes)} · {kind}</small></div>
    </div>
  );
}

export function CheckFileIdentity({ file }: { file: File }) {
  return <FileIdentity name={file.name} bytes={file.size} kind="Selected file"/>;
}

/** Only the ciphertext digest already held for the current backup. */
function Fingerprint({ digest, matched = false }: { digest: string | null; matched?: boolean }) {
  if (!digest) return null;
  return <div className="kf-print">
    <span>{matched && <Check size={16} aria-hidden="true"/>}SHA-256{matched && " match"}</span>
    <code title={digest}>{digest.slice(0, 10)}…{digest.slice(-10)}</code>
  </div>;
}

export function FileReview() {
  const { file, mode, verifyOnly, inspectorPlan, accessRule, hideSize, useShares, usePasskey, useKeyFile, createdDigest } = useEncryptorContext();
  if (!file) return null;
  const reading = mode === "decrypt";
  const method = useShares ? "Recovery shares" : usePasskey ? "Passkey" : useKeyFile ? "Passphrase + key file" : "Passphrase";
  return <section className="kf-summary" data-testid="guide-review" aria-label={reading ? verifyOnly ? "Verification details" : "Decryption details" : "Backup details"}>
    <FileIdentity name={file.name} bytes={file.size} kind={reading ? "Encrypted backup" : "Original file"}/>
    <dl>
      <dt>Opens with</dt><dd data-testid="access-rule">{reading ? method : accessRule}</dd>
      {reading ? <>
        <dt>Check</dt><dd>{verifyOnly && createdDigest ? "Authentication + exact copy" : "Authentication only"}</dd>
        <dt>Output</dt><dd>{verifyOnly ? "No decrypted file" : "Decrypted file"}</dd>
      </> : <>
        <dt>Encryption</dt><dd>{inspectorPlan?.cipherLabel}</dd>
        <dt>Format</dt><dd>KEYM v{hideSize ? "4 · Size hidden" : "3"}</dd>
      </>}
    </dl>
  </section>;
}

export function SavedFile({ receipt }: { receipt: Receipt }) {
  const { createdDigest, exportsStarted } = useEncryptorContext();
  return <div className="kf-summary">
    <h2 id="receipt-title" className="sr-only">{exportsStarted.save ? "Saved file" : "Requested download"}</h2>
    <FileIdentity name={receipt.to} bytes={receipt.bytes}/>
    <dl>
      <dt>Source</dt><dd data-testid="receipt-written"><bdi>{receipt.from}</bdi><span className="sr-only"> → {receipt.to}</span></dd>
      <dt>Opens with</dt><dd data-testid="receipt-ways">{receipt.waysIn.join(" · ")}</dd>
      <dt>Encryption</dt><dd><span data-testid="receipt-cipher">{receipt.cipher}</span> · <span data-testid="receipt-kdf">{receipt.kdf.split(" · ")[0]}</span></dd>
    </dl>
    <Fingerprint digest={createdDigest}/>
  </div>;
}

export function MatchedFile({ result }: { result: VerifyResult }) {
  const { createdDigest, formatDetail, passkeyNotice } = useEncryptorContext();
  const checked = result.checked.file;
  const method = result.method === "passkey" ? "your passkey"
    : result.method === "shares" ? "your recovery shares"
    : result.method === "passphrase-and-shares" ? result.checked.keyFile ? "your password, key file and shares" : "your password and shares"
    : result.checked.keyFile ? "your password and key file" : "your password";
  return <section role="status" data-testid="verify-result" data-warning="false" className="kf-summary kf-proof">
    {checked && <FileIdentity name={checked.name} bytes={checked.size}/>}
    <ul>
      <li><Check aria-hidden="true"/><span>Opened with {method}</span></li>
      <li><Check aria-hidden="true"/><span>{formatBytes(result.bytes)} checked in memory</span></li>
    </ul>
    <div className="kf-algorithm"><ShieldCheck size={16} aria-hidden="true"/>{atDetail(result.detail, formatDetail)}</div>
    {passkeyNotice && <p>{passkeyNotice}</p>}
    {!result.inWorker && <p data-testid="verify-in-page">The worker was unavailable. This page checked the contents in memory and cleared them.</p>}
    <span className="sr-only">This file matches the backup created in this session.</span>
    <Fingerprint digest={createdDigest} matched/>
  </section>;
}
