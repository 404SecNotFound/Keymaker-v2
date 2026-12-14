"use client";

import { useLayoutEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { QRCodeSVG } from "qrcode.react";
import { Printer, QrCode } from "lucide-react";
import { Button } from "@/components/ui/button";
import { paperLayout, PAPER_QR_MAX_BYTES } from "@/lib/keym-v2-paper";
import { decodeAllQrImage } from "@/lib/qr-decode";
import { useEncryptorContext } from "./context";

export function PaperPreview({ bytes, strips = 0, embedded = false }: {
  bytes: number; strips?: number; embedded?: boolean;
}) {
  const { symbols, tooLarge } = paperLayout(bytes);
  return <div className="km-paper-preview" data-testid="paper-preview">
    <QrCode size={16} aria-hidden="true"/>
    <div>
      <strong>{tooLarge ? "Instructions only" : symbols === 1 ? "1 backup QR code" : symbols + " backup QR codes"}</strong>
      <p>{tooLarge ? "Too large for paper. Keep the encrypted file."
        : symbols === 1 ? "The encrypted backup fits in one code." : "Keep all " + symbols + " codes together."}</p>
      {strips > 0 && <p>{strips} separate strips · {embedded
        ? "Each includes the encrypted backup and one share."
        : "Each carries one share. Keep the backup separately."}</p>}
    </div>
  </div>;
}

// Deliberately outside every KEYM namespace. Lowercase forces byte mode at
// the real paper budget. The dummy sheet never sees any data from a receipt.
const sample = "Keymaker printer test only. ".repeat(40).slice(0, PAPER_QR_MAX_BYTES);
function TestSheet() {
  return createPortal(<div className="paper-vault km-test-sheet" aria-hidden="true">
    <h1>Keymaker · Printer test</h1>
    <p>Sample only. This sheet contains no backup or recovery shares.</p>
    <figure className="pv-qr">
      <QRCodeSVG value={sample} size={300} level="M" marginSize={2}/>
      <figcaption>Photograph this square and choose Check test photo in Recovery.</figcaption>
    </figure>
    <div className="km-ruler"/>
    <p>The line between the end marks should measure 50 mm. If it differs, set the print scale to 100% or Actual size.</p>
  </div>, document.body);
}

export function PrinterTest() {
  const { operationToken, isCurrentOperation, paperVault } = useEncryptorContext();
  const [printing, setPrinting] = useState(false);
  const [message, setMessage] = useState("");
  const input = useRef<HTMLInputElement>(null);
  const job = useRef(0);
  useLayoutEffect(() => () => { job.current++; }, []);

  useLayoutEffect(() => {
    if (!printing) return;
    if (paperVault) { setPrinting(false); return; }
    const token = operationToken();
    let frame = requestAnimationFrame(() => {
      frame = requestAnimationFrame(() => {
        try {
          if (isCurrentOperation(token)) window.print();
        } catch {
          setMessage("Couldn’t open the print dialog. Check your printer settings.");
        } finally {
          setPrinting(false);
        }
      });
    });
    return () => cancelAnimationFrame(frame);
  }, [printing, paperVault, operationToken, isCurrentOperation]);

  async function readSample(file: File) {
    const id = ++job.current;
    const token = operationToken();
    setMessage("Reading test photo…");
    let found = false;
    try {
      const codes = await decodeAllQrImage(file);
      found = codes.length === 1 && codes[0] === sample;
    } catch { /* Unreadable images get the same retry advice. */ }
    if (job.current === id && isCurrentOperation(token)) {
      setMessage(found ? "Test code readable. Check your real printout separately."
        : "Couldn’t find the test code by itself. Try a sharp, well-lit photo of the test square.");
    }
  }

  return <details className="km-printer-test">
    <summary>Test your printer</summary>
    <p className="km-help">Print a sample QR code at actual size. Measure the 50 mm line, then photograph the square. This test leaves your recovery checklist unchanged.</p>
    <div className="km-action-row">
      <Button type="button" variant="outline" disabled={printing || !!paperVault} onClick={() => {
        job.current++;
        setMessage("");
        setPrinting(true);
      }}><Printer size={16} aria-hidden="true"/>Print test sheet</Button>
      <input ref={input} type="file" hidden accept="image/png,image/jpeg,image/webp"
        aria-label="Printer test photo" onChange={event => {
          const file = event.currentTarget.files?.[0];
          event.currentTarget.value = "";
          if (file) void readSample(file);
        }}/>
      <Button type="button" variant="outline" onClick={() => input.current?.click()}>
        <QrCode size={16} aria-hidden="true"/>Check test photo
      </Button>
    </div>
    <p role="status" className="km-help">{message}</p>
    {printing && !paperVault && <TestSheet/>}
  </details>;
}
