"use client";

import { useId, useState } from "react";
import { createPortal, flushSync } from "react-dom";
import { ChevronDown, ClipboardList, Printer } from "lucide-react";
import { Button } from "@/components/ui/button";

// One fixed document for both entry points. It never receives the form,
// receipt, file metadata, strip values, or any user-entered text.
const steps = [
  {
    title: "Find the materials",
    items: [
      "Ask the designated person for the handover instructions. Confirm who may recover the backup and when.",
      "Locate the encrypted file or every numbered part of the paper backup. Find a spare and keep the original untouched.",
      "Find the recovery kit and RECOVERY.md. Make sure the recovery tools work offline on the device you plan to use.",
    ],
  },
  {
    title: "Check what you need to open the backup",
    items: [
      "Follow the instructions for the saved backup. For password access, locate the password and the original key file if required.",
      "For shares, gather enough distinct strips from the same set. If the strips require a password, use both together and include any required key file.",
      "Choose a method that works offline without a passkey. Keep strips with separate holders and store credentials apart from the backup.",
    ],
  },
  {
    title: "Test before relying on it",
    items: [
      "In Recovery, practise with the public sample first. For a real test, use a trusted device and only proceed with permission.",
      "Check each printed code locally and reassemble all parts. A readable code alone does not prove access. In Decrypt, use Verify only on the saved copy with the intended method.",
      "In a fresh session, restore from that same copy to a private location. Compare the result with the original or a trusted digest.",
      "If anything fails, stop and preserve every copy. Contact the designated person. Repeat after a change of device, credentials or holder.",
    ],
  },
];

function Instructions({ heading: Heading }: { heading: "h2" | "h3" | "h4" }) {
  return <>
    <p className="km-emergency-warning"><strong>Keep this sheet free of secrets.</strong> Never add passwords, seed words, key file contents, share values or exact storage locations.</p>
    {steps.map(({ title, items }, index) => (
      <section key={title}>
        <Heading><span aria-hidden="true">0{index + 1}</span>{title}</Heading>
        <ul role="list">{items.map(item => <li key={item}>{item}</li>)}</ul>
      </section>
    ))}
  </>;
}

export function EmergencyChecklist({ heading }: { heading: "h3" | "h4" }) {
  const id = useId();
  const [expanded, setExpanded] = useState(false);
  const [printing, setPrinting] = useState(false);
  const [message, setMessage] = useState("");

  function printChecklist() {
    if (document.querySelector(".paper-vault, .km-emergency-print")) {
      setMessage("Finish the other print job first.");
      return;
    }
    try {
      // Mount a separate print root in the click itself. Never clone the
      // workspace or open a time window for a pending paper vault to join it.
      flushSync(() => {
        setMessage("");
        setPrinting(true);
      });
      window.print();
    } catch {
      setMessage("Couldn’t open the print dialog. Check your printer settings and try again.");
    } finally {
      setPrinting(false);
    }
  }

  return <div className="km-emergency" data-testid="emergency-checklist">
    <button type="button" className="km-emergency-toggle" aria-expanded={expanded} aria-controls={id}
      onClick={() => setExpanded(!expanded)}>
      <ClipboardList size={16} aria-hidden="true"/>Emergency checklist
      <ChevronDown size={16} aria-hidden="true"/>
    </button>
    <div id={id} hidden={!expanded} role="region" aria-label="Emergency checklist">
      <p>For you or an authorised heir. Tick the steps on paper. Printing leaves your backup status unchanged.</p>
      <div className="km-emergency-tools">
        <Button type="button" variant="outline" onClick={printChecklist} aria-describedby={id + "-hint"}>
          <Printer size={16} aria-hidden="true"/>Print checklist
        </Button>
        <p id={id + "-hint"}>Turn off print headers and footers to omit the page address or local file path.</p>
      </div>
      <p role="status">{message}</p>
      <Instructions heading={heading}/>
    </div>
    {printing && createPortal(
      <article className="km-emergency-print">
        <header><p>KEYMAKER &nbsp; / &nbsp; RECOVERY</p><h1>Emergency checklist</h1>
          <p>For the owner or an authorised heir. Tick each completed step. This page contains no backup.</p>
        </header>
        <Instructions heading="h2"/>
        <footer><span>Last rehearsal</span><span>Next review</span></footer>
      </article>, document.body)}
  </div>;
}
