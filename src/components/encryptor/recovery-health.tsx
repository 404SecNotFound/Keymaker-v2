"use client";

import { useLayoutEffect, useRef, useState } from "react";
import { Check, ChevronDown, CircleDashed, FileCheck2, HardDrive, ShieldCheck, TriangleAlert } from "lucide-react";
import { Button } from "@/components/ui/button";
import { describeWayIn, recoveryRequirements, type WayIn } from "@/lib/access-policy";
import { bothMatch, emptyPlan, noLosses, remainingWays, storageQuestions,
  type CopyEvent, type CopyPlan, type SpareSlot, type StorageFact } from "@/lib/recovery-plan";
import { useEncryptorContext } from "./context";
import { matches } from "./spare-copy";

function LossSimulator({ ways }: {ways: readonly WayIn[]}) {
  const [lost, setLost] = useState(noLosses);
  const {shares, keyFile} = recoveryRequirements(ways);
  const available = remainingWays(ways, lost);
  const option = (key: Exclude<keyof typeof lost,"missingShares">, label: string) =>
    <label><input type="checkbox" checked={lost[key]}
      onChange={e => setLost({...lost,[key]:e.target.checked})}/>{label}</label>;

  return <details className="rh-loss">
    <summary>What if I lose access?<ChevronDown size={16} aria-hidden="true"/></summary>
    <p>Try a scenario for this backup. This uses the original access rules and never tests your credentials.</p>
    <fieldset>
      <legend className="sr-only">What would be missing?</legend>
      {option("password","I forgot the password")}
      {keyFile && option("keyFile","I lost my key file")}
      {ways.some(w => w.kind === "passkey") && option("passkey","I can’t use my passkey")}
      {shares && <label>Missing shares
        <select value={lost.missingShares} onChange={e => setLost({...lost, missingShares:Number(e.target.value)})}>
          {Array.from({length:shares.count+1}, (_,i) => <option key={i} value={i}>{i} of {shares.count}</option>)}
        </select>
      </label>}
      {option("allCopies","I lost every copy, including any complete backup on paper")}
    </fieldset>
    <div className="rh-result" role="status" data-testid="loss-result" data-blocked={!available.length}>
      <strong>{available.length ? "Possible ways in" : "No way in under these assumptions"}</strong>
      {lost.allCopies ? <p>You need the encrypted data. Credentials alone cannot recreate it.</p>
        : available.length ? <ul>{available.map(w => <li key={w.kind}>{describeWayIn(w)}</li>)}</ul>
        : <p>None of the original access methods has everything it needs.</p>}
      {shares && !lost.allCopies && <p>{shares.count - lost.missingShares} distinct shares remain. The threshold is {shares.threshold}.</p>}
    </div>
    <Button size="sm" type="button" variant="ghost" onClick={() => setLost(noLosses)}>Reset scenario</Button>
  </details>;
}

function CopyAssistant({plan, record, digest, bytes}: {
  plan: CopyPlan; record:(event:CopyEvent) => void; digest:string; bytes:number;
}) {
  const {operationToken, isCurrentOperation} = useEncryptorContext();
  const [reading, setReading] = useState<SpareSlot | null>(null);
  const [progress, setProgress] = useState(0);
  const generation = useRef(0);
  const first = useRef<HTMLInputElement>(null);
  const second = useRef<HTMLInputElement>(null);
  useLayoutEffect(() => () => { generation.current++; }, [digest]);
  async function compare(slot: SpareSlot, file: File) {
    const id = ++generation.current;
    const token = operationToken();
    const current = () => generation.current === id && isCurrentOperation(token);
    setReading(slot);
    setProgress(0);
    record({type:"compare",slot,result:"unchecked"});
    try {
      const same = file.size === bytes && await matches(file, digest, current, setProgress);
      if (current()) record({type:"compare",slot,result:same ? "match" : "different"});
    } catch {
      if (current()) record({type:"compare",slot,result:"failed"});
    } finally {
      if (id === generation.current) setReading(null);
    }
  }
  const done = bothMatch(plan);
  const status = {unchecked:"Unchecked", match:"Bytes match", different:"Different file", failed:"Cannot read file"};
  const facts = Object.keys(storageQuestions) as StorageFact[];
  return <div className="rh-copies">
    <h3>3-2-1 backup plan</h3>
    <p>Keep the verified file. Copy it to two more locations, then select each spare from where you saved it.</p>
    {(["first","second"] as const).map((slot,i) => {
      const input = i ? second : first;
      return <div key={slot} className="rh-slot" data-result={plan[slot]}>
        <input hidden type="file" ref={input} aria-label={`Spare ${i+1} file`} data-testid={`plan-spare-${i+1}`}
          onChange={e => {
            const file = e.currentTarget.files?.[0];
            e.currentTarget.value = "";
            if (file) void compare(slot,file);
          }}/>
        <Button type="button" size="sm" variant="outline" disabled={!!reading} onClick={() => input.current?.click()}>
          <HardDrive size={16} aria-hidden="true"/>Check spare {i+1}
        </Button>
        <span role="status">{reading === slot ? `Checking ${progress}%` : status[plan[slot]]}</span>
      </div>;
    })}
    {["different","failed"].some(x => x === plan.first || x === plan.second) &&
      <p className="text-warning">Keep your original. Select another copy or create a fresh spare.</p>}
    <p>Selecting the original twice also gives two matches. Keep one copy disconnected and any key file separate.</p>
    <fieldset disabled={!done}>
      <legend>Confirm storage yourself</legend>
      {facts.map(fact => <label key={fact}><input type="checkbox" checked={plan[fact]}
        onChange={e => record({type:"confirm",fact,checked:e.target.checked})}/>{storageQuestions[fact]}</label>)}
    </fieldset>
    <p role="status" data-testid="storage-result">{done && facts.every(f => plan[f])
      ? "Storage confirmed by you for this session." : done ? "Two byte matches. Storage unconfirmed." : "Compare both spares before confirming storage."}</p>
  </div>;
}

export function RecoveryHealth() {
  const {workflow, dispatchWorkflow, createdDigest, receipt, rehearsal} = useEncryptorContext();
  if (workflow.phase !== "created" || !receipt || !createdDigest) return null;
  const {verified, sealed, job, copies = emptyPlan} = workflow;
  const fromFile = verified.some(v => v.fromFile);
  const methods = sealed.waysIn.map(way => {
    const how = way.kind === "password" ? "passphrase" : way.kind === "password-and-shares" ? "passphrase-and-shares" : way.kind;
    const tested = verified.some(v => v.how === how) || ("threshold" in way && rehearsal.kind === "ok");
    return {way,tested};
  });
  const tested = methods.filter(m => m.tested).length;
  const compared = [copies.first,copies.second].filter(s => s === "match").length;
  const problem = [copies.first,copies.second].some(s => s === "different" || s === "failed");
  const stages = [
    {label:"Encrypted", detail:"Created", done:true, icon:ShieldCheck},
    {label:"Saved file", detail:fromFile ? "Verified" : "Unchecked", done:fromFile, icon:FileCheck2},
    {label:"Spares", detail:problem ? "Check failed" : `${compared} of 2 matched`, done:bothMatch(copies), icon:problem ? TriangleAlert : HardDrive},
  ];
  return <section className="rh-panel" aria-labelledby="health-heading" data-testid="backup-health" key={`${job}-${workflow.planVersion ?? 0}`}>
    <div className="rh-summary">
      <p className="rh-eyebrow">THIS SESSION</p>
      <h2 id="health-heading" tabIndex={-1}>Backup health</h2>
      <ol className="rh-circuit" aria-live="polite" aria-label="Checks on this backup">
        {stages.map(({label,detail,done,icon:Icon}) => <li key={label} data-done={done} data-error={label === "Spares" && problem}>
          <span><Icon size={21} aria-hidden="true"/></span><strong>{label}</strong><small>{detail}</small>
        </li>)}
      </ol>
      <h3>Access methods · {tested} of {methods.length} tested</h3>
      <ul className="rh-methods">
        {methods.map(({way,tested}) => <li key={way.kind}>
          {tested ? <Check size={16} className="text-success" aria-hidden="true"/> : <CircleDashed size={16} aria-hidden="true"/>}
          <span>{describeWayIn(way)}</span><small>{tested ? "Tested" : "Untested"}</small>
        </li>)}
      </ul>
      <p>Verification checks that a backup opens. Test a full restore separately in a fresh session.</p>
      <LossSimulator ways={sealed.waysIn}/>
    </div>
    {fromFile ? <CopyAssistant digest={createdDigest} bytes={receipt.bytes} plan={copies}
      record={event => dispatchWorkflow({type:"copy-plan", job, event})}/>
      : <div className="rh-copies">
        <h3>Check the saved file first</h3>
        <p>Open the downloaded binary .keym file in Decrypt and use Verify only. Once it matches, you can check two spares and plan where to keep them.</p>
      </div>}
  </section>;
}
