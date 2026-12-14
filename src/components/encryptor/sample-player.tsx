"use client";

import { useCallback, useEffect, useState } from "react";
import { ChevronDown, Pause, Play, RotateCcw } from "lucide-react";
import { inspectKeym2Head } from "@/lib/keym-v2";
import { containerFields, FieldDetail } from "../container-fields";
import { CircuitPanel } from "./circuit-panel";
import sample from "./itinerary-sample.json";

const chapters = [
  { name: "Derive slot key", start: 0, text: "Argon2id mixes the sample passphrase and salt across four lanes, using 64 MiB over three passes." },
  { name: "Wrap master key", start: 6, text: "The slot key wraps a copy of the master key. The access slot stores that copy and its authentication tag." },
  { name: "Encrypt payload", start: 10.5, text: "Keys derived from the master key protect the 32-byte itinerary. AES-GCM adds a 16-byte authentication tag." },
  { name: "Assemble container", start: 15.5, text: "The core header, slot count, table MAC, access slot and encrypted payload fit together in a 201-byte KEYM v3 file." },
];
const specs = ["Argon2id · 64 MiB", "256-bit master key", "AES-256-GCM", "KEYM v3 · 201 bytes"];
const sampleProbes = chapters.map((chapter, i) => ({
  name: chapter.name, detail: chapter.text, spec: specs[i]!, pin: ["Argon2id", "256-bit key", "AES-256-GCM", "KEYM v3"][i]!,
}));
const duration = 20;
const copies = [sample.original, sample.revised].map(hex =>
  Uint8Array.from(hex.match(/../g)!, pair => Number.parseInt(pair, 16))
);
const layouts = copies.map(bytes => containerFields(inspectKeym2Head(bytes, bytes.length), bytes.length));
const fields = layouts[0]!;
const windows = copies.map((bytes, index) => ({ label: index === 0 ? "Original" : "Revised", bytes }));

function SampleComparison() {
  const [fieldId, select] = useState("slot-0");
  const [copy, setCopy] = useState(0);
  const [pass, setPass] = useState(0);
  const field = fields.find(item => item.id === fieldId)!;
  const revisedField = layouts[1]!.find(item => item.id === fieldId)!;
  const before = copies[0]!.subarray(field.start, field.end);
  const after = copies[1]!.subarray(revisedField.start, revisedField.end);
  const equal = before.length === after.length && before.every((byte, i) => byte === after[i]);

  return <details className="kf-details"><summary>Compare a sample passphrase change<ChevronDown size={16} aria-hidden="true"/></summary>
    <p>The revised copy wraps the same master key with a new passphrase. The access slot and its table MAC change.</p>
    <div className="kf-sample-layers" role="group" aria-label="Compare container layers">
      {[
        { id: "mac", name: "Table MAC", state: "Recomputed" },
        { id: "slot-0", name: "Access slot", state: "Rewrapped" },
        { id: "payload", name: "Payload", state: "Unchanged" },
      ].map(layer => <button key={layer.id} type="button" aria-pressed={fieldId === layer.id}
        onClick={() => select(layer.id)}>
        <i aria-hidden="true"/><span>{layer.name}</span><small>{layer.state}</small>
      </button>)}
    </div>
    <FieldDetail fields={fields} selectedId={fieldId} select={select} windows={windows}/>
    <p><strong>{equal ? `All ${before.length} bytes match.` : "The two copies differ in this field."}</strong></p>
    {fieldId === "payload" && <p className="kf-field-hex">Encrypted payload SHA-256<br/><code>{sample.payloadDigest}</code></p>}
    <fieldset className="kf-sample-check"><legend>Reference unlock results</legend>
      <p>Explore the four checks recorded with the public test passphrases.</p>
      <label>Sample copy<select value={copy} onChange={e => setCopy(Number(e.target.value))}>
        <option value={0}>Original copy</option><option value={1}>Revised copy</option>
      </select></label>
      <label>Sample passphrase<select value={pass} onChange={e => setPass(Number(e.target.value))}>
        <option value={0}>Original passphrase</option><option value={1}>New passphrase</option>
      </select></label>
      <p role="status">{sample.unlockResults[copy]![pass]
        ? "The reference reader opened this copy."
        : "The reference reader rejected this passphrase."}</p>
    </fieldset>
  </details>;
}

export default function SamplePlayer() {
  const [position, setPosition] = useState(0);
  const [playing, setPlaying] = useState(false);
  const [origin, setOrigin] = useState(0);
  const chapter = chapters.reduce((current, item, index) => position >= item.start ? index : current, 0);
  const selected = chapters[chapter]!;

  useEffect(() => {
    if (!playing) return;
    const motion = matchMedia("(prefers-reduced-motion: reduce)");
    const pause = () => setPlaying(false);
    const visibility = () => { if (document.hidden) pause(); };
    const start = performance.now();
    const clock = window.setInterval(() => {
      const next = Math.min(duration, origin + (performance.now() - start) / 1000);
      setPosition(next);
      if (next >= duration) pause();
    }, 200);
    motion.addEventListener("change", pause);
    document.addEventListener("visibilitychange", visibility);
    return () => {
      clearInterval(clock);
      motion.removeEventListener("change", pause);
      document.removeEventListener("visibilitychange", visibility);
    };
  }, [playing, origin]);

  const seek = useCallback((value: number) => {
    setPlaying(false);
    setPosition(value);
  }, []);
  const seekChapter = useCallback((index: number) => seek(chapters[index]!.start), [seek]);

  function togglePlayback() {
    if (playing) { setPlaying(false); return; }
    const start = position >= duration ? 0 : position;
    setOrigin(start);
    setPosition(start);
    setPlaying(true);
  }

  const PlaybackIcon = playing ? Pause : position >= duration ? RotateCcw : Play;
  return <div className="kf-trace">
    <CircuitPanel probes={sampleProbes} stage={chapter} select={seekChapter}
      mode="sample" status="Public sample · itinerary.txt" moving={playing}>
    <div className="kf-playback">
      <button type="button" onClick={togglePlayback}>
        <PlaybackIcon size={14} aria-hidden="true"/>
        {playing ? "Pause sample" : position >= duration ? "Replay sample" : "Play sample"}
      </button>
      <input type="range" min={0} max={duration} step={0.5} value={position} aria-label="Trace position"
        aria-valuetext={`Chapter ${chapter + 1} of 4, ${selected.name}, ${Math.floor(position)} of 20 seconds`}
        onChange={event => seek(event.target.valueAsNumber)}/>
      <span aria-hidden="true">{Math.floor(position)} / 20 s</span>
    </div>
    </CircuitPanel>
    <SampleComparison/>
  </div>;
}
