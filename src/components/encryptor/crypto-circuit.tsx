"use client";

import { asset } from "@/lib/portable";

import { memo, useId, type RefObject } from "react";
import { Check, FileCheck2, LockKeyhole, AlertTriangle, KeyRound, Layers3, ScanLine, ShieldCheck, Fingerprint, Binary } from "lucide-react";
import { BASE_PATH } from "./shared";
import type { FilePickerHandle } from "./shared-ui";
import type { CircuitMode, CircuitProbe, CircuitLight } from "./circuit-panel";
import { VerifiedSeal } from "./verified-seal";

// Coordinates follow the four etched buses and vertical contacts on the
// 1536 × 1024 board. The live operation powers each bus. The motion along
// it illustrates current, not byte counts or elapsed work.
const paths = [
  {
    bus: "M0 283 322 489 349 490 447 553",
    vias: "M486 620 483 471 476 317M503 619 499 467 494 328",
    rail: "M414 233 756 47H782M430 469 598 380 749 462",
    lead: "M215 190H343L480 327",
    contact: [480, 327],
    icon: Fingerprint, readIcon: ScanLine,
  },
  {
    bus: "M1536 275 1156 512 1129 513 1060 554",
    vias: "M1016 615 1019 475 1023 325M995 625 998 467 1000 342",
    rail: "M782 47 1100 230M749 462 913 378 1078 471",
    lead: "M1320 190H1186L1036 318",
    contact: [1036, 318],
    icon: KeyRound, readIcon: KeyRound,
  },
  {
    bus: "M0 974 321 790 405 792 453 765",
    vias: "M730 761 730 650 732 448M751 780 750 660 749 459",
    rail: "M414 233 735 415H765M430 469 753 642M404 620V675L738 860H765",
    lead: "M214 823H385L541 668",
    contact: [541, 668],
    icon: Binary, readIcon: ShieldCheck,
  },
  {
    bus: "M1083 776 1118 795 1195 794 1536 999",
    vias: "M771 759 770 649 764 452M1030 627 1034 473 1040 320",
    rail: "M1100 230 765 415M1078 471 753 642M765 860 1102 676V619",
    lead: "M1323 823H1160L1001 664",
    contact: [1001, 664],
    icon: Layers3, readIcon: FileCheck2,
  },
] as const;

const edge = "M414 233 756 47H782L1100 230 765 415H735Z";
const keyhole = "M725 216C665 194 687 139 763 139C835 139 862 191 800 216L833 308H685Z";
const silicon = "M430 469 598 380 749 462 913 378 1078 471 753 642Z";

interface CircuitProps {
  probes: CircuitProbe[];
  stage: number;
  running: boolean;
  mode: CircuitMode;
  lights: CircuitLight[];
  select?: ((index: number) => void) | undefined;
  pickerRef?: RefObject<FilePickerHandle | null> | null;
}

export const CryptoCircuit = memo(function CryptoCircuit({ stage, running, mode, select, probes, pickerRef, lights }: CircuitProps) {
  const reading = mode === "verify" || mode === "decrypt";
  // The reader leaves Compare copy idle for a standalone authentication.
  const matched = mode === "verify" && lights.length === paths.length && lights.every(light => light === "done");
  const sheen = useId();
  const surface = useId();
  return (
    <div className="kc-board" data-stage={stage} data-active={lights.includes("active")} data-running={running} data-reading={reading}
      onDragOver={event => { if (pickerRef) event.preventDefault(); }}
      onDrop={event => pickerRef?.current?.drop(event)}>
      <div className="kc-hardware" aria-hidden="true">
        <img src={asset(BASE_PATH, "art-circuit.webp")} alt="" width="1536" height="1024" fetchPriority="high"/>
        <svg viewBox="0 0 1536 1024" fill="none">
          <defs>
            <clipPath id={surface}><path d={edge}/></clipPath>
            <linearGradient id={sheen}>
              <stop stopColor="#60bdff" stopOpacity="0"/>
              <stop offset=".45" stopColor="#98d9ff" stopOpacity=".14"/>
              <stop offset=".62" stopColor="#dbf4ff" stopOpacity=".36"/>
              <stop offset=".66" stopColor="#77c5ff" stopOpacity=".08"/>
              <stop offset="1" stopColor="#60bdff" stopOpacity="0"/>
            </linearGradient>
          </defs>
          <g clipPath={`url(#${surface})`}>
            <path className="kc-sheen" d="M70 0h255L75 430h-255Z" fill={`url(#${sheen})`}/>
          </g>
          {mode !== "sample" && <>
            {/* These rails show file arrival and the final verdict only.
                They never advance a writer or verification stage. */}
            <path className="kc-breath" d={silicon} />
            <g className="kc-entry">
              <path pathLength="100" d="M0 283 322 489 349 490 447 553 598 470 752 552"/>
              <path pathLength="100" d="M0 974 321 790 405 792 453 765 728 607 752 552"/>
            </g>
            {!reading && <g className="kc-echo">
              <path d={edge}/><path d={edge}/><path d={edge}/>
            </g>}
          </>}
          {paths.map((path, index) => (
            <g key={path.bus} className="kc-traces" data-state={lights[index]} data-lit={lights[index] === "active"}>
              {mode !== "sample" && lights[index] !== "idle" && <>
                <path className="kc-rail" d={`${path.bus} ${path.vias} ${path.rail}`}/>
                <path className="kc-surge" d={path.rail} pathLength="100"/>
              </>}
              {lights[index] === "active" && <path className="kc-packet kc-halo" pathLength="100" d={path.bus}/>}
              <path className="kc-packet" pathLength="100" d={path.bus}/>
              <path className="kc-packet kc-return" pathLength="100" d={path.bus} transform={`translate(0 ${index < 2 ? 16 : -16})`}/>
              <path className="kc-packet kc-vias" pathLength="100" d={path.vias}/>
            </g>
          ))}
          <g className="kc-window" key={stage}>
            {stage === 0 && Array.from({ length: 4 }, (_, i) =>
              <path key={i} className="kc-lane" pathLength="100"
                d={`M${555 + i * 25} ${456 - i * 13}l197 107 205 -108`} style={{ animationDelay: `-${i * .27}s` }}/>)}
            {lights[1] === "done" && !reading && <path d={keyhole} className="kc-key-lit"/>}
            {lights[1] === "active" && <>
              <path d={edge} className="kc-glass" pathLength="100"/>
              <path d={keyhole} className="kc-keyhole" pathLength="100"/>
            </>}
            {stage === 2 && <g transform="matrix(1 .54 -1 .54 751 485)">
              {Array.from({ length: 36 }, (_, i) =>
                <rect key={i} x={(i % 6) * 14 - 42} y={Math.floor(i / 6) * 14 - 42}
                  width="11" height="11" rx="1" fill="#c3f8ff" className="kc-bit"
                  style={{ animationDelay: `-${(i * 23 % 37) / 20}s` }}/>)}
            </g>}
            {(stage === 3 || lights.every(light => light === "done")) && <><path className="kc-glass" d={silicon} pathLength="100"/>
              <path className="kc-glass" d={edge} pathLength="100"/>
              <path className="kc-glass" d="M404 620V675L738 860H765L1102 676V619" pathLength="100"/>
            </>}
          </g>
        </svg>
        {matched && <VerifiedSeal running={running}/>}
      </div>
      {mode !== "sample" && <>
        <div className="kc-sealed" aria-hidden="true"><LockKeyhole size={26}/></div>
        <div className="kc-caution" aria-hidden="true"><AlertTriangle size={26}/></div>
      </>}
      <svg className="kc-leads" viewBox="0 0 1536 1024" fill="none" aria-hidden="true">
        {paths.map(({ lead, contact: [x, y] }, i) => <g key={lead} data-state={lights[i]} data-lit={lights[i] === "active"}>
          <path d={lead} pathLength="1"/>
          <circle cx={x} cy={y} r="14"/>
          <circle cx={x} cy={y} r="5" fill="currentColor"/>
        </g>)}
      </svg>
      <div className="kc-probes" role={select ? "group" : "list"} aria-label={select ? "Encryption chapters" : "Automatic circuit activity"}>
        {paths.map((path, i) => {
          const item = probes[i]!;
          const Icon = lights[i] === "done" ? Check : reading ? path.readIcon : path.icon;
          const label = <>
            <Icon size={16} aria-hidden="true"/>
            <span>{select && <span className="sr-only">{i + 1}. </span>}
              {item.name}<small>{item.pin}</small>
            </span>
          </>;
          return select
            ? <button key={i} type="button" className="kc-probe" aria-pressed={stage === i}
                onClick={() => select(i)}>{label}</button>
            : <div key={i} role="listitem" className="kc-probe" data-state={lights[i]}>
                {label}<span className="sr-only">{lights[i] === "done" ? "Complete" : lights[i] === "active" ? "In progress" : ""}</span>
              </div>;
        })}
      </div>
    </div>
  );
});
