import type { ReactNode, RefObject } from "react";
import { AudioLines } from "lucide-react";
import { CryptoCircuit } from "./crypto-circuit";
import type { FilePickerHandle } from "./shared-ui";

export interface CircuitProbe {
  name: string;
  detail: string;
  spec: string;
  pin: string;
}

export type CircuitMode = "encrypt" | "verify" | "decrypt" | "overview" | "sample";
export type CircuitLight = "idle" | "active" | "done";
interface CircuitProps {
  probes: CircuitProbe[];
  stage: number;
  select?: (index: number) => void;
  lights?: CircuitLight[];
  description?: Pick<CircuitProbe, "name" | "detail" | "spec">;
  mode: CircuitMode;
  status: string;
  moving: boolean;
  children?: ReactNode;
  pickerRef?: RefObject<FilePickerHandle | null> | null;
}

export function CircuitPanel({ probes, stage, select, mode, status, moving, children, pickerRef, lights, description }: CircuitProps) {
  const selected = description ?? probes[stage]!;
  return <div className="kc-panel" data-mode={mode}>
    <div className="kc-status"><AudioLines size={16} aria-hidden="true"/>{status}</div>
    <CryptoCircuit stage={stage} running={moving}
      lights={lights ?? probes.map((_, i) => stage === i ? "active" : "idle")} mode={mode} probes={probes} select={select} pickerRef={pickerRef ?? null}/>
    {children}
    <div className="kc-detail" aria-live={mode === "sample" ? "polite" : "off"} aria-atomic="true">
      <div key={selected.name}><strong>{selected.name}</strong><span className="kc-spec">{selected.spec}</span></div>
      <p key={selected.detail}>{selected.detail}</p>
    </div>
  </div>;
}
