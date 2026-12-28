// Non-secret session evidence. The simulation never submits a workflow event.
import type { WayIn } from "./access-policy";

export interface Losses {
  allCopies: boolean;
  password: boolean;
  keyFile: boolean;
  passkey: boolean;
  missingShares: number;
}

export const noLosses: Losses = {
  allCopies:false, password:false, keyFile:false, passkey:false, missingShares:0,
};

export function remainingWays(ways: readonly WayIn[], lost: Losses): WayIn[] {
  if (lost.allCopies) return [];
  return ways.filter(way => {
    if (way.kind === "passkey") return !lost.passkey;
    if ("keyFile" in way && (lost.password || (way.keyFile && lost.keyFile))) return false;
    if ("threshold" in way) return way.count - lost.missingShares >= way.threshold;
    return true;
  });
}

export type SpareResult = "unchecked" | "match" | "different" | "failed";
export type SpareSlot = "first" | "second";
export const storageQuestions = {
  separate: "I kept three separate copies, including the original.",
  media: "I used at least two types of storage.",
  offsite: "I keep one copy offsite.",
};
export type StorageFact = keyof typeof storageQuestions;
export interface CopyPlan extends Record<SpareSlot, SpareResult>, Record<StorageFact, boolean> {}
const unconfirmed = {separate:false, media:false, offsite:false};
export const emptyPlan: CopyPlan = {first:"unchecked", second:"unchecked", ...unconfirmed};
export const bothMatch = (plan: CopyPlan) => plan.first === "match" && plan.second === "match";

export type CopyEvent =
  | {type:"compare"; slot:SpareSlot; result:SpareResult}
  | {type:"confirm"; fact:StorageFact; checked:boolean};

export function updatePlan(plan: CopyPlan, event: CopyEvent): CopyPlan {
  if (event.type === "compare") {
    // No locations or file identities are available. A new selection
    // invalidates every assertion about the previous set of copies.
    return {...plan, [event.slot]:event.result, ...unconfirmed};
  }
  return bothMatch(plan) ? {...plan, [event.fact]:event.checked} : plan;
}
