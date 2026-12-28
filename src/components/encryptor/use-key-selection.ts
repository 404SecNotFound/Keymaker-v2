"use client";

import { useCallback, useState } from "react";
import { secureErase } from "@/lib/keymaker-crypto";
import { isGeneratedKeyFile } from "./shared";

type Check = "pending" | "reading" | "different" | "failed" | "matched";
interface Selection { file: File | null; check: Check | null }

// Keep the generated snapshot as the encryption input. A disk file could
// change between confirmation and encryption. Never retain the comparison file.
async function compareKey(original: File, saved: File) {
  if (saved.size !== original.size) return false;
  const copy = new Uint8Array(await saved.arrayBuffer());
  try {
    const expected = new Uint8Array(await original.arrayBuffer());
    try {
      if (expected.length !== original.size || copy.length !== expected.length) return false;
      let diff = 0;
      for (let i = 0; i < copy.length; i++) diff |= copy[i]! ^ expected[i]!;
      return diff === 0;
    } finally {
      secureErase(expected);
    }
  } finally {
    secureErase(copy);
  }
}

export function useKeySelection() {
  const [selection, setSelection] = useState<Selection>({file:null, check:null});
  const setKeyFile = useCallback((file: File | null) => {
    setSelection({file, check:isGeneratedKeyFile(file) ? "pending" : null});
  }, []);
  const confirmKeyFile = async (saved: File) => {
    const {file, check} = selection;
    if (!file || !check || check === "matched" || check === "reading") return;
    // Identity checks also discard a late read after wipe, removal or regeneration.
    const reading: Selection = {file, check:"reading"};
    setSelection(current => current === selection ? reading : current);
    let verdict: Check;
    try {
      verdict = await compareKey(file, saved) ? "matched" : "different";
    } catch {
      verdict = "failed";
    }
    setSelection(current => current === reading ? {file, check:verdict} : current);
  };
  return {keyFile:selection.file, setKeyFile, keyCheck:selection.check, confirmKeyFile};
}
