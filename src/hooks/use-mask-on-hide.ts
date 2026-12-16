"use client";

import { useEffectEvent, useLayoutEffect } from "react";
import { flushSync } from "react-dom";

// Commit the masking before the event returns. A browser may suspend the
// page immediately afterwards. An OS snapshot can still precede the event.
export function useMaskOnHide(mask: () => void) {
  const conceal = useEffectEvent(mask);
  useLayoutEffect(() => {
    const hide = () => flushSync(() => conceal());
    const visibility = () => {
      if (document.hidden || document.visibilityState === "hidden") hide();
    };
    document.addEventListener("visibilitychange", visibility);
    document.addEventListener("freeze", hide);
    window.addEventListener("pagehide", hide);
    return () => {
      document.removeEventListener("visibilitychange", visibility);
      document.removeEventListener("freeze", hide);
      window.removeEventListener("pagehide", hide);
    };
  }, []);
}
