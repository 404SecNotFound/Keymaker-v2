"use client";

import { useLayoutEffect } from "react";
import { portable } from "@/lib/portable";

// The hosted page's controllerchange handler reads a single presence flag.
// Several panels can hold work at once. A panel clearing its own state must
// not release another panel's hold. Never store the contents or their kind.
let active = 0;

export function useUpdateHold(needed: boolean) {
  useLayoutEffect(() => {
    if (portable || !needed) return;
    const root = document.documentElement;
    if (++active === 1) root.setAttribute("data-keymaker-holding", "");
    return () => {
      if (--active === 0) root.removeAttribute("data-keymaker-holding");
    };
  }, [needed]);
}

// Ask only while the page holds unique output or an active operation.
// The browser owns the prompt and can suppress it. Never wipe here, since
// cancelling a navigation must leave the backup available to save.
export function useLeaveWarning(needed: boolean) {
  useLayoutEffect(() => {
    if (!needed) return;
    const warn = (event: BeforeUnloadEvent) => {
      event.preventDefault();
      event.returnValue = true;
    };
    window.addEventListener("beforeunload", warn);
    return () => window.removeEventListener("beforeunload", warn);
  }, [needed]);
}
