// The only executable in the file is an inline classic script at the start
// of <head>. Install the guard synchronously, before parsing any app markup.
// Firefox 142 allowed a referenced local file despite the hash-only policy.
// This Gecko event is supplemental. Other engines still enforce the CSP.
// Neither can authenticate a replaced file. Check its digest before opening.
const entry = document.currentScript;
let unexpected = false;
document.addEventListener("beforescriptexecute", event => {
  event.preventDefault();
  unexpected = true;
}, true);

// Delay evaluation of React, the worker client and all inputs until the
// complete document is available for the independent structural check.
// esbuild embeds this module in the same hashed script.
document.addEventListener("DOMContentLoaded", async () => {
  const status = document.querySelector("#root > p");
  const refuse = (reason: string) => {
    if (!status) return;
    status.setAttribute("role", "alert");
    status.textContent = reason;
  };
  if (window.self !== window.top || location.protocol !== "file:") {
    refuse("Open keymaker.html directly as a local file in its own window.");
    return;
  }
  if (unexpected || !entry || entry.hasAttribute("src") || entry.parentNode !== document.head ||
      document.scripts.length !== 1 || document.scripts[0] !== entry) {
    refuse("Unexpected scripts in this file. Do not enter anything. Check your copy independently.");
    return;
  }
  try {
    const { start } = await import("./main");
    await start();
  } catch {
    refuse("Keymaker Offline could not start. Check the file and reopen it in a desktop browser.");
  }
}, { once: true });

export {};
