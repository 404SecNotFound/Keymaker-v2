// First parser-blocking script, immediately after the policy and charset.
// This is an extra check on the layout. Only an external check can establish
// that the document, its CSP and this script are the intended ones.
declare const __OFFLINE_SHELL_SHA256__: string;
declare const __OFFLINE_SOURCE__: string;
const entry = document.currentScript;
let unexpected = false;
document.addEventListener("beforescriptexecute", event => {
  event.preventDefault();
  unexpected = true;
}, true);

// Firefox 159 allowed a local sibling script and did not cancel it via
// the Firefox 142 event. DOMContentLoaded alone is too late to stop it.
// While this classic inline script is parsing, make the remaining bytes
// inert raw text through EOF. Write ONE fixed opener, never file data.
// The build forbids a closing noscript tag. A missing capture fails closed.
document.write("<noscript id=offline-shell>");

document.addEventListener("DOMContentLoaded", async () => {
  const shell = document.getElementById("offline-shell");
  const raw = shell?.textContent ?? "";
  const intact = !unexpected && entry && !entry.hasAttribute("src") &&
    entry.parentNode === document.head && document.scripts.length === 1 &&
    document.scripts[0] === entry && shell?.localName === "noscript" &&
    shell.previousSibling === entry && !shell.nextSibling && !document.body.hasChildNodes();
  const root = document.createElement("div");
  root.id = "root";
  const status = document.createElement("p");
  status.setAttribute("role", "status");
  status.className = "p-6";
  status.textContent = "Checking the offline app…";
  root.append(status);
  document.body.replaceChildren(root);
  const refuse = (reason: string) => {
    status.setAttribute("role", "alert");
    status.textContent = reason;
  };
  if (window.self !== window.top || location.protocol !== "file:") {
    refuse("Open keymaker.html directly as a local file in its own window.");
    return;
  }
  const changed = "Unexpected scripts or changes in this file. Do not enter anything. Check your copy independently.";
  if (!intact || !shell || !raw) {
    refuse(changed);
    return;
  }
  try {
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(raw));
    const hex = Array.from(new Uint8Array(digest), n => n.toString(16).padStart(2, "0")).join("");
    if (hex !== __OFFLINE_SHELL_SHA256__) {
      refuse(changed);
      return;
    }
    // Never reparse captured text as HTML. Restore only the checked CSS
    // and fixed presentation metadata before starting the app.
    const styleText = /<style>([\s\S]+?)<\/style>/.exec(raw)?.[1];
    if (!styleText) return refuse(changed);
    shell.remove();
    for (const [name, content] of [
      ["keymaker-offline", __OFFLINE_SOURCE__],
      ["referrer", "no-referrer"],
      ["viewport", "width=device-width, initial-scale=1"],
      ["theme-color", "#090a0c"],
    ] as const) {
      const meta = document.createElement("meta");
      meta.name = name;
      meta.content = content;
      document.head.append(meta);
    }
    document.title = "Keymaker Offline · Local prototype";
    const style = document.createElement("style");
    style.textContent = styleText;
    document.head.append(style);
    document.body.className = "font-body antialiased";
    const { start } = await import("./main");
    await start();
  } catch {
    refuse("Keymaker Offline could not start. Check the file and reopen it in a desktop browser.");
  }
}, { once: true });

export {};
