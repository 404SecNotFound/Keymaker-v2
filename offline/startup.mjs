// Playwright-only controls. Leave the staged HTML and its policy intact.
// Exercise the real page and embedded worker, modifying one result in memory.
import assert from "node:assert/strict";

function instrument(mode, realm) {
  const subtle = self.crypto.subtle;
  if (mode === "hold") {
    const original = subtle.importKey.bind(subtle);
    let held = false;
    subtle.importKey = async (...args) => {
      if (!held && args[2] === "HKDF") {
        held = true;
        await new Promise(resolve => {
          if (realm === "page") {
            window.releaseCheck = resolve;
          } else {
            const channel = new MessageChannel();
            channel.port1.onmessage = () => { channel.port1.close(); resolve(); };
            self.postMessage({ held: true }, [channel.port2]);
          }
        });
      }
      return original(...args);
    };
  } else if (mode === "seal") {
    const encrypt = subtle.encrypt.bind(subtle);
    subtle.encrypt = async (...args) => {
      const bytes = await encrypt(...args);
      if (args[0].name === "AES-GCM") new Uint8Array(bytes)[0] ^= 1;
      return bytes;
    };
  } else if (mode === "tag") {
    const decrypt = subtle.decrypt.bind(subtle);
    subtle.decrypt = async (...args) => {
      try { return await decrypt(...args); }
      catch (e) {
        if (args[0].name === "AES-GCM") return new ArrayBuffer(0);
        throw e;
      }
    };
  }
}

function setup({mode, realm, prefix}) {
  // Remember even a short-lived mount of the real controls on a refusal.
  window.mounted = false;
  const controls = "input,textarea,button,[data-testid=self-test-gate]";
  new MutationObserver(changes => {
    for (const change of changes) for (const node of change.addedNodes) {
      if (node.matches?.(controls) || node.querySelector?.(controls)) window.mounted = true;
    }
  }).observe(document, { childList: true, subtree: true });
  window.requestsToWorker = [];
  window.Worker = class extends Worker {
    constructor(url, options) {
      super(url, options);
      this.addEventListener("message", event => {
        if (event.data.held) {
          event.stopImmediatePropagation();
          window.releaseCheck = () => event.ports[0].postMessage("resume");
        } else if (event.data.op === "ping") {
          if (mode === "duplicate") event.data.selfTest.ran[0] = event.data.selfTest.ran[1];
          if (mode === "missing") delete event.data.selfTest;
        }
      });
    }
    postMessage(message, ...rest) {
      window.requestsToWorker.push(message.op);
      return super.postMessage(message, ...rest);
    }
  };
  if (realm === "worker" || mode === "hold") {
    const create = URL.createObjectURL.bind(URL);
    URL.createObjectURL = blob => blob.type === "text/javascript"
      ? create(new Blob([prefix, blob], {type: blob.type})) : create(blob);
  }
}

function inject(mode, realm) {
  const run = target => `(${instrument})(${JSON.stringify(mode)},${JSON.stringify(target)});\n`;
  const prefix = run("worker");
  return {content: `(${setup})(${JSON.stringify({mode, realm, prefix})});` + (realm === "page" ? run("page") : "")};
}

export async function checkStartup(start) {
  const passed = [];
  const state = p => p.evaluate(() => ({
    mounted: window.mounted, requests: window.requestsToWorker, violations: window.observed.violations,
  }));
  // Pause the actual HKDF import, first in the page, then in the worker.
  const held = await start("reduce", inject("hold", "page"));
  for (const realm of ["page", "worker"]) {
    await held.waitForFunction(() => !!window.releaseCheck);
    await held.getByRole("status").filter({hasText:"Checking the offline app"}).waitFor();
    assert.deepEqual(await state(held), {mounted:false, requests:realm === "page" ? [] : ["ping"], violations:[]});
    await held.evaluate(() => { const release = window.releaseCheck; delete window.releaseCheck; release(); });
    passed.push("held " + realm);
  }
  await held.locator('[data-self-test="passed"]').waitFor();
  await held.locator("#encrypt-file").waitFor({state:"attached"});
  assert.equal((await state(held)).mounted, true);
  await held.context().close();
  for (const [mode, realm, reason] of [
    ["seal", "page", "encrypted to different bytes"],
    ["seal", "worker", "encrypted to different bytes"],
    ["tag", "page", "accepted altered tag"],
    ["tag", "worker", "accepted altered tag"],
    ["duplicate", "worker", "unknown or repeated check"],
    ["missing", "worker", "did not report a self-test"],
  ]) {
    const p = await start("reduce", inject(mode, realm));
    const alert = p.getByTestId("self-test-refusal");
    await alert.waitFor();
    assert.equal(await alert.getAttribute("role"), "alert");
    assert.equal(await alert.getAttribute("data-failed-realm"), realm);
    const check = mode === "seal" || mode === "tag" ? "aes256gcm-nist-cavp" : "worker-self-test";
    assert.equal(await alert.getAttribute("data-failed-check"), check);
    assert.ok((await alert.innerText()).includes(reason));
    assert.deepEqual(await state(p), {mounted:false, requests:realm === "page" ? [] : ["ping"], violations:[]});
    await p.context().close();
    passed.push(mode + " " + realm);
  }
  return passed;
}
