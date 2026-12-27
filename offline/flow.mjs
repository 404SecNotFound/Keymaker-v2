// Real browser downloads and local crypto. Faults are injected only in
// separate startup controls, never in the backup or recovery sessions.
import { engines, webkit } from "./engines.mjs";
import { checkStartup } from "./startup.mjs";
import published from "../tests/primitive-vectors.cjs";
import { readFileSync, writeFileSync, mkdirSync, mkdtempSync, rmSync, copyFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import assert from "node:assert/strict";
import { readRegular } from "./release.mjs";
import { sha, check } from "./gates.mjs";
const base = resolve("offline/evidence");
const html = readFileSync("offline/dist/keymaker.html", "utf8");
const build = check(html, readFileSync("public/crypto-worker.js","utf8"));
assert.equal(readFileSync("offline/dist/SHA256SUMS","utf8"), build.hash + "  keymaker.html\n");
const sample = Buffer.alloc(2 * 1024 * 1024 + 29, 0);
for (let i=0;i<sample.length;i++) sample[i] = i % 251;
sample.write("Public offline museum catalogue, synthetic data only.");
const password = "Museum-demo-Willow-38-North!";
const button = (p, name) => p.getByRole("button", {name, exact:true});
const scene = (p, s) => p.locator('.kc-showcase[data-scene="' + s + '"]').waitFor();
const unlock = p => p.getByPlaceholder("Enter decryption password");
const save = async (p, name, path) => {
  const file = p.waitForEvent("download");
  await button(p,name).click();
  const d = await file;
  await d.saveAs(path);
  return d.suggestedFilename();
};
async function select(p, id, file) {
  // Capture the digest on selection, before the native input is reset.
  const picker = p.locator("#"+id+"-file");
  const observed = await picker.evaluateHandle(input => new ObjectHolder(input));
  await picker.setInputFiles(file);
  const digest = await observed.evaluate(o => o.read);
  await observed.dispose();
  assert.equal(digest, sha(readFileSync(file)));
  return digest;
}
function observe() {
  window.ObjectHolder = class {
    constructor(input) {
      this.read = new Promise((ok, fail) => input.addEventListener("change", () =>
        input.files[0].arrayBuffer().then(b => crypto.subtle.digest("SHA-256", b))
          .then(b => ok(Array.from(new Uint8Array(b), n => n.toString(16).padStart(2,"0")).join("")), fail),
      {capture:true,once:true}));
    }
  };
  const stats = window.observed = {workers:[], answers:[], stages:[], violations:[]};
  addEventListener("securitypolicyviolation", e=>stats.violations.push(e.violatedDirective));
  window.Worker = class extends Worker {
    constructor(url, opt) {
      super(url,opt);
      stats.workers.push(new URL(url).protocol);
      this.addEventListener("message", ({data:r}) => {
        if (r.op === "chunk") return;
        stats.answers.push({op:r.op, ok:r.ok, build:r.build, selfTest:r.selfTest,
          ...(r.op==="verify" ? {fields:Object.keys(r).sort(), bytes:r.bytes, digest:r.digest} : {})});
      });
    }
  };
  window.MessageChannel = class extends MessageChannel {
    constructor() {
      super();
      this.port1.addEventListener("message", ({data}) => {
        if (["deriving","wrapping","sealing"].includes(data)) stats.stages.push(data);
      });
    }
  };
}
async function exercise(engine) {
  const name = engine.name();
  const dir = join(base,name);
  mkdirSync(dir, {recursive:true});
  const solo = mkdtempSync(join(dir,"USB copy · % "));
  const transferred = join(solo,"keymaker.html");
  const url = pathToFileURL(transferred).href;
  const checkTransfer = () => {
    const digest = sha(readRegular(transferred, build.bytes));
    assert.equal(digest, build.hash, "standalone file changed during transfer");
    return digest;
  };
  const original=join(dir,"Atlas.bin"), saved=original+".keym", restored=join(dir,"Restored.bin");
  const data = {build, name, original:sha(sample),
    offlineAtNavigation:engine!==webkit, network:[], errors:[], downloads:[], sessions:[]};
  const start = async (reducedMotion="no-preference", override) => {
    const ctx = await browser.newContext({offline:engine!==webkit,viewport:{width:1360,height:912},
      reducedMotion,storageState:{cookies:[],origins:[]},acceptDownloads:true});
    await ctx.route(/^https?:/i, r => r.abort());
    await ctx.addInitScript(observe);
    if (override) await ctx.addInitScript(override);
    const p = await ctx.newPage();
    p.setDefaultTimeout(45000);
    p.on("pageerror", e=> data.errors.push(e.message.slice(0,180)));
    p.on("download", d=>data.downloads.push(d.suggestedFilename()));
    p.on("request", r=>{
      if (r.url()!==url && !/^(?:data|blob):/.test(r.url())) data.network.push(r.url().slice(0,120));
    });
    checkTransfer();
    await p.goto(url);
    if (override) return p;
    await scene(p,"tray").catch(async e=>{console.error((await p.locator("body").innerText()).slice(0,240),await p.evaluate(()=>window.observed));throw e});
    // Playwright WebKit offline mode also blocks file navigation and File reads.
    // It runs with HTTP(S) blocked by routing and the same CSP throughout.
    await p.evaluate(async()=>{await document.fonts.ready;await document.querySelector(".kc-board img").decode()});
    await p.waitForFunction(() => document.documentElement.dataset.selfTestRan);
    const info = await p.evaluate(()=>({protocol:location.protocol, scripts:document.scripts.length,
      csp:document.querySelectorAll('meta[http-equiv="Content-Security-Policy"]').length,
      pageTests:document.documentElement.dataset.selfTestRan.split(" "),
      image:document.querySelector(".kc-board img").naturalWidth,
      origin:document.querySelector(".kc-board img").src.split(":")[0]}));
    assert.deepEqual(info,{protocol:"file:",scripts:1,csp:1,pageTests:published,image:1536,origin:"data"});
    return p;
  };
  const finish = async p => {
    const obs=await p.evaluate(()=>window.observed);
    assert.ok(obs.workers.length && obs.workers.every(s=>s==="blob:"));
    const pings = obs.answers.filter(r => r.op === "ping");
    assert.ok(pings.length > 0);
    for (const ping of pings) {
      assert.equal(ping.ok, true);
      assert.equal(ping.build, readFileSync(".crypto-worker-build-id","utf8").trim());
      assert.equal(ping.selfTest.ok, true);
      assert.equal(ping.selfTest.unavailable, undefined);
      assert.deepEqual(ping.selfTest.ran, published);
    }
    obs.page = await p.evaluate(() => ({
      ran:document.documentElement.dataset.selfTestRan.split(" "),
      ms:Number(document.documentElement.dataset.selfTestMs),
    }));
    assert.deepEqual(obs.violations,[]);
    data.sessions.push(obs);
    await p.context().close();
    return obs;
  };
  let p, browser;
  try {
    copyFileSync("offline/dist/keymaker.html", transferred);
    data.transferred = checkTransfer();
    writeFileSync(original,sample);
    browser = await engine.launch();
    data.version = browser.version();
    console.log(name, "startup controls");
    data.startup = await checkStartup(start);
    assert.deepEqual(data.downloads, []);
    console.log(name, "encrypt");
    p = await start();
    await select(p,"encrypt",original);
    await button(p,"Set passphrase").click();
    await p.getByPlaceholder("Enter a strong password").fill(password);
    await button(p,"Review backup").click();
    await scene(p,"layers");
    await save(p,"Encrypt & save",saved);
    await scene(p,"saved");
    const ciphertext=readFileSync(saved);
    data.saved=sha(ciphertext);
    assert.equal(ciphertext.toString("ascii",0,4),"KEYM");
    assert.equal(ciphertext[4],3);
    assert.equal(await p.locator(".kf-print code").getAttribute("title"), data.saved);
    assert.equal(await p.locator(".kc-matched").count(),0);
    const beforeVerify = data.downloads.length;
    assert.equal(beforeVerify,1);
    console.log(name,"verify");
    await button(p,"Verify saved backup").click();
    await scene(p,"reader");
    data.selectedForVerify=await select(p,"decrypt",saved);
    await unlock(p).fill(password);
    await button(p,"Verify backup").click();
    await scene(p,"matched");
    assert.equal(await p.locator(".kf-proof code").getAttribute("title"),data.saved);
    assert.equal(await p.locator(".kc-matched .kc-tick").count(),1);
    assert.equal(await p.locator('.kc-probe[data-state="done"]').count(),4);
    assert.equal(data.downloads.length,1);
    assert.ok(!(await p.locator("body").innerText()).includes("Public offline museum"));
    await p.waitForTimeout(1000);
    await p.screenshot({path:join(dir,"verified.png")});
    await button(p,"Backup health").click();
    const health = p.getByTestId("backup-health");
    await health.waitFor();
    assert.match(await health.innerText(), /1 of 1 tested/);
    for (const n of [1,2]) {
      const spare = join(dir, "spare-" + n + ".keym");
      copyFileSync(saved, spare);
      await health.getByTestId("plan-spare-" + n).setInputFiles(spare);
      await health.getByText(n + " of 2 matched", {exact:true}).waitFor();
    }
    assert.match(await health.getByTestId("storage-result").innerText(), /Storage unconfirmed/);
    const verified=await finish(p);
    data.verifyDownloads = data.downloads.length - beforeVerify;
    assert.equal(data.verifyDownloads,0);
    const reply=verified.answers.find(r=>r.op==="verify");
    assert.equal(reply?.bytes,sample.length);
    assert.deepEqual(reply.fields,["bytes","digest","format","id","keyFileUsed","ok","op","openedBy","slotTable","weakKdf"]);
    assert.ok(!verified.answers.some(r=>r.op==="decrypt"));
    assert.deepEqual(verified.stages,["deriving","wrapping","sealing"]);
    console.log(name, "restore in clean session");
    p=await start("reduce");
    await p.getByRole("tab",{name:"Decrypt",exact:true}).click();
    data.selectedForRestore=await select(p,"decrypt",saved);
    await button(p,"Next").click();
    assert.equal(await p.getByRole("switch",{name:/Verify only/}).isChecked(),false);
    await unlock(p).fill(password);
    await unlock(p).press("Enter");
    await save(p,"Decrypt File",restored);
    await scene(p,"restored");
    assert.equal(await p.locator(".kc-matched,.kf-proof").count(),0);
    assert.equal(await p.locator('.kc-probe[data-state="done"]').count(),4);
    assert.equal(data.downloads.length,2);
    assert.deepEqual(readFileSync(restored),sample);
    data.restored=sha(readFileSync(restored));
    await p.screenshot({path:join(dir,"restored.png")});
    const opened=await finish(p);
    assert.ok(opened.answers.some(r=>r.op==="decrypt" && r.ok));
    console.log(name,"negative controls");
    const broken=Buffer.from(ciphertext);
    broken[broken.length-1]^=1;
    const damaged=join(dir,"Changed.keym");
    writeFileSync(damaged,broken);
    for (const [file,pw] of [[saved,password+"x"],[damaged,password]]) {
      p=await start("reduce");
      await p.getByRole("tab",{name:"Decrypt",exact:true}).click();
      await select(p,"decrypt",file);
      await button(p,"Next").click();
      await unlock(p).fill(pw);
      await button(p,"Next").click();
      await button(p,"Decrypt File").click();
      await scene(p,"warning");
      assert.equal(await p.locator(".kc-matched,.kf-proof").count(),0);
      assert.equal(data.downloads.length,2);
      await finish(p);
    }
    // Switching from Encrypt to Decrypt discards the first, proven worker.
    // The replacement must prove itself before it receives even this sample.
    p=await start("reduce");
    await p.evaluate(() => {
      window.replacementRequests = [];
      window.Worker = class extends Worker {
        constructor(url, options) {
          super(url, options);
          this.addEventListener("message", ({data}) => {
            if (data.op === "ping") data.selfTest.ran = [];
          });
        }
        postMessage(request, ...rest) {
          window.replacementRequests.push(request.op);
          return super.postMessage(request, ...rest);
        }
      };
    });
    await p.getByRole("tab",{name:"Decrypt",exact:true}).click();
    await select(p,"decrypt",saved);
    await button(p,"Next").click();
    await unlock(p).fill(password);
    await button(p,"Next").click();
    await button(p,"Decrypt File").click();
    await p.locator('[data-failed-realm="worker"][data-failed-check="worker-self-test"]').waitFor();
    assert.deepEqual(await p.evaluate(() => window.replacementRequests), ["ping"]);
    assert.equal(await p.locator("input,textarea,[data-testid=self-test-gate]").count(),0);
    assert.equal(data.downloads.length,2);
    data.startup.push("replacement worker");
    await p.context().close();

    p=await start("reduce",()=>{window.Worker=undefined});
    await p.getByRole("alert").filter({hasText:"worker is unavailable"}).waitFor();
    assert.equal(await p.locator("input").count(),0);
    await p.context().close();
    assert.deepEqual(data.errors,[]);
    assert.deepEqual(data.network,[]);
    checkTransfer();
    writeFileSync(join(dir,"results.json"),JSON.stringify(data,null,2)+"\n");
    console.log(name, "passed",data.saved,data.restored);
  } catch(e) {
    if (p && !p.isClosed()) {
      console.error((await p.locator("body").innerText({timeout:1500}).catch(()=>"")).slice(0,1100));
      console.error(await p.evaluate(()=>window.observed).catch(()=>""));
    }
    console.error(data.errors,data.network);
    throw e;
  } finally {
    try { await browser?.close(); }
    finally { rmSync(solo, {recursive:true, force:true}); }
  }
}
for (const engine of engines) {
  try {await exercise(engine)} catch(e) {console.error(engine.name(),e.message.slice(0,500),e.stack?.split("\n").filter(s=>s.includes("flow.mjs")));process.exitCode=1}
}
