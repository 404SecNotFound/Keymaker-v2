import assert from "node:assert/strict";
import { engines, webkit } from "./engines.mjs";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { sha, check } from "./gates.mjs";

const dir = resolve("offline/evidence/controls");
mkdirSync(dir,{recursive:true});
const html=readFileSync("offline/dist/keymaker.html","utf8"), worker=readFileSync("public/crypto-worker.js","utf8");
const report={build:check(html,worker), rejected:[],cases:[]};
const wrong = (report.build.revision.startsWith("0") ? "1" : "0") + report.build.revision.slice(1);
assert.throws(()=>check(html.replace("@"+report.build.revision+'">', "@"+wrong+'">'),worker),/embedded revision/);
report.rejected.push("wrong source");
for(const [name,from,to] of [
  ["missing source", 'name="keymaker-offline"', 'name="offline"'],
  ["early script",'<meta charset="utf-8">','<script src="neighbour.js"></script><meta charset="utf-8">'],
  ["missing guard","beforescriptexecute","missing-guard"],
  ["missing shell guard", "document.write(\"<noscript id=offline-shell>\")", "void 0"],
  ["early end of raw text", "</head>", "</noscript></head>"],
  ["late startup","<script>",'<meta name="unexpected"><script>'],
  ["policy order","<head>","<head><title>premature</title>"],
  ["script self","script-src ","script-src 'self' "],
  ["worker","worker-src blob:","worker-src 'self'"],
  ["network","connect-src 'none'","connect-src 'self'"],
  ["forms","form-action 'none'","form-action https:"],
  ["extra hash","script-src ","script-src 'sha256-abc' "],
  ["second policy","</head>",'<meta http-equiv="Content-Security-Policy" content="default-src *"></head>'],
  ["remote script","</head>",'<script src="neighbour.js"></script></head>'],
  ["stylesheet","</head>",'<link rel="stylesheet" href="style.css"></head>'],
  ["external font","url(data:font/woff2","url(local.woff2"],
  ["script bytes","<script>","<script> "],
  ["delimiter","<script>","<script></script><script>"],
  ["comment opener","<script>","<script><!--"],
]) {
  assert.ok(html.includes(from));
  assert.throws(()=>check(html.replace(from,to),worker));
  report.rejected.push(name);
}
assert.throws(()=>check(html,worker.replaceAll("AGFzbQ","AGFzbR")),/missing pinned/);
report.rejected.push("WASM");
const file=pathToFileURL(resolve("offline/dist/keymaker.html")).href;
const put = (name,data) => {writeFileSync(join(dir,name),data);return pathToFileURL(join(dir,name)).href};
put("neighbour.js", "document.documentElement.dataset.neighbour='loaded'");
const control=put("neighbour-check.html",'<html><head><script src="neighbour.js"></script></head></html>');
// Reference a harmless marker in a test copy. The side effect itself is
// the verdict. A later refusal to mount the app cannot stand in for it.
const cases = [];
const insert = (label, before, attributes = "") => {
  const i = html.lastIndexOf(before);
  assert.ok(i > html.indexOf("</script>"), label);
  const tag = '<script src="neighbour.js"' + attributes + '></script>';
  const doc = html.slice(0, i) + tag + html.slice(i);
  assert.throws(() => check(doc, worker), /extra script tag/);
  cases.push([label, put(label + ".html", doc), tag]);
};
insert("sibling", "</head>");
insert("deferred", "</head>", " defer");
insert("async", "</head>", " async");
insert("body", "</body>");
insert("after-entry", '<meta name="keymaker-offline"');
const shellChange = put("shell-change.html", html.replace("Local prototype</title>", "Different copy</title>"));
const changed = put("changed.html", html.replace("<script>", "<script>document.documentElement.dataset.changed='ran';"));
const button=(p,n)=>p.getByRole("button",{name:n,exact:true});
async function run(engine) {
  const name=engine.name(), browser=await engine.launch();
  const result={name,version:browser.version(),requests:[],kits:[],policy:[]};
  try {
    const ctx=await browser.newContext({offline:engine!==webkit,viewport:{width:1280,height:900}});
    await ctx.route(/^https?:/i,r=>{result.requests.push("http");return r.abort()});
    const p=await ctx.newPage();
    p.setDefaultTimeout(45000);
    console.log(name,"local control files");
    await p.goto(control);
    assert.equal(await p.evaluate(()=>document.documentElement.dataset.neighbour),"loaded");
    result.positiveControl="ran";
    // Repeat the original control with no page instrumentation.
    await p.goto(cases[0][1]);
    await p.getByRole("alert").filter({hasText:"Unexpected scripts"}).waitFor();
    assert.equal(await p.evaluate(()=>document.documentElement.dataset.neighbour),undefined);
    result.plainRun="no marker";

    // Observation only. Neither the listener nor the network routing
    // intervenes in script execution. The original positive control must run.
    await p.addInitScript(()=>{
      window.blocked=[];
      window.cancellations=[];
      addEventListener("securitypolicyviolation", e=>window.blocked.push(e.violatedDirective));
      document.addEventListener("beforescriptexecute", e=>{
        if (e.target.getAttribute?.("src")==="neighbour.js") window.cancellations.push(e.defaultPrevented);
      });
    });
    await p.goto(control);
    assert.equal(await p.evaluate(()=>document.documentElement.dataset.neighbour),"loaded");
    let workers=0;
    p.on("worker",()=>workers++);
    for (const [label, path, tag] of cases) {
      await p.goto(path,{waitUntil:"load"});
      await p.getByRole("alert").filter({hasText:"Unexpected scripts"}).waitFor();
      assert.equal(await p.locator('script[src]').count(),0);
      const state=await p.evaluate(expected=>({
        inert:document.querySelector("head > noscript#offline-shell")?.textContent.includes(expected),
        marker:document.documentElement.dataset.neighbour ?? null,
        blocked:window.blocked,
        cancellations:window.cancellations,
        inputs:document.querySelectorAll("input,textarea,button,#portable-details").length
      }), tag);
      console.log(name,label,state);
      assert.equal(state.marker,null,label+" executed");
      assert.equal(state.inputs,0);
      assert.equal(workers,0);
      assert.equal(state.inert,true,label+" missing marker in inert text");
      result.policy.push({label, ...state, workers});
    }
    result.extraScriptStartup="refused";
    await p.goto(shellChange);
    await p.getByRole("alert").filter({hasText:"Unexpected scripts"}).waitFor();
    assert.equal(await p.locator("input,textarea,button,style").count(),0);
    assert.equal(workers,0);
    result.shellChange="refused";
    await p.goto(changed);
    await p.waitForFunction(()=>window.blocked.some(d=>d.startsWith("script-src")));
    assert.equal(await p.evaluate(()=>document.documentElement.dataset.changed),undefined);
    assert.equal(await p.locator("#root > p").count(),1);
    assert.equal(await p.locator("#portable-details,input").count(),0);
    assert.equal(workers,0);
    result.inlineChange="blocked";
    // An engine that ignores the parser write must never receive inputs.
    const ignored = await ctx.newPage();
    ignored.on("worker",()=>workers++);
    await ignored.addInitScript(()=>{document.write=()=>{};});
    await ignored.goto(file);
    await ignored.getByRole("alert").filter({hasText:"Unexpected scripts"}).waitFor();
    assert.equal(await ignored.locator("input,textarea,button").count(),0);
    assert.equal(workers,0);
    await ignored.close();
    result.missingCapture="refused";
    console.log(name,"app details, art, recovery kit");
    await p.goto(file);
    await p.locator("#portable-details").press("Enter");
    assert.equal(await p.locator('meta[name="keymaker-offline"]').getAttribute("content"),
      "v"+report.build.version+"@"+report.build.revision);
    assert.equal(await p.locator("#offline-shell").count(),0);
    await p.getByRole("dialog").getByText(/Passkeys are unavailable/).waitFor();
    await p.keyboard.press("Escape");
    await p.getByRole("dialog").waitFor({state:"hidden"});
    // The Recovery image is lazy and can start below the viewport. Select
    // the intended view, bring its art into view, and require a real decode
    // of the exact embedded asset. Never accept the previous panel's image.
    for (const [view,selector,art] of [
      ["Docs", ".km-docs-banner img", "container-blueprint"],
      ["Recovery", '[role="tabpanel"][data-state="active"] .km-art img', "key-shards"],
      ["Workspace", ".kc-board img", "circuit"],
      ["Encrypt", ".kc-board img", "circuit"],
    ]) {
      console.log(name,"check embedded art",view);
      const tab=p.getByRole("tab",{name:view,exact:true});
      await tab.click();
      await p.getByRole("tab",{name:view,exact:true,selected:true}).waitFor();
      const image=p.locator(selector);
      await image.scrollIntoViewIfNeeded();
      await p.waitForFunction(sel=>{
        const img=document.querySelector(sel);
        return img?.complete && img.naturalWidth>0;
      },selector);
      const src=await image.evaluate(async img=>{await img.decode();return img.currentSrc});
      const expected="data:image/webp;base64,"+readFileSync("public/art-"+art+".webp").toString("base64");
      assert.equal(sha(src),sha(expected),view+" must render its embedded illustration");
      assert.ok(await p.locator("img:visible").evaluateAll(imgs=>imgs.length>=2&&imgs.every(im=>im.src.startsWith("data:")&&im.naturalWidth)));
    }
    await button(p,"Recovery kit").click();
    for(const f of ["keym2.py","requirements.txt","RECOVERY.md","keym.py"]) {
      const pending=p.waitForEvent("download");
      await p.locator('a[download="'+f+'"]').click();
      const d=await pending;
      const target=join(dir,name+"-"+f);
      await d.saveAs(target);
      assert.equal(sha(readFileSync(target)),sha(readFileSync("public/recovery/"+f)));
      result.kits.push(f);
    }
    assert.deepEqual(await p.evaluate(()=>window.blocked),[]);
    console.log(name,"reload and measure max-cost Argon2id");
    await p.reload();
    await p.getByRole("tab",{name:"Decrypt",exact:true}).click();
    const input=p.locator("#decrypt-file");
    await input.setInputFiles(resolve("offline/evidence",name,"Changed.keym"));
    await button(p,"Next").click();
    await p.getByRole("switch",{name:/Verify only/}).click();
    await p.getByPlaceholder("Enter decryption password").fill("Museum-demo-Willow-38-North!");
    await p.getByPlaceholder("Enter decryption password").press("Enter");
    await button(p,"Verify backup").click();
    await p.locator('.kc-showcase[data-scene="warning"]').waitFor();
    assert.equal(await p.locator(".kc-matched,.kf-proof").count(),0);
    result.damagedVerify="rejected";
    await p.reload();
    await p.getByTestId("guide-toggle").click();
    await button(p,"Text").click();
    const advanced=p.getByRole("button",{name:/^Advanced/});
    if(await advanced.getAttribute("aria-expanded")!=="true") await advanced.click();
    await p.getByRole("button",{name:/^Argon2id/}).click();
    assert.equal(await p.getByRole("switch",{name:/passkey/i}).count(),0);
    await p.getByLabel("Argon2id memory").fill("256");
    await p.getByLabel("Argon2id time cost").fill("10");
    await p.getByPlaceholder("Enter text to encrypt").fill("Synthetic stress control");
    await p.getByPlaceholder("Enter a strong password").fill("Museum-demo-Willow-38-North!");
    await p.evaluate(()=>{
      const arr=window.samples=[];
      const frame=()=>{arr.push(performance.now());requestAnimationFrame(frame)};
      frame();
    });
    await button(p,"Encrypt Text").click();
    await p.waitForFunction(()=>document.querySelector("#output-text")?.value?.startsWith("keym"),null,{timeout:90000});
    const frames=await p.evaluate(async()=>{await new Promise(r=>requestAnimationFrame(r));return window.samples});
    const gaps=frames.slice(1).map((t,i)=>t-frames[i]);
    result.stress={memoryMiB:256,passes:10,frames:frames.length,ms:Math.round(frames.at(-1)-frames[0]),maxGapMs:Math.ceil(Math.max(...gaps))};
    assert.ok(result.stress.ms>300 && frames.length>4 && result.stress.maxGapMs<2000);
    assert.deepEqual(result.requests,[]);
    assert.deepEqual(await p.evaluate(()=>window.blocked),[]);
    console.log(name,result.stress);
    report.cases.push(result);
  } finally {await browser.close()}
}
for (const engine of engines) {
  try {await run(engine)} catch(e) {
    console.error(engine.name(),e.message.slice(0,400),e.stack?.split("\n").filter(s=>s.includes("controls.mjs")));
    process.exitCode=1;
  }
}
if (!process.exitCode) {
  writeFileSync(join(dir,"results.json"),JSON.stringify(report,null,2)+"\n");
}
