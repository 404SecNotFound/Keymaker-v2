import { createRoot } from "react-dom/client";
import Home from "@/app/page";
import { Toaster } from "@/components/ui/toaster";
import { workerWillBeUsed, workerProvenNow, onWorkerUnavailable } from "@/lib/crypto-client";
import { selfTestFailed } from "@/lib/self-test";

const mount = document.getElementById("root")!;
const root = createRoot(mount);
function refuse(message: string) {
  root.render(<section role="alert" className="mx-auto max-w-xl p-8 space-y-4">
    <h1 className="text-xl font-bold">Keymaker Offline couldn’t start</h1>
    <p>{message}</p><p>Keep your files. Check this copy independently and reopen it in a current desktop browser.</p>
  </section>);
}
function app() {
  root.render(<><Home /><Toaster /></>);
}
export async function start() {
  const unavailable = () => refuse("The embedded crypto worker is unavailable. This prototype requires a working background worker.");
  // A failed self-test has its own named refusal, including on a later probe.
  onWorkerUnavailable(() => { if (!selfTestFailed()) unavailable(); });
  try {
    // The client's ping runs the page and worker self-tests and checks
    // that the worker build matches this page before enabling inputs.
    if (await workerWillBeUsed() && workerProvenNow()) app();
    else unavailable();
  } catch {
    if (selfTestFailed()) app(); // SelfTestGate names the failed vector.
    else unavailable();
  }
}
