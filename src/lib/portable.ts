/** The offline builder supplies these bytes at compile time. A hosted app
 * never changes modes based on a URL, local storage or a runtime global. */
export type PortableAssets = {
  readonly assets: Readonly<Record<string, string>>;
  readonly worker: string;
  readonly revision: string;
};
export { portable } from "./portable-assets";
import { portable } from "./portable-assets";

export function asset(base: string, path: string): string {
  if (!portable) return base + "/" + path;
  const url = portable.assets[path];
  if (!url) throw new Error("Missing offline asset: " + path);
  return url;
}

// One immutable URL per page, also used after cancellation. It is scoped
// to this document and released with it. No worker text from the DOM.
let workerURL: string | undefined;
export function embeddedWorkerURL(): string {
  if (!portable) throw new Error("Missing embedded crypto worker");
  return workerURL ??= URL.createObjectURL(new Blob([portable.worker], { type: "text/javascript" }));
}

export function showBuildDetails() {
  if (portable) document.getElementById("portable-details")?.click();
}
