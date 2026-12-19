import { JSDOM } from "jsdom";

// Radix checks for a DOM at module load, before the first render.
const { window } = new JSDOM("<!doctype html><body></body>", { url: "https://example.test/" });
globalThis.window = window;
for (const name of [
  "document", "HTMLElement", "HTMLInputElement", "HTMLButtonElement", "Element",
  "Node", "NodeFilter", "MutationObserver", "CustomEvent", "getComputedStyle",
]) globalThis[name] = window[name];
