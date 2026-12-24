// Writes the public copy of the API description served at /openapi.json.
import { readFileSync, writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { parse } from "yaml";

export function publicSpec() {
  const spec = parse(readFileSync(new URL("./openapi.yaml", import.meta.url), "utf8"));
  // The YAML title stays "Api" because generated import paths depend on it.
  spec.info.title = "Qubnet API";
  return JSON.stringify(spec, null, 2) + "\n";
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href)
  writeFileSync(new URL("../../artifacts/qubnet-web/public/openapi.json", import.meta.url), publicSpec());
