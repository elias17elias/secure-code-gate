import { join } from "node:path";

import { readTrustedFile, validateExceptions } from "../exceptions/apply-exceptions.js";
import { loadPolicy } from "../policy/policy.js";

/** Loads .security-gate/ from a checkout: the base one in CI, the source locally. */
export async function loadGateConfig(root) {
  const directory = join(root, ".security-gate");
  const text = await readTrustedFile(join(directory, "exceptions.json"));
  return {
    exceptions: text === null ? [] : validateExceptions(JSON.parse(text)),
    thresholds: await loadPolicy(join(directory, "policy.yml")),
  };
}
