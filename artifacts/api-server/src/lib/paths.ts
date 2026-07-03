import path from "node:path";
import os from "node:os";
import { fileURLToPath } from "node:url";

// At runtime the bundle lives at artifacts/api-server/dist/index.mjs, so the
// tools directory is always one level up regardless of the process cwd.
const here = path.dirname(fileURLToPath(import.meta.url));

export const toolsDir = path.resolve(here, "..", "tools");
export const jobsRoot = path.join(os.tmpdir(), "apkshield-jobs");
