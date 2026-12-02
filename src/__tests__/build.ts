/**
 * Vitest's global setup: builds the Worker once per run, as `yarn build` does (`wrangler deploy --dry-run --outdir dist`), so the tests that run the built bundle, as a sandbox runs a group host that is a Worker (`groupHost.worker`), run the code under test and not a bundle left from before.
 */
import { execFile } from "node:child_process";
import { join, resolve } from "node:path";
import { promisify } from "node:util";

const ROOT = resolve(import.meta.dirname, "../..");

/** The built bundle's entry module. */
export const BUNDLE = join(ROOT, "dist/index.js");

/** Vitest runs it once, before any test file. */
export const setup = async (): Promise<void> => {
  await promisify(execFile)(
    process.execPath,
    [
      join(ROOT, "node_modules/wrangler/bin/wrangler.js"),
      "deploy",
      "--dry-run",
      "--outdir",
      "dist"
    ],
    { cwd: ROOT }
  );
};
