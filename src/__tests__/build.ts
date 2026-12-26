/**
 * Vitest's global setup: builds the Worker once per run, as `yarn build` does (`wrangler deploy --dry-run --outdir dist`), so the tests that run the built bundle, as a sandbox runs a group host that is a Worker (`groupHost.worker`), run the code under test and not a bundle left from before.
 *
 * The entries only the tests run (`startSandbox({ entry })`) are bundled beside it, once each, and the Worker's options are read from `wrangler.jsonc` here, as wrangler reads them: each sandbox starts from what this gives it (`inject`), rather than bundling the Worker again and importing all of wrangler in every test file.
 */
import { execFile } from "node:child_process";
import { mkdtemp, readdir, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, join, resolve } from "node:path";
import { promisify } from "node:util";
import type { TestProject } from "vite-plus/test/node";
import type { unstable_getMiniflareWorkerOptions } from "wrangler";

const ROOT = resolve(import.meta.dirname, "../..");

/** The built bundle's entry module. */
export const BUNDLE = join(ROOT, "dist/index.js");

/** The Worker's entry as it deploys, as `wrangler.jsonc` names it. */
export const MAIN = "src/index.ts";

/** The Worker entries the tests alone run, relative to the project. */
const TEST_ENTRIES = [
  "src/__tests__/alarm-host.ts",
  "src/__tests__/flaky-host.ts",
  "src/__tests__/stored-keys-host.ts"
] as const;

declare module "vitest" {
  export interface ProvidedContext {
    /** The path of each Worker entry's bundled script, by the entry ({@link MAIN} or one of the tests' own). */
    bundles: Record<string, string>;
    /** The Worker's options, as wrangler reads them from `wrangler.jsonc` for Miniflare. */
    workerOptions: ReturnType<
      typeof unstable_getMiniflareWorkerOptions
    >["workerOptions"];
  }
}

/** Bundles the Worker from `entry` as `wrangler deploy` bundles it, into `outdir`: its script's path. */
const bundle = async (entry: string, outdir: string): Promise<string> => {
  await promisify(execFile)(
    process.execPath,
    [
      join(ROOT, "node_modules/wrangler/bin/wrangler.js"),
      "deploy",
      ...(entry === MAIN ? [] : [join(ROOT, entry)]),
      "--dry-run",
      "--outdir",
      outdir
    ],
    { cwd: ROOT }
  );

  const script = (await readdir(outdir)).find((file) => file.endsWith(".js"));

  if (script === undefined) {
    throw new Error(`wrangler bundled nothing of ${entry}`);
  }

  return join(outdir, script);
};

/** Vitest runs it once, before any test file; what it answers, once they have all run. */
export const setup = async (
  project: TestProject
): Promise<() => Promise<void>> => {
  const dir = await mkdtemp(join(tmpdir(), "cumulus-"));
  const bundles = await Promise.all(
    [MAIN, ...TEST_ENTRIES].map(
      async (entry) =>
        [
          entry,
          await bundle(
            entry,
            entry === MAIN ? join(ROOT, "dist") : join(dir, basename(entry))
          )
        ] as const
    )
  );
  const { unstable_getMiniflareWorkerOptions: workerOptionsOf } =
    await import("wrangler");

  project.provide("bundles", Object.fromEntries(bundles));
  project.provide(
    "workerOptions",
    workerOptionsOf(join(ROOT, "wrangler.jsonc")).workerOptions
  );

  return async () => {
    await rm(dir, { recursive: true, force: true });
  };
};
