/**
 * Vitest's global setup: builds the Worker once per run, as `yarn build` does (`cf build`), so the tests that run the built bundle, as a sandbox runs a group host that is a Worker (`groupHost.worker`), run the code under test and not a bundle left from before.
 *
 * The entries only the tests run (`startSandbox({ entry })`) are bundled once each too, and the Worker's config is read from what `cf build` wrote, which is what `cf deploy` uploads: each sandbox starts from what this gives it (`inject`), rather than bundling the Worker again in every test file.
 */
import { execFile } from "node:child_process";
import { mkdtemp, readdir, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, join, resolve } from "node:path";
import { promisify } from "node:util";
import {
  readBuildOutput,
  type ResolvedOutputWorkerConfig
} from "@cloudflare/build-output-utils";
import type { TestProject } from "vite-plus/test/node";

const ROOT = resolve(import.meta.dirname, "../..");

/** The Worker's entry as it deploys, as `scripts/worker-config.ts` names it. */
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
    /** The Worker's config as `cf build` wrote it from `cloudflare.config.ts`, without its list of modules: what Miniflare takes as a Worker's `config`. */
    worker: Omit<ResolvedOutputWorkerConfig, "manifest">;
  }
}

/** Runs a package's command from the project's root, on this Node. */
const run = async (bin: string, ...args: string[]): Promise<void> => {
  await promisify(execFile)(
    process.execPath,
    [join(ROOT, "node_modules", bin), ...args],
    { cwd: ROOT }
  );
};

/** Bundles one of the tests' own entries into `outdir` with Wrangler, which `cf build` bundles the Worker with: its script's path. */
const bundle = async (
  entry: string,
  compatibilityDate: string,
  outdir: string
): Promise<string> => {
  await run(
    "wrangler/bin/wrangler.js",
    "deploy",
    join(ROOT, entry),
    "--dry-run",
    "--name",
    "cumulus",
    "--compatibility-date",
    compatibilityDate,
    "--outdir",
    outdir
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
  // In a mode of its own, so that a deployment's settings beside the config (`cumulus.deployment.ts`) are not the ones tested.
  await run("cf/bin/cf", "build", "--mode", "test");

  const { bundleDir, config } = (await readBuildOutput(ROOT)).workers.default;
  const { manifest, ...worker } = config;

  if (bundleDir === undefined || manifest === undefined) {
    throw new Error("cf built nothing of the Worker");
  }

  const dir = await mkdtemp(join(tmpdir(), "cumulus-"));
  const bundles = await Promise.all(
    TEST_ENTRIES.map(
      async (entry) =>
        [
          entry,
          await bundle(
            entry,
            worker.compatibilityDate,
            join(dir, basename(entry))
          )
        ] as const
    )
  );

  project.provide("bundles", {
    [MAIN]: join(bundleDir, manifest.mainModule),
    ...Object.fromEntries(bundles)
  });
  project.provide("worker", worker);

  return async () => {
    await rm(dir, { recursive: true, force: true });
  };
};
