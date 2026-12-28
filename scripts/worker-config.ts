/**
 * The Worker, as `cf` builds, runs and deploys it: the one place its objects, its bucket and its settings are declared. A project's `cloudflare.config.ts` is `hostConfig` of its own directory, in a checkout of this repository and in a project that has it from npm (`@saeris/cumulus/config`) alike, so that what a new version changes here reaches each with nothing to copy.
 *
 * A deployment's own part of it (`Deployment`: its name, its address, its bucket and its variables) is in `cumulus.deployment.ts` beside that file; docs/deploying.md says how to write one. `CUMULUS_DEPLOYMENT` names another file to take it from, so that one project can deploy more than one host.
 */
import { randomBytes } from "node:crypto";
import { existsSync } from "node:fs";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import {
  bindings,
  defineConfig,
  exports,
  type CloudflareConfig,
  type ConfigContext,
  type WorkerConfig
} from "cf/config";
import { STORAGE } from "../src/storage.ts";
import { commitOf } from "./commit.ts";

/** What a deployment says for itself. Nothing in it is secret: the host's keys are set as secrets, never written there. */
export interface Deployment {
  /** The Worker's name, which every `cf` command about it takes. Changing it later makes another Worker, with none of the groups. */
  readonly name: string;
  /** The Cloudflare account it is in: needed only by someone who has more than one. */
  readonly accountId?: string;
  /** Where the groups' files are kept: a bucket of this host's own, which the first deploy makes. */
  readonly bucket: string;
  /** The host's variables, as the README lists them. The Worker answers at the name in `PUBLIC_URL`. */
  readonly vars: Readonly<Record<string, string>> & {
    readonly PUBLIC_URL: string;
  };
}

/** What one build is known by, for `_health` to say. */
export interface BuildOf {
  /** The build's own stamp, which no other has. */
  readonly build: string;
  /** The commit it is built from, where that is known. */
  readonly commit?: string | undefined;
}

/** The Worker as `deployment` has it, or as it is without one: under its own name, at no address, with no variables. */
export const worker = (deployment?: Deployment, of?: BuildOf): WorkerConfig => {
  const name = deployment?.name ?? "cumulus";

  return {
    name,
    // The project's own, which re-exports the host's or wraps it.
    entrypoint: "src/index.ts",
    compatibilityDate: "2026-09-01",

    // The host's own address and no other: it answers as whoever PUBLIC_URL says, so it has no second one at workers.dev.
    ...(deployment && { domains: [new URL(deployment.vars.PUBLIC_URL).host] }),
    workersDev: false,
    previewUrls: false,

    // The classes whose objects Cloudflare keeps for the Worker. One taken out of here is not deleted by that: docs/deploying.md says what changing them does.
    exports: {
      GroupDO: exports.durableObject({ storage: "sqlite" }),
      HostDO: exports.durableObject({ storage: "sqlite" })
    },
    env: {
      GROUP: bindings.durableObject({ worker: name, exportName: "GroupDO" }),
      HOST: bindings.durableObject({ worker: name, exportName: "HostDO" }),
      BLOBS: bindings.r2({ name: deployment?.bucket ?? "cumulus-blobs" }),
      ...Object.fromEntries(
        Object.entries(deployment?.vars ?? {}).map(([key, value]) => [
          key,
          bindings.text(value)
        ])
      ),
      ...(of?.commit !== undefined && { COMMIT: bindings.text(of.commit) }),
      // The generation is in the Worker's own code. It is here too for `cumulus deploy` to read off the build, as the `cumulus` run may be of another version than the project's.
      ...(of !== undefined && {
        BUILD: bindings.text(of.build),
        STORAGE: bindings.text(String(STORAGE))
      })
    },

    // The errors the host logs, for a week, and no request: a request's log holds the caller's IP address and headers, and Cloudflare keeps one of each unless told not to.
    observability: {
      enabled: true,
      redactQueryString: true,
      logs: { invocationLogs: false }
    }
  };
};

/** The settings in the file `CUMULUS_DEPLOYMENT` names, which has to be there; or in `cumulus.deployment.ts` in `root`, where there is one. */
const ownDeployment = async (root: string): Promise<Deployment | undefined> => {
  const named = process.env["CUMULUS_DEPLOYMENT"];
  const file =
    named === undefined ? join(root, "cumulus.deployment.ts") : resolve(named);

  if (!existsSync(file)) {
    // Built without it, it would be another Worker, at no address.
    if (named !== undefined) {
      throw new Error(`CUMULUS_DEPLOYMENT names no file: ${file}`);
    }

    return undefined;
  }

  const own: { default: Deployment } = await import(pathToFileURL(file).href);

  return own.default;
};

/** All of a project's `cloudflare.config.ts`, for the project in `root`: its Worker, with the deployment's settings, the project's commit and a stamp of the build's own. */
export const hostConfig = (
  root: string
): ((context: ConfigContext) => Promise<CloudflareConfig>) =>
  defineConfig(async ({ mode }) => {
    // The tests build with `--mode test`, and run the Worker as it is without anyone's deployment.
    const deployment = mode === "test" ? undefined : await ownDeployment(root);

    return {
      ...(deployment?.accountId !== undefined && {
        accountId: deployment.accountId
      }),
      worker: worker(deployment, {
        commit: commitOf(root),
        // Made anew each time, so that two builds of one commit, or of none, are told apart. Short, as it is in the message a version is deployed with.
        build: randomBytes(8).toString("hex")
      })
    };
  });
