/**
 * The built bundle as a sandbox's group host: Terrarium's `groupHost.worker`, as the README's Getting started tells anyone to run it, at `https://groups.terrarium.test` with its groups' handles under `.groups.test`. The bundle is built once per run, by the global setup (`build.ts`).
 */
import type { GroupHostClient, GroupHostWorker } from "@saeris/terrarium";
import { inject } from "vite-plus/test";
import { MAIN } from "./build";

const { compatibilityDate, env = {} } = inject("worker");

/** The host, with the bindings its build has, as `scripts/worker-config.ts` declares them. */
export const WORKER: GroupHostWorker = {
  script: inject("bundles")[MAIN]!,
  compatibilityDate,
  durableObjects: Object.fromEntries(
    Object.entries(env).flatMap(([name, binding]) =>
      binding.type === "durable-object" ? [[name, binding.exportName]] : []
    )
  ),
  r2Buckets: Object.keys(env).filter((name) => env[name]?.type === "r2"),
  secrets: ["PLC_ROTATION_KEY", "SIGNING_KEY"]
};

/** Where Terrarium puts its group host. */
export const GROUP_HOST = "groups.terrarium.test";
export const GROUP_HOST_URL = `https://${GROUP_HOST}`;
export const GROUP_HOST_DID = `did:web:${GROUP_HOST}`;
/** Where the host's `CONSOLE_URL` says its console is. */
export const GROUP_CONSOLE_URL = "https://groups.internal";

/** The host as Terrarium's group helpers reach it, through `fetch`. */
export const groupHostClient = (
  fetch: (request: Request) => Promise<Response>
): GroupHostClient => ({
  fetch,
  host: GROUP_HOST_URL,
  did: GROUP_HOST_DID
});
