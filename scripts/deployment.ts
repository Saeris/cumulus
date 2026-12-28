import { existsSync } from "node:fs";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import * as v from "valibot";
import type { Deployment } from "../cloudflare.config.ts";
import { configFrom, didWeb, type Env } from "../src/config.ts";
import { SECRET_NAMES, type HostSecrets } from "./host-keys.ts";

/** A deployment's settings, read and found to be ones a host runs with. */
export interface Settings {
  /** The file they are in, for `cloudflare.config.ts` to take them from (`CUMULUS_DEPLOYMENT`). */
  readonly file: string;
  readonly deployment: Deployment;
  /** The host's origin, and the name in it. */
  readonly url: string;
  readonly hostname: string;
  readonly did: string;
}

const named = v.pipe(v.string(), v.nonEmpty("it is empty"));

const deploymentSchema = v.strictObject({
  name: named,
  accountId: v.exactOptional(named),
  bucket: named,
  vars: v.objectWithRest({ PUBLIC_URL: named }, v.string())
});

/** Two keys, for a host's settings to be read with where its own aren't at hand. */
const STAND_INS: HostSecrets = {
  PLC_ROTATION_KEY: "1".repeat(64),
  SIGNING_KEY: "2".repeat(64)
};

/** The settings in `path`, or in `cumulus.deployment.ts` in `root`: refused where there are none, or where the host would not start with them and `secrets`, by its own reading of them (`configFrom`). */
export const readDeployment = async (
  root: string,
  path: string | undefined,
  secrets: HostSecrets = STAND_INS
): Promise<Settings> => {
  const file =
    path === undefined ? join(root, "cumulus.deployment.ts") : resolve(path);

  if (!existsSync(file)) {
    throw new Error(
      `there is no deployment at ${file}: copy cumulus.deployment.example.ts to cumulus.deployment.ts and fill it in, or name another file with --deployment`
    );
  }

  const module: { readonly default?: unknown } = await import(
    pathToFileURL(file).href
  );
  const parsed = v.safeParse(deploymentSchema, module.default);

  if (!parsed.success) {
    throw new Error(
      `${file} is no deployment: ${parsed.issues
        .map((issue) => `${v.getDotPath(issue) ?? "it"}: ${issue.message}`)
        .join("; ")}`
    );
  }

  const deployment = parsed.output;
  const secret = SECRET_NAMES.find((name) => name in deployment.vars);

  // As a variable it would be deployed for anyone in the account to read, and printed on the way.
  if (secret !== undefined) {
    throw new Error(
      `${file} has ${secret} among its variables, and it is a secret: take it out, make another, and give it with --secrets`
    );
  }

  // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- its bindings aren't read here
  const env = { ...deployment.vars, ...secrets } as unknown as Env;
  const { publicUrl, serviceDid } = configFrom(env);
  const { protocol, hostname, host } = new URL(publicUrl);

  if (protocol !== "https:" || host !== hostname) {
    throw new Error(
      `PUBLIC_URL is ${publicUrl}, and Cloudflare serves a Worker's own address on https alone, at no port`
    );
  }

  if (serviceDid !== didWeb(host)) {
    throw new Error(
      `SERVICE_DID is ${serviceDid}, and only a host known by its address, ${didWeb(host)}, can be asked who it is there: leave it out`
    );
  }

  return { file, deployment, url: publicUrl, hostname, did: serviceDid };
};
