import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { readBuildOutput } from "@cloudflare/build-output-utils";
import * as v from "valibot";
import manifest from "../package.json" with { type: "json" };
import { failureOf, type Cf, type Ran } from "./cf.ts";
import { readDeployment, type Settings } from "./deployment.ts";
import { readSecrets, type SecretsFile } from "./host-keys.ts";
import { askHost, type HostSays, type Release } from "./host.ts";

/**
 * What `cumulus deploy` does (`cumulus.ts`): puts a host up, or another version of it, and holds it to its word at its own address, going back to the version before where the new one doesn't answer as it should.
 *
 * It goes from one state to the next (`advance`), each with what is known by then:
 *
 * - `reading` the deployment's settings and the secrets given, `building` the Worker, and `asking` Cloudflare what is there: a first deploy goes on to `clearing`, a later one to `comparing`.
 * - `clearing`: a first deploy needs the host's secrets, and an address nothing else is at.
 * - `comparing`: a later one finds out what the host answers now, and that the secrets given, if any, are its own. They aren't sent again: the host keeps those it has.
 * - `uploading`, then `verifying`, which ends `deployed`; or `failed`, on a first deploy, which has nothing to go back to.
 * - `returning` to the version before, where a later deploy went wrong, then `reverifying`, which ends `rolled-back`; or `failed`, where that doesn't answer either.
 * - Neither where the version before can't be trusted on what the new one may have stored (`mayGoBack`): `returning` then ends `failed`, with the new version still serving.
 * - Where another deploy went up since the upload, either ends `failed` with that left as it is: this one has no say over it.
 * - With `check`, `rehearsing` after `building`, which ends `checked`.
 *
 * What goes wrong before `uploading` is thrown, as nothing was changed by then. From there on every way it can end is a report.
 */

export interface DeployOptions {
  /** The file the settings are in: `cumulus.deployment.ts` unless given. */
  readonly deployment?: string | undefined;
  /** The file the host's secrets are in. */
  readonly secrets?: string | undefined;
  /** Change nothing, and say what would happen. */
  readonly check: boolean;
  /** How long a host that answered before may take to answer as the new version, in milliseconds. */
  readonly waitMs: number;
  /** How long one that didn't may: Cloudflare has a certificate made for its name first. */
  readonly firstWaitMs: number;
}

/** What a deploy is done with: tests stand in for each. */
export interface DeployTools {
  /** The project deployed. */
  readonly root: string;
  readonly cf: Cf;
  readonly fetcher: typeof fetch;
  /** How long between one time of asking the host and the next, in milliseconds. */
  readonly pollMs: number;
  /** Told of each step as it ends, in one line, so that whoever watches a deploy that waits for minutes knows what for. */
  readonly say: (line: string) => void;
}

/** What was read: the settings, the secrets, and `cf` run with both in mind. */
interface Given {
  readonly settings: Settings;
  readonly secrets: SecretsFile | undefined;
  readonly cf: Cf;
}

/** What was built, and a digest of it. */
interface Built {
  readonly release: Release;
  readonly digest: string;
}

/** What a later deploy finds: the version serving, and what the host said, or why it said nothing. */
interface Before {
  readonly version: string;
  readonly host: HostSays | undefined;
}

interface Uploading {
  readonly given: Given;
  readonly built: Built;
  /** None on a first deploy. */
  readonly before: Before | undefined;
}

interface Uploaded extends Uploading {
  /** The version this deploy put up: absent where that couldn't be found out, or the upload failed. */
  readonly own: string | undefined;
}

interface Returning extends Uploaded {
  readonly before: Before;
  /** What went wrong with the new version. */
  readonly why: string;
}

type Working =
  | { readonly at: "reading" }
  | { readonly at: "building"; readonly given: Given }
  | { readonly at: "rehearsing"; readonly given: Given; readonly built: Built }
  | { readonly at: "asking"; readonly given: Given; readonly built: Built }
  | { readonly at: "clearing"; readonly given: Given; readonly built: Built }
  | {
      readonly at: "comparing";
      readonly given: Given;
      readonly built: Built;
      readonly version: string;
    }
  | ({ readonly at: "uploading" } & Uploading)
  | ({ readonly at: "verifying" } & Uploaded)
  | ({ readonly at: "returning" } & Returning)
  | ({ readonly at: "reverifying" } & Returning);

type Ended = { readonly given: Given; readonly built: Built } & (
  | { readonly at: "deployed"; readonly first: boolean }
  | { readonly at: "checked"; readonly plan: Plan }
  | { readonly at: "failed"; readonly first: boolean; readonly why: string }
  | { readonly at: "rolled-back"; readonly first: false; readonly why: string }
);

type State = Working | Ended;

/** What a deploy would do, as far as `--check` can tell. */
interface Plan {
  readonly first: boolean | undefined;
  /** What would stop it. */
  readonly blocked: readonly string[];
  /** What couldn't be found out, and why. */
  readonly unchecked: readonly string[];
  /** Whether the version before would be put back if the new one didn't answer: absent on a first deploy, which has none, and where `first` is. */
  readonly goesBack?: boolean;
}

/** A step taken, and what came of it. */
interface Step {
  readonly step: Working["at"];
  readonly says: string;
}

/** What `cumulus deploy` says it did. */
export interface DeployReport {
  readonly outcome: Ended["at"];
  readonly url: string;
  readonly did: string;
  readonly worker: string;
  readonly bucket: string;
  /** What was built, and deployed unless `outcome` says otherwise. */
  readonly release: Release;
  /** Whether it is the first deploy of this Worker: absent where `--check` couldn't ask. */
  readonly first?: boolean;
  readonly steps: readonly Step[];
  /** What went wrong. */
  readonly why?: string;
  /** With `--check`: what would stop a deploy, and what couldn't be asked. */
  readonly blocked?: readonly string[];
  readonly unchecked?: readonly string[];
  /** With `--check`, of a later deploy: whether it would put the version before back if the new one didn't answer. */
  readonly goesBack?: boolean;
  /** It is deployed and answers as it should; or with `--check`, everything was asked and nothing would stop it. */
  readonly done: boolean;
}

const says = (error: unknown): string => {
  if (!(error instanceof Error)) {
    return String(error);
  }

  return error.cause === undefined
    ? error.message
    : `${error.message}: ${says(error.cause)}`;
};

/** Cloudflare couldn't be asked something, which says nothing of the answer. */
class UnaskedError extends Error {
  override readonly name = "UnaskedError";
}

/** What `cf` answers to a question, as `schema` reads it. */
const answerOf = <const Schema extends v.GenericSchema>(
  question: string,
  ran: Ran,
  schema: Schema
): v.InferOutput<Schema> => {
  if (ran.code !== 0) {
    throw new UnaskedError(
      `Cloudflare couldn't be asked ${question}: ${failureOf(ran).says}`
    );
  }

  let read: unknown;

  try {
    read = JSON.parse(ran.stdout);
  } catch {
    read = undefined;
  }

  const parsed = v.safeParse(schema, read);

  if (!parsed.success) {
    throw new UnaskedError(
      `cf answered something else than it is known to when asked ${question}`
    );
  }

  return parsed.output;
};

// The latest first, which is the one serving.
const deploymentsSchema = v.object({
  deployments: v.array(
    v.object({
      versions: v.array(
        v.object({ version_id: v.string(), percentage: v.number() })
      )
    })
  )
});

/** Cloudflare's code for a Worker the account doesn't have. */
const NO_WORKER = 10_007;

/** The version of the Worker serving every request: none where there is no such Worker, or nothing was ever deployed to it. */
const serving = async ({
  cf,
  settings
}: Given): Promise<string | undefined> => {
  const { name } = settings.deployment;
  const ran = await cf(["workers", "deployments", "list", "--worker", name]);

  // Only this says so: any other failure, a token's lack of permission among them, says nothing of whether it is there.
  if (ran.code !== 0 && failureOf(ran).codes.includes(NO_WORKER)) {
    return undefined;
  }

  const [latest] = answerOf(
    `whether it has a Worker called ${name}`,
    ran,
    deploymentsSchema
  ).deployments;

  if (latest === undefined) {
    return undefined;
  }

  const [version] = latest.versions;

  if (version?.percentage !== 100) {
    throw new Error(
      `the requests of ${name} are split between versions, by a gradual deployment that isn't finished: finish it first, as there is no one version to go back to`
    );
  }

  return version.version_id;
};

/** What `serving` says, or nothing where that can't be told. */
const servingNow = async (given: Given): Promise<string | undefined> => {
  try {
    return await serving(given);
  } catch {
    return undefined;
  }
};

/** Says that `now` serves in the place of what this deploy put up, where another deploy put it there: nothing where it is this one's or the one before, or where either isn't known. */
const overtakenBy = (
  now: string | undefined,
  { own, before }: Uploaded
): string | undefined =>
  now === undefined ||
  own === undefined ||
  now === own ||
  now === before?.version
    ? undefined
    : `version ${now} serves now, which is ${before === undefined ? "not" : "neither"} this deploy's (${own})${
        before === undefined ? "" : ` nor the one before it (${before.version})`
      }: another deploy went up meanwhile, and is left as it is`;

/** Refuses an address something else is at. `cf deploy` asks before it takes one over only where it has a terminal: here it has none, and would put the Worker in the place of whatever DNS record or other Worker is there without a word. */
const expectClear = async ({ cf, settings }: Given): Promise<void> => {
  const { hostname } = settings;
  const labels = hostname.split(".");
  let zone: string | undefined;

  // The zone is the longest name above the host's, or its own, that the account has one for.
  for (let from = 0; from < labels.length - 1 && zone === undefined; from++) {
    const name = labels.slice(from).join(".");

    zone = answerOf(
      `for the zone ${name}`,
      // oxlint-disable-next-line eslint/no-await-in-loop -- the longest first, until one is there
      await cf(["zones", "list", "--name", name]),
      v.array(v.object({ id: v.string() }))
    )[0]?.id;
  }

  if (zone === undefined) {
    throw new Error(
      `the account has no zone ${hostname} is in, so Cloudflare can't serve it there: add the domain to the account first`
    );
  }

  const records = answerOf(
    `what is at ${hostname}`,
    await cf([
      "dns",
      "records",
      "list",
      "--zone",
      zone,
      "--name-exact",
      hostname
    ]),
    v.array(v.object({ type: v.string() }))
  );

  if (records.length > 0) {
    throw new Error(
      `${hostname} has DNS records already (${records.map(({ type }) => type).join(", ")}), which deploying would replace: delete them first, or choose another name`
    );
  }
};

/** Refuses secrets whose signing key isn't the one the host has, by what it says of itself: someone would be giving a running host another's keys, and with them another rotation key, which its groups don't list. */
const expectOwn = (
  { settings, secrets }: Given,
  host: HostSays | undefined
): void => {
  if (secrets === undefined) {
    return;
  }

  if (host === undefined) {
    throw new Error(
      `${settings.url} doesn't answer, so nothing says whether ${secrets.file} has the keys it was given: leave out --secrets, and it keeps those it has`
    );
  }

  if (secrets.publicKeys.SIGNING_KEY !== host.signingKey) {
    throw new Error(
      `the SIGNING_KEY in ${secrets.file} is ${secrets.publicKeys.SIGNING_KEY}, and ${settings.url} has ${host.signingKey}: these aren't its keys. Leave out --secrets, and it keeps those it has; docs/keys.md says how to change one`
    );
  }
};

/** The generation of what the version before stores, as far as anyone can tell: a host that didn't answer is taken for one of the first, the lowest there is, as going back is safe only where nothing could have been raised. */
const storageBefore = (host: HostSays | undefined): number =>
  host?.storage ?? 1;

/** Whether the version before runs on whatever `built` may have stored by the time it is put back, which it does within a generation (`src/storage.ts`). */
const mayGoBack = (built: Built, host: HostSays | undefined): boolean =>
  built.release.storage === storageBefore(host);

/** Refuses code of a lower generation than the host's, which may not run on what is stored there, nor leave it as it should be. A host that doesn't answer is not refused, as deploying may be all that puts it right. */
const expectReads = (
  { settings }: Given,
  { release }: Built,
  host: HostSays | undefined
): void => {
  if (host !== undefined && release.storage < host.storage) {
    throw new Error(
      `what was built is of storage generation ${String(release.storage)}, and ${settings.url} is of ${String(host.storage)}: older code can't be trusted on what newer code has stored. Deploy a version of generation ${String(host.storage)} or later; docs/deploying.md says what a generation is`
    );
  }
};

/** What to say before anything is uploaded of a deploy that raises the generation, or may, and so couldn't be gone back from: nothing of any other. */
const oneWay = (built: Built, host: HostSays | undefined): readonly string[] =>
  built.release.storage <= storageBefore(host)
    ? []
    : [
        `${
          host === undefined
            ? `nothing says which storage generation it is of, and this build is of ${String(built.release.storage)}`
            : `it is of storage generation ${String(host.storage)}, and this build is of ${String(built.release.storage)}`
        }, so there is no automatic way back from this deploy: take a copy first, as docs/deploying.md says`
      ];

/** What the host says now, or nothing where it doesn't answer as one. */
const saysNow = async (
  { settings }: Given,
  fetcher: typeof fetch
): Promise<HostSays | undefined> => {
  try {
    return await askHost(settings.url, fetcher);
  } catch {
    return undefined;
  }
};

/** Asks the host until it answers with everything in `expected`, or `waitMs` has passed, and then says what was wrong the last time. A request that fails, by its certificate or its name not being there yet among other ways, is one more time it didn't. */
const settles = async (
  { settings }: Given,
  expected: Partial<HostSays>,
  waitMs: number,
  { fetcher, pollMs }: DeployTools
): Promise<string | undefined> => {
  const deadline = Date.now() + waitMs;

  for (;;) {
    let wrong: string | undefined;

    try {
      // oxlint-disable-next-line eslint/no-await-in-loop -- asked again only once it has answered
      const host = await askHost(settings.url, fetcher);
      const other = v
        .parse(
          v.array(
            v.picklist([
              "build",
              "version",
              "commit",
              "storage",
              "did",
              "signingKey"
            ])
          ),
          Object.keys(expected)
        )
        .find((name) => host[name] !== expected[name]);

      if (other === undefined) {
        return undefined;
      }

      wrong = `its ${other} is ${String(host[other])}, not ${String(expected[other])}`;
    } catch (error) {
      wrong = says(error);
    }

    if (Date.now() + pollMs > deadline) {
      return `${settings.url} didn't answer as it should within ${String(waitMs / 1000)} seconds: ${wrong}`;
    }

    // oxlint-disable-next-line eslint/no-await-in-loop -- the time between
    await sleep(pollMs);
  }
};

const text = v.object({ type: v.literal("text"), value: v.string() });
const whole = v.object({
  ...text.entries,
  value: v.pipe(v.string(), v.regex(/^[1-9]\d*$/u), v.transform(Number))
});

/** What `cf build` left in `root`, refused where it isn't a build of `settings`. */
const readBuilt = async (root: string, settings: Settings): Promise<Built> => {
  const { bundleDir, config } = (await readBuildOutput(root)).workers.default;
  const mainModule = config.manifest?.mainModule;
  const env = v.safeParse(
    v.object({
      PUBLIC_URL: text,
      COMMIT: v.optional(text),
      BUILD: text,
      // A project's Cumulus from before builds said so is of the first generation.
      STORAGE: v.optional(whole)
    }),
    config.env
  );

  if (
    bundleDir === undefined ||
    mainModule === undefined ||
    !env.success ||
    config.name !== settings.deployment.name ||
    env.output.PUBLIC_URL.value !== settings.deployment.vars.PUBLIC_URL
  ) {
    throw new Error(`what cf built in ${root} is not of ${settings.file}`);
  }

  return {
    release: {
      // First, as by this alone the new version is told from any other: the same version of the same commit may be deployed again, with other settings.
      build: env.output.BUILD.value,
      version: manifest.version,
      commit: env.output.COMMIT?.value ?? null,
      storage: env.output.STORAGE?.value ?? 1
    },
    digest: createHash("sha256")
      .update(JSON.stringify(config))
      .update(await readFile(join(bundleDir, mainModule)))
      .digest("hex")
  };
};

const named = ({ version, commit, build }: Release): string =>
  [
    `cumulus ${version}`,
    ...(commit === null ? [] : [`at ${commit}`]),
    ...(build === null ? [] : [`build ${build}`])
  ].join(" ");

/** Cloudflare's code for a bucket the account doesn't have. */
const NO_BUCKET = 10_006;

/** Refuses a first deploy without the host's secrets: it would answer every request with an error. */
const expectGiven = (secrets: SecretsFile | undefined): void => {
  if (secrets === undefined) {
    throw new Error(
      "this is a first deploy, and the host has no keys yet: make them with cumulus keys new, keep a copy, and give the file with --secrets"
    );
  }
};

/** What a deploy would do, asked of Cloudflare and the host as far as each can be. */
const rehearse = async (
  given: Given,
  built: Built,
  fetcher: typeof fetch
): Promise<Plan & { readonly says: string }> => {
  const { settings, secrets } = given;
  const blocked: string[] = [];
  const unchecked: string[] = [];
  const attempt = async <T>(
    run: () => T | Promise<T>
  ): Promise<T | undefined> => {
    try {
      return await run();
    } catch (error) {
      (error instanceof UnaskedError ? unchecked : blocked).push(says(error));

      return undefined;
    }
  };
  const asked = await attempt(async () => ({ version: await serving(given) }));

  if (asked === undefined) {
    return {
      first: undefined,
      blocked,
      unchecked,
      says: "it can't be told whether this is a first deploy, nor what is at its address, nor whether its bucket is there"
    };
  }

  if (asked.version !== undefined) {
    const host = await saysNow(given, fetcher);

    await attempt(() => {
      expectOwn(given, host);
    });
    await attempt(() => {
      expectReads(given, built, host);
    });

    return {
      first: false,
      blocked,
      unchecked,
      goesBack: mayGoBack(built, host),
      says: [
        `a later deploy: version ${asked.version} serves, ${host === undefined ? "and the host doesn't answer" : named(host)}`,
        ...oneWay(built, host)
      ].join("; ")
    };
  }

  await attempt(() => {
    expectGiven(secrets);
  });
  await attempt(async () => expectClear(given));

  const { bucket } = settings.deployment;
  const found = await attempt(async () => {
    const ran = await given.cf(["r2", "buckets", "get", bucket]);

    if (ran.code !== 0 && failureOf(ran).codes.includes(NO_BUCKET)) {
      return false;
    }

    answerOf(`for the bucket ${bucket}`, ran, v.object({}));

    return true;
  });

  return {
    first: true,
    blocked,
    unchecked,
    says: `a first deploy, of a Worker called ${settings.deployment.name}${
      found === undefined
        ? ""
        : `, ${found ? "with the bucket that is there" : "which makes the bucket"}, ${bucket}`
    }`
  };
};

/** `cf`, run for `file`'s deployment and in its account, with nothing in `secrets` left in what it says. */
const cfFor = (
  cf: Cf,
  { file, deployment }: Settings,
  secrets: SecretsFile | undefined
): Cf => {
  const hidden = Object.values(secrets?.secrets ?? {}).filter(
    (value) => value !== "off"
  );
  const without = (said: string): string =>
    hidden.reduce((left, value) => left.replaceAll(value, "(hidden)"), said);

  return async (args) => {
    const { code, stdout, stderr } = await cf(args, {
      CUMULUS_DEPLOYMENT: file,
      ...(deployment.accountId !== undefined && {
        CLOUDFLARE_ACCOUNT_ID: deployment.accountId
      })
    });

    return { code, stdout: without(stdout), stderr: without(stderr) };
  };
};

/** Takes `state` to the next, saying what came of it. */
const advance = async (
  state: Working,
  options: DeployOptions,
  tools: DeployTools
): Promise<{ readonly next: State; readonly says: string }> => {
  switch (state.at) {
    case "reading": {
      const secrets =
        options.secrets === undefined
          ? undefined
          : await readSecrets(options.secrets);
      const settings = await readDeployment(
        tools.root,
        options.deployment,
        secrets?.secrets
      );
      const cf = cfFor(tools.cf, settings, secrets);

      return {
        next: { at: "building", given: { settings, secrets, cf } },
        says: `${settings.file} is a deployment of ${settings.url}`
      };
    }
    case "building": {
      const { given } = state;
      // In no mode, as the tests' leaves the deployment out.
      const ran = await given.cf(["build"]);

      // What an earlier build left is there still.
      if (ran.code !== 0) {
        throw new Error(`the build failed: ${failureOf(ran).says}`);
      }

      const built = await readBuilt(tools.root, given.settings);

      return {
        next: { at: options.check ? "rehearsing" : "asking", given, built },
        says: named(built.release)
      };
    }
    case "rehearsing": {
      const { given, built } = state;
      const ran = await given.cf(["deploy", "--prebuilt", "--dry-run"]);

      if (ran.code !== 0) {
        throw new Error(`cf wouldn't deploy it: ${failureOf(ran).says}`);
      }

      const plan = await rehearse(given, built, tools.fetcher);

      return { next: { at: "checked", given, built, plan }, says: plan.says };
    }
    case "asking": {
      const { given, built } = state;
      const version = await serving(given);

      return version === undefined
        ? {
            next: { at: "clearing", given, built },
            says: "nothing is deployed yet: this is a first deploy"
          }
        : {
            next: { at: "comparing", given, built, version },
            says: `version ${version} serves: this is a later deploy`
          };
    }
    case "clearing": {
      const { given, built } = state;

      expectGiven(given.secrets);
      await expectClear(given);

      return {
        next: { at: "uploading", given, built, before: undefined },
        says: `nothing is at ${given.settings.hostname}`
      };
    }
    case "comparing": {
      const { given, built, version } = state;
      const host = await saysNow(given, tools.fetcher);

      expectOwn(given, host);
      expectReads(given, built, host);

      return {
        next: { at: "uploading", given, built, before: { version, host } },
        says: [
          host === undefined
            ? "the host doesn't answer"
            : `the host runs ${named(host)}`,
          ...oneWay(built, host),
          ...(given.secrets === undefined
            ? []
            : [
                `the SIGNING_KEY in ${given.secrets.file} is its own, and nothing in the file is sent: it keeps the secrets it has`
              ])
        ].join("; ")
      };
    }
    case "uploading": {
      const { given, built, before } = state;
      const first = before === undefined;

      if (
        (await readBuilt(tools.root, given.settings)).digest !== built.digest
      ) {
        throw new Error(
          "something else was built here since, and nothing was deployed: run this again with nothing else building"
        );
      }

      const ran = await given.cf([
        "deploy",
        "--prebuilt",
        "--message",
        named(built.release),
        // A first deploy makes the bucket, which `cf` does by itself. Later it is there, and one that isn't is a mistake in its name: an empty one in its place would look like every file lost.
        ...(first ? [] : ["--no-provision"]),
        // Only a first deploy sends the keys. Later the host keeps those it has: a file given then was held to the host's signing key (`comparing`), which says nothing of the rest of it, and another rotation key sent in their place is one none of its groups list.
        ...(first && given.secrets !== undefined
          ? ["--secrets-file", given.secrets.file]
          : [])
      ]);

      if (ran.code === 0) {
        const now = await servingNow(given);
        // The one before is never what was just put up: Cloudflare hasn't caught up, or someone went back already.
        const own = now === before?.version ? undefined : now;

        return {
          next: { at: "verifying", given, built, before, own },
          says: "uploaded, and given every request"
        };
      }

      const why = `the upload failed: ${failureOf(ran).says}`;

      if (first) {
        return {
          next: { at: "failed", given, built, first, why },
          says: "failed"
        };
      }

      return {
        next: { at: "returning", given, built, before, own: undefined, why },
        says: "failed"
      };
    }
    case "verifying": {
      const { given, built, before, own } = state;
      const first = before === undefined;
      const { settings, secrets } = given;
      const signingKey =
        secrets?.publicKeys.SIGNING_KEY ?? before?.host?.signingKey;
      const why = await settles(
        given,
        {
          ...built.release,
          did: settings.did,
          ...(signingKey !== undefined && { signingKey })
        },
        before?.host === undefined ? options.firstWaitMs : options.waitMs,
        tools
      );

      if (why === undefined) {
        return {
          next: { at: "deployed", given, built, first },
          says: "the host answers as the build that was deployed"
        };
      }

      const overtaken = overtakenBy(await servingNow(given), state);

      if (overtaken !== undefined) {
        return {
          next: { at: "failed", given, built, first, why: overtaken },
          says: overtaken
        };
      }

      return first
        ? { next: { at: "failed", given, built, first, why }, says: why }
        : {
            next: { at: "returning", given, built, before, own, why },
            says: why
          };
    }
    case "returning": {
      const { given, built, before, own, why } = state;
      // Where this is unknown, the version before is put back whatever serves.
      const now = await servingNow(given);

      // An upload refused left the version before where it was. To deploy it again would be one more change.
      if (now === before.version) {
        return {
          next: {
            at: "failed",
            given,
            built,
            first: false,
            why: `${why}\nNothing was changed: version ${now} serves as before`
          },
          says: `version ${now} still serves`
        };
      }

      // Asked again right before going back, as one may have gone up since.
      const overtaken = overtakenBy(now, state);

      if (overtaken !== undefined) {
        return {
          next: { at: "failed", given, built, first: false, why: overtaken },
          says: overtaken
        };
      }

      if (!mayGoBack(built, before.host)) {
        const stays = `${now === undefined ? "The new version may still serve, as Cloudflare couldn't say which does" : "The new version still serves"}: version ${before.version} was not put back, as it ${
          before.host === undefined
            ? "didn't answer before this deploy, so nothing says which storage generation it is of"
            : `is of storage generation ${String(before.host.storage)}`
        }, and the new one is of ${String(built.release.storage)} and may have changed what is stored in ways the one before can't be trusted to run on`;

        return {
          next: {
            at: "failed",
            given,
            built,
            first: false,
            why: `${why}\n${stays}. The way out is forward: deploy a version of generation ${String(built.release.storage)} or later that answers. What there is of before is the copy you took, or one of any moment of the last 30 days that Cloudflare still gives, to read and not to put back: docs/deploying.md, "Copies, and going back", says how`
          },
          says: stays
        };
      }

      const ran = await given.cf([
        "workers",
        "deployments",
        "create",
        "--worker",
        given.settings.deployment.name,
        "--strategy",
        "percentage",
        "--versions",
        JSON.stringify([{ version_id: before.version, percentage: 100 }])
      ]);

      if (ran.code !== 0) {
        const stuck = `version ${before.version} couldn't be put back: ${failureOf(ran).says}`;

        return {
          next: {
            at: "failed",
            given,
            built,
            first: false,
            why: `${why}\nThe new version still serves: ${stuck}`
          },
          says: stuck
        };
      }

      return {
        next: { at: "reverifying", given, built, before, own, why },
        says: `version ${before.version} was given every request again`
      };
    }
    case "reverifying": {
      const { given, built, before, why } = state;
      const wrong =
        before.host === undefined
          ? "the host didn't answer before this deploy either, so nothing says whether it is as it was"
          : await settles(given, before.host, options.waitMs, tools);

      return wrong === undefined
        ? {
            next: { at: "rolled-back", given, built, first: false, why },
            says: "the host answers as it did before"
          }
        : {
            next: {
              at: "failed",
              given,
              built,
              first: false,
              why: `${why}\nVersion ${before.version} was put back, but ${wrong}`
            },
            says: wrong
          };
    }
    default: {
      return state satisfies never;
    }
  }
};

const isEnded = (state: State): state is Ended =>
  ["deployed", "checked", "failed", "rolled-back"].includes(state.at);

const reportOf = (
  { given: { settings }, built, ...ended }: Ended,
  steps: readonly Step[]
): DeployReport => {
  const report = {
    outcome: ended.at,
    url: settings.url,
    did: settings.did,
    worker: settings.deployment.name,
    bucket: settings.deployment.bucket,
    release: built.release,
    steps
  };

  if (ended.at === "checked") {
    const { first, blocked, unchecked, goesBack } = ended.plan;

    return {
      ...report,
      ...(first !== undefined && { first }),
      blocked,
      unchecked,
      ...(goesBack !== undefined && { goesBack }),
      done: blocked.length === 0 && unchecked.length === 0
    };
  }

  const { first } = ended;

  return ended.at === "deployed"
    ? { ...report, first, done: true }
    : { ...report, first, why: ended.why, done: false };
};

/** Deploys the host `options` names, or only says what that would do. */
export const deploy = async (
  options: DeployOptions,
  tools: DeployTools
): Promise<DeployReport> => {
  const steps: Step[] = [];
  let state: State = { at: "reading" };

  while (!isEnded(state)) {
    const { at }: Working = state;
    // oxlint-disable-next-line eslint/no-await-in-loop -- each step from the one before
    const moved = await advance(state, options, tools);

    steps.push({ step: at, says: moved.says });
    // What `cf` said can be many lines, which the report has as they were.
    tools.say(`${at}: ${moved.says.replaceAll(/\s*\n\s*/gu, " ")}`);
    state = moved.next;
  }

  return reportOf(state, steps);
};
