import {
  mkdir,
  mkdtempDisposable,
  readFile,
  writeFile
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  afterAll,
  beforeAll,
  beforeEach,
  describe,
  expect,
  inject,
  it
} from "vite-plus/test";
import manifest from "../../package.json" with { type: "json" };
import type { Cf, Ran } from "../../scripts/cf";
import { deploy, type DeployReport } from "../../scripts/deploy";
import { newKeys, readSecrets } from "../../scripts/host-keys";
import { STORAGE } from "../storage";
import { MAIN } from "./build";
import {
  HANDLE_DOMAIN,
  HOST,
  HOST_URL,
  SERVICE_DID,
  startSandbox,
  type Sandbox
} from "./sandbox";

/**
 * A deploy replaces a host that people's groups live on, run by a person who isn't watching each step, or by a service with nobody watching at all. So it must refuse what it can tell is wrong before anything is changed, take the host's own word at its own address for whether it worked, put the version before back when it didn't, and never say it is done when it isn't. And the keys it carries are the whole of the host's say over its groups: they may reach Cloudflare by the file they are in, and nothing else that anyone can read.
 *
 * The host here is the real Worker, in the sandbox, started again as a deploy would have it. `Cloudflare` stands in for `cf` and the account behind it: it takes the commands `cf` takes, and answers as `cf` 1.4.0 was seen to (`deploy-cf.spec.ts` runs `cf` itself).
 */

const NAME = "maple";
const BUCKET = "maple-blobs";
const COMMIT = { before: "a".repeat(40), now: "b".repeat(40) };
const BUILD = { before: "a".repeat(16), now: "b".repeat(16) };
/** What a version is deployed as, for a person going back later to find it by. */
const MESSAGE = `cumulus ${manifest.version} at ${COMMIT.now} build ${BUILD.now}`;

const answered = (result: unknown): Ran => ({
  code: 0,
  stdout: JSON.stringify(result),
  stderr: ""
});
const failed = (message: string, code?: number): Ran => ({
  code: 1,
  stdout: "",
  stderr: `├  Deploy\n\n${JSON.stringify({
    error: {
      kind: "api",
      message,
      ...(code !== undefined && { errors: [{ code, message }] })
    }
  })}\n`
});

interface Version {
  readonly id: string;
  /** What the host is started with to be this version: its commit, its stamp and its secrets. */
  readonly vars: Readonly<Record<string, string>>;
  /** The storage generation it says it is of: `unsaid` by a host from before any did. */
  readonly storage: Generation;
}

type Generation = number | "unsaid";

/** What each step of a deploy said, by the step. */
const stepsOf = ({ steps }: DeployReport): Record<string, string> =>
  Object.fromEntries(steps.map(({ step, says }) => [step, says]));

class Cloudflare {
  readonly calls: {
    args: readonly string[];
    env: Readonly<Record<string, string>>;
  }[] = [];
  readonly versions: Version[] = [];
  readonly buckets = new Set<string>();
  /** What is at the host's name. */
  records: { type: string }[] = [];
  zones: readonly string[] = [HOST];
  serving: { version_id: string; percentage: number }[] = [];
  /** The commit `cf build` builds. */
  commit: string | undefined = COMMIT.now;
  /** The stamp it gives it. */
  stamp: string | undefined = BUILD.now;
  /** The storage generation of what it builds. */
  storage: Generation = STORAGE;
  /** What the versions uploaded from now on are given in place of what they are deployed with. */
  broken: Readonly<Record<string, string>> = {};
  /** What a command answers instead of doing anything, by how it begins. */
  readonly refuses = new Map<string, Ran>();

  readonly #root: string;
  readonly #sandbox: Sandbox;

  constructor(root: string, sandbox: Sandbox) {
    this.#root = root;
    this.#sandbox = sandbox;
  }

  readonly cf: Cf = async (args, env = {}) => {
    this.calls.push({ args, env });

    const said = args.join(" ");

    for (const [command, ran] of this.refuses) {
      if (said.startsWith(command)) {
        return ran;
      }
    }

    if (said === "build") {
      await this.build(env["CUMULUS_DEPLOYMENT"] ?? "");

      return answered("");
    }

    if (said.startsWith("deploy --prebuilt --dry-run")) {
      return answered("");
    }

    if (said.startsWith("deploy --prebuilt")) {
      return this.#upload(args);
    }

    if (said.startsWith("workers deployments list")) {
      return this.versions.length === 0
        ? failed("This Worker does not exist on your account.", 10_007)
        : answered({ deployments: [{ versions: this.serving }] });
    }

    if (said.startsWith("workers deployments create")) {
      const versions = JSON.parse(args.at(-1) ?? "") as typeof this.serving;

      await this.#serve(versions[0]?.version_id ?? "");

      return answered({});
    }

    if (said.startsWith("zones list")) {
      return answered(
        this.zones.includes(args.at(-1) ?? "") ? [{ id: "zone" }] : []
      );
    }

    if (said.startsWith("dns records list")) {
      return answered(this.records);
    }

    if (said.startsWith("r2 buckets get")) {
      return this.buckets.has(args.at(-1) ?? "")
        ? answered({ name: args.at(-1) })
        : failed("The specified bucket does not exist.", 10_006);
    }

    throw new Error(`no stand-in for cf ${said}`);
  };

  /** Leaves in the checkout what `cf build` does for the deployment in `file`. */
  async build(file: string): Promise<void> {
    const { default: deployment } = (await import(
      /* @vite-ignore */ `file:///${file.replaceAll("\\", "/").replace(/^\//u, "")}`
    )) as { default: { name: string; vars: Record<string, string> } };
    const out = join(this.#root, ".cloudflare/output/v1");
    const { env, ...worker } = inject("worker");
    const { COMMIT: _, BUILD: __, STORAGE: ___, ...bindings } = env ?? {};

    await mkdir(join(out, "workers/default/bundle"), { recursive: true });
    await writeFile(
      join(out, "config.json"),
      JSON.stringify({ buildContext: { isPreview: false } })
    );
    await writeFile(
      join(out, "workers/default/bundle/index.js"),
      "export default {};"
    );
    await writeFile(
      join(out, "workers/default/worker.config.json"),
      JSON.stringify({
        ...worker,
        name: deployment.name,
        env: {
          ...bindings,
          ...Object.fromEntries(
            Object.entries({
              ...deployment.vars,
              ...(this.commit !== undefined && { COMMIT: this.commit }),
              ...(this.stamp !== undefined && { BUILD: this.stamp }),
              ...(this.storage !== "unsaid" && {
                STORAGE: String(this.storage)
              })
            }).map(([name, value]) => [name, { type: "text", value }])
          )
        },
        manifest: {
          type: "complete",
          mainModule: "index.js",
          modules: { "index.js": { type: "esm" } }
        }
      })
    );
  }

  /** A version of the host there already, or put up beside this. */
  async put(
    vars: Readonly<Record<string, string>>,
    storage: Generation = STORAGE
  ): Promise<string> {
    const id = `version-${String(this.versions.length + 1)}`;

    this.versions.push({ id, vars, storage });
    await this.#serve(id);

    return id;
  }

  async #upload(args: readonly string[]): Promise<Ran> {
    const at = args.indexOf("--secrets-file");
    const secrets =
      at === -1
        ? {}
        : (JSON.parse(await readFile(args[at + 1] ?? "", "utf8")) as Record<
            string,
            string
          >);
    const { env } = JSON.parse(
      await readFile(
        join(
          this.#root,
          ".cloudflare/output/v1/workers/default/worker.config.json"
        ),
        "utf8"
      )
    ) as { env: Record<string, { value: string }> };

    if (!args.includes("--no-provision")) {
      this.buckets.add(BUCKET);
    }

    const { COMMIT: _, BUILD: __, ...kept } = this.versions.at(-1)?.vars ?? {};

    // The secrets a Worker has stay, as `keep_bindings` asks.
    await this.put(
      {
        ...kept,
        ...secrets,
        ...(env["COMMIT"] !== undefined && { COMMIT: env["COMMIT"].value }),
        BUILD: env["BUILD"]?.value ?? "",
        ...this.broken
      },
      env["STORAGE"] === undefined ? "unsaid" : Number(env["STORAGE"].value)
    );

    return answered("");
  }

  async #serve(id: string): Promise<void> {
    const version = this.versions.find((each) => each.id === id);

    this.serving = [{ version_id: id, percentage: 100 }];
    await this.#sandbox.restart(false, version?.vars);
  }

  /** The host's answer as the version serving gives it: its generation is in its code, and every version here is the one Worker. */
  async answered(url: string, response: Response): Promise<Response> {
    if (!url.endsWith("/_health") || !response.ok) {
      return response;
    }

    const { storage: _, ...body } =
      await response.json<Record<string, unknown>>();
    const said = this.versions.find(
      ({ id }) => id === this.serving[0]?.version_id
    )?.storage;

    return Response.json({
      ...body,
      ...(said !== "unsaid" && { storage: said })
    });
  }

  /** Everything `cf` was run with. */
  get said(): string[] {
    return this.calls.map(({ args }) => args.join(" "));
  }

  /** The commands that would have changed something. */
  get changes(): string[] {
    return this.said.filter(
      (said) =>
        said !== "build" &&
        !said.includes("--dry-run") &&
        !/^(?:workers deployments|zones|dns records) list|^r2 buckets get/u.test(
          said
        )
    );
  }
}

describe("deploying a host", { timeout: 60_000 }, () => {
  let dir: Awaited<ReturnType<typeof mkdtempDisposable>>;
  let root: string;
  let sandbox: Sandbox;
  let cloudflare: Cloudflare;
  let own: Awaited<ReturnType<typeof readSecrets>>;
  let others: Awaited<ReturnType<typeof readSecrets>>;
  let deployment: string;
  let files = 0;
  /** What the host's address does before it reaches the host: a fault per request, until there are none. */
  let faults: Error[] = [];
  /** Every request sent to the host. */
  let asked: string[] = [];
  /** What the last deploy said as it went. */
  let said: string[] = [];
  /** What happens elsewhere as `cf` is run with a command, before it answers. */
  let meanwhile: ((command: string) => Promise<void>) | undefined;

  /** A file by itself, as a module is read once however it changes. */
  const write = async (contents: string, kind = "ts"): Promise<string> => {
    files += 1;

    const file = join(dir.path, `file-${String(files)}.${kind}`);

    await writeFile(file, contents);

    return file;
  };
  const settings = async (
    vars: Readonly<Record<string, string>> = {},
    over: Readonly<Record<string, unknown>> = {}
  ): Promise<string> =>
    write(
      `export default ${JSON.stringify({
        name: NAME,
        bucket: BUCKET,
        vars: { PUBLIC_URL: HOST_URL, HANDLE_DOMAIN, ...vars },
        ...over
      })};`
    );

  /** That none of either file's secrets are in `text`, nor in what `cf` was run with. */
  const expectNoSecrets = (text: string): void => {
    for (const secret of [own, others].flatMap(({ secrets }) =>
      Object.values(secrets)
    )) {
      expect(text).not.toContain(secret);
      expect(JSON.stringify(cloudflare.calls)).not.toContain(secret);
    }
  };

  const run = async (
    options: Partial<Parameters<typeof deploy>[0]> = {}
  ): Promise<DeployReport> => {
    said = [];

    const report = await deploy(
      { deployment, check: false, waitMs: 400, firstWaitMs: 800, ...options },
      {
        root,
        cf: async (args, env) => {
          await meanwhile?.(args.join(" "));

          return cloudflare.cf(args, env);
        },
        fetcher: async (input, init) => {
          const { url } = new Request(input);

          asked.push(url);

          const fault = faults.shift();

          if (fault !== undefined) {
            throw fault;
          }

          if (cloudflare.versions.length === 0) {
            throw new TypeError("fetch failed");
          }

          return cloudflare.answered(
            url,
            await sandbox.terrarium.fetch(new Request(url, init))
          );
        },
        pollMs: 20,
        say: (line) => said.push(line)
      }
    );

    expectNoSecrets(JSON.stringify([report, said]));

    return report;
  };

  /** That it is refused, `says` said, with nothing changed. */
  const expectRefused = async (
    refused: Promise<unknown>,
    ...says: readonly string[]
  ): Promise<void> => {
    const error = await refused.then(
      () => undefined,
      (thrown: unknown) => thrown
    );

    expect(error).toBeInstanceOf(Error);

    const message = error instanceof Error ? error.message : "";

    for (const each of says) {
      expect(message).toContain(each);
    }

    expectNoSecrets(JSON.stringify([message, said]));
    expect(cloudflare.changes).toEqual([]);
  };

  const health = async (): Promise<unknown> =>
    (await sandbox.fetch("/xrpc/_health")).json();

  beforeAll(async () => {
    dir = await mkdtempDisposable(join(tmpdir(), "cumulus-deploy-"));
    root = join(dir.path, "checkout");
    await mkdir(root);

    // The Worker without a commit or a stamp but those each version is given.
    const { env, ...worker } = inject("worker");
    const { COMMIT: _, BUILD: __, ...bindings } = env ?? {};

    sandbox = await startSandbox({
      accounts: [],
      built: {
        script: inject("bundles")[MAIN]!,
        worker: { ...worker, env: bindings }
      }
    });
    [own, others] = await Promise.all(
      ["own", "others"].map(async (name) =>
        readSecrets((await newKeys(join(dir.path, `${name}.json`))).file)
      ) as [ReturnType<typeof readSecrets>, ReturnType<typeof readSecrets>]
    );
    deployment = await settings();
  }, 120_000);

  beforeEach(() => {
    cloudflare = new Cloudflare(root, sandbox);
    faults = [];
    asked = [];
    meanwhile = undefined;
  });

  afterAll(async () => {
    await sandbox?.dispose();
    await dir?.remove();
  });

  /** The host as it runs already, deployed with its own keys. */
  const already = async (
    over: Readonly<Record<string, string>> = {},
    storage: Generation = STORAGE
  ): Promise<string> => {
    cloudflare.buckets.add(BUCKET);

    return cloudflare.put(
      {
        ...own.secrets,
        COMMIT: COMMIT.before,
        BUILD: BUILD.before,
        ...over
      },
      storage
    );
  };

  describe("for the first time", () => {
    it("puts it up with its keys and its bucket, and is done only once the host itself says it runs what was built, with those keys", async () => {
      const report = await run({ secrets: own.file });

      expect(report).toMatchObject({
        outcome: "deployed",
        first: true,
        url: HOST_URL,
        did: SERVICE_DID,
        release: {
          version: manifest.version,
          commit: COMMIT.now,
          build: BUILD.now
        },
        done: true
      });
      expect(report.steps.map(({ step }) => step)).toEqual([
        "reading",
        "building",
        "asking",
        "clearing",
        "uploading",
        "verifying"
      ]);
      // The keys go by the file they are in.
      expect(cloudflare.changes).toEqual([
        `deploy --prebuilt --message ${MESSAGE} --secrets-file ${own.file}`
      ]);
      expect(cloudflare.calls[0]).toEqual({
        args: ["build"],
        env: { CUMULUS_DEPLOYMENT: deployment }
      });
      await expect(health()).resolves.toEqual({
        version: manifest.version,
        commit: COMMIT.now,
        build: BUILD.now,
        storage: STORAGE
      });
    });

    it("waits while the address has no certificate yet, and doesn't ask it before there is one to have, as its name not being there would be remembered", async () => {
      faults = Array.from(
        { length: 9 },
        () =>
          new TypeError("fetch failed", {
            cause: new Error("unable to verify the first certificate")
          })
      );

      await expect(run({ secrets: own.file })).resolves.toMatchObject({
        outcome: "deployed"
      });
      expect(faults).toEqual([]);
      expect(asked.length).toBeGreaterThan(9);

      cloudflare = new Cloudflare(root, sandbox);
      asked = [];
      cloudflare.refuses.set("deploy --prebuilt", failed("refused"));
      await run({ secrets: own.file });
      expect(asked).toEqual([]);
    });

    it("fails where the host never answers as it should, and goes back to nothing, as there is nothing to go back to", async () => {
      cloudflare.broken = { SIGNING_KEY: "" };

      const report = await run({ secrets: own.file });

      expect(report).toMatchObject({
        outcome: "failed",
        first: true,
        done: false
      });
      expect(report.why).toContain("answered 500");
      expect(cloudflare.changes).toHaveLength(1);
      expect(cloudflare.serving).toHaveLength(1);
    });

    it("fails where the host answers with another key than the one it was given", async () => {
      cloudflare.broken = { SIGNING_KEY: others.secrets.SIGNING_KEY };

      const report = await run({ secrets: own.file });

      expect(report).toMatchObject({ outcome: "failed", done: false });
      expect(report.why).toContain(others.publicKeys.SIGNING_KEY);
    });

    it("is refused without the host's secrets, as it would answer everything with an error", async () => {
      await expectRefused(run(), "first deploy", "cumulus keys new");
    });

    it("is refused where something is at the address already, which cf would replace without asking", async () => {
      cloudflare.records = [{ type: "CNAME" }];
      await expectRefused(run({ secrets: own.file }), HOST, "CNAME");
    });

    it("is refused where the account hasn't the domain", async () => {
      cloudflare.zones = [];
      await expectRefused(run({ secrets: own.file }), "no zone");
    });
  });

  describe("again", () => {
    it("puts the new version up and leaves the host the secrets it has, and its bucket alone", async () => {
      await already();

      const report = await run();

      expect(report).toMatchObject({
        outcome: "deployed",
        first: false,
        done: true
      });
      expect(cloudflare.changes).toEqual([
        `deploy --prebuilt --message ${MESSAGE} --no-provision`
      ]);
      await expect(health()).resolves.toMatchObject({ commit: COMMIT.now });
    });

    it("takes the host's own secrets, and refuses another host's, whose rotation key none of its groups list", async () => {
      await already();
      await expectRefused(
        run({ secrets: others.file }),
        others.publicKeys.SIGNING_KEY,
        own.publicKeys.SIGNING_KEY
      );
      await expect(run({ secrets: own.file })).resolves.toMatchObject({
        outcome: "deployed"
      });
    });

    it("sends no secrets again, as a file with the host's signing key may hold another rotation key, which nothing could tell", async () => {
      await already();

      // Its own signing key, so it passes for the host's, with the rotation and encryption keys of another.
      const mixed = await write(
        JSON.stringify({
          ...others.secrets,
          SIGNING_KEY: own.secrets.SIGNING_KEY
        }),
        "json"
      );
      const report = await run({ secrets: mixed });

      expect(report).toMatchObject({ outcome: "deployed", first: false });
      expect(cloudflare.changes).toEqual([
        `deploy --prebuilt --message ${MESSAGE} --no-provision`
      ]);
      expect(
        report.steps.find(({ step }) => step === "comparing")?.says
      ).toContain("nothing in the file is sent");
    });

    it("refuses secrets where the host doesn't answer, as nothing says whose they are", async () => {
      await already({ SIGNING_KEY: "" });
      await expectRefused(run({ secrets: own.file }), "leave out --secrets");
    });

    it("goes back to the version that served before where the new one never says it runs, and says rolled-back once that serves again", async () => {
      const before = await already();

      cloudflare.broken = { SIGNING_KEY: "" };

      const report = await run();

      expect(report).toMatchObject({
        outcome: "rolled-back",
        first: false,
        done: false
      });
      expect(report.why).toContain("answered 500");
      expect(report.steps.map(({ step }) => step).slice(-3)).toEqual([
        "verifying",
        "returning",
        "reverifying"
      ]);
      expect(cloudflare.serving).toEqual([
        { version_id: before, percentage: 100 }
      ]);
      await expect(health()).resolves.toMatchObject({ commit: COMMIT.before });
    });

    it("goes back where the host answers, and still as the version before, though both are of one commit: a deploy nobody sees is none, and the same code deployed with other settings is another version", async () => {
      await already({ COMMIT: COMMIT.now });
      cloudflare.broken = { BUILD: BUILD.before };

      const report = await run();

      expect(report.outcome).toBe("rolled-back");
      expect(report.why).toContain(`its build is ${BUILD.before}`);
    });

    it.each([
      ["the commit that runs already", COMMIT.now],
      ["no commit, as a project without git has none", undefined]
    ])(
      "deploys a build of %s, which its own stamp tells from the one before",
      async (_what, commit) => {
        await already(commit === undefined ? {} : { COMMIT: commit });
        cloudflare.commit = commit;

        await expect(run()).resolves.toMatchObject({
          outcome: "deployed",
          release: { commit: commit ?? null, build: BUILD.now },
          done: true
        });
        await expect(health()).resolves.toMatchObject({ build: BUILD.now });
      }
    );

    it("goes back where the upload failed with the new version serving already", async () => {
      const before = await already();
      const { cf } = cloudflare;
      const report = await deploy(
        { deployment, check: false, waitMs: 400, firstWaitMs: 800 },
        {
          root,
          cf: async (args, env) => {
            const ran = await cf(args, env);

            return args[0] === "deploy" ? failed("no such domain") : ran;
          },
          fetcher: async (input, init) =>
            sandbox.terrarium.fetch(new Request(input, init)),
          pollMs: 20,
          say: () => {}
        }
      );

      expect(report.outcome).toBe("rolled-back");
      expect(report.why).toContain("no such domain");
      expect(cloudflare.serving[0]?.version_id).toBe(before);
    });

    it("changes nothing more where the upload was refused and the version before still serves", async () => {
      await already();
      cloudflare.refuses.set(
        "deploy --prebuilt",
        failed("Rerun with cf deploy --force")
      );

      const report = await run();

      expect(report).toMatchObject({ outcome: "failed", done: false });
      expect(report.why).toContain("Rerun with cf deploy --force");
      expect(report.why).toContain("Nothing was changed");
      expect(cloudflare.changes).toHaveLength(1);
    });

    it("says that the new version still serves where Cloudflare won't go back, and never that it did", async () => {
      await already();
      cloudflare.broken = { SIGNING_KEY: "" };
      cloudflare.refuses.set(
        "workers deployments create",
        failed("a secret has changed")
      );

      const report = await run();

      expect(report).toMatchObject({ outcome: "failed", done: false });
      expect(report.why).toContain("The new version still serves");
      expect(report.why).toContain("a secret has changed");
    });

    it("doesn't say rolled-back where the version put back can't be told to serve", async () => {
      await already({ SIGNING_KEY: "" });
      cloudflare.broken = { SIGNING_KEY: "" };

      const report = await run();

      expect(report).toMatchObject({ outcome: "failed", done: false });
      expect(report.why).toContain("was put back, but");
    });

    describe("with another deploy at the same time", () => {
      const theirs = "c".repeat(16);
      /** Another deploy, of a build of its own, once `cf` has been asked `times` times what serves since this one's upload. */
      const overtakeAfter = (times: number): void => {
        let since = -1;

        meanwhile = async (command) => {
          if (command.startsWith("deploy --prebuilt")) {
            since = 0;
          } else if (
            since >= 0 &&
            command.startsWith("workers deployments list")
          ) {
            if (since === times) {
              await cloudflare.put({ ...own.secrets, BUILD: theirs });
            }

            since += 1;
          }
        };
      };

      it.each([
        ["while it is asked whether it runs", 1, ["uploading", "verifying"]],
        [
          "right before it would have gone back",
          2,
          ["uploading", "verifying", "returning"]
        ]
      ])(
        "leaves one that went up %s as it is, though its own never answered: going back would undo a deploy that may have been said to be done",
        async (_what, times, steps) => {
          const before = await already();

          cloudflare.broken = { SIGNING_KEY: "" };
          overtakeAfter(times);

          const report = await run();

          expect(report).toMatchObject({
            outcome: "failed",
            first: false,
            done: false,
            why: `version version-3 serves now, which is neither this deploy's (version-2) nor the one before it (${before}): another deploy went up meanwhile, and is left as it is`
          });
          expect(
            report.steps.map(({ step }) => step).slice(-steps.length)
          ).toEqual(steps);
          expect(cloudflare.serving).toEqual([
            { version_id: "version-3", percentage: 100 }
          ]);
          expect(cloudflare.changes).toEqual([
            `deploy --prebuilt --message ${MESSAGE} --no-provision`
          ]);
          await expect(health()).resolves.toMatchObject({ build: theirs });
        }
      );

      it("says so of a first deploy as well: that the host didn't answer as this build would send someone looking for a fault there isn't", async () => {
        cloudflare.broken = { SIGNING_KEY: "" };
        overtakeAfter(1);

        await expect(run({ secrets: own.file })).resolves.toMatchObject({
          outcome: "failed",
          first: true,
          why: "version version-2 serves now, which is not this deploy's (version-1): another deploy went up meanwhile, and is left as it is"
        });
      });

      it.each([
        [
          "couldn't say which version its own is",
          () => failed("try again later")
        ],
        [
          "named the one before as serving still",
          (before: string) =>
            answered({
              deployments: [
                { versions: [{ version_id: before, percentage: 100 }] }
              ]
            })
        ]
      ])(
        "goes back all the same where Cloudflare %s: a host that doesn't answer isn't left so on a guess",
        async (_what, answer) => {
          const before = await already();
          let uploaded = false;

          cloudflare.broken = { SIGNING_KEY: "" };
          meanwhile = async (command) => {
            cloudflare.refuses.clear();

            if (uploaded) {
              cloudflare.refuses.set(
                "workers deployments list",
                answer(before)
              );
            }

            uploaded = command.startsWith("deploy --prebuilt");
          };

          await expect(run()).resolves.toMatchObject({
            outcome: "rolled-back"
          });
          expect(cloudflare.serving[0]?.version_id).toBe(before);
        }
      );
    });

    /**
     * Going back changes the code and not what is stored, which the new version may have changed as soon as its objects started. The version before is known to run on that within a storage generation (`src/storage.ts`) and not across one: put back all the same, it could fail on a group's tables, or write in them what neither version can read.
     */
    describe("across storage generations", () => {
      it.each<[what: string, before: Generation, after: number]>([
        ["raised by one", 1, 2],
        ["raised by more, the releases between never deployed", 2, 4],
        [
          "raised from a host that says none, which is of the first",
          "unsaid",
          2
        ]
      ])(
        "leaves the new version serving where the generation was %s, and says beforehand that it would",
        async (_what, before, after) => {
          const version = await already({}, before);

          cloudflare.storage = after;
          cloudflare.broken = { SIGNING_KEY: "" };

          const report = await run();
          const was = before === "unsaid" ? 1 : before;

          expect(report).toMatchObject({
            outcome: "failed",
            first: false,
            done: false
          });
          expect(report.why).toContain("answered 500");
          expect(report.why).toContain(
            `The new version still serves: version ${version} was not put back, as it is of storage generation ${String(was)}, and the new one is of ${String(after)}`
          );
          expect(report.why).toContain("Copies, and going back");
          expect(stepsOf(report)["comparing"]).toContain(
            "there is no automatic way back from this deploy: take a copy first"
          );
          expect(cloudflare.serving[0]?.version_id).toBe("version-2");
          expect(cloudflare.changes).toEqual([
            `deploy --prebuilt --message ${MESSAGE} --no-provision`
          ]);
        }
      );

      it("leaves it so where the upload failed and Cloudflare can't say what serves: it may have started the new version's objects", async () => {
        await already();
        cloudflare.storage = STORAGE + 1;
        cloudflare.refuses.set("deploy --prebuilt", failed("no such domain"));
        meanwhile = async (command) => {
          if (command.startsWith("deploy --prebuilt")) {
            cloudflare.refuses.set(
              "workers deployments list",
              failed("try again later")
            );
          }
        };

        const report = await run();

        expect(report).toMatchObject({ outcome: "failed", done: false });
        expect(report.why).toContain("no such domain");
        expect(report.why).toContain("The new version may still serve");
        expect(cloudflare.changes).toHaveLength(1);
      });

      it("deploys a version that raises it and answers, like any other", async () => {
        await already();
        cloudflare.storage = STORAGE + 1;
        await expect(run()).resolves.toMatchObject({
          outcome: "deployed",
          release: { storage: STORAGE + 1 },
          done: true
        });
      });

      it("goes back within a generation later than the first, saying nothing of it", async () => {
        const before = await already({}, 3);

        cloudflare.storage = 3;
        cloudflare.broken = { SIGNING_KEY: "" };

        const report = await run();

        expect(report.outcome).toBe("rolled-back");
        expect(cloudflare.serving[0]?.version_id).toBe(before);
        expect(JSON.stringify(report)).not.toContain("generation");
      });

      it("doesn't go back to a host that didn't answer before, whose generation nobody knows, unless what was built is of the first, which none is before", async () => {
        const before = await already({ SIGNING_KEY: "" }, 2);

        cloudflare.storage = 2;
        cloudflare.broken = { SIGNING_KEY: "" };

        const report = await run();

        expect(report).toMatchObject({ outcome: "failed", done: false });
        expect(report.why).toContain(
          `version ${before} was not put back, as it didn't answer before this deploy, so nothing says which storage generation it is of`
        );
        expect(stepsOf(report)["comparing"]).toContain(
          "nothing says which storage generation it is of"
        );
        expect(cloudflare.serving[0]?.version_id).toBe("version-2");
      });

      it("refuses code of a lower generation than the host's before anything is changed, as it may not run on what is stored, and spoil it if it does", async () => {
        await already({}, 3);
        cloudflare.storage = 2;
        await expectRefused(run(), "generation 2", "is of 3", "older code");

        // Code from before builds said theirs, as an old build retried has.
        cloudflare.storage = "unsaid";
        await expectRefused(run(), "generation 1", "is of 3");
      });

      it("is told by --check, in a field of its own: no reason not to deploy, but one to take a copy first", async () => {
        await already();
        await expect(run({ check: true })).resolves.toMatchObject({
          goesBack: true,
          done: true
        });

        cloudflare.storage = STORAGE + 1;

        const raises = await run({ check: true });

        expect(raises).toMatchObject({
          goesBack: false,
          blocked: [],
          done: true
        });
        expect(stepsOf(raises)["rehearsing"]).toContain("take a copy first");

        await already({}, STORAGE + 2);
        await expect(run({ check: true })).resolves.toMatchObject({
          goesBack: false,
          blocked: [expect.stringContaining("older code can't be trusted")],
          done: false
        });
        expect(cloudflare.changes).toEqual([]);
      });
    });

    it("is refused in the middle of a gradual deployment, which leaves no one version to go back to", async () => {
      await already();
      cloudflare.serving = [
        { version_id: "version-1", percentage: 90 },
        { version_id: "version-2", percentage: 10 }
      ];
      await expectRefused(run(), "split between versions");
    });
  });

  describe("before anything is changed", () => {
    it("takes no refusal of Cloudflare's for a Worker that isn't there, as a first deploy over a running host would have it lose its keys", async () => {
      await already();
      cloudflare.refuses.set(
        "workers deployments list",
        failed("Authentication error", 10_000)
      );
      await expectRefused(run({ secrets: own.file }), "Authentication error");
    });

    it("refuses without a deployment, rather than put up a Worker at no address, and builds nothing", async () => {
      await expectRefused(
        run({ deployment: undefined }),
        join(root, "cumulus.deployment.ts"),
        "cumulus.deployment.example.ts"
      );
      await expectRefused(
        run({ deployment: join(root, "none.ts") }),
        join(root, "none.ts")
      );
      expect(cloudflare.calls).toEqual([]);
    });

    it.each<
      [
        what: string,
        vars: Record<string, string>,
        over: Record<string, unknown>,
        says: string
      ]
    >([
      [
        "settings that contradict each other",
        { SINGLE_GROUP: "true" },
        {},
        "HANDLE_DOMAIN names a domain"
      ],
      [
        "a setting that is no value it takes",
        { INVITE_REQUIRED: "no" },
        {},
        "INVITE_REQUIRED is true or false"
      ],
      [
        "an address that is none",
        { PUBLIC_URL: "groups" },
        {},
        "PUBLIC_URL is no origin"
      ],
      [
        "an address not on https",
        { PUBLIC_URL: "http://cumulus.test" },
        {},
        "https alone"
      ],
      [
        "a DID that isn't its address's",
        { SERVICE_DID: "did:web:else.test" },
        {},
        "SERVICE_DID"
      ],
      ["a mistyped field", {}, { buckets: "b" }, "buckets: "]
    ])(
      "refuses %s, which a host wouldn't start with or couldn't be checked, and builds nothing",
      async (_what, vars, over, says) => {
        await expectRefused(
          run({ deployment: await settings(vars, over) }),
          says
        );
        expect(cloudflare.calls).toEqual([]);
      }
    );

    it("refuses a secret among the settings, and doesn't repeat it", async () => {
      await expectRefused(
        run({
          deployment: await settings({
            PLC_ROTATION_KEY: own.secrets.PLC_ROTATION_KEY
          })
        }),
        "PLC_ROTATION_KEY among its variables"
      );
      expect(cloudflare.calls).toEqual([]);
    });

    it("refuses secrets a host couldn't run with, naming them and never saying them", async () => {
      const { SIGNING_KEY: signing, ...rest } = own.secrets;

      for (const [contents, says] of [
        // A parser's own words for these quote the file.
        [`PLC_ROTATION_KEY=${own.secrets.PLC_ROTATION_KEY}`, "is not JSON"],
        [JSON.stringify(own.secrets).slice(0, -1), "is not JSON"],
        [JSON.stringify(rest), "see SIGNING_KEY"],
        [JSON.stringify({ ...own.secrets, OTHER: signing }), "see OTHER"],
        [
          JSON.stringify({ ...rest, SIGNING_KEY: signing.slice(1) }),
          "SIGNING_KEY is no secp256k1 private key"
        ],
        // Hex of the right length, and no key.
        [
          JSON.stringify({ ...rest, SIGNING_KEY: "0".repeat(64) }),
          "SIGNING_KEY is no secp256k1 private key"
        ],
        [
          JSON.stringify({ ...own.secrets, KEY_ENCRYPTION_KEY: "short" }),
          "KEY_ENCRYPTION_KEY is a 32-byte key as hex"
        ]
      ] as const) {
        // oxlint-disable-next-line eslint/no-await-in-loop -- one after the other
        const secrets = await write(contents, "json");

        // oxlint-disable-next-line eslint/no-await-in-loop -- one after the other
        await expectRefused(run({ secrets }), says);
      }

      expect(cloudflare.calls).toEqual([]);
    });

    it("deploys nothing an earlier build left: not where the build failed, nor where what is there is of another deployment or was built over since", async () => {
      await already();
      await cloudflare.build(deployment);
      cloudflare.refuses.set("build", failed("no such module"));
      await expectRefused(run(), "the build failed", "no such module");

      // A build that says it succeeded, and left what was there.
      await cloudflare.build(await settings({}, { name: "oak" }));
      cloudflare.refuses.set("build", answered(""));
      await expectRefused(run(), "is not of");

      cloudflare.refuses.clear();

      const { cf } = cloudflare;

      await expectRefused(
        deploy(
          { deployment, check: false, waitMs: 400, firstWaitMs: 800 },
          {
            root,
            cf: async (args, env) => {
              const ran = await cf(args, env);

              // Another build, while Cloudflare is asked: of the same code, as its stamp alone says.
              if (args[0] === "workers") {
                cloudflare.stamp = "c".repeat(16);
                await cloudflare.build(deployment);
              }

              return ran;
            },
            fetcher: async (input, init) =>
              sandbox.terrarium.fetch(new Request(input, init)),
            pollMs: 20,
            say: () => {}
          }
        ),
        "something else was built"
      );
    });

    it("refuses a build with no stamp, which cumulus's own config gives every one: nothing would tell it from the version before", async () => {
      cloudflare.stamp = undefined;
      await expectRefused(run({ secrets: own.file }), "is not of");
    });
  });

  describe("with --check", () => {
    it("says what a first deploy would do, and makes nothing: no Worker and no bucket", async () => {
      await expect(
        run({ check: true, secrets: own.file })
      ).resolves.toMatchObject({
        outcome: "checked",
        first: true,
        steps: [{}, {}, { says: expect.stringContaining("makes the bucket") }],
        blocked: [],
        unchecked: [],
        done: true
      });
      expect(cloudflare.changes).toEqual([]);
      expect(cloudflare.said).toContain("deploy --prebuilt --dry-run");
      expect(cloudflare.buckets.size).toBe(0);
      expect(cloudflare.versions).toEqual([]);
    });

    it("says what would stop one, all of it at once", async () => {
      cloudflare.records = [{ type: "A" }];

      const report = await run({ check: true });

      expect(report).toMatchObject({
        blocked: [
          expect.stringContaining("no keys yet"),
          expect.stringContaining("DNS records already")
        ],
        done: false
      });
      expect(cloudflare.changes).toEqual([]);
    });

    it("says what a later one would replace, and holds its secrets to the host's", async () => {
      const before = await already();

      await expect(run({ check: true })).resolves.toMatchObject({
        first: false,
        steps: [{}, {}, { says: expect.stringContaining(COMMIT.before) }],
        done: true
      });
      await expect(
        run({ check: true, secrets: others.file })
      ).resolves.toMatchObject({
        blocked: [expect.stringContaining("aren't its keys")],
        done: false
      });
      expect(cloudflare.changes).toEqual([]);
      expect(cloudflare.serving[0]?.version_id).toBe(before);
    });

    it("does what it can without credentials, and is not done, as it says what it couldn't ask", async () => {
      cloudflare.refuses.set(
        "workers",
        failed("No authentication token found.")
      );

      const report = await run({ check: true });

      expect(report).toMatchObject({
        outcome: "checked",
        release: { commit: COMMIT.now },
        blocked: [],
        unchecked: [expect.stringContaining("No authentication token found.")],
        done: false
      });
      expect(report).not.toHaveProperty("first");
    });
  });

  it("repeats what cf says went wrong without any secret in it", async () => {
    cloudflare.refuses.set(
      "deploy --prebuilt",
      failed(
        `can't take ${own.secrets.PLC_ROTATION_KEY} and ${own.secrets.KEY_ENCRYPTION_KEY ?? ""}`
      )
    );

    const report = await run({ secrets: own.file });

    expect(report.why).toContain("can't take (hidden) and (hidden)");
  });

  it("says each step as it ends, in a line, as a deploy can wait for minutes, and one cut off prints no report", async () => {
    await already();

    /** How much had been said by the time `cf` was run with each command. */
    const by = new Map<string, number>();

    // oxlint-disable-next-line typescript/require-await -- as `cf` is
    meanwhile = async (command) => {
      by.set(command.split(" ").slice(0, 2).join(" "), said.length);
    };
    cloudflare.broken = { SIGNING_KEY: "" };
    cloudflare.refuses.set(
      "workers deployments create",
      failed(`can't go back:\n  ${own.secrets.SIGNING_KEY}\n\nAsk again later`)
    );

    const report = await run({ secrets: own.file });

    expect(by.get("build")).toBe(1);
    expect(by.get("deploy --prebuilt")).toBe(4);
    expect(said.map((line) => line.split(": ")[0])).toEqual(
      report.steps.map(({ step }) => step)
    );
    expect(said[0]).toBe(`reading: ${report.steps[0]!.says}`);
    // Many lines of cf's, in the report as they were.
    expect(report.why).toContain("can't go back:\n  (hidden)\n");
    expect(said.at(-1)).toContain("can't go back: (hidden) Ask again later");
    expect(said.join("")).not.toContain("\n");
  });

  it("asks the account the deployment names, which may not be the one cf would take by itself", async () => {
    await already();
    deployment = await settings({}, { accountId: "account" });

    try {
      await run();
    } finally {
      deployment = await settings();
    }

    for (const { env } of cloudflare.calls) {
      expect(env).toMatchObject({ CLOUDFLARE_ACCOUNT_ID: "account" });
    }
  });
});
