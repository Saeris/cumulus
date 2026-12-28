import { execFile } from "node:child_process";
import {
  appendFile,
  copyFile,
  mkdtempDisposable,
  symlink,
  writeFile
} from "node:fs/promises";
import { once } from "node:events";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";
import { describe, expect, it, vi } from "vite-plus/test";
import { cfIn } from "../../scripts/cf";
import { commitOf } from "../../scripts/commit";
import { deploy, type DeployReport } from "../../scripts/deploy";
import { statusOf } from "../../scripts/status";
import manifest from "../../package.json" with { type: "json" };
import { newKeys } from "../../scripts/host-keys";
import { startCloudflare, type Metadata } from "./cloudflare";
import { RUN_MS, runNode } from "./run-node";

/**
 * `cumulus deploy` leaves to `cf` what `cf` does by itself, and rests on how it does it: that it makes a bucket the settings name, that it asks Cloudflare to keep the secrets a Worker has when it is given none, that it answers "no such Worker" in a way nothing else is answered, and that it builds the deployment `CUMULUS_DEPLOYMENT` names. `deploy.spec.ts` plays `cf` as doing these. This runs `cf` itself against a Cloudflare played on a port of this machine, so that a new version of it which does otherwise fails here, and not over somebody's host.
 *
 * What it can't say is what Cloudflare itself answers: that is as Cloudflare's API documents it, and as `cf` reads it.
 */

const ROOT = join(import.meta.dirname, "../..");
const HOST = "maple.example.com";
const TOKEN = "a-token";
/** A checkout of its own, at a commit of its own, so that what it builds is not built over what the other tests run: the code and the packages are this one's, by links. */
const startCheckout = async () => {
  const dir = await mkdtempDisposable(join(tmpdir(), "cumulus-checkout-"));

  for (const name of ["src", "scripts", "spec", "lexicons", "node_modules"]) {
    // A junction, on Windows, which needs no privilege. Taking the directory away takes the links, and not what they lead to.
    // oxlint-disable-next-line eslint/no-await-in-loop -- one after the other
    await symlink(join(ROOT, name), join(dir.path, name), "junction");
  }

  for (const name of ["cloudflare.config.ts", "package.json"]) {
    // oxlint-disable-next-line eslint/no-await-in-loop -- one after the other
    await copyFile(join(ROOT, name), join(dir.path, name));
  }

  for (const args of [
    ["init", "--quiet"],
    ["add", "package.json"],
    "-c user.name=test -c user.email=test@example.com commit --quiet --no-gpg-sign -m commit".split(
      " "
    )
  ]) {
    // oxlint-disable-next-line eslint/no-await-in-loop -- one after the other
    await promisify(execFile)("git", args, { cwd: dir.path });
  }

  return dir;
};

/** The variable `name` as `upload` has it. */
const textOf = (
  upload: Metadata | undefined,
  name: string
): string | undefined =>
  upload?.bindings.find((binding) => binding.name === name)?.text;

const kinds = ({ bindings }: Metadata): Record<string, string> =>
  Object.fromEntries(bindings.map(({ name, type }) => [name, type]));

/** What the host answers at `pathname`, run as `uploaded` and with the signing key whose public half is `signingKey`. */
const answerAs = (
  uploaded: Metadata | undefined,
  pathname: string,
  signingKey: string
): unknown => {
  const did = `did:web:${HOST}`;

  return pathname.endsWith("_health")
    ? {
        version: manifest.version,
        commit: textOf(uploaded, "COMMIT"),
        build: textOf(uploaded, "BUILD")
      }
    : {
        did,
        id: did,
        verificationMethod: [
          { publicKeyMultibase: signingKey.slice("did:key:".length) }
        ]
      };
};

/** What a deploy says on stderr of the steps in its report. */
const linesOf = ({ steps }: DeployReport): string[] =>
  steps.map(
    ({ step, says }) => `${step}: ${says.replaceAll(/\s*\n\s*/gu, " ")}`
  );

describe("cf, as cumulus deploy runs it", () => {
  it("makes the bucket and sends the keys once, and later asks for those the Worker has to be kept", async () => {
    await using checkout = await startCheckout();
    await using cloudflare = await startCloudflare();
    const root = checkout.path;
    const deployment = join(root, "maple.ts");
    const secrets = join(root, "secrets.json");
    const { publicKeys } = await newKeys(secrets);
    const commit = commitOf(root);

    await writeFile(
      deployment,
      `export default ${JSON.stringify({
        name: "maple",
        accountId: "account",
        bucket: "maple-blobs",
        vars: { PUBLIC_URL: `https://${HOST}`, SINGLE_GROUP: "true" }
      })};`
    );
    // Only this Cloudflare, whoever is signed in to the real one on this machine.
    vi.stubEnv("CLOUDFLARE_API_BASE_URL", cloudflare.url);
    vi.stubEnv("CLOUDFLARE_API_TOKEN", TOKEN);
    vi.stubEnv("CF_SEND_TELEMETRY", "false");

    try {
      // The host, as what was uploaded last would have it answer.
      const host: typeof fetch = async (input) => {
        const { pathname } = new URL(new Request(input).url);

        return Response.json(
          answerAs(cloudflare.uploads.at(-1), pathname, publicKeys.SIGNING_KEY)
        );
      };

      const run = async (
        options: { secrets?: string; check?: boolean } = {}
      ): Promise<DeployReport> =>
        deploy(
          {
            deployment,
            check: false,
            waitMs: 1000,
            firstWaitMs: 1000,
            ...options
          },
          {
            root,
            cf: cfIn(root),
            fetcher: host,
            pollMs: 20,
            say: () => {}
          }
        );

      // Nothing is made by looking.
      await expect(run({ secrets, check: true })).resolves.toMatchObject({
        first: true,
        blocked: [],
        unchecked: [],
        done: true
      });
      expect(cloudflare.uploads).toEqual([]);
      expect(cloudflare.buckets).toEqual([]);

      await expect(run({ secrets })).resolves.toMatchObject({
        outcome: "deployed",
        first: true,
        release: { commit }
      });
      expect(cloudflare.buckets).toEqual(["maple-blobs"]);
      expect(cloudflare.domains).toMatchObject([
        { origins: [{ hostname: HOST }] }
      ]);

      expect(kinds(cloudflare.uploads[0]!)).toMatchObject({
        PLC_ROTATION_KEY: "secret_text",
        SIGNING_KEY: "secret_text",
        KEY_ENCRYPTION_KEY: "secret_text"
      });

      // The same commit once more: another build all the same, by its stamp, which `cf` uploads as it was built.
      await expect(run()).resolves.toMatchObject({
        outcome: "deployed",
        first: false,
        release: { commit }
      });

      const [stamp, again] = cloudflare.uploads.map((upload) =>
        textOf(upload, "BUILD")
      );

      expect(stamp).toMatch(/^[\da-f]{16}$/u);
      expect(again).toMatch(/^[\da-f]{16}$/u);
      expect(again).not.toBe(stamp);

      const later = cloudflare.uploads[1]!;

      expect(Object.values(kinds(later))).not.toContain("secret_text");
      expect(later.keep_bindings).toContain("secret_text");
      expect(later.annotations).toMatchObject({
        "workers/message": `cumulus ${manifest.version} at ${String(commit)} build ${String(again)}`
      });
      expect(cloudflare.unknown).toEqual([]);

      // It runs what is here, until something here is changed.
      await expect(statusOf(root, deployment, host)).resolves.toMatchObject({
        host: { commit, signingKey: publicKeys.SIGNING_KEY },
        differs: false,
        done: true
      });
      await appendFile(join(root, "package.json"), "\n");
      await expect(statusOf(root, deployment, host)).resolves.toMatchObject({
        project: { commit: `${String(commit)}-dirty` },
        differs: true,
        done: false
      });
    } finally {
      vi.unstubAllEnvs();
    }
  }, 120_000);

  it("leaves a deploy that went up while this one was asking after its own, as Cloudflare lists it: two pull requests merged close together are two builds, and the first must not undo the second", async () => {
    await using checkout = await startCheckout();
    await using cloudflare = await startCloudflare();
    const root = checkout.path;
    const secrets = join(root, "secrets.json");
    const { publicKeys } = await newKeys(secrets);
    const second = "the-second-push";

    await writeFile(
      join(root, "cumulus.deployment.ts"),
      `export default ${JSON.stringify({
        name: "maple",
        accountId: "account",
        bucket: "maple-blobs",
        vars: { PUBLIC_URL: `https://${HOST}`, SINGLE_GROUP: "true" }
      })};`
    );
    vi.stubEnv("CLOUDFLARE_API_BASE_URL", cloudflare.url);
    vi.stubEnv("CLOUDFLARE_API_TOKEN", TOKEN);
    vi.stubEnv("CF_SEND_TELEMETRY", "false");

    try {
      const host: typeof fetch = async (input) => {
        const { pathname } = new URL(new Request(input).url);
        const said = answerAs(
          cloudflare.uploads.at(-1),
          pathname,
          publicKeys.SIGNING_KEY
        );

        if (cloudflare.uploads.length < 2) {
          return Response.json(said);
        }

        // The first time the host is asked after the later upload, the other build's is there already.
        if (cloudflare.serving?.versions[0]?.version_id !== second) {
          await fetch(
            `${cloudflare.url}/accounts/account/workers/scripts/maple/deployments`,
            {
              method: "POST",
              body: JSON.stringify({
                versions: [{ version_id: second, percentage: 100 }]
              })
            }
          );
        }

        return Response.json(
          pathname.endsWith("_health")
            ? { version: manifest.version, commit: null, build: "f".repeat(16) }
            : said
        );
      };
      const run = async (given: { secrets?: string }): Promise<DeployReport> =>
        deploy(
          {
            deployment: undefined,
            check: false,
            waitMs: 500,
            firstWaitMs: 500,
            ...given
          },
          { root, cf: cfIn(root), fetcher: host, pollMs: 20, say: () => {} }
        );

      await expect(run({ secrets })).resolves.toMatchObject({
        outcome: "deployed"
      });
      await expect(run({})).resolves.toMatchObject({
        outcome: "failed",
        done: false,
        why: expect.stringMatching(
          /^version the-second-push serves now, .*: another deploy went up meanwhile, and is left as it is$/u
        )
      });
      expect(cloudflare.serving?.versions).toMatchObject([
        { version_id: second }
      ]);
      expect(cloudflare.unknown).toEqual([]);
    } finally {
      vi.unstubAllEnvs();
    }
  }, 120_000);

  /**
   * docs/deploying-from-a-repository.md has a push deploy the host with `yarn cumulus deploy`, and all that tells a build of its success is how the command exits: one that ended `rolled-back` or `failed` and exited 0 would be a green build over a host that runs something else. And the token such a build has can read no zone and no DNS record, which a first deploy asks for.
   */
  it(
    "exits 0 for a build of a repository's only where the host runs what was pushed, and prints why where it went back or was refused, asking nothing the build's token can't",
    { timeout: 6 * RUN_MS },
    async () => {
      await using checkout = await startCheckout();
      await using cloudflare = await startCloudflare();
      const root = checkout.path;
      const secrets = join(root, "secrets.json");
      const { publicKeys } = await newKeys(secrets);
      /** Whether a version that comes after the first two answers. */
      let answers = true;

      await writeFile(
        join(root, "cumulus.deployment.ts"),
        `export default ${JSON.stringify({
          name: "maple",
          accountId: "account",
          bucket: "maple-blobs",
          vars: { PUBLIC_URL: `https://${HOST}`, SINGLE_GROUP: "true" }
        })};`
      );

      // The host, as the version that has its requests: going back is seen here, and not only asked for.
      const host = createServer((request, response) => {
        const at = Number(
          cloudflare.serving?.versions[0]?.version_id.split("-").at(-1)
        );

        response.writeHead(answers || at < 2 ? 200 : 500, {
          "content-type": "application/json"
        });
        response.end(
          JSON.stringify(
            answerAs(
              cloudflare.uploads[at],
              request.url ?? "/",
              publicKeys.SIGNING_KEY
            )
          )
        );
      }).listen(0, "127.0.0.1");

      await once(host, "listening");

      const { port } = host.address() as AddressInfo;
      // The host's address is no real one: what is asked of it goes to the port above.
      const toHost = `const send = fetch; globalThis.fetch = (url, init) => send(String(url).replace("https://${HOST}", "http://127.0.0.1:${String(port)}"), init);`;
      const build = async (
        ...args: readonly string[]
      ): Promise<{ code: number; report: DeployReport }> => {
        const { code, stdout, stderr } = await runNode(
          [
            "--import",
            `data:text/javascript,${encodeURIComponent(toHost)}`,
            join(root, "scripts/cumulus.ts"),
            "deploy",
            // The host is asked once: here it answers at once or never.
            "--wait=1",
            "--first-wait=1",
            ...args
          ],
          root,
          {
            CI: "true",
            WORKERS_CI: "1",
            // As for a repository connected to another Worker than its settings name, which is what `cf` goes by.
            WRANGLER_CI_OVERRIDE_NAME: "oak",
            CLOUDFLARE_API_BASE_URL: cloudflare.url,
            CLOUDFLARE_API_TOKEN: TOKEN,
            CF_SEND_TELEMETRY: "false"
          }
        );

        // Its log has a line for each step, and stdout nothing but the report.
        const report = JSON.parse(stdout) as DeployReport;

        expect(stderr.trimEnd().split("\n")).toEqual(linesOf(report));

        return { code, report };
      };

      try {
        // By hand, before the repository is connected.
        await expect(build("--secrets", secrets)).resolves.toMatchObject({
          code: 0,
          report: { outcome: "deployed", first: true }
        });

        const first = cloudflare.asked.length;

        await expect(build()).resolves.toMatchObject({
          code: 0,
          report: { outcome: "deployed", first: false, worker: "maple" }
        });

        answers = false;

        await expect(build()).resolves.toMatchObject({
          code: 1,
          report: {
            outcome: "rolled-back",
            why: expect.stringContaining("didn't answer as it should")
          }
        });

        cloudflare.lastDeployedFrom = "api";

        const before = cloudflare.serving;

        await expect(build()).resolves.toMatchObject({
          code: 1,
          report: {
            outcome: "failed",
            why: expect.stringMatching(
              /last updated via the script API[^]*cf deploy --force[^]*Nothing was changed/u
            )
          }
        });
        expect(cloudflare.serving).toBe(before);

        const later = cloudflare.asked.slice(first);

        expect(later).not.toEqual([]);
        expect(
          later.filter((path) => !path.startsWith("/accounts/account/workers/"))
        ).toEqual([]);
        expect(cloudflare.unknown).toEqual([]);
      } finally {
        host.closeAllConnections();
        host.close();
      }
    }
  );
});
