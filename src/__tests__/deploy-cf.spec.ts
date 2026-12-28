import { execFile } from "node:child_process";
import {
  appendFile,
  copyFile,
  mkdtempDisposable,
  symlink,
  writeFile
} from "node:fs/promises";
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
        const did = `did:web:${HOST}`;
        const uploaded = cloudflare.uploads.at(-1);

        return Response.json(
          pathname.endsWith("_health")
            ? {
                version: manifest.version,
                commit: textOf(uploaded, "COMMIT"),
                build: textOf(uploaded, "BUILD")
              }
            : {
                did,
                id: did,
                verificationMethod: [
                  {
                    publicKeyMultibase: publicKeys.SIGNING_KEY.slice(
                      "did:key:".length
                    )
                  }
                ]
              }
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
            pollMs: 20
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
});
