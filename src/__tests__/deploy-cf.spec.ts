import { execFile } from "node:child_process";
import { once } from "node:events";
import {
  appendFile,
  copyFile,
  mkdtempDisposable,
  symlink,
  writeFile
} from "node:fs/promises";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buffer } from "node:stream/consumers";
import { promisify } from "node:util";
import { describe, expect, it, vi } from "vite-plus/test";
import { cfIn } from "../../scripts/cf";
import { commitOf } from "../../scripts/commit";
import { deploy, type DeployReport } from "../../scripts/deploy";
import { statusOf } from "../../scripts/status";
import { newKeys } from "../../scripts/host-keys";

/**
 * `cumulus deploy` leaves to `cf` what `cf` does by itself, and rests on how it does it: that it makes a bucket the settings name, that it asks Cloudflare to keep the secrets a Worker has when it is given none, that it answers "no such Worker" in a way nothing else is answered, and that it builds the deployment `CUMULUS_DEPLOYMENT` names. `deploy.spec.ts` plays `cf` as doing these. This runs `cf` itself against a Cloudflare played on a port of this machine, so that a new version of it which does otherwise fails here, and not over somebody's host.
 *
 * What it can't say is what Cloudflare itself answers: that is as Cloudflare's API documents it, and as `cf` reads it.
 */

const ROOT = join(import.meta.dirname, "../..");
const HOST = "maple.example.com";
const TOKEN = "a-token";
const ZONE = "0".repeat(32);

interface Metadata {
  readonly bindings: readonly {
    readonly name: string;
    readonly type: string;
    readonly text?: string;
  }[];
  readonly keep_bindings?: readonly string[];
  readonly annotations?: Readonly<Record<string, string>>;
}

const missing = (code: number): { status: number; code: number } => ({
  status: 404,
  code
});

/** Cloudflare's API, as far as a deploy asks it. */
const startCloudflare = async () => {
  const uploads: Metadata[] = [];
  const buckets: string[] = [];
  const domains: unknown[] = [];
  const unknown: string[] = [];
  let serving: unknown[] = [];

  const answer = (
    method: string,
    path: string,
    query: URLSearchParams,
    body: string
  ): { status?: number; result?: unknown; code?: number } => {
    const worker = "/accounts/account/workers/scripts/maple";

    if (path === `${worker}/deployments` && method === "GET") {
      return serving.length === 0
        ? missing(10_007)
        : { result: { deployments: serving } };
    }

    if (path === `${worker}/deployments`) {
      serving = [JSON.parse(body), ...serving];

      return { result: serving[0] };
    }

    if (path === worker && method === "PUT") {
      const id = `00000000-0000-4000-8000-00000000000${String(uploads.length)}`;
      const metadata = /name="metadata"[^]*?\r\n\r\n(?<json>[^\r]*)/u.exec(
        body
      );

      uploads.push(JSON.parse(metadata?.groups?.["json"] ?? "") as Metadata);
      serving = [
        { versions: [{ version_id: id, percentage: 100 }] },
        ...serving
      ];

      return { result: { id: "maple", tag: "tag", deployment_id: id } };
    }

    if (path === `${worker}/domains/changeset`) {
      return {
        result: { added: [], removed: [], updated: [], conflicting: [] }
      };
    }

    if (path === `${worker}/domains/records`) {
      domains.push(JSON.parse(body));

      return { result: {} };
    }

    if (
      path === `${worker}/subdomain` ||
      path === "/accounts/account/workers/workers/maple"
    ) {
      return {
        result: { subdomain: { enabled: false, previews_enabled: false } }
      };
    }

    if (path === "/accounts/account/workers/services/maple") {
      return serving.length === 0
        ? missing(10_090)
        : {
            result: {
              default_environment: {
                environment: "production",
                script: { tag: "tag", tags: [], last_deployed_from: "wrangler" }
              }
            }
          };
    }

    if (path === `${worker}/settings`) {
      return serving.length === 0
        ? missing(10_007)
        : { result: { bindings: [] } };
    }

    if (path === `${worker}/secrets`) {
      return { result: [] };
    }

    if (path === "/accounts/account/r2/buckets" && method === "POST") {
      buckets.push((JSON.parse(body) as { name: string }).name);

      return { result: {} };
    }

    if (path === "/accounts/account/r2/buckets") {
      return { result: { buckets: buckets.map((name) => ({ name })) } };
    }

    if (path.startsWith("/accounts/account/r2/buckets/")) {
      const name = path.split("/").at(-1) ?? "";

      return buckets.includes(name) ? { result: { name } } : missing(10_006);
    }

    if (path === "/zones") {
      return {
        result:
          query.get("name") === "example.com"
            ? [{ id: ZONE, name: "example.com" }]
            : []
      };
    }

    if (path === `/zones/${ZONE}/dns_records`) {
      return { result: [] };
    }

    unknown.push(`${method} ${path}`);

    return missing(7003);
  };

  const server = createServer((request, response) => {
    void (async (): Promise<void> => {
      const { pathname, searchParams } = new URL(
        request.url ?? "/",
        "http://cloudflare"
      );
      const {
        status = 200,
        result = null,
        code
      } = answer(
        request.method ?? "GET",
        pathname,
        searchParams,
        (await buffer(request)).toString("latin1")
      );

      response.writeHead(status, { "content-type": "application/json" });
      response.end(
        JSON.stringify({
          success: code === undefined,
          result,
          errors: code === undefined ? [] : [{ code, message: "not there" }],
          messages: []
        })
      );
    })();
  }).listen(0, "127.0.0.1");

  await once(server, "listening");

  const { port } = server.address() as AddressInfo;

  return {
    url: `http://127.0.0.1:${String(port)}`,
    uploads,
    buckets,
    domains,
    unknown,
    get serving() {
      return serving[0];
    },
    async [Symbol.asyncDispose](): Promise<void> {
      server.closeAllConnections();
      server.close();
      await once(server, "close");
    }
  };
};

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
        const built = cloudflare.uploads
          .at(-1)
          ?.bindings.find(({ name }) => name === "COMMIT")?.text;

        return Response.json(
          pathname.endsWith("_health")
            ? { version: "0.0.0", commit: built }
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

      const kinds = ({ bindings }: Metadata): Record<string, string> =>
        Object.fromEntries(bindings.map(({ name, type }) => [name, type]));

      expect(kinds(cloudflare.uploads[0]!)).toMatchObject({
        PLC_ROTATION_KEY: "secret_text",
        SIGNING_KEY: "secret_text",
        KEY_ENCRYPTION_KEY: "secret_text"
      });

      await expect(run()).resolves.toMatchObject({
        outcome: "deployed",
        first: false
      });

      const later = cloudflare.uploads[1]!;

      expect(Object.values(kinds(later))).not.toContain("secret_text");
      expect(later.keep_bindings).toContain("secret_text");
      expect(later.annotations).toMatchObject({
        "workers/message": `cumulus 0.0.0 at ${String(commit)}`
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
        checkout: { commit: `${String(commit)}-dirty` },
        differs: true,
        done: false
      });
    } finally {
      vi.unstubAllEnvs();
    }
  }, 120_000);
});
