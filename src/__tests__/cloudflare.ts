import { once } from "node:events";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { buffer } from "node:stream/consumers";

const ZONE = "0".repeat(32);

/** What a version of a Worker is uploaded with. */
export interface Metadata {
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

/** Cloudflare's API, as far as a deploy of a Worker called maple asks it, in an account with `zone`, on a port of this machine: what `cf` is sent to by `CLOUDFLARE_API_BASE_URL`, so that nothing a test does reaches the real one. */
export const startCloudflare = async (zone = "example.com") => {
  const uploads: Metadata[] = [];
  const buckets: string[] = [];
  const domains: unknown[] = [];
  const unknown: string[] = [];
  const asked: string[] = [];
  let serving: { versions: { version_id: string; percentage: number }[] }[] =
    [];
  let lastDeployedFrom: "wrangler" | "api" = "wrangler";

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
      serving = [JSON.parse(body) as (typeof serving)[number], ...serving];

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
                script: {
                  tag: "tag",
                  tags: [],
                  last_deployed_from: lastDeployedFrom
                }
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
        result: query.get("name") === zone ? [{ id: ZONE, name: zone }] : []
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

      asked.push(pathname);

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
    /** The path of each request, in order. */
    asked,
    get serving() {
      return serving[0];
    },
    /** What it says the Worker was last changed by. */
    get lastDeployedFrom() {
      return lastDeployedFrom;
    },
    set lastDeployedFrom(by: "wrangler" | "api") {
      lastDeployedFrom = by;
    },
    async [Symbol.asyncDispose](): Promise<void> {
      server.closeAllConnections();
      server.close();
      await once(server, "close");
    }
  };
};
