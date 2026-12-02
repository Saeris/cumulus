/**
 * The host as it deploys, but for the hand-over from a group's object to the host's: a test can make every hand-over fail, as a host object that can't be reached would, and let them through again. A Worker entry for the tests alone (`startSandbox({ entry })`): the production code has no hook for it.
 *
 * The objects and the Worker run in one isolate here, so they share `failing`, which a request to `/__handover?failing=true|false` sets.
 */
import { app } from "../app";
import type { Env } from "../config";
import { GroupDO as Base } from "../group-do";

export { HostDO } from "../host-do";

let failing = false;

/** The host's namespace, its objects' `ingest` refused while `failing`. */
const flaky = (host: Env["HOST"]): Env["HOST"] =>
  // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- a namespace whose stubs answer `ingest` as the real ones do, or fail
  ({
    idFromName: (name: string) => host.idFromName(name),
    get: (id: DurableObjectId) => {
      const stub = host.get(id);

      return {
        ingest: async (...args: Parameters<typeof stub.ingest>) => {
          if (failing) {
            throw new Error("the hand-over fails, for the test");
          }

          return stub.ingest(...args);
        }
      };
    }
  }) as unknown as Env["HOST"];

export class GroupDO extends Base {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, { ...env, HOST: flaky(env.HOST) });
  }
}

// oxlint-disable-next-line import/no-default-export -- a Worker's handlers are its module's default export
export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext) {
    const url = new URL(request.url);

    if (url.pathname === "/__handover") {
      failing = url.searchParams.get("failing") === "true";

      return new Response(String(failing));
    }

    return app.fetch(request, env, ctx);
  }
} satisfies ExportedHandler<Env>;
