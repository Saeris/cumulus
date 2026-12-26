import { setTimeout as sleep } from "node:timers/promises";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import { serviceAuth, startSandbox, type Sandbox } from "./sandbox";
import { eventually, query } from "./spec/groups";

/**
 * Making a group is a sequence across the host's object, the PLC directory and the group's own object, held together by the Worker, and undone by it if a step fails. A browser tab closed in the middle must not end it there: a group registered and never made would hold its handle for good, and on a host that holds one group, its only place.
 *
 * Miniflare doesn't drop a request's work as its client disconnects, so the caller's going is set up by a test-only entry (`alarm-host.ts`), which answers before the work is done; the runtime then drops what was not given to `waitUntil`, as it does in production.
 */
describe("createGroup, its caller gone before it is answered", () => {
  let sandbox: Sandbox;

  beforeAll(async () => {
    sandbox = await startSandbox({
      accounts: ["alice"],
      entry: "src/__tests__/alarm-host.ts"
    });
  }, 180_000);

  afterAll(async () => {
    await sandbox?.dispose();
  });

  it("is seen through to the end, so no group is left half made at its handle", async () => {
    const lxm = "org.atgrp.internal.createGroup";
    const handle = "left.cumulus.test";
    const asked = Promise.withResolvers<undefined>();
    const taken = Promise.withResolvers<undefined>();

    // The directory takes the group's genesis only once its caller has gone.
    sandbox.intercept = async (request) => {
      if (request.method === "POST" && request.url.includes("/did:plc:")) {
        asked.resolve(undefined);
        await taken.promise;
      }

      return undefined;
    };

    try {
      const left = await sandbox.fetch(`/xrpc/${lxm}`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "test-leaves-once-held": handle,
          authorization: `Bearer ${await serviceAuth(sandbox, sandbox.accounts["alice"]!, lxm)}`
        },
        body: JSON.stringify({ handle, displayName: "Left" })
      });

      expect(left.status).toBe(204);
      await asked.promise;
      // Long enough for the runtime to have dropped what it was going to.
      await sleep(1000);
    } finally {
      taken.resolve(undefined);
      sandbox.intercept = undefined;
    }

    // Whole: its declaration, the last thing made, is there.
    await expect(
      eventually(
        async () =>
          (
            await query(sandbox, "com.atproto.repo.getRecord", {
              repo: handle,
              collection: "org.atgrp.declaration",
              rkey: "self"
            })
          ).ok
      )
    ).resolves.toBe(true);
  }, 30_000);
});
