// oxlint-disable vitest/valid-title -- each test is titled by the claim it verifies, from spec/claims.ts
import { getAtprotoHandle } from "@atcute/identity";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import {
  createGroup,
  HANDLE_DOMAIN,
  startSandbox,
  type Sandbox
} from "../sandbox";
import { didDocument, makeGroup, query } from "./groups";
import { claim } from "./claim";

/**
 * "Creating a group": who may start one is the host's to decide, and what a new group starts with is what every app may count on finding. Today a new group is its DID and handle; its spaces, records, roles and the founder's membership are pending in the register.
 */

describe('the section "Creating a group"', () => {
  let sandbox: Sandbox;

  beforeAll(async () => {
    sandbox = await startSandbox({
      accounts: ["alice", "carol"],
      founders: ["alice"]
    });
  }, 120_000);

  afterAll(async () => {
    await sandbox.dispose();
  });

  it(claim("creating.who-may-create"), async () => {
    // This host starts groups for the founders its operator names (GROUP_FOUNDERS): alice is one, carol isn't.
    const refused = await createGroup(sandbox, sandbox.accounts["carol"]!, {
      handle: `walkers${HANDLE_DOMAIN}`,
      displayName: "Walkers"
    });

    expect(refused.status).toBe(403);
    await expect(refused.json()).resolves.toMatchObject({
      error: "NotAllowed"
    });

    const allowed = await createGroup(sandbox, sandbox.accounts["alice"]!, {
      handle: `walkers${HANDLE_DOMAIN}`,
      displayName: "Walkers"
    });

    expect(allowed.status).toBe(200);
  });

  it(claim("creating.did-and-handle"), async () => {
    const { did, handle } = await makeGroup(sandbox, "alice", "Hikers");

    // Its handle, kept in lower case, is in its DID document, and resolves back to it both ways a resolver asks.
    expect(getAtprotoHandle(await didDocument(sandbox, did))).toBe(handle);
    await expect(
      (
        await query(sandbox, "com.atproto.identity.resolveHandle", { handle })
      ).json()
    ).resolves.toEqual({ did });
    await expect(
      (
        await sandbox.miniflare.dispatchFetch(
          `https://${handle}/.well-known/atproto-did`
        )
      ).text()
    ).resolves.toBe(did);
  });
});
