import type { Account } from "@saeris/terrarium";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import { startSandbox, type Sandbox } from "./sandbox";
import { call, makeGroup, type Answer, type Group } from "./spec/groups";

/**
 * The reference host's own way for its operators to take a group down and bring it back (`takeDownGroup`, `restoreGroup`, from v0.16.0), which its command line asks, beside a PDS's (`com.atproto.admin.updateSubjectStatus`): the same takedown, whichever asked. And what its console draws of a group that is off, which it asks `getGroup` as of any other: that it is, and why, but nothing it holds.
 */

const INTERNAL = "org.atgrp.internal";

let sandbox: Sandbox;
let alice: Account;
let oscar: Account;
let group: Group;

/** `takeDownGroup` or `restoreGroup` asked of `did` by `who`. */
const asks = async (
  who: Account,
  method: "takeDownGroup" | "restoreGroup",
  did: string
): Promise<Answer> =>
  call(sandbox, who, `${INTERNAL}.${method}`, { body: { group: did } });

const view = async (who: Account): Promise<Answer> =>
  call(sandbox, who, `${INTERNAL}.getGroup`, { params: { group: group.did } });

const takedown = async (): Promise<unknown> =>
  (
    await call(sandbox, oscar, "com.atproto.admin.getSubjectStatus", {
      params: { did: group.did }
    })
  ).body["takedown"];

describe("a group taken down by the host's operators, as the reference has it", () => {
  beforeAll(async () => {
    sandbox = await startSandbox({
      accounts: ["alice", "oscar"],
      admins: ["oscar"]
    });
    alice = sandbox.accounts["alice"]!;
    oscar = sandbox.accounts["oscar"]!;
    group = await makeGroup(sandbox, "alice", "lowered");
  }, 180_000);

  afterAll(async () => {
    await sandbox?.dispose();
  });

  it("is theirs alone to take down and restore, and is the takedown a PDS's operator makes", async () => {
    for (const method of ["takeDownGroup", "restoreGroup"] as const) {
      // Its own founder is no operator.
      // oxlint-disable-next-line eslint/no-await-in-loop -- each in turn
      await expect(asks(alice, method, group.did)).resolves.toMatchObject({
        status: 403,
        body: { error: "Forbidden" }
      });
      // oxlint-disable-next-line eslint/no-await-in-loop -- each in turn
      await expect(asks(oscar, method, alice.did)).resolves.toMatchObject({
        status: 400,
        body: { error: "GroupNotFound" }
      });
    }

    // Restoring one that isn't down changes nothing.
    await expect(asks(oscar, "restoreGroup", group.did)).resolves.toEqual({
      status: 200,
      body: {}
    });
    await expect(takedown()).resolves.toEqual({ applied: false });

    await expect(asks(oscar, "takeDownGroup", group.did)).resolves.toEqual({
      status: 200,
      body: {}
    });

    const first = await takedown();

    expect(first).toMatchObject({ applied: true });
    // One down already stays as it was taken down.
    await asks(oscar, "takeDownGroup", group.did);
    await expect(takedown()).resolves.toEqual(first);
    await asks(oscar, "restoreGroup", group.did);
    await expect(takedown()).resolves.toEqual({ applied: false });
  });

  it("says it is down to whoever asks after it, and nothing it holds, until it is restored", async () => {
    const before = await view(alice);

    await asks(oscar, "takeDownGroup", group.did);

    const { status, body } = await view(alice);

    expect(status).toBe(200);
    expect(body).toEqual({
      group: {
        did: group.did,
        handle: group.handle,
        address: group.handle,
        meta: expect.any(String) as unknown,
        members: expect.any(String) as unknown,
        takenDown: true,
        viewer: { member: false, roles: [], actions: [] }
      }
    });
    await asks(oscar, "restoreGroup", group.did);
    await expect(view(alice)).resolves.toEqual(before);
  });
});
