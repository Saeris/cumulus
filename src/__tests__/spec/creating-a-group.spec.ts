// oxlint-disable vitest/valid-title -- each test is titled by the claim it verifies, from spec/claims.ts
import { getAtprotoHandle } from "@atcute/identity";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import {
  createGroup,
  HANDLE_DOMAIN,
  startSandbox,
  type Sandbox
} from "../sandbox";
import examples from "../../../spec/upstream/examples/records.json";
import {
  expectPublishedPolicy,
  expectSpecPolicy,
  expectSpecRecord
} from "./conforms";
import {
  admit,
  call,
  confirm,
  didDocument,
  eventually,
  makeGroup,
  mayRead,
  membersOf,
  membership,
  metaOf,
  query,
  readRecord,
  readRepo,
  requestJoin,
  update,
  writeAs,
  writers,
  type Group
} from "./groups";
import { claim } from "./claim";

/** A record's list at `key`, or none. */
const listed = (record: unknown, key: string): unknown[] => {
  const value: unknown =
    typeof record === "object" && record !== null
      ? Reflect.get(record, key)
      : undefined;

  return Array.isArray(value) ? value : [];
};

/**
 * "Creating a group": who may start one is the host's to decide, and what a new group starts with is what every app may count on finding: its DID and handle, its meta and members spaces under their policies, its about and config, an admin role holding everything and the founder holding it, and a default member role. The spec's way to start one is OAuth with `prompt=create`, which waits for OAuth in the register; here a group is started as the reference starts one, with `org.atgrp.internal.createGroup`, and what it starts with is read as any member's app reads it.
 */

describe('the section "Creating a group"', () => {
  let sandbox: Sandbox;
  /** A group alice started, as it is on its first day. */
  let fresh: Group;

  beforeAll(async () => {
    sandbox = await startSandbox({
      accounts: ["alice", "bob", "carol"],
      founders: ["alice"]
    });
    fresh = await makeGroup(sandbox, "alice", "founders", {
      description: "Started today.",
      joinPolicy: "open"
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

  it(claim("creating.spaces"), async () => {
    const alice = sandbox.accounts["alice"]!;

    // Each space is there, under an org.atgrp.policy, published in it.
    for (const space of [metaOf(fresh.did), membersOf(fresh.did)]) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- one space, then the other
      const published = await readRecord(
        sandbox,
        space,
        fresh.did,
        "com.atproto.space.policy",
        "self",
        alice
      );

      expectPublishedPolicy(published);
      expectSpecPolicy(published?.["policy"]);
    }
  });

  it(claim("creating.about-and-config"), async () => {
    const about = await readRecord(
      sandbox,
      metaOf(fresh.did),
      fresh.did,
      "org.atgrp.about",
      "self"
    );
    const config = await readRecord(
      sandbox,
      metaOf(fresh.did),
      fresh.did,
      "org.atgrp.config",
      "self"
    );

    // As the founder asked for them, and as the spec's lexicons have them.
    expect(about).toEqual({
      $type: "org.atgrp.about",
      displayName: "founders",
      description: "Started today."
    });
    expect(config).toEqual({ $type: "org.atgrp.config", joinPolicy: "open" });
    expectSpecRecord("org.atgrp.about", about);
    expectSpecRecord("org.atgrp.config", config);
  });

  it(claim("creating.creator-role"), async () => {
    const alice = sandbox.accounts["alice"]!;
    const roles = [
      ...(await readRepo(sandbox, membersOf(fresh.did), fresh.did, alice))
    ].filter(([path]) => path.startsWith("org.atgrp.role/"));
    // "Every permission" as the spec's own example admin role holds it (examples/records.json): every permission set (authManageAdmin, which includes the other three) and each individual grant that spans the group's spaces.
    const example = examples.find(({ uri }) =>
      uri.endsWith("/org.atgrp.role/admin")
    )?.value;
    const everything = roles.filter(
      ([, role]) =>
        listed(example, "permissions").every((permission) =>
          listed(role, "permissions").includes(permission)
        ) && JSON.stringify(listed(role, "canAssign")) === JSON.stringify(["*"])
    );

    expect(listed(example, "permissions")).toHaveLength(4);
    expect(everything.map(([path]) => path)).toEqual(["org.atgrp.role/admin"]);
    everything.forEach(([, role]) => {
      expectSpecRecord("org.atgrp.role", role);
    });

    // And the founder's membership gives it to her.
    const held = await readRecord(
      sandbox,
      membersOf(fresh.did),
      fresh.did,
      "org.atgrp.membership",
      alice.did,
      alice
    );

    expect(held?.["roles"]).toContain("admin");
    expectSpecRecord("org.atgrp.membership", held);
  });

  it(claim("creating.admin-id"), async () => {
    const alice = sandbox.accounts["alice"]!;

    // The role the founder holds that assigns every role is at the ID admin.
    await expect(
      readRecord(
        sandbox,
        membersOf(fresh.did),
        fresh.did,
        "org.atgrp.role",
        "admin",
        alice
      )
    ).resolves.toMatchObject({ canAssign: ["*"] });
    await expect(
      readRecord(
        sandbox,
        membersOf(fresh.did),
        fresh.did,
        "org.atgrp.membership",
        alice.did,
        alice
      )
    ).resolves.toMatchObject({ roles: expect.arrayContaining(["admin"]) });
  });

  it(claim("creating.member-role"), async () => {
    const bob = sandbox.accounts["bob"]!;
    const role = await readRecord(
      sandbox,
      membersOf(fresh.did),
      fresh.did,
      "org.atgrp.role",
      "member",
      sandbox.accounts["alice"]
    );

    expect(role).toMatchObject({ default: true });
    expectSpecRecord("org.atgrp.role", role);

    // Marked default: someone admitted by asking holds it. It reads both spaces, and writes in members: bob's own confirmation syncs there.
    await expect(requestJoin(sandbox, bob, fresh.did)).resolves.toMatchObject({
      body: { status: "admitted" }
    });
    await expect(
      readRecord(
        sandbox,
        membersOf(fresh.did),
        fresh.did,
        "org.atgrp.membership",
        bob.did,
        bob
      )
    ).resolves.toMatchObject({ roles: ["member"] });
    await expect(mayRead(sandbox, metaOf(fresh.did), bob)).resolves.toBe(true);
    await expect(mayRead(sandbox, membersOf(fresh.did), bob)).resolves.toBe(
      true
    );
    expect((await confirm(sandbox, bob, fresh.did)).status).toBe(200);
    await expect(
      eventually(async () =>
        (await writers(sandbox, membersOf(fresh.did), bob)).includes(bob.did)
      )
    ).resolves.toBe(true);
  });

  it(claim("creating.last-admin"), async () => {
    const alice = sandbox.accounts["alice"]!;
    const carol = sandbox.accounts["carol"]!;
    const lone = await makeGroup(sandbox, "alice", "lone");
    const members = membersOf(lone.did);
    const leave = async () =>
      call(sandbox, alice, "org.atgrp.leaveGroup", {
        body: { group: lone.did }
      });
    const demote = async () =>
      writeAs(sandbox, alice, lone.did, members, [
        update("org.atgrp.membership", alice.did, membership(["member"]))
      ]);
    const eject = async () =>
      writeAs(sandbox, alice, lone.did, members, [
        {
          $type: "com.atproto.space.applyWrites#delete",
          collection: "org.atgrp.membership",
          rkey: alice.did
        }
      ]);

    // The only admin can't leave, step down, or put herself out.
    for (const way of [leave, demote, eject]) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each way in turn
      await expect(way()).resolves.toMatchObject({
        status: 400,
        body: { error: "LastConfigurer" }
      });
    }

    // Once there is another, she may.
    await admit(sandbox, alice, lone.did, [carol], ["admin", "member"]);
    await expect(leave()).resolves.toEqual({ status: 200, body: {} });
  });
});
