// oxlint-disable vitest/valid-title -- each test is titled by the claim it verifies, from spec/claims.ts
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import type { Account } from "@saeris/terrarium";
import { isTid } from "@atcute/lexicons/syntax";
import * as TID from "@atcute/tid";
import { concrete } from "../../core/scopes";
import { asGroup, groupToken } from "../as-group";
import { groupSession } from "../oauth-app";
import { startSandbox, type Sandbox } from "../sandbox";
import {
  expectHostOutput,
  expectPublishedPolicy,
  expectSpecOutput,
  expectSpecRecord
} from "./conforms";
import {
  admit,
  call,
  confirm,
  create,
  eventually,
  inboxOf,
  invite,
  inviteRecord,
  LABEL,
  labelOn,
  makeGroup,
  makeInbox,
  manage,
  membersOf,
  membership,
  metaOf,
  query,
  recordIn,
  remove,
  requestJoin,
  spaceOf,
  update,
  writeAs,
  type Answer,
  type Group
} from "./groups";
import { mayRead, readRecord, readRepo, writers } from "./readers";
import { claim } from "./claim";

/**
 * "Spaces, records, and methods: at a glance": the spec's tables of where each record lives, who writes it and at what key, which permissions do what, and what each method needs and does. An app reads a record where the table says it is, so the host must put it there and keep it there; and an app calls a method as the table says, so the host must answer it so. A row the host fails waits in the register.
 */

const POLICY = "org.atgrp.policy";

/** Fails the setting up of a test unless `answer` is a success. */
const ok = (what: string, { status, body }: Answer): void => {
  if (status !== 200) {
    throw new Error(`${what} refused: ${JSON.stringify(body)}`);
  }
};

/** Roster entries, each a DID and whether it confirmed, in DID order. */
const inOrder = (listed: [string, unknown][]): [string, unknown][] =>
  listed.toSorted(([a], [b]) => (a < b ? -1 : 1));

/** The scopes a session's token response says it carries, in order. */
const scopesIn = (body: Record<string, unknown>): string[] =>
  String(body["scope"]).split(" ").toSorted();

describe('the section "Spaces, records, and methods: at a glance"', () => {
  let sandbox: Sandbox;
  let group: Group;
  let alice: Account;
  let bob: Account;
  let carol: Account;
  let dave: Account;
  let erin: Account;
  let frank: Account;
  let members: string;
  let meta: string;

  /** The group's records of `collection` in `space`, by key, as bob, a member, reads them. */
  const recordsOf = async (
    space: string,
    collection: string
  ): Promise<[string, Record<string, unknown>][]> =>
    [...(await readRepo(sandbox, space, group.did, bob))]
      .filter(([path]) => path.startsWith(`${collection}/`))
      .map(([path, value]) => [path.slice(collection.length + 1), value]);

  /** A role alice makes now, with `permissions` (and the roles it may assign, if any), and gives dave alone beside member. */
  const daveHolds = async (
    role: string,
    permissions: string[],
    canAssign?: string[]
  ) => {
    expect(
      (
        await writeAs(sandbox, alice, group.did, members, [
          create("org.atgrp.role", role, {
            permissions,
            ...(canAssign !== undefined && { canAssign })
          })
        ])
      ).status
    ).toBe(200);
    expect(
      (
        await writeAs(sandbox, alice, group.did, members, [
          update("org.atgrp.membership", dave.did, membership(["member", role]))
        ])
      ).status
    ).toBe(200);
  };

  beforeAll(async () => {
    sandbox = await startSandbox({
      accounts: ["alice", "bob", "carol", "dave", "erin", "frank"]
    });
    erin = sandbox.accounts["erin"]!;
    frank = sandbox.accounts["frank"]!;
    [alice, bob, carol, dave] = ["alice", "bob", "carol", "dave"].map(
      (name) => sandbox.accounts[name]!
    ) as [Account, Account, Account, Account];
    group = await makeGroup(sandbox, "alice", "riders");
    members = membersOf(group.did);
    meta = metaOf(group.did);
    await admit(sandbox, alice, group.did, [bob, dave]);
  }, 180_000);

  afterAll(async () => {
    await sandbox.dispose();
  });

  it(claim("glance.record-declaration"), async () => {
    // In the public repo: an at:// record, not one in a space. Written by the authority: the group's own repo. At `self`, and only there.
    const { records } = await (
      await query(sandbox, "com.atproto.repo.listRecords", {
        repo: group.did,
        collection: "org.atgrp.declaration"
      })
    ).json<{ records: { uri: string; value: unknown }[] }>();

    expect(records.map(({ uri }) => uri)).toEqual([
      `at://${group.did}/org.atgrp.declaration/self`
    ]);
    expectSpecRecord("org.atgrp.declaration", records[0]?.value);
    await expect(
      (
        await query(sandbox, "com.atproto.repo.describeRepo", {
          repo: group.did
        })
      ).json()
    ).resolves.toMatchObject({ collections: ["org.atgrp.declaration"] });
  });

  // â”€â”€ Space types â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

  it(claim("glance.space-meta"), async () => {
    // At self, and only there: no second meta space is made, nor found.
    expect(
      (
        await manage(
          sandbox,
          alice,
          group.did,
          spaceOf(group.did, "org.atgrp.meta", "other"),
          "com.atproto.space.createSpace",
          {
            spaceType: "org.atgrp.meta",
            skey: "other",
            policy: { $type: POLICY, grants: [] }
          }
        )
      ).status
    ).toBe(400);
    await expect(
      mayRead(sandbox, spaceOf(group.did, "org.atgrp.meta", "other"), alice)
    ).resolves.toBe("SpaceNotFound");

    // Its basic information and settings, read by anyone...
    await expect(recordsOf(meta, "org.atgrp.about")).resolves.toHaveLength(1);
    await expect(recordsOf(meta, "org.atgrp.config")).resolves.toHaveLength(1);
    await expect(mayRead(sandbox, meta)).resolves.toBe(true);

    // ...though it may be private to members.
    const closed = await makeGroup(sandbox, "alice", "inner", {
      metaPublicRead: false
    });

    await expect(mayRead(sandbox, metaOf(closed.did), carol)).resolves.toBe(
      "SpaceNotFound"
    );
    await expect(mayRead(sandbox, metaOf(closed.did), alice)).resolves.toBe(
      true
    );
  });

  it(claim("glance.space-members"), async () => {
    await expect(
      mayRead(sandbox, spaceOf(group.did, "org.atgrp.members", "other"), alice)
    ).resolves.toBe("SpaceNotFound");
    // Membership, the group's administration, and the index once there is a space to list.
    expect(
      (
        await manage(
          sandbox,
          alice,
          group.did,
          spaceOf(group.did, "com.example.forum", "main"),
          "com.atproto.space.createSpace",
          {
            spaceType: "com.example.forum",
            skey: "main",
            policy: { $type: POLICY, grants: [{ role: "member", read: true }] }
          }
        )
      ).status
    ).toBe(200);
    await expect(
      recordsOf(members, "org.atgrp.membership")
    ).resolves.not.toEqual([]);
    await expect(recordsOf(members, "org.atgrp.role")).resolves.not.toEqual([]);
    await expect(recordsOf(members, "org.atgrp.space")).resolves.toHaveLength(
      1
    );
    // Gated to members.
    await expect(mayRead(sandbox, members, carol)).resolves.toBe(
      "SpaceNotFound"
    );
    await expect(mayRead(sandbox, members)).resolves.toBe("SpaceNotFound");
  });

  // â”€â”€ Record types â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

  it(claim("glance.record-about"), async () => {
    // In meta, by the group, at self alone.
    const [found] = await recordsOf(meta, "org.atgrp.about");

    expect(found?.[0]).toBe("self");
    expectSpecRecord("org.atgrp.about", found?.[1]);
    expect(
      (
        await writeAs(sandbox, alice, group.did, meta, [
          create("org.atgrp.about", "second", { displayName: "Riders" })
        ])
      ).status
    ).toBe(400);
    expect(
      (
        await writeAs(sandbox, alice, group.did, members, [
          create("org.atgrp.about", "self", { displayName: "Riders" })
        ])
      ).status
    ).toBeGreaterThanOrEqual(400);
  });

  it(claim("glance.record-config"), async () => {
    const [found] = await recordsOf(meta, "org.atgrp.config");

    expect(found?.[0]).toBe("self");
    expectSpecRecord("org.atgrp.config", found?.[1]);
    expect(
      (
        await writeAs(sandbox, alice, group.did, meta, [
          create("org.atgrp.config", "second", { joinPolicy: "open" })
        ])
      ).status
    ).toBe(400);
  });

  it(claim("glance.record-rule"), async () => {
    // In members, by the group, at a TID: a mod action cites it by a URI that stays.
    expect(
      (
        await writeAs(sandbox, alice, group.did, members, [
          create("org.atgrp.rule", "3mabcdefghij2", {
            title: "Ride safe",
            text: "Helmets on."
          })
        ])
      ).status
    ).toBe(200);
    expect(
      (
        await writeAs(sandbox, alice, group.did, members, [
          update("org.atgrp.rule", "3mabcdefghij2", {
            title: "Ride safely",
            text: "Helmets on, always."
          })
        ])
      ).status
    ).toBe(200);

    const rules = await recordsOf(members, "org.atgrp.rule");

    expect(rules.map(([rkey]) => rkey)).toEqual(["3mabcdefghij2"]);
    expectSpecRecord("org.atgrp.rule", rules[0]?.[1]);
    expect(
      (
        await writeAs(sandbox, alice, group.did, members, [
          create("org.atgrp.rule", "safety", { title: "Safety", text: "." })
        ])
      ).status
    ).toBe(400);
  });

  it(claim("glance.record-space"), async () => {
    // In members, by the group, at a TID, one per space, the host's alone to write.
    const entries = await recordsOf(members, "org.atgrp.space");

    expect(entries).toHaveLength(1);
    expect(entries[0]?.[0]).toMatch(
      /^[234567abcdefghij][234567abcdefghijklmnopqrstuvwxyz]{12}$/u
    );
    expectSpecRecord("org.atgrp.space", entries[0]?.[1]);
    expect(
      (
        await writeAs(sandbox, alice, group.did, members, [
          remove("org.atgrp.space", entries[0]?.[0] ?? "")
        ])
      ).status
    ).toBeGreaterThanOrEqual(400);
  });

  it(claim("glance.record-role"), async () => {
    // In members, by the group, at the role's ID, with its group-wide permissions and canAssign.
    const roles = await recordsOf(members, "org.atgrp.role");
    const admin = roles.find(([rkey]) => rkey === "admin")?.[1];

    expect(roles.map(([rkey]) => rkey)).toEqual(
      expect.arrayContaining(["admin", "member"])
    );
    expect(admin?.["permissions"]).toEqual(expect.any(Array));
    expect(admin?.["canAssign"]).toEqual(["*"]);
    roles.forEach(([, role]) => {
      expectSpecRecord("org.atgrp.role", role);
    });
  });

  it(claim("glance.record-membership"), async () => {
    // In members, by the group, at the member's DID.
    const held = await recordsOf(members, "org.atgrp.membership");

    expect(held.map(([rkey]) => rkey).toSorted()).toEqual(
      [alice.did, bob.did, dave.did].toSorted()
    );
    held.forEach(([, value]) => {
      expectSpecRecord("org.atgrp.membership", value);
    });
    await requestJoin(sandbox, carol, group.did);
    expect(
      (
        await writeAs(sandbox, alice, group.did, members, [
          create("org.atgrp.membership", "carol", membership(["member"]))
        ])
      ).status
    ).toBe(400);
  });

  it(claim("glance.record-confirmation"), async () => {
    // In members, by the member, in their own repo, at self: written at bob's own PDS, and synced to the space's readers.
    expect((await confirm(sandbox, bob, group.did)).status).toBe(200);
    await expect(
      eventually(async () =>
        (await writers(sandbox, members, alice)).includes(bob.did)
      )
    ).resolves.toBe(true);

    const bobs = await readRepo(sandbox, members, bob.did, alice);

    expect([...bobs.keys()]).toEqual(["org.atgrp.confirmation/self"]);
    expectSpecRecord(
      "org.atgrp.confirmation",
      bobs.get("org.atgrp.confirmation/self")
    );
    // The group writes none.
    await expect(recordsOf(members, "org.atgrp.confirmation")).resolves.toEqual(
      []
    );
  });

  it(claim("glance.record-confirmation-not-access"), async () => {
    // Dave never confirmed: he reads both spaces as any member does.
    await expect(writers(sandbox, members, alice)).resolves.not.toContain(
      dave.did
    );
    await expect(mayRead(sandbox, members, dave)).resolves.toBe(true);
    await expect(mayRead(sandbox, meta, dave)).resolves.toBe(true);
  });

  it(claim("glance.record-confirmation-roster"), async () => {
    /** The roster as `who` is shown it by the host's listMembers: each member's DID and whether they confirmed, in DID order. */
    const roster = async (who: Account): Promise<[string, unknown][]> => {
      const answer = await call(
        sandbox,
        who,
        "org.atgrp.internal.listMembers",
        {
          params: { group: group.did }
        }
      );

      expect(answer.status).toBe(200);
      expectHostOutput("org.atgrp.internal.listMembers", answer.body);

      return (
        answer.body["members"] as {
          actor: { did: string };
          accepted: unknown;
        }[]
      ).map(({ actor, accepted }) => [actor.did, accepted]);
    };
    /** How many are in the group, as getGroup tells `who`. */
    const count = async (who: Account): Promise<unknown> =>
      (
        (
          await call(sandbox, who, "org.atgrp.internal.getGroup", {
            params: { group: group.did }
          })
        ).body["group"] as { memberCount?: unknown }
      ).memberCount;

    // Bob confirmed above; alice, whose membership the host wrote as it made the group, and dave have not.
    await expect(
      eventually(async () =>
        (await writers(sandbox, members, alice)).includes(bob.did)
      )
    ).resolves.toBe(true);

    // To bob, who may change no one's membership, the roster is those who confirmed: himself alone, and the count says so.
    await expect(roster(bob)).resolves.toEqual([[bob.did, true]]);
    await expect(count(bob)).resolves.toBe(1);

    // Alice may give roles and put members out, so she is shown every membership, those not confirmed marked, to act on them; the count is still the roster's.
    await expect(roster(alice)).resolves.toEqual(
      inOrder([
        [alice.did, false],
        [bob.did, true],
        [dave.did, false]
      ])
    );
    await expect(count(alice)).resolves.toBe(1);

    // Dave confirms at his own PDS, which tells the host: now he is in the roster everyone sees.
    expect((await confirm(sandbox, dave, group.did)).status).toBe(200);
    await expect(
      eventually(async () => (await roster(bob)).length === 2)
    ).resolves.toBe(true);
    await expect(roster(bob)).resolves.toEqual(
      inOrder([
        [bob.did, true],
        [dave.did, true]
      ])
    );
    await expect(count(bob)).resolves.toBe(2);
  });

  it(claim("glance.record-policy"), async () => {
    const forum = spaceOf(group.did, "com.example.forum", "main");

    // In every space, by the group, at self: each role's access and permissions there, and whether it is public or unlisted.
    for (const space of [meta, members, forum]) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each space in turn
      const published = await readRepo(sandbox, space, group.did, alice);
      const policies = [...published].filter(([path]) =>
        path.startsWith("com.atproto.space.policy/")
      );

      expect(policies.map(([path]) => path)).toEqual([
        "com.atproto.space.policy/self"
      ]);
      expectPublishedPolicy(policies[0]?.[1]);
    }

    await expect(
      readRecord(sandbox, meta, group.did, "com.atproto.space.policy", "self")
    ).resolves.toMatchObject({ policy: { publicRead: true } });
    // Nobody writes it but the host, as the policy changes.
    expect(
      (
        await writeAs(sandbox, alice, group.did, forum, [
          update("com.atproto.space.policy", "self", {
            policy: { $type: POLICY, grants: [], publicRead: true }
          })
        ])
      ).status
    ).toBeGreaterThanOrEqual(400);
  });

  // â”€â”€ Permission sets â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

  it(claim("glance.set-manage-basic"), async () => {
    await daveHolds("profiler", ["include:org.atgrp.authManageBasic"]);

    // About in meta, rules in members: written as the group.
    expect(
      (
        await writeAs(sandbox, dave, group.did, meta, [
          update("org.atgrp.about", "self", { displayName: "Riders" })
        ])
      ).status
    ).toBe(200);
    expect(
      (
        await writeAs(sandbox, dave, group.did, members, [
          create("org.atgrp.rule", "3mabcdefghij3", {
            title: "Wave",
            text: "Hi."
          })
        ])
      ).status
    ).toBe(200);
    // Nothing else of the group's: not its config, roles or memberships.
    expect(
      (
        await writeAs(sandbox, dave, group.did, meta, [
          update("org.atgrp.config", "self", { joinPolicy: "open" })
        ])
      ).status
    ).toBe(403);
    expect(
      (
        await writeAs(sandbox, dave, group.did, members, [
          create("org.atgrp.role", "sneaky", {})
        ])
      ).status
    ).toBe(403);
    expect(
      (
        await writeAs(sandbox, dave, group.did, members, [
          update("org.atgrp.membership", bob.did, membership(["member"]))
        ])
      ).status
    ).toBe(403);
  });

  it(claim("glance.grant-update-policies"), async () => {
    await daveHolds("configurer", ["space:*?manage=update"]);

    // Any of the group's spaces: its meta, and an app's.
    for (const [space, policy] of [
      [
        meta,
        {
          grants: [
            { role: "member", read: true },
            { role: "admin", read: true }
          ],
          publicRead: true,
          unlisted: true
        }
      ],
      [
        spaceOf(group.did, "com.example.forum", "main"),
        { grants: [{ role: "member", read: true }], unlisted: false }
      ]
    ] as const) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each space in turn
      const changed = await manage(
        sandbox,
        dave,
        group.did,
        space,
        "com.atproto.space.updateSpace",
        { space, policy: { $type: POLICY, ...policy } }
      );

      expect(changed.status).toBe(200);
    }
  });

  it(claim("glance.grant-create-delete-spaces"), async () => {
    const space = spaceOf(group.did, "com.example.rides", "weekly");
    const ask = async (
      nsid: "com.atproto.space.createSpace" | "com.atproto.space.deleteSpace"
    ) =>
      manage(
        sandbox,
        dave,
        group.did,
        space,
        nsid,
        nsid === "com.atproto.space.createSpace"
          ? {
              spaceType: "com.example.rides",
              skey: "weekly",
              policy: { $type: POLICY, grants: [] }
            }
          : { space }
      );

    expect((await ask("com.atproto.space.createSpace")).status).toBe(403);
    await daveHolds("organizer", ["space:*?manage=create&manage=delete"]);
    expect((await ask("com.atproto.space.createSpace")).status).toBe(200);
    expect((await ask("com.atproto.space.deleteSpace")).status).toBe(200);
    await expect(mayRead(sandbox, space, alice)).resolves.toBe("SpaceDeleted");
  });

  // â”€â”€ Methods â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

  it(claim("glance.method-request-join"), async () => {
    // Carol, not a member, asks with her own service auth; the request is the host's, kept privately: in none of the group's spaces or its public repo, and listed only to whom may admit.
    await expect(requestJoin(sandbox, carol, group.did)).resolves.toMatchObject(
      {
        status: 200,
        body: { status: "pending", request: { member: carol.did } }
      }
    );

    for (const space of [meta, members]) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each space in turn
      const all = await readRepo(sandbox, space, group.did, alice);

      expect(JSON.stringify([...all])).not.toContain(carol.did);
    }

    const repo = await (
      await query(sandbox, "com.atproto.repo.describeRepo", { repo: group.did })
    ).json<{ collections: string[] }>();

    expect(repo.collections).toEqual(["org.atgrp.declaration"]);

    const listed = await call(sandbox, alice, "org.atgrp.listJoinRequests", {
      params: { group: group.did }
    });

    expectSpecOutput("org.atgrp.listJoinRequests", listed.body);
    expect(listed.body).toMatchObject({ requests: [{ member: carol.did }] });
    await expect(
      call(sandbox, bob, "org.atgrp.listJoinRequests", {
        params: { group: group.did }
      })
    ).resolves.toMatchObject({ status: 403 });
  });

  it(claim("glance.method-cancel-join-request"), async () => {
    await expect(
      call(sandbox, carol, "org.atgrp.cancelJoinRequest", {
        body: { group: group.did }
      })
    ).resolves.toEqual({ status: 200, body: {} });
    await expect(
      call(sandbox, alice, "org.atgrp.listJoinRequests", {
        params: { group: group.did }
      })
    ).resolves.toMatchObject({ body: { requests: [] } });
    // There is nothing left of it to withdraw.
    await expect(
      call(sandbox, carol, "org.atgrp.cancelJoinRequest", {
        body: { group: group.did }
      })
    ).resolves.toMatchObject({
      status: 400,
      body: { error: "JoinRequestNotFound" }
    });
  });

  it(claim("glance.method-leave-group"), async () => {
    // Bob's membership, the group's record, goes when he leaves by his own service auth.
    await expect(
      readRecord(
        sandbox,
        members,
        group.did,
        "org.atgrp.membership",
        bob.did,
        alice
      )
    ).resolves.toBeDefined();
    await expect(
      call(sandbox, bob, "org.atgrp.leaveGroup", { body: { group: group.did } })
    ).resolves.toEqual({ status: 200, body: {} });
    await expect(
      readRecord(
        sandbox,
        members,
        group.did,
        "org.atgrp.membership",
        bob.did,
        alice
      )
    ).resolves.toBeUndefined();
    // It is the caller's own membership the call deletes: leaving again, he is no member.
    await expect(
      call(sandbox, bob, "org.atgrp.leaveGroup", { body: { group: group.did } })
    ).resolves.toMatchObject({ status: 400 });
  });

  // â”€â”€ Group account sessions â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

  const asSet = (...sets: string[]): string[] =>
    ["atproto", ...concrete(sets, group.did)].toSorted();

  it(claim("glance.method-list-join-requests"), async () => {
    await requestJoin(sandbox, carol, group.did);

    const asked = "atproto rpc:org.atgrp.listJoinRequests?aud=*";
    const admin = await groupSession(sandbox, alice, group.did, asked);
    const listed = await asGroup(
      sandbox,
      admin,
      "org.atgrp.listJoinRequests",
      {}
    );

    expectSpecOutput("org.atgrp.listJoinRequests", listed.body);
    expect(listed.body).toMatchObject({ requests: [{ member: carol.did }] });
    // Without the rpc: permission, which a member who may not admit can't give, the session is refused.
    const other = await groupSession(sandbox, dave, group.did, asked);

    expect(other.body["scope"]).toBe("atproto");
    await expect(
      asGroup(sandbox, other, "org.atgrp.listJoinRequests", {})
    ).resolves.toMatchObject({ status: 403, body: { error: "ScopeMissing" } });
  });

  it(claim("glance.method-deny-join-request"), async () => {
    const admin = await groupSession(
      sandbox,
      alice,
      group.did,
      "atproto rpc:org.atgrp.denyJoinRequest?aud=* rpc:org.atgrp.listJoinRequests?aud=*"
    );

    await expect(
      asGroup(sandbox, admin, "org.atgrp.denyJoinRequest", {
        body: { member: carol.did }
      })
    ).resolves.toEqual({ status: 200, body: {} });
    await expect(
      asGroup(sandbox, admin, "org.atgrp.listJoinRequests", {})
    ).resolves.toEqual({ status: 200, body: { requests: [] } });
  });

  it(claim("glance.permission-sets"), async () => {
    const all = [
      "include:org.atgrp.authManageBasic",
      "include:org.atgrp.authManageMembers",
      "include:org.atgrp.authModerate",
      "include:org.atgrp.authManageAdmin"
    ];
    const session = await groupSession(
      sandbox,
      alice,
      group.did,
      ["atproto", ...all].join(" ")
    );

    // Each set offered to a session as the spec lists it, made concrete for the group.
    expect(scopesIn(session.body)).toEqual(asSet(...all));
  });

  it(claim("glance.set-upper-bound"), async () => {
    // Alice holds everything, yet an app asking for the profile set gets the profile set: about in meta and rules in members, nothing beyond.
    const session = await groupSession(
      sandbox,
      alice,
      group.did,
      "atproto include:org.atgrp.authManageBasic"
    );

    expect(scopesIn(session.body)).toEqual(
      asSet("include:org.atgrp.authManageBasic")
    );
    expect(
      (
        await asGroup(sandbox, session, "com.atproto.space.putRecord", {
          body: {
            repo: group.did,
            space: meta,
            collection: "org.atgrp.config",
            rkey: "self",
            record: { $type: "org.atgrp.config", joinPolicy: "open" }
          }
        })
      ).body
    ).toMatchObject({ error: "ScopeMissing" });
  });

  it(claim("glance.set-narrowed"), async () => {
    // Dave moderates: of the admin set, he gives the parts his roles grant, the moderation set.
    await daveHolds("moderator", ["include:org.atgrp.authModerate"]);

    const session = await groupSession(
      sandbox,
      dave,
      group.did,
      "atproto include:org.atgrp.authManageAdmin"
    );

    expect(session.body["scope"]).not.toContain("org.atgrp.config");
    expect(scopesIn(session.body)).toEqual(
      asSet("include:org.atgrp.authModerate")
    );
  });

  // â”€â”€ Invites â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

  it(claim("glance.record-invite"), async () => {
    ok("erin's inbox", await makeInbox(sandbox, erin));

    // A key that isn't a TID is refused.
    const token = await groupToken(
      sandbox,
      alice,
      group.did,
      inboxOf(erin.did)
    );
    const atSelf = await asGroup(
      sandbox,
      token,
      "com.atproto.space.putRecord",
      {
        body: {
          repo: group.did,
          space: inboxOf(erin.did),
          collection: "org.atgrp.invite",
          rkey: "self",
          record: inviteRecord()
        }
      }
    );

    expect(atSelf).toMatchObject({
      status: 400,
      body: { error: "InvalidRequest" }
    });

    // In the invitee's inbox, by the inviting group (its own repo there), at a TID.
    const sent = await invite(sandbox, alice, group.did, erin.did);
    const uri = String(sent.body["uri"]);
    const rkey = uri.split("/").pop() ?? "";

    expect(sent.status).toBe(200);
    expect(uri).toBe(
      `at:space/${erin.did}/org.atgrp.inbox/self/${group.did}/org.atgrp.invite/${rkey}`
    );
    expect(isTid(rkey)).toBe(true);

    const held = await readRepo(sandbox, inboxOf(erin.did), group.did, erin);

    expect([...held.keys()]).toEqual([`org.atgrp.invite/${rkey}`]);
    expectSpecRecord("org.atgrp.invite", held.get(`org.atgrp.invite/${rkey}`));
  });

  it(claim("glance.method-request-join-invite"), async () => {
    // The group takes requests (`approval`), yet Erin's invite lets her in at once, by her own service auth.
    const joined = await requestJoin(sandbox, erin, group.did);

    expectSpecOutput("org.atgrp.requestJoin", joined.body);
    expect(joined).toMatchObject({
      status: 200,
      body: { status: "admitted" }
    });
    expectSpecRecord(
      "org.atgrp.membership",
      await readRecord(
        sandbox,
        members,
        group.did,
        "org.atgrp.membership",
        erin.did,
        erin
      )
    );
    // Redeemed, it is taken back: out of her inbox.
    expect([
      ...(await readRepo(sandbox, inboxOf(erin.did), group.did, erin))
    ]).toEqual([]);
    // For a non-member: no invite is written to a member.
    await expect(
      invite(sandbox, alice, group.did, erin.did)
    ).resolves.toMatchObject({
      status: 400,
      body: { error: "InvalidRequest" }
    });
  });

  it(claim("glance.set-manage-members"), async () => {
    // Admitting someone gives them the member role, which the role may assign: the set grants the writes, `canAssign` which roles.
    await daveHolds(
      "doorkeeper",
      ["include:org.atgrp.authManageMembers"],
      ["member"]
    );
    ok("frank's inbox", await makeInbox(sandbox, frank));

    // Invites in invitees' inboxes.
    expect((await invite(sandbox, dave, group.did, frank.did)).status).toBe(
      200
    );
    expect(
      (await readRepo(sandbox, inboxOf(frank.did), group.did, frank)).size
    ).toBe(1);

    // Its two methods, and memberships in members: carol asks, is listed, turned down, asks again and is admitted.
    await requestJoin(sandbox, carol, group.did);

    const listed = await call(sandbox, dave, "org.atgrp.listJoinRequests", {
      params: { group: group.did }
    });

    expectSpecOutput("org.atgrp.listJoinRequests", listed.body);
    expect(listed.body).toMatchObject({ requests: [{ member: carol.did }] });
    await expect(
      call(sandbox, dave, "org.atgrp.denyJoinRequest", {
        body: { group: group.did, member: carol.did }
      })
    ).resolves.toMatchObject({ status: 200 });
    await requestJoin(sandbox, carol, group.did);
    await expect(
      writeAs(sandbox, dave, group.did, members, [
        create("org.atgrp.membership", carol.did, membership(["member"]))
      ])
    ).resolves.toMatchObject({ status: 200 });

    // Nothing else of the group's: not its about, config or roles.
    for (const [space, write] of [
      [meta, update("org.atgrp.about", "self", { displayName: "Doors" })],
      [meta, update("org.atgrp.config", "self", { joinPolicy: "open" })],
      [members, create("org.atgrp.role", "sneaky", {})]
    ] as const) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each write in turn
      const refused = await writeAs(sandbox, dave, group.did, space, [write]);

      expect(refused.status).toBe(403);
    }
  });

  // â”€â”€ Moderation â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

  const MOD = "org.atgrp.mod";
  const forum = (): string => spaceOf(group.did, "com.example.forum", "main");
  /** A label on `uri`, written in `space` as the group by `who`'s app: the answer. */
  const labelAs = async (
    who: Account,
    space: string,
    uri: string,
    rkey = TID.now()
  ): Promise<Answer> =>
    writeAs(sandbox, who, group.did, space, [
      create(LABEL, rkey, labelOn(uri, "!hide"))
    ]);
  /** A post of dave's in the forum, by its URI. */
  const postKey = TID.now();
  const daves = (): string =>
    recordIn(forum(), dave.did, "com.example.forum.post", postKey);
  /** A session for an app alice signs in as the group, holding the queue's three methods. */
  const QUEUE = [
    "atproto",
    ...["querySubjects", "querySubjectHistory", "updateSubject"].map(
      (method) => `rpc:${MOD}.${method}?aud=*`
    )
  ].join(" ");

  it(claim("glance.record-labeler"), async () => {
    // In members, by the group, at self alone: its label values and the reports it takes, as alice, a member, reads them.
    const found = [...(await readRepo(sandbox, members, group.did, alice))]
      .filter(([path]) => path.startsWith("org.atgrp.labeler/"))
      .map(([path, value]) => [path.split("/")[1], value] as const);

    expect(found.map(([rkey]) => rkey)).toEqual(["self"]);
    expectSpecRecord("org.atgrp.labeler", found[0]?.[1]);
    expect(found[0]?.[1]).toMatchObject({
      policies: { labelValues: expect.any(Array) },
      reasonTypes: expect.any(Array)
    });
    for (const [space, rkey] of [
      [members, "second"],
      [meta, "self"]
    ] as const) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each write in turn
      const refused = await writeAs(sandbox, alice, group.did, space, [
        create("org.atgrp.labeler", rkey, { policies: { labelValues: [] } })
      ]);

      expect(refused.status).toBeGreaterThanOrEqual(400);
    }
  });

  it(claim("glance.record-label"), async () => {
    // In any space, by the authority, at a TID, beside its subject: a post in the forum, the group's about in meta, an account in members.
    for (const [space, uri] of [
      [forum(), daves()],
      [meta, recordIn(meta, group.did, "org.atgrp.about", "self")],
      [members, dave.did]
    ] as const) {
      const rkey = TID.now();

      // oxlint-disable-next-line eslint/no-await-in-loop -- each space in turn
      await expect(labelAs(alice, space, uri, rkey)).resolves.toMatchObject({
        status: 200
      });
      // oxlint-disable-next-line eslint/no-await-in-loop -- as above
      await expect(
        readRecord(sandbox, space, group.did, LABEL, rkey, alice)
      ).resolves.toMatchObject({ uri });
    }

    // Not at another key, nor anywhere but its subject's space.
    await expect(
      labelAs(alice, forum(), daves(), "first")
    ).resolves.toMatchObject({ status: 400 });
    await expect(labelAs(alice, meta, daves())).resolves.toMatchObject({
      status: 400
    });
  });

  it(claim("glance.method-submit-report"), async () => {
    // Carol, a member reading the forum, reports dave's post there by her own service auth: it opens.
    const reported = await call(sandbox, carol, `${MOD}.submitReport`, {
      body: {
        group: group.did,
        subject: daves(),
        reasonType: `${MOD}.defs#reasonSpam`
      }
    });

    expectSpecOutput(`${MOD}.submitReport`, reported.body);
    expect(reported.status).toBe(200);

    const listed = await call(sandbox, alice, `${MOD}.querySubjects`, {
      params: { group: group.did }
    });

    expect(listed.body["subjects"]).toContainEqual(
      expect.objectContaining({ subject: daves(), status: "open" })
    );

    // Frank, who can't read the forum, may not.
    await expect(
      call(sandbox, frank, `${MOD}.submitReport`, {
        body: {
          group: group.did,
          subject: daves(),
          reasonType: `${MOD}.defs#reasonSpam`
        }
      })
    ).resolves.toMatchObject({
      status: 400,
      body: { error: "InvalidSubject" }
    });
  });

  it(claim("glance.method-query-subjects"), async () => {
    const app = await groupSession(sandbox, alice, group.did, QUEUE);
    const listed = await asGroup(sandbox, app, `${MOD}.querySubjects`, {});

    expectSpecOutput(`${MOD}.querySubjects`, listed.body);
    expect(listed.body["subjects"]).toContainEqual(
      expect.objectContaining({ subject: daves(), reportCount: 1 })
    );

    // A session without the rpc: permission, which a member who may not read the queue can't give, is refused.
    await daveHolds("bystander", []);

    const other = await groupSession(sandbox, dave, group.did, QUEUE);

    expect(other.body["scope"]).toBe("atproto");
    await expect(
      asGroup(sandbox, other, `${MOD}.querySubjects`, {})
    ).resolves.toMatchObject({ status: 403, body: { error: "ScopeMissing" } });
  });

  it(claim("glance.method-query-subject-history"), async () => {
    const app = await groupSession(sandbox, alice, group.did, QUEUE);
    const history = await asGroup(sandbox, app, `${MOD}.querySubjectHistory`, {
      params: { subject: daves(), sort: "oldest" }
    });

    expectSpecOutput(`${MOD}.querySubjectHistory`, history.body);
    expect(history.body["events"]).toMatchObject([
      { createdBy: alice.did, event: { $type: `${MOD}.defs#labelEvent` } },
      { createdBy: carol.did, event: { $type: `${MOD}.defs#reportEvent` } }
    ]);
    await expect(
      asGroup(sandbox, app, `${MOD}.querySubjectHistory`, {
        params: { subject: `at://${dave.did}/app.bsky.feed.post/${TID.now()}` }
      })
    ).resolves.toMatchObject({
      status: 400,
      body: { error: "InvalidSubject" }
    });
  });

  it(claim("glance.method-update-subject"), async () => {
    const app = await groupSession(sandbox, alice, group.did, QUEUE);
    const updated = await asGroup(sandbox, app, `${MOD}.updateSubject`, {
      body: {
        subject: daves(),
        status: "resolved",
        note: "Not spam.",
        addTags: ["reviewed"]
      }
    });

    expectSpecOutput(`${MOD}.updateSubject`, updated.body);
    expect(updated.body).toMatchObject({
      subject: daves(),
      status: "resolved",
      tags: ["reviewed"]
    });

    // Reopened, and the note kept in the history beside who wrote it.
    await expect(
      asGroup(sandbox, app, `${MOD}.updateSubject`, {
        body: { subject: daves(), status: "open" }
      })
    ).resolves.toMatchObject({ body: { status: "open" } });
    await expect(
      asGroup(sandbox, app, `${MOD}.querySubjectHistory`, {
        params: { subject: daves() }
      })
    ).resolves.toSatisfy(({ body }: Answer) =>
      JSON.stringify(body).includes("Not spam.")
    );
    // Only what is in the queue.
    await expect(
      asGroup(sandbox, app, `${MOD}.updateSubject`, {
        body: {
          subject: `${forum()}/${dave.did}/com.example.forum.post/${TID.now()}`
        }
      })
    ).resolves.toMatchObject({
      status: 400,
      body: { error: "SubjectNotFound" }
    });
  });

  it(claim("glance.method-submit-appeal"), async () => {
    // Dave appeals the label on his own post, by his own service auth: it is resolved, and reopens.
    await call(sandbox, alice, `${MOD}.updateSubject`, {
      body: { group: group.did, subject: daves(), status: "resolved" }
    });

    const appealed = await call(sandbox, dave, `${MOD}.submitAppeal`, {
      body: { group: group.did, subject: daves(), note: "Mine, and fine." }
    });

    expectSpecOutput(`${MOD}.submitAppeal`, appealed.body);
    expect(appealed.status).toBe(200);
    await expect(
      call(sandbox, alice, `${MOD}.querySubjects`, {
        params: { group: group.did, status: "open" }
      })
    ).resolves.toSatisfy(({ body }: Answer) =>
      JSON.stringify(body).includes(daves())
    );

    // Not one of someone else's; not what was never labelled.
    await expect(
      call(sandbox, carol, `${MOD}.submitAppeal`, {
        body: { group: group.did, subject: daves() }
      })
    ).resolves.toMatchObject({
      status: 400,
      body: { error: "InvalidSubject" }
    });
    await expect(
      call(sandbox, carol, `${MOD}.submitAppeal`, {
        body: { group: group.did, subject: carol.did }
      })
    ).resolves.toMatchObject({ status: 400, body: { error: "NotAppealable" } });
  });

  it(claim("glance.method-query-self-history"), async () => {
    const own = await call(sandbox, dave, `${MOD}.querySelfHistory`, {
      params: { group: group.did, sort: "oldest" }
    });

    expectSpecOutput(`${MOD}.querySelfHistory`, own.body);
    // The labels on his post and his account, the statuses and his appeal: no report, note, tag, or who acted.
    expect(
      (own.body["events"] as { event: { $type: string } }[]).map(
        ({ event }) => event.$type
      )
    ).not.toContain(`${MOD}.defs#reportEvent`);
    expect(JSON.stringify(own.body)).not.toMatch(
      /createdBy|Not spam|reviewed|Mine, and fine|tagEvent/u
    );
    expect(JSON.stringify(own.body)).toContain(`${MOD}.defs#appealEvent`);
  });

  it(claim("glance.grant-labels-anywhere"), async () => {
    // Without it, no label in the forum; with it, in any of the group's spaces.
    expect((await labelAs(dave, forum(), daves())).status).toBe(403);
    await daveHolds("labeller", [`space:*?collection=${LABEL}`]);

    for (const [space, uri] of [
      [forum(), daves()],
      [meta, recordIn(meta, group.did, "org.atgrp.about", "self")],
      [members, carol.did]
    ] as const) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each space in turn
      const written = await labelAs(dave, space, uri);

      expect(written.status).toBe(200);
    }
  });

  it(claim("glance.set-moderate"), async () => {
    await daveHolds("warden", ["include:org.atgrp.authModerate"], ["member"]);

    // Labels in meta and members, not in the forum.
    expect(
      (
        await labelAs(
          dave,
          meta,
          recordIn(meta, group.did, "org.atgrp.about", "self")
        )
      ).status
    ).toBe(200);
    expect((await labelAs(dave, members, carol.did)).status).toBe(200);
    expect((await labelAs(dave, forum(), daves())).status).toBe(403);

    // Deleting a membership, which ejects: erin, who holds only member. Neither making one nor changing one.
    await expect(
      writeAs(sandbox, dave, group.did, members, [
        remove("org.atgrp.membership", erin.did)
      ])
    ).resolves.toMatchObject({ status: 200 });
    await expect(
      writeAs(sandbox, dave, group.did, members, [
        update(
          "org.atgrp.membership",
          carol.did,
          membership(["member", "warden"])
        )
      ])
    ).resolves.toMatchObject({ status: 403 });

    // The queue's three methods, given to his app by the set's name; not the join requests.
    const app = await groupSession(
      sandbox,
      dave,
      group.did,
      "atproto include:org.atgrp.authModerate"
    );

    expect(scopesIn(app.body)).toEqual(asSet("include:org.atgrp.authModerate"));
    await expect(
      asGroup(sandbox, app, `${MOD}.querySubjects`, {})
    ).resolves.toMatchObject({ status: 200 });
    await expect(
      asGroup(sandbox, app, `${MOD}.querySubjectHistory`, {
        params: { subject: erin.did }
      })
    ).resolves.toMatchObject({
      status: 200,
      body: { events: [{ event: { $type: `${MOD}.defs#ejectEvent` } }] }
    });
    await expect(
      asGroup(sandbox, app, `${MOD}.updateSubject`, {
        body: { subject: erin.did, status: "resolved" }
      })
    ).resolves.toMatchObject({ status: 200 });
    await expect(
      asGroup(sandbox, app, "org.atgrp.listJoinRequests", {})
    ).resolves.toMatchObject({ status: 403, body: { error: "ScopeMissing" } });
  });

  it(claim("glance.set-manage-admin"), async () => {
    await daveHolds("chief", ["include:org.atgrp.authManageAdmin"], ["*"]);

    // Everything above: labels in meta and members, ejection, the queue.
    expect((await labelAs(dave, members, carol.did)).status).toBe(200);
    expect(
      (
        await labelAs(
          dave,
          meta,
          recordIn(meta, group.did, "org.atgrp.about", "self")
        )
      ).status
    ).toBe(200);
    await expect(
      call(sandbox, dave, `${MOD}.querySubjects`, {
        params: { group: group.did }
      })
    ).resolves.toMatchObject({ status: 200 });
    await expect(
      call(sandbox, dave, "org.atgrp.listJoinRequests", {
        params: { group: group.did }
      })
    ).resolves.toMatchObject({ status: 200 });

    // Plus config in meta; the labeler and roles in members; the meta and members policies.
    for (const [space, write] of [
      [meta, update("org.atgrp.config", "self", { joinPolicy: "approval" })],
      [
        members,
        update("org.atgrp.labeler", "self", {
          policies: { labelValues: ["!hide", "!takedown"] }
        })
      ],
      [members, create("org.atgrp.role", "aide", {})]
    ] as const) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each write in turn
      const written = await writeAs(sandbox, dave, group.did, space, [write]);

      expect(written.status).toBe(200);
    }

    for (const space of [meta, members]) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each space in turn
      const kept = await readRecord(
        sandbox,
        space,
        group.did,
        "com.atproto.space.policy",
        "self",
        alice
      );
      // oxlint-disable-next-line eslint/no-await-in-loop -- as above
      const changed = await manage(
        sandbox,
        dave,
        group.did,
        space,
        "com.atproto.space.updateSpace",
        { space, policy: kept?.["policy"] }
      );

      expect(changed).toMatchObject({ status: 200 });
    }

    // And ejecting by deleting a membership: carol.
    await expect(
      writeAs(sandbox, dave, group.did, members, [
        remove("org.atgrp.membership", carol.did)
      ])
    ).resolves.toMatchObject({ status: 200 });

    // Not labels or the policy of the group's other spaces.
    expect((await labelAs(dave, forum(), daves())).status).toBe(403);
    await expect(
      manage(
        sandbox,
        dave,
        group.did,
        forum(),
        "com.atproto.space.updateSpace",
        {
          space: forum(),
          policy: { $type: POLICY, grants: [] }
        }
      )
    ).resolves.toMatchObject({ status: 403 });
  });
});
