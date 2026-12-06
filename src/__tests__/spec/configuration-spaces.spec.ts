// oxlint-disable vitest/valid-title -- each test is titled by the claim it verifies, from spec/claims.ts
import type { Account } from "@saeris/terrarium";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import { asGroup, groupToken } from "../as-group";
import { startSandbox, type Sandbox } from "../sandbox";
import { expectPublishedPolicy, expectSpecRecord } from "./conforms";
import {
  admit,
  create,
  makeGroup,
  manage,
  membersOf,
  metaOf,
  spaceOf,
  writeAs,
  type Group
} from "./groups";
import { mayRead, readRecord, readRepo } from "./readers";
import { claim } from "./claim";

/**
 * "Group configuration spaces": every group has a `meta` and a `members` space, makes and ends its other spaces with `com.atproto.space.createSpace` and `deleteSpace` under an `org.atgrp.policy`, and keeps an index of them, one `org.atgrp.space` record each, in its members space, which only the host writes. An app finds a group's spaces by these, so each must be where the spec says, readable by those the spec says, and the index must say what exists, unless a space asks to be left out.
 */

const POLICY = "org.atgrp.policy";
const CREATE = "com.atproto.space.createSpace";
const DELETE = "com.atproto.space.deleteSpace";
const UPDATE = "com.atproto.space.updateSpace";

describe('the section "Group configuration spaces"', () => {
  let sandbox: Sandbox;
  let group: Group;
  let alice: Account;
  let bob: Account;
  let carol: Account;

  /** A space of the group's, of `type` at `skey`. */
  const at = (type: string, skey: string): string =>
    spaceOf(group.did, type, skey);

  /** The spaces the group's index lists, as a member reads them in its members space, each entry checked against the spec. */
  const indexed = async (): Promise<string[]> => {
    const entries = [
      ...(await readRepo(sandbox, membersOf(group.did), group.did, bob))
    ].filter(([path]) => path.startsWith("org.atgrp.space/"));

    for (const [, entry] of entries) {
      expectSpecRecord("org.atgrp.space", entry);
    }

    return entries.map(([, entry]) => String(entry["space"])).toSorted();
  };

  /** A space of `type` at `skey` made by alice, the group's admin, under `policy`. */
  const make = async (
    type: string,
    skey: string,
    policy: Record<string, unknown>
  ): Promise<void> => {
    const made = await manage(
      sandbox,
      alice,
      group.did,
      at(type, skey),
      CREATE,
      {
        spaceType: type,
        skey,
        policy: { $type: POLICY, ...policy }
      }
    );

    expect(made).toEqual({ status: 200, body: { space: at(type, skey) } });
  };

  const membersRead = { grants: [{ role: "member", read: true }] };

  beforeAll(async () => {
    sandbox = await startSandbox({ accounts: ["alice", "bob", "carol"] });
    alice = sandbox.accounts["alice"]!;
    bob = sandbox.accounts["bob"]!;
    carol = sandbox.accounts["carol"]!;
    group = await makeGroup(sandbox, "alice", "gardeners");
    await admit(sandbox, alice, group.did, [bob]);
  }, 180_000);

  afterAll(async () => {
    await sandbox.dispose();
  });

  it(claim("spaces.at-least-two"), async () => {
    // A group just made has both, each its own space under a policy, which its founder reads.
    const fresh = await makeGroup(sandbox, "alice", "sprouts");

    for (const space of [metaOf(fresh.did), membersOf(fresh.did)]) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- one space, then the other
      await expect(mayRead(sandbox, space, alice)).resolves.toBe(true);
      // oxlint-disable-next-line eslint/no-await-in-loop -- as above
      const published = await readRecord(
        sandbox,
        space,
        fresh.did,
        "com.atproto.space.policy",
        "self",
        alice
      );

      expectPublishedPolicy(published);
    }

    // Nothing else is a space of the group's until it makes one.
    await expect(
      mayRead(sandbox, spaceOf(fresh.did, "org.atgrp.inbox"), alice)
    ).resolves.toBe("SpaceNotFound");
  });

  it(claim("spaces.meta"), async () => {
    // At org.atgrp.meta/self: the group's settings (its config) and what presents it (its about), for anyone, signed out, as well as its members.
    const meta = metaOf(group.did);
    const about = await readRecord(
      sandbox,
      meta,
      group.did,
      "org.atgrp.about",
      "self"
    );
    const config = await readRecord(
      sandbox,
      meta,
      group.did,
      "org.atgrp.config",
      "self"
    );

    expect(meta).toBe(`at:space/${group.did}/org.atgrp.meta/self`);
    expect(about).toMatchObject({ displayName: "gardeners" });
    expectSpecRecord("org.atgrp.about", about);
    expectSpecRecord("org.atgrp.config", config);
    await expect(mayRead(sandbox, meta, bob)).resolves.toBe(true);
    await expect(mayRead(sandbox, meta, carol)).resolves.toBe(true);
  });

  it(claim("spaces.members"), async () => {
    const members = membersOf(group.did);
    const held = await readRepo(sandbox, members, group.did, bob);

    // At org.atgrp.members/self: membership, the group's administration (its roles and labeler) and, once it has another space, the index.
    expect(members).toBe(`at:space/${group.did}/org.atgrp.members/self`);
    expect([...held.keys()]).toEqual(
      expect.arrayContaining([
        `org.atgrp.membership/${alice.did}`,
        `org.atgrp.membership/${bob.did}`,
        "org.atgrp.role/admin",
        "org.atgrp.role/member",
        "org.atgrp.labeler/self"
      ])
    );
    expectSpecRecord("org.atgrp.labeler", held.get("org.atgrp.labeler/self"));
    await make("com.example.forum", "members-test", membersRead);
    await expect(indexed()).resolves.toContain(
      at("com.example.forum", "members-test")
    );

    // Members only: not someone outside the group, nor anyone signed out.
    await expect(mayRead(sandbox, members, carol)).resolves.toBe(
      "SpaceNotFound"
    );
    await expect(mayRead(sandbox, members)).resolves.toBe("SpaceNotFound");
  });

  it(claim("spaces.apps-may-publish-in-meta"), async () => {
    const meta = metaOf(group.did);
    // The group grants its admins a forum app's collection in its meta space, as its policy can.
    const opened = await manage(sandbox, alice, group.did, meta, UPDATE, {
      space: meta,
      policy: {
        $type: POLICY,
        grants: [
          { role: "member", read: true },
          {
            role: "admin",
            read: true,
            permissions: [
              "space:org.atgrp.meta?collection=com.example.forum.settings"
            ]
          }
        ],
        publicRead: true
      }
    });

    expect(opened.status).toBe(200);

    const published = await writeAs(sandbox, alice, group.did, meta, [
      create("com.example.forum.settings", "self", { boards: ["veg"] })
    ]);

    expect(published.status).toBe(200);
    // Published about the group in its meta space, where anyone reads it.
    await expect(
      readRecord(sandbox, meta, group.did, "com.example.forum.settings", "self")
    ).resolves.toMatchObject({ boards: ["veg"] });
  });

  it(claim("spaces.modality-spaces"), async () => {
    // A space for an app, of the app's own type, beside the group's two.
    await make("com.example.forum", "main", membersRead);

    const forum = at("com.example.forum", "main");

    await expect(mayRead(sandbox, forum, bob)).resolves.toBe(true);
    await expect(indexed()).resolves.toContain(forum);
  });

  it(claim("spaces.create-and-delete"), async () => {
    const space = at("com.example.chat", "made");

    await make("com.example.chat", "made", membersRead);
    // Made under the policy passed, which the host publishes there.
    expectPublishedPolicy(
      await readRecord(
        sandbox,
        space,
        group.did,
        "com.atproto.space.policy",
        "self",
        bob
      )
    );
    await expect(mayRead(sandbox, space, bob)).resolves.toBe(true);

    const ended = await manage(sandbox, alice, group.did, space, DELETE, {
      space
    });

    expect(ended).toEqual({ status: 200, body: {} });
    await expect(mayRead(sandbox, space, bob)).resolves.toBe("SpaceDeleted");
  });

  it(claim("spaces.meta-members-undeletable"), async () => {
    for (const space of [metaOf(group.did), membersOf(group.did)]) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- one space, then the other
      const refused = await manage(sandbox, alice, group.did, space, DELETE, {
        space
      });

      expect(refused.status).toBe(403);
      // oxlint-disable-next-line eslint/no-await-in-loop -- as above
      await expect(mayRead(sandbox, space, bob)).resolves.toBe(true);
    }
  });

  it(claim("spaces.index"), async () => {
    await make("com.example.calendar", "events", membersRead);
    await make("com.example.calendar", "rides", membersRead);

    const listed = await indexed();

    // One entry per space, each naming its space once.
    expect(listed).toEqual(
      expect.arrayContaining([
        at("com.example.calendar", "events"),
        at("com.example.calendar", "rides")
      ])
    );
    expect(new Set(listed).size).toBe(listed.length);
  });

  it(claim("spaces.index-maintained"), async () => {
    const space = at("com.example.photos", "album");

    await expect(indexed()).resolves.not.toContain(space);
    await make("com.example.photos", "album", membersRead);
    await expect(indexed()).resolves.toContain(space);
    expect(
      (await manage(sandbox, alice, group.did, space, DELETE, { space })).status
    ).toBe(200);
    await expect(indexed()).resolves.not.toContain(space);
  });

  it(claim("spaces.index-not-writable"), async () => {
    const before = await indexed();
    const admin = await groupToken(
      sandbox,
      alice,
      group.did,
      membersOf(group.did)
    );
    const entry = {
      $type: "org.atgrp.space",
      space: at("com.example.fake", "self"),
      createdAt: new Date().toISOString()
    };

    // Not even the group's admin writes an entry, by any of the space's write methods.
    for (const [nsid, body] of [
      [
        "com.atproto.space.createRecord",
        { collection: "org.atgrp.space", record: entry }
      ],
      [
        "com.atproto.space.putRecord",
        { collection: "org.atgrp.space", rkey: "3mabcdefghij2", record: entry }
      ],
      [
        "com.atproto.space.applyWrites",
        {
          writes: [
            {
              $type: "com.atproto.space.applyWrites#create",
              collection: "org.atgrp.space",
              value: entry
            }
          ]
        }
      ]
    ] as const) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each method in turn
      const refused = await asGroup(sandbox, admin, nsid, {
        body: { repo: group.did, space: membersOf(group.did), ...body }
      });

      expect(refused.status).toBeGreaterThanOrEqual(400);
    }

    // Nor deletes one.
    const first = [
      ...(await readRepo(sandbox, membersOf(group.did), group.did, bob))
    ].find(([path]) => path.startsWith("org.atgrp.space/"));
    const removed = await asGroup(
      sandbox,
      admin,
      "com.atproto.space.deleteRecord",
      {
        body: {
          repo: group.did,
          space: membersOf(group.did),
          collection: "org.atgrp.space",
          rkey: first?.[0].split("/")[1]
        }
      }
    );

    expect(removed.status).toBeGreaterThanOrEqual(400);
    await expect(indexed()).resolves.toEqual(before);
  });

  it(claim("spaces.unlisted"), async () => {
    const space = at("com.example.admins", "board");

    await make("com.example.admins", "board", {
      grants: [{ role: "admin", read: true }],
      unlisted: true
    });

    // A member reading the whole index finds no trace of it, and asking for it is answered as for a space that doesn't exist.
    await expect(indexed()).resolves.not.toContain(space);
    await expect(mayRead(sandbox, space, bob)).resolves.toBe("SpaceNotFound");
    await expect(
      mayRead(sandbox, at("com.example.admins", "nothing"), bob)
    ).resolves.toBe("SpaceNotFound");
    // The admins it is for still read it.
    await expect(mayRead(sandbox, space, alice)).resolves.toBe(true);
  });

  it(claim("spaces.meta-members-never-indexed"), async () => {
    const members = membersOf(group.did);

    // Saying `unlisted: false` of either changes nothing: neither is ever an entry.
    for (const [space, policy] of [
      [
        metaOf(group.did),
        {
          grants: [
            { role: "member", read: true },
            { role: "admin", read: true }
          ],
          publicRead: true
        }
      ],
      [members, { grants: [{ role: "member", read: true, write: true }] }]
    ] as const) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- one space, then the other
      const updated = await manage(sandbox, alice, group.did, space, UPDATE, {
        space,
        policy: { $type: POLICY, ...policy, unlisted: false }
      });

      expect(updated.status).toBe(200);
    }

    const listed = await indexed();

    expect(listed).not.toContain(metaOf(group.did));
    expect(listed).not.toContain(members);
    // And both still exist, unlisted or not.
    await expect(mayRead(sandbox, members, bob)).resolves.toBe(true);
    await expect(mayRead(sandbox, metaOf(group.did), bob)).resolves.toBe(true);
  });
});
