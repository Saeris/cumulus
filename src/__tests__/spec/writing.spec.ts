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
  membership,
  metaOf,
  readRecord,
  readRepo,
  requestJoin,
  spaceOf,
  update,
  writeAs,
  type Answer,
  type Group
} from "./groups";
import { claim } from "./claim";

/**
 * "Writing as the Group Account": the group authors its own records, and the host keeps each write to what that kind of record means and to what the writer holds, so nobody grants more than they have. The spec's writer is an OAuth session for the group account, which cumulus doesn't have yet: here a member's app writes with a group token (`org.atgrp.internal.getGroupAuth`), the reference's own grant, which reaches the same write path, so only the claims about what is written and how it is checked are verified; those about sessions wait for OAuth in the register.
 */

const POLICY = "org.atgrp.policy";
const ROLE = "org.atgrp.role";
const RULE = "org.atgrp.rule";

/** Fails the setting up of a file's group unless `answer` is a success. */
const ok = ({ status, body }: { status: number; body: unknown }): void => {
  if (status !== 200) {
    throw new Error(`refused: ${JSON.stringify(body)}`);
  }
};

describe('the section "Writing as the Group Account"', () => {
  let sandbox: Sandbox;
  let group: Group;
  let alice: Account;
  let bob: Account;
  let carol: Account;
  let dave: Account;
  let erin: Account;
  let members: string;
  let meta: string;

  const forum = (): string => spaceOf(group.did, "com.example.forum", "main");
  const forumGrants = [
    { role: "member", read: true },
    {
      role: "admin",
      read: true,
      permissions: ["space:com.example.forum?collection=*"]
    },
    { role: "keeper", permissions: ["space:com.example.forum?manage=update"] }
  ];

  /** The forum's policy changed by `who`, its keeper's and helper's grants as `extra` has them. */
  const reforum = async (
    who: Account,
    extra: readonly Record<string, unknown>[]
  ): Promise<Answer> =>
    manage(sandbox, who, group.did, forum(), "com.atproto.space.updateSpace", {
      space: forum(),
      policy: {
        $type: POLICY,
        grants: [
          ...forumGrants.filter(({ role }) => role !== "keeper"),
          ...extra
        ]
      }
    });

  const keeper = {
    role: "keeper",
    permissions: ["space:com.example.forum?manage=update"]
  };

  /** The helper role rewritten by `who`: its record's grant as `grant` has it. */
  const rehelp = async (
    who: Account,
    grant: Record<string, unknown>
  ): Promise<Answer> =>
    writeAs(sandbox, who, group.did, members, [update(ROLE, "helper", grant)]);

  beforeAll(async () => {
    sandbox = await startSandbox({
      accounts: ["alice", "bob", "carol", "dave", "erin"]
    });
    [alice, bob, carol, dave, erin] = [
      "alice",
      "bob",
      "carol",
      "dave",
      "erin"
    ].map((name) => sandbox.accounts[name]!) as [
      Account,
      Account,
      Account,
      Account,
      Account
    ];
    group = await makeGroup(sandbox, "alice", "council");
    members = membersOf(group.did);
    meta = metaOf(group.did);

    const roles = await writeAs(sandbox, alice, group.did, members, [
      create(ROLE, "helper", {}),
      // The steward writes roles, rules and the group's about, and assigns only helper.
      create(ROLE, "steward", {
        permissions: [
          `space:org.atgrp.members?skey=self&collection=${ROLE}`,
          `space:org.atgrp.members?skey=self&collection=${RULE}`,
          "space:org.atgrp.meta?skey=self&collection=org.atgrp.about"
        ],
        canAssign: ["helper"]
      }),
      // The keeper changes the forum's policy, by the forum's own grant, and assigns keeper and helper.
      create(ROLE, "keeper", { canAssign: ["keeper", "helper"] })
    ]);

    ok(roles);
    ok(
      await manage(
        sandbox,
        alice,
        group.did,
        forum(),
        "com.atproto.space.createSpace",
        {
          spaceType: "com.example.forum",
          skey: "main",
          policy: { $type: POLICY, grants: forumGrants }
        }
      )
    );
    await admit(sandbox, alice, group.did, [bob], ["member", "steward"]);
    await admit(sandbox, alice, group.did, [carol], ["member", "keeper"]);
  }, 240_000);

  afterAll(async () => {
    await sandbox.dispose();
  });

  it(claim("writing.group-authors"), async () => {
    await requestJoin(sandbox, dave, group.did);

    // Its info, a rule, a role and a membership, each written as the group.
    for (const [space, write] of [
      [
        meta,
        update("org.atgrp.about", "self", {
          displayName: "Council",
          description: "Decides things."
        })
      ],
      [
        members,
        create(RULE, "3mabcdefghij2", { title: "Be kind", text: "Always." })
      ],
      [members, create(ROLE, "scribe", { displayName: "Scribe" })],
      [
        members,
        create("org.atgrp.membership", dave.did, membership(["member"]))
      ]
    ] as const) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each write in turn
      const written = await writeAs(sandbox, alice, group.did, space, [write]);

      expect(written.status).toBe(200);
    }

    // Each is the group's own record, in the group's repo in its space.
    for (const [space, collection, rkey] of [
      [meta, "org.atgrp.about", "self"],
      [members, RULE, "3mabcdefghij2"],
      [members, ROLE, "scribe"],
      [members, "org.atgrp.membership", dave.did]
    ] as const) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each record in turn
      const record = await readRecord(
        sandbox,
        space,
        group.did,
        collection,
        rkey,
        dave
      );

      expectSpecRecord(collection, record);
    }
  });

  it(claim("writing.group-sets-policy"), async () => {
    const policy = { $type: POLICY, grants: forumGrants, unlisted: true };

    expect(
      (
        await manage(
          sandbox,
          alice,
          group.did,
          forum(),
          "com.atproto.space.updateSpace",
          {
            space: forum(),
            policy
          }
        )
      ).status
    ).toBe(200);

    // Published by the group, in its own repo in the space, as the spaces convention has a space's authority publish it.
    const published = await readRepo(sandbox, forum(), group.did, dave);

    expectPublishedPolicy(published.get("com.atproto.space.policy/self"));
    expect(published.get("com.atproto.space.policy/self")).toEqual({
      $type: "com.atproto.space.policy",
      policy
    });
  });

  it(claim("writing.modality-records"), async () => {
    // Pinning a post: a forum app's record, written by the group in the forum's space.
    expect(
      (
        await writeAs(sandbox, alice, group.did, forum(), [
          create("com.example.forum.pin", "top", { post: "welcome" })
        ])
      ).status
    ).toBe(200);
    await expect(
      readRecord(
        sandbox,
        forum(),
        group.did,
        "com.example.forum.pin",
        "top",
        dave
      )
    ).resolves.toMatchObject({
      $type: "com.example.forum.pin",
      post: "welcome"
    });
  });

  it(claim("writing.through-space-methods"), async () => {
    const token = await groupToken(sandbox, alice, group.did, members);
    const at = { repo: group.did, space: members, collection: RULE };
    const read = async () =>
      readRecord(sandbox, members, group.did, RULE, "3mzyxwvutsrq2", dave);

    // Create, update and delete, each by its own com.atproto.space.* method.
    const made = await asGroup(
      sandbox,
      token,
      "com.atproto.space.createRecord",
      {
        body: {
          ...at,
          rkey: "3mzyxwvutsrq2",
          record: { $type: RULE, title: "One", text: "First." }
        }
      }
    );

    expect(made.status).toBe(200);
    await expect(read()).resolves.toMatchObject({ title: "One" });
    expect(
      (
        await asGroup(sandbox, token, "com.atproto.space.putRecord", {
          body: {
            ...at,
            rkey: "3mzyxwvutsrq2",
            record: { $type: RULE, title: "Two", text: "Second." }
          }
        })
      ).status
    ).toBe(200);
    await expect(read()).resolves.toMatchObject({ title: "Two" });
    expect(
      (
        await asGroup(sandbox, token, "com.atproto.space.deleteRecord", {
          body: { ...at, rkey: "3mzyxwvutsrq2" }
        })
      ).status
    ).toBe(200);
    await expect(read()).resolves.toBeUndefined();
  });

  it(claim("writing.checks-each-write"), async () => {
    await requestJoin(sandbox, erin, group.did);

    // Each refused for what its kind of record is, by a writer (the admin) who may write every one of them.
    for (const [space, write] of [
      [meta, update("org.atgrp.about", "self", { description: "no name" })],
      [meta, create("org.atgrp.about", "main", { displayName: "Elsewhere" })],
      [meta, update("org.atgrp.config", "self", { joinPolicy: "secret" })],
      [members, create(RULE, "first", { title: "Not at a TID", text: "." })],
      [members, create(RULE, "3mabcdefghij3", { title: "No text" })],
      [members, create("org.atgrp.membership", "erin", membership(["member"]))],
      [
        members,
        create(
          "org.atgrp.membership",
          erin.did,
          membership(["member", "nobody"])
        )
      ],
      [
        members,
        create(
          "org.atgrp.membership",
          "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa",
          membership(["member"])
        )
      ],
      [members, create(ROLE, "X", {})]
    ] as const) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each write in turn
      const refused = await writeAs(sandbox, alice, group.did, space, [write]);

      expect({ write, status: refused.status }).toEqual({ write, status: 400 });
    }

    // Nothing of them was kept.
    await expect(
      readRecord(sandbox, meta, group.did, "org.atgrp.about", "self")
    ).resolves.toMatchObject({ displayName: "Council" });
    await expect(
      readRecord(
        sandbox,
        members,
        group.did,
        "org.atgrp.membership",
        erin.did,
        dave
      )
    ).resolves.toBeUndefined();
  });

  it(claim("writing.add-held-permissions-only"), async () => {
    // In a role write: bob holds the steward's three permissions, and adds none he doesn't hold to the helper role he may change.
    await expect(
      rehelp(bob, { permissions: ["space:*?manage=create"] })
    ).resolves.toMatchObject({
      status: 400,
      body: { error: "ScopeNotHeld" }
    });
    await expect(
      rehelp(bob, { permissions: ["include:org.atgrp.authManageMembers"] })
    ).resolves.toMatchObject({ status: 400, body: { error: "ScopeNotHeld" } });
    // A permission set is the permissions it lists: authManageBasic is about in meta and rules in members, both bob's.
    await expect(
      rehelp(bob, {
        permissions: [
          `space:org.atgrp.members?skey=self&collection=${RULE}`,
          "include:org.atgrp.authManageBasic"
        ]
      })
    ).resolves.toMatchObject({ status: 200 });

    // In a policy update: carol may change the forum's policy, and give her own keeper role nothing she doesn't hold there.
    await expect(
      reforum(carol, [
        {
          ...keeper,
          permissions: [
            ...keeper.permissions,
            "space:com.example.forum?collection=*"
          ]
        }
      ])
    ).resolves.toMatchObject({ status: 403, body: { error: "NotAuthorized" } });
  });

  it(claim("writing.grant-held-access-only"), async () => {
    // Carol reads the forum (as a member) but doesn't write in it: she may let the helper read it, not write in it.
    await expect(
      reforum(carol, [keeper, { role: "helper", read: true, write: true }])
    ).resolves.toMatchObject({ status: 403, body: { error: "NotAuthorized" } });
    await expect(
      reforum(carol, [keeper, { role: "helper", read: true }])
    ).resolves.toMatchObject({ status: 200 });
    // Nor give her own role writing there, which she doesn't have.
    await expect(
      reforum(carol, [
        { ...keeper, write: true },
        { role: "helper", read: true }
      ])
    ).resolves.toMatchObject({ status: 403 });
  });

  it(claim("writing.can-assign-held-only"), async () => {
    // Bob's canAssign is helper alone: he may let the helper assign helper, not member, and not every role.
    await expect(rehelp(bob, { canAssign: ["member"] })).resolves.toMatchObject(
      {
        status: 400,
        body: { error: "NotAssignable" }
      }
    );
    await expect(rehelp(bob, { canAssign: ["*"] })).resolves.toMatchObject({
      status: 400,
      body: { error: "NotAssignable" }
    });
    await expect(rehelp(bob, { canAssign: ["helper"] })).resolves.toMatchObject(
      {
        status: 200
      }
    );
    // The admin, whose union holds `*`, may give `*`.
    await expect(rehelp(alice, { canAssign: ["*"] })).resolves.toMatchObject({
      status: 200
    });
  });
});
