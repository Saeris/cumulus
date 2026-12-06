// oxlint-disable vitest/valid-title -- each test is titled by the claim it verifies, from spec/claims.ts
import * as TID from "@atcute/tid";
import type { Account } from "@saeris/terrarium";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import { chromium } from "playwright-core";
import { asGroup, groupToken, type Prover } from "../as-group";
import { consoleSignIn } from "../console-browser";
import { asMember, groupSession, loopbackClient, push } from "../oauth-app";
import { CONSOLE_URL, startSandbox, type Sandbox } from "../sandbox";
import { expectPublishedPolicy, expectSpecRecord } from "./conforms";
import {
  admit,
  create,
  inboxOf,
  inviteRecord,
  LABEL,
  labelOn,
  makeGroup,
  makeInbox,
  manage,
  membersOf,
  membership,
  metaOf,
  recordIn,
  requestJoin,
  spaceOf,
  update,
  writeAs,
  type Answer,
  type Group
} from "./groups";
import { readRecord, readRepo } from "./readers";
import { claim } from "./claim";

/**
 * "Writing as the Group Account": the group authors its own records, and the host keeps each write to what that kind of record means and to what the writer holds, so nobody grants more than they have. The spec's writer is an OAuth session for the group account: the claims about sessions are shown with one, an app on this machine signed in as the group and approved by a member. The others are shown with a group token (`org.atgrp.internal.getGroupAuth`), the reference's own grant, which takes the same write path.
 */

const POLICY = "org.atgrp.policy";
const ROLE = "org.atgrp.role";
const RULE = "org.atgrp.rule";
const POST = "com.example.forum.post";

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
  let gwen: Account;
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
      accounts: ["alice", "bob", "carol", "dave", "erin", "gwen"]
    });
    gwen = sandbox.accounts["gwen"]!;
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

  it(claim("writing.group-authors-invites"), async () => {
    ok(await makeInbox(sandbox, gwen));

    // An app signed in as the group, approved by alice, asking to write invites in people's inboxes: what her roles grant of it.
    const session = await groupSession(
      sandbox,
      alice,
      group.did,
      "atproto space:org.atgrp.inbox?authority=*&collection=org.atgrp.invite&action=create"
    );
    const sent = await asGroup(
      sandbox,
      session,
      "com.atproto.space.createRecord",
      {
        body: {
          repo: group.did,
          space: inboxOf(gwen.did),
          collection: "org.atgrp.invite",
          record: inviteRecord({ message: "Join the council." })
        }
      }
    );

    expect(sent.status).toBe(200);

    // The invite is the group's own record: in the group's repo in Gwen's inbox, which she reads there.
    const held = await readRepo(sandbox, inboxOf(gwen.did), group.did, gwen);
    const [path, record] = [...held][0] ?? [];

    expect(`${inboxOf(gwen.did)}/${group.did}/${path ?? ""}`).toBe(
      sent.body["uri"]
    );
    expectSpecRecord("org.atgrp.invite", record);
    expect(record).toMatchObject({ message: "Join the council." });
  });

  it(claim("writing.group-authors-labels"), async () => {
    // An app signed in as the group, approved by alice, labelling a post of dave's in the forum.
    const session = await groupSession(
      sandbox,
      alice,
      group.did,
      `atproto space:com.example.forum?collection=${LABEL}&action=create`
    );
    const subject = recordIn(forum(), dave.did, POST, TID.now());
    const written = await asGroup(
      sandbox,
      session,
      "com.atproto.space.createRecord",
      {
        body: {
          repo: group.did,
          space: forum(),
          collection: LABEL,
          record: { $type: LABEL, ...labelOn(subject, "!hide") }
        }
      }
    );
    const uri = String(written.body["uri"]);

    expect(written.status).toBe(200);
    // The label is the group's own record, in the group's repo in the forum, which dave reads there.
    expect(uri.startsWith(`${forum()}/${group.did}/${LABEL}/`)).toBe(true);
    await expect(
      readRecord(
        sandbox,
        forum(),
        group.did,
        LABEL,
        uri.split("/").pop() ?? "",
        dave
      )
    ).resolves.toMatchObject({ $type: LABEL, uri: subject, val: "!hide" });
  });

  it(claim("writing.personal-actions-service-auth"), async () => {
    const subject = recordIn(forum(), dave.did, POST, TID.now());
    const asked = [
      ["org.atgrp.requestJoin", { group: group.did }],
      [
        "org.atgrp.mod.submitReport",
        {
          group: group.did,
          subject,
          reasonType: "org.atgrp.mod.defs#reasonSpam"
        }
      ],
      ["org.atgrp.leaveGroup", { group: group.did }]
    ] as const;

    // Gwen, invited, joins, reports dave's post and leaves, each by service auth from her own PDS.
    for (const [lxm, body] of asked) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each in turn
      const done = await asMember(sandbox, gwen, lxm, { body });

      expect(done.status).toBe(200);
    }

    // A group account session does none of them: they are a person's own.
    const session = await groupSession(sandbox, alice, group.did, "atproto");

    for (const [lxm, body] of asked) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each in turn
      const refused = await asGroup(sandbox, session, lxm, { body });

      expect(refused).toMatchObject({
        status: 401,
        body: { error: "AuthMissing" }
      });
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

  it(claim("writing.change-assignable-only"), async () => {
    const outsider = {
      permissions: [`space:org.atgrp.members?skey=self&collection=${RULE}`]
    };

    // Bob's union is helper alone: he may change the helper's grants, not the keeper's, nor those of a role he makes, as making one is giving it its grants.
    await expect(rehelp(bob, outsider)).resolves.toMatchObject({
      status: 200
    });
    await expect(
      writeAs(sandbox, bob, group.did, members, [
        update(ROLE, "keeper", { canAssign: ["keeper", "helper"], ...outsider })
      ])
    ).resolves.toMatchObject({ status: 400, body: { error: "NotAssignable" } });
    await expect(
      writeAs(sandbox, bob, group.did, members, [
        create(ROLE, "outsider", outsider)
      ])
    ).resolves.toMatchObject({ status: 400, body: { error: "NotAssignable" } });
    await expect(
      readRecord(sandbox, members, group.did, ROLE, "outsider", alice)
    ).resolves.toBeUndefined();
    // The admin, whose union holds `*`, may make it.
    await expect(
      writeAs(sandbox, alice, group.did, members, [
        create(ROLE, "outsider", outsider)
      ])
    ).resolves.toMatchObject({ status: 200 });
  });

  // ── The OAuth flow, and what a session may do ──────────────────────

  /** What bob's app asks for: the admin set, and reading the group's face. */
  const ASKED =
    "atproto include:org.atgrp.authManageAdmin space:org.atgrp.meta?action=read";

  /** The group's about record, written as the group with `session`: the answer. */
  const putAbout = async (
    session: { token: string; key: Prover },
    record: Record<string, unknown>
  ): Promise<Answer> =>
    asGroup(sandbox, session, "com.atproto.space.putRecord", {
      body: {
        repo: group.did,
        space: meta,
        collection: "org.atgrp.about",
        rkey: "self",
        record: { $type: "org.atgrp.about", ...record }
      }
    });

  it(
    claim("writing.host-authenticates-user"),
    async () => {
      // Bob signs in to the host at his own PDS: the host is an OAuth client there, asking only who he is.
      const metadata = await sandbox.terrarium.fetch(
        new Request(`${CONSOLE_URL}/console/client-metadata.json`)
      );

      await expect(metadata.json()).resolves.toMatchObject({
        scope: "atproto"
      });

      const browser = await chromium.launch();

      try {
        const { cookie } = await consoleSignIn(browser, sandbox, bob);
        const viewer = await sandbox.terrarium.fetch(
          new Request(`${CONSOLE_URL}/xrpc/org.atgrp.internal.getViewer`, {
            headers: { cookie }
          })
        );

        await expect(viewer.json()).resolves.toMatchObject({
          actor: { did: bob.did }
        });
      } finally {
        await browser.close();
      }
    },
    60_000
  );

  it(claim("writing.host-asks-consent"), async () => {
    const app = loopbackClient(ASKED, "http://127.0.0.1/callback");
    const started = await push(sandbox, app, {
      redirect_uri: "http://127.0.0.1/callback",
      scope: ASKED,
      login_hint: group.did
    });
    const shown = await asMember(
      sandbox,
      bob,
      "org.atgrp.internal.getAuthorization",
      { params: { requestUri: started.requestUri } }
    );

    // What his roles let the app have, and what they don't, for him to consent to.
    expect(shown.body["groups"]).toMatchObject([
      {
        did: group.did,
        roles: expect.arrayContaining([{ role: "steward" }]),
        granted: expect.arrayContaining([
          { scope: "atproto" },
          { scope: "space:org.atgrp.meta?action=read" }
        ]),
        withheld: [{ scope: "include:org.atgrp.authManageAdmin" }]
      }
    ]);
  });

  it(claim("writing.authorize-only-granted"), async () => {
    const session = await groupSession(sandbox, bob, group.did, ASKED);
    const scope = String(session.body["scope"]);

    // Of the admin set, only what the steward holds: about, rules and roles; never config or memberships.
    expect(scope).toContain("org.atgrp.about");
    expect(scope).toContain(`collection=${RULE}`);
    expect(scope).not.toContain("org.atgrp.config");
    expect(scope).not.toContain("org.atgrp.membership");
    expect(scope).not.toContain("include:");
  });

  it(claim("writing.app-gets-group-session"), async () => {
    const session = await groupSession(sandbox, bob, group.did, ASKED);

    expect(session.body).toMatchObject({ sub: group.did, token_type: "DPoP" });
    await expect(
      asGroup(sandbox, session, "com.atproto.server.getSession", {})
    ).resolves.toEqual({
      status: 200,
      body: { did: group.did, handle: group.handle, active: true }
    });
  });

  it(claim("writing.tracks-authorizer"), async () => {
    const byBob = await groupSession(sandbox, bob, group.did, "atproto");
    const byAlice = await groupSession(sandbox, alice, group.did, "atproto");

    expect(byBob.body["member"]).toBe(bob.did);
    expect(byAlice.body["member"]).toBe(alice.did);
  });

  it(claim("writing.through-oauth-session"), async () => {
    const session = await groupSession(sandbox, bob, group.did, ASKED);
    const record = { displayName: "Council" };

    expectSpecRecord("org.atgrp.about", {
      $type: "org.atgrp.about",
      ...record
    });
    await expect(putAbout(session, record)).resolves.toMatchObject({
      status: 200
    });
    await expect(
      readRecord(sandbox, meta, group.did, "org.atgrp.about", "self", alice)
    ).resolves.toMatchObject(record);
  });

  it(claim("writing.checks-session-permits"), async () => {
    // A session that only reads the meta space writes nothing there, whatever bob's roles let him write.
    const reading = await groupSession(
      sandbox,
      bob,
      group.did,
      "atproto space:org.atgrp.meta?action=read"
    );

    await expect(
      putAbout(reading, { displayName: "Nope" })
    ).resolves.toMatchObject({ status: 403, body: { error: "ScopeMissing" } });

    // And a write the session permits is still held to what that kind of record is.
    const writing = await groupSession(sandbox, bob, group.did, ASKED);

    await expect(putAbout(writing, { displayName: 7 })).resolves.toMatchObject({
      status: 400,
      body: { error: "InvalidRequest" }
    });
  });

  it(claim("writing.shared-session-admin"), async () => {
    // Carol, made an admin, signs in an app the whole group uses: what it may do is asked of her roles.
    ok(
      await writeAs(sandbox, alice, group.did, members, [
        update(
          "org.atgrp.membership",
          carol.did,
          membership(["member", "keeper", "admin"])
        )
      ])
    );

    const shared = await groupSession(sandbox, carol, group.did, ASKED);

    expect(shared.body).toMatchObject({ member: carol.did });
    await expect(
      putAbout(shared, { displayName: "Shared" })
    ).resolves.toMatchObject({ status: 200 });
  });

  it(claim("writing.checks-current-roles"), async () => {
    const shared = await groupSession(
      sandbox,
      carol,
      group.did,
      `${ASKED} rpc:org.atgrp.listJoinRequests?aud=*`
    );

    await expect(
      asGroup(sandbox, shared, "org.atgrp.listJoinRequests", {})
    ).resolves.toMatchObject({ status: 200 });
    // She is no admin now: by CRUD and by a method alike, the session does no more than her roles at that request.
    ok(
      await writeAs(sandbox, alice, group.did, members, [
        update(
          "org.atgrp.membership",
          carol.did,
          membership(["member", "keeper"])
        )
      ])
    );
    await expect(
      putAbout(shared, { displayName: "Not hers" })
    ).resolves.toMatchObject({ status: 403 });
    await expect(
      asGroup(sandbox, shared, "org.atgrp.listJoinRequests", {})
    ).resolves.toMatchObject({
      status: 403,
      body: { message: "missing admit" }
    });
  });

  it(claim("writing.session-narrowed-per-request"), async () => {
    // Bob's session writes the about record while his steward role holds it, and not the request after it doesn't.
    const session = await groupSession(sandbox, bob, group.did, ASKED);

    await expect(
      putAbout(session, { displayName: "While held" })
    ).resolves.toMatchObject({ status: 200 });
    ok(
      await writeAs(sandbox, alice, group.did, members, [
        update("org.atgrp.membership", bob.did, membership(["member"]))
      ])
    );
    await expect(
      putAbout(session, { displayName: "After" })
    ).resolves.toMatchObject({ status: 403 });
    ok(
      await writeAs(sandbox, alice, group.did, members, [
        update(
          "org.atgrp.membership",
          bob.did,
          membership(["member", "steward"])
        )
      ])
    );
    await expect(
      putAbout(session, { displayName: "Held again" })
    ).resolves.toMatchObject({ status: 200 });
  });

  it(claim("writing.session-narrows-on-loss"), async () => {
    const session = await groupSession(sandbox, carol, group.did, "atproto");

    await expect(
      asGroup(sandbox, session, "com.atproto.server.getSession", {})
    ).resolves.toMatchObject({ status: 200 });
    // Put out of the group, she takes every session she approved with her.
    ok(
      await writeAs(sandbox, alice, group.did, members, [
        {
          $type: "com.atproto.space.applyWrites#delete",
          collection: "org.atgrp.membership",
          rkey: carol.did
        }
      ])
    );
    await expect(
      asGroup(sandbox, session, "com.atproto.server.getSession", {})
    ).resolves.toMatchObject({ status: 401, body: { error: "invalid_token" } });
  });
});
