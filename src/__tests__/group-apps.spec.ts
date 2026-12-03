import type { Account } from "@saeris/terrarium";
import * as v from "valibot";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import { ACTIVITY_KEPT } from "../activity";
import { lexicons } from "../lexicons";
import { asGroup, groupToken } from "./as-group";
import { groupSession } from "./oauth-app";
import { move, MOVING, ok, sessionGet, type Session } from "./moving";
import {
  serviceAuth,
  startSandbox,
  terrariumHost,
  type HostReach,
  type Sandbox
} from "./sandbox";
import {
  call,
  create,
  inboxOf,
  invite,
  makeGroup,
  makeInbox,
  manage,
  membersOf,
  membership,
  requestJoin,
  spaceOf,
  writeAsGroup,
  type Group
} from "./spec/groups";
import { WORKER } from "./worker-host";

/**
 * The reference's console shows a group's configurers every grant that acts as the group and what grants did as it lately (`org.atgrp.internal.listGroupTokens`), and lets them end one (`revokeGroupToken`): without them its page of a group's apps fails. So the group's object logs what is done with a grant, in the reference's own words, in the transaction that does it: a row when a grant is given, when a member takes a group token, for each record written and each space made, changed or ended with one, and when a grant is revoked. Nothing the host does of its own, nothing read, and nothing refused. The latest 1,000 are kept, where the reference keeps every one. What it holds is the host's private state, and stays behind when the group moves.
 */

const LIST = "org.atgrp.internal.listGroupTokens";
const REVOKE = "org.atgrp.internal.revokeGroupToken";
const POST = "com.example.post";

interface Act {
  member: string;
  actor?: { did: string; handle?: string };
  clientId?: string;
  action: string;
  write?: Record<string, unknown>;
  space?: Record<string, unknown>;
  subject?: { did: string; handle?: string };
  at: string;
}

interface Listed {
  sessions: Record<string, unknown>[];
  activity: Act[];
}

/** A space's policy: members read and write, and anyone reads it or not. */
const policy = (publicRead: boolean): Record<string, unknown> => ({
  $type: "org.atgrp.policy",
  publicRead,
  grants: [{ role: "member", read: true, write: true }]
});

/** The key of the `n`th record written. */
const rkey = (n: number): string => `p${String(n).padStart(4, "0")}`;

/** Where `body` isn't what `nsid`'s lexicon says its output is: each issue. */
const issues = (nsid: string, body: unknown): string[] => {
  const def = lexicons[nsid]?.["main"];
  const schema =
    def?.kind === "definition" && "output" in def
      ? def.output?.schema
      : undefined;

  return schema === undefined
    ? [`no output for ${nsid}`]
    : (v.safeParse(schema, body).issues ?? []).map(
        (issue) => `${v.getDotPath(issue) ?? ""}: ${issue.message}`
      );
};

describe("the grants that act as a group, and what they did as it", () => {
  let sandbox: Sandbox;
  let alice: Account;
  let bob: Account;
  let dave: Account;

  /** `lxm` asked of `host` as `who`, by their service auth (or nobody's): a GET of `params` or a POST of `body`, its answer held to the lexicon when it succeeds. */
  const ask = async (
    who: Account | undefined,
    lxm: string,
    {
      params,
      body,
      host = sandbox
    }: { params?: Record<string, string>; body?: unknown; host?: HostReach }
  ): Promise<{ status: number; body: Record<string, unknown> }> => {
    const headers: Record<string, string> =
      who === undefined
        ? {}
        : { authorization: `Bearer ${await serviceAuth(host, who, lxm)}` };
    const response =
      body === undefined
        ? await host.fetch(
            `/xrpc/${lxm}?${new URLSearchParams(params).toString()}`,
            { headers }
          )
        : await host.fetch(`/xrpc/${lxm}`, {
            method: "POST",
            headers: { ...headers, "content-type": "application/json" },
            body: JSON.stringify(body)
          });
    const answer = await response.json<Record<string, unknown>>();

    if (response.status === 200) {
      expect(issues(lxm, answer)).toEqual([]);
    }

    return { status: response.status, body: answer };
  };

  /** What `listGroupTokens` shows `who` of `group`. */
  const listed = async (
    group: Group,
    who = alice,
    host: HostReach = sandbox
  ): Promise<Listed> => {
    const answer = await ask(who, LIST, { params: { group: group.did }, host });

    if (answer.status !== 200) {
      throw new Error(JSON.stringify(answer.body));
    }

    return answer.body as unknown as Listed;
  };

  /** The log's actions, the oldest first. */
  const actions = async (group: Group): Promise<string[]> =>
    (await listed(group)).activity.map(({ action }) => action).toReversed();

  /** A record of the group's public repo, written by `session` with `nsid`. */
  const publicWrite = async (
    session: Session,
    group: Group,
    nsid: string,
    rest: Record<string, unknown>
  ): Promise<{ status: number; body: Record<string, unknown> }> =>
    asGroup(sandbox, session, nsid, {
      body: { repo: group.did, collection: POST, ...rest }
    });

  beforeAll(async () => {
    sandbox = await startSandbox({
      accounts: ["alice", "bob", "dave"],
      groupHost: { worker: WORKER }
    });
    alice = sandbox.accounts["alice"]!;
    bob = sandbox.accounts["bob"]!;
    dave = sandbox.accounts["dave"]!;
  }, 180_000);

  afterAll(async () => {
    await sandbox?.dispose();
  });

  it("logs an app's sign-in and each record it writes, as it writes it, and nothing the host does of its own, it reads, or it is refused", async () => {
    const group = await makeGroup(sandbox, "alice", "signins");

    // Made by the host, with what it holds from its first day: no grant did any of it.
    await expect(listed(group)).resolves.toEqual({
      sessions: [],
      activity: []
    });

    const session = await groupSession(sandbox, alice, group.did, MOVING);
    const { sessions, activity } = await listed(group);

    expect(sessions).toEqual([
      {
        tokenId: expect.any(String) as unknown,
        clientId: expect.stringMatching(/^http:\/\/localhost\?/u) as unknown,
        member: alice.did,
        actor: { did: alice.did, handle: alice.handle },
        source: "oauth",
        scope: session.body["scope"],
        grantedAt: expect.any(String) as unknown,
        expiresAt: expect.any(String) as unknown
      }
    ]);
    expect(activity).toEqual([
      {
        member: alice.did,
        actor: { did: alice.did, handle: alice.handle },
        clientId: sessions[0]?.["clientId"],
        action: `signed in ${String(sessions[0]?.["clientId"])}`,
        at: expect.any(String) as unknown
      }
    ]);

    // Read with: nothing logged.
    ok(
      "checkAccountStatus",
      await asGroup(
        sandbox,
        session,
        "com.atproto.server.checkAccountStatus",
        {}
      )
    );

    // Each write, made, logged in its parts; one the host refuses, not.
    ok(
      "createRecord",
      await publicWrite(session, group, "com.atproto.repo.createRecord", {
        rkey: "notes",
        record: { $type: POST, text: "one" }
      })
    );
    ok(
      "putRecord",
      await publicWrite(session, group, "com.atproto.repo.putRecord", {
        rkey: "notes",
        record: { $type: POST, text: "two" }
      })
    );
    expect(
      (
        await asGroup(sandbox, session, "com.atproto.repo.createRecord", {
          body: {
            repo: group.did,
            collection: "org.atgrp.declaration",
            rkey: "elsewhere",
            record: { $type: "org.atgrp.declaration" }
          }
        })
      ).status
    ).toBe(400);
    ok(
      "deleteRecord",
      await publicWrite(session, group, "com.atproto.repo.deleteRecord", {
        rkey: "notes"
      })
    );

    const after = await listed(group);
    const app = after.sessions[0]?.["clientId"];

    expect(after.activity.slice(0, 3)).toEqual(
      ["delete", "update", "create"].map((operation) => ({
        member: alice.did,
        actor: { did: alice.did, handle: alice.handle },
        clientId: app,
        action: `${operation}d ${POST}/notes`,
        write: { operation, collection: POST, rkey: "notes" },
        at: expect.any(String) as unknown
      }))
    );
    expect(after.activity).toHaveLength(4);
    // Its use is shown.
    expect(after.sessions[0]?.["lastUsedAt"]).toEqual(expect.any(String));
  });

  it("logs a member's group token, and each write with it in a space, naming whom it is about, but not what the host writes itself nor a write refused whole", async () => {
    const group = await makeGroup(sandbox, "alice", "tokens");
    const members = membersOf(group.did);

    ok("bob's request", await requestJoin(sandbox, bob, group.did));
    // Asking to join is bob's own: nothing done as the group.
    await expect(actions(group)).resolves.toEqual([]);

    const token = await groupToken(sandbox, alice, group.did, members);

    // A batch the host refuses whole (dave never asked to join) leaves nothing, the token taken aside.
    expect(
      (
        await writeAsGroup(sandbox, token, group.did, members, [
          create("org.atgrp.membership", bob.did, membership(["member"])),
          create("org.atgrp.membership", dave.did, membership(["member"]))
        ])
      ).status
    ).not.toBe(200);
    await expect(actions(group)).resolves.toEqual([
      `took a token for ${members}`
    ]);

    ok(
      "bob admitted",
      await writeAsGroup(sandbox, token, group.did, members, [
        create("org.atgrp.membership", bob.did, membership(["member"]))
      ])
    );

    const [admitted] = (await listed(group)).activity;

    expect(admitted).toEqual({
      member: alice.did,
      actor: { did: alice.did, handle: alice.handle },
      clientId: "getGroupAuth",
      action: `created org.atgrp.membership/${bob.did} in ${members}`,
      write: {
        operation: "create",
        collection: "org.atgrp.membership",
        rkey: bob.did,
        space: members
      },
      subject: { did: bob.did, handle: bob.handle },
      at: expect.any(String) as unknown
    });

    // Bob leaving deletes his membership, which the host writes itself: nothing logged.
    ok(
      "bob leaving",
      await call(sandbox, bob, "org.atgrp.leaveGroup", {
        body: { group: group.did }
      })
    );

    // An invite, in dave's inbox, is about dave.
    ok("dave's inbox", await makeInbox(sandbox, dave));
    ok("dave's invite", await invite(sandbox, alice, group.did, dave.did));

    const inbox = inboxOf(dave.did);
    const after = await listed(group);

    expect(after.activity.map(({ action }) => action)).toEqual([
      expect.stringMatching(
        new RegExp(`^created org\\.atgrp\\.invite/\\w+ in ${inbox}$`, "u")
      ),
      `took a token for ${inbox}`,
      `created org.atgrp.membership/${bob.did} in ${members}`,
      `took a token for ${members}`
    ]);
    expect(after.activity[0]?.subject).toEqual({
      did: dave.did,
      handle: dave.handle
    });
    // The console's own tokens are shown among the grants, as the reference shows them.
    expect(after.sessions.map(({ source }) => source)).toEqual([
      "getGroupAuth",
      "getGroupAuth"
    ]);
  });

  it("logs each space made, opened, closed, changed and ended with a grant, saying which, and nothing for someone who may not make one", async () => {
    const group = await makeGroup(sandbox, "alice", "spaces");
    const forum = spaceOf(group.did, "com.example.forum", "main");

    await expect(
      manage(sandbox, bob, group.did, forum, "com.atproto.space.createSpace", {
        spaceType: "com.example.forum",
        skey: "main",
        policy: policy(false)
      })
    ).resolves.toMatchObject({ status: 403 });
    await expect(actions(group)).resolves.toEqual([]);

    ok(
      "made",
      await manage(
        sandbox,
        alice,
        group.did,
        forum,
        "com.atproto.space.createSpace",
        { spaceType: "com.example.forum", skey: "main", policy: policy(false) }
      )
    );

    for (const [publicRead, unlisted] of [
      [true, false],
      [false, false],
      [false, true]
    ] as const) {
      ok(
        "changed",
        // oxlint-disable-next-line eslint/no-await-in-loop -- one change after another
        await manage(
          sandbox,
          alice,
          group.did,
          forum,
          "com.atproto.space.updateSpace",
          { space: forum, policy: { ...policy(publicRead), unlisted } }
        )
      );
    }

    ok(
      "ended",
      await manage(
        sandbox,
        alice,
        group.did,
        forum,
        "com.atproto.space.deleteSpace",
        { space: forum }
      )
    );

    const { activity } = await listed(group);
    const changes = activity
      .filter(({ space }) => space !== undefined)
      .toReversed();

    expect(changes.map(({ action, space }) => [action, space])).toEqual([
      [`created space ${forum}`, { space: forum, operation: "create" }],
      [
        `opened space ${forum}`,
        { space: forum, operation: "update", publicRead: true }
      ],
      [
        `closed space ${forum}`,
        { space: forum, operation: "update", publicRead: false }
      ],
      [`updated space ${forum}`, { space: forum, operation: "update" }],
      [`deleted space ${forum}`, { space: forum, operation: "delete" }]
    ]);
    // Bob's refused token asked for nothing he was given: none of it is his.
    expect(activity.every(({ member }) => member === alice.did)).toBe(true);
  });

  it("ends a grant for one who configures the group, logging who did, and refuses whoever doesn't, and a grant it has not", async () => {
    const group = await makeGroup(sandbox, "alice", "revoking");
    const other = await makeGroup(sandbox, "alice", "otherwise");

    ok("bob's request", await requestJoin(sandbox, bob, group.did));
    ok(
      "bob admitted",
      await writeAsGroup(
        sandbox,
        await groupToken(sandbox, alice, group.did, membersOf(group.did)),
        group.did,
        membersOf(group.did),
        [create("org.atgrp.membership", bob.did, membership(["member"]))]
      )
    );

    const session = await groupSession(sandbox, bob, group.did, "atproto");

    // A grant of the other group's.
    await groupSession(sandbox, alice, other.did, "atproto");
    const { sessions } = await listed(group);
    const app = sessions.find(({ source }) => source === "oauth");
    const tokenId = String(app?.["tokenId"]);
    const before = await actions(group);
    const getSession = async (): Promise<number> =>
      (await sessionGet(sandbox, session, "com.atproto.server.getSession"))
        .status;

    // Not to a plain member, nor to nobody, nor of a group not here.
    await expect(
      ask(bob, LIST, { params: { group: group.did } })
    ).resolves.toEqual({
      status: 403,
      body: { error: "Forbidden", message: "missing group.configure" }
    });
    await expect(
      ask(undefined, LIST, { params: { group: group.did } })
    ).resolves.toMatchObject({ status: 401, body: { error: "AuthMissing" } });
    await expect(
      ask(alice, LIST, {
        params: { group: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa" }
      })
    ).resolves.toMatchObject({ status: 400, body: { error: "GroupNotFound" } });
    await expect(
      ask(bob, REVOKE, { body: { group: group.did, tokenId } })
    ).resolves.toEqual({
      status: 403,
      body: { error: "Forbidden", message: "missing group.configure" }
    });
    // Another group's grant is no grant of this one's.
    const [theirs] = (await listed(other)).sessions;

    await expect(
      ask(alice, REVOKE, {
        body: { group: group.did, tokenId: String(theirs?.["tokenId"]) }
      })
    ).resolves.toMatchObject({ status: 400, body: { error: "NotFound" } });
    await expect(getSession()).resolves.toBe(200);
    await expect(actions(group)).resolves.toEqual(before);

    await expect(
      ask(alice, REVOKE, { body: { group: group.did, tokenId } })
    ).resolves.toEqual({ status: 200, body: {} });

    // Ended: its token refused, gone from the list, and logged as alice's doing, to bob's app.
    await expect(getSession()).resolves.toBe(401);

    const after = await listed(group);

    expect(after.sessions.map(({ tokenId: id }) => id)).not.toContain(tokenId);
    expect(after.activity[0]).toEqual({
      member: alice.did,
      actor: { did: alice.did, handle: alice.handle },
      clientId: app?.["clientId"],
      action: `revoked ${bob.did}'s grant to ${String(app?.["clientId"])}`,
      at: expect.any(String) as unknown
    });
    // Ended once: again, it is no grant.
    await expect(
      ask(alice, REVOKE, { body: { group: group.did, tokenId } })
    ).resolves.toMatchObject({ status: 400, body: { error: "NotFound" } });
  });

  it(`keeps the latest ${String(ACTIVITY_KEPT)} rows, dropping the oldest as each is added, and shows the latest 20`, async () => {
    const group = await makeGroup(sandbox, "alice", "busy");
    const session = await groupSession(sandbox, alice, group.did, MOVING);

    // The sign-in, then 1,200 records, 200 a commit.
    for (let batch = 0; batch < 6; batch++) {
      ok(
        "a batch",
        // oxlint-disable-next-line eslint/no-await-in-loop -- one commit after another
        await asGroup(sandbox, session, "com.atproto.repo.applyWrites", {
          body: {
            repo: group.did,
            writes: Array.from({ length: 200 }, (_, n) => ({
              $type: "com.atproto.repo.applyWrites#create",
              collection: POST,
              rkey: rkey(batch * 200 + n),
              value: { $type: POST, text: "busy" }
            }))
          }
        })
      );
    }

    // Read whole from the group's object, as listGroupTokens reads its latest.
    const kept = await sandbox.call<{ value: { activity: Act[] } }>(
      "GROUP",
      group.did,
      "groupTokens",
      alice.did,
      2 * ACTIVITY_KEPT,
      Date.now()
    );
    const rows = kept.value.activity.map(({ action }) => action);

    expect(rows).toHaveLength(ACTIVITY_KEPT);
    expect(rows[0]).toBe(`created ${POST}/${rkey(1199)}`);
    // 1,201 written: the sign-in and the first 200 records dropped.
    expect(rows.at(-1)).toBe(`created ${POST}/${rkey(200)}`);
    await expect(listed(group)).resolves.toMatchObject({
      activity: expect.objectContaining({ length: 20 }) as unknown
    });
  });

  it("stays behind when the group moves: the host it moves to starts with none of it", async () => {
    const elsewhere = terrariumHost(
      sandbox.terrarium,
      sandbox.accounts,
      "groups"
    );
    const group = await makeGroup(sandbox, "alice", "leavers");
    const mover = await groupSession(sandbox, alice, group.did, MOVING);

    ok(
      "a post",
      await publicWrite(mover, group, "com.atproto.repo.createRecord", {
        rkey: "notes",
        record: { $type: POST, text: "here" }
      })
    );

    const here = await actions(group);

    await move(
      { from: sandbox, to: elsewhere },
      group,
      mover,
      `leavers${elsewhere.handleDomain}`,
      "activated"
    );

    // Where it went: its repo, with the post, but none of the log, and no grant.
    await expect(listed(group, alice, elsewhere)).resolves.toEqual({
      sessions: [],
      activity: []
    });
    // Where it was, the log as it stood.
    await expect(actions(group)).resolves.toEqual(here);
    expect(here).toContain(`created ${POST}/notes`);
  });
});
