import type { Account } from "@saeris/terrarium";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import { asGroup, groupToken, type Prover } from "./as-group";
import { approve, asMember, exchange, loopbackClient, push } from "./oauth-app";
import { createGroup, startSandbox, type Sandbox } from "./sandbox";
import { expectSpecOutput } from "./spec/conforms";

/**
 * The spec's way to run a group's join requests is a group account session: `listJoinRequests` and `denyJoinRequest` take "group account session" auth and require their `rpc:` permission. An app gets that permission only from a member whose roles hold `admit`, and keeps it only while they do: a session is "limited on every request to what its authorizing user's current roles grant". The member's own service auth, the reference host's addition, keeps working beside it.
 */

let sandbox: Sandbox;
let alice: Account;
let bob: Account;
let carol: Account;
let dave: Account;
/** A group that asks: alice runs it, carol helps, dave asks to join. */
let club: string;
/** A group anyone joins: bob is in it, with no role but member. */
let open: string;

const CALLBACK = "http://127.0.0.1/callback";
const SCOPE =
  "atproto rpc:org.atgrp.listJoinRequests?aud=* rpc:org.atgrp.denyJoinRequest?aud=*";
const APP = loopbackClient(SCOPE, CALLBACK);

const members = (did: string): string =>
  `at:space/${did}/org.atgrp.members/self`;

/** A session for the app as `group`, approved by `member`: its token, key and scope. */
const session = async (
  member: Account,
  group: string,
  scope = SCOPE
): Promise<{ token: string; key: Prover; scope: string }> => {
  const started = await push(sandbox, APP, {
    redirect_uri: CALLBACK,
    scope,
    login_hint: group
  });
  const back = await approve(sandbox, member, started.requestUri, group);
  const tokens = await exchange(sandbox, started, back, {
    client_id: APP,
    redirect_uri: CALLBACK
  });

  return {
    token: String(tokens.body["access_token"]),
    key: started.key,
    scope: String(tokens.body["scope"])
  };
};

const made = async (
  founder: Account,
  input: Record<string, unknown>
): Promise<string> => {
  const answer = await createGroup(sandbox, founder, input);

  if (!answer.ok) {
    throw new Error(await answer.text());
  }

  return (await answer.json<{ did: string }>()).did;
};

describe("a group account session on the spec's join-request methods", () => {
  beforeAll(async () => {
    sandbox = await startSandbox({
      accounts: ["alice", "bob", "carol", "dave"]
    });
    alice = sandbox.accounts["alice"]!;
    bob = sandbox.accounts["bob"]!;
    carol = sandbox.accounts["carol"]!;
    dave = sandbox.accounts["dave"]!;
    club = await made(alice, {
      handle: "asks.cumulus.test",
      displayName: "Asks",
      joinPolicy: "approval",
      stewards: [{ did: carol.did }]
    });
    open = await made(alice, {
      handle: "anyone.cumulus.test",
      displayName: "Anyone",
      joinPolicy: "open"
    });
    await asMember(sandbox, dave, "org.atgrp.requestJoin", {
      body: { group: club, message: "let me in" }
    });
    await asMember(sandbox, bob, "org.atgrp.requestJoin", {
      body: { group: open }
    });
  }, 120_000);

  afterAll(async () => {
    await sandbox?.dispose();
  });

  it("lists the requests waiting to an app an admitting member signed in, the session naming the group", async () => {
    const held = await session(alice, club);
    // No parameters: the session names the group, as read-a-group calls it.
    const listed = await asGroup(
      sandbox,
      held,
      "org.atgrp.listJoinRequests",
      {}
    );

    expect(listed.status).toBe(200);
    expectSpecOutput("org.atgrp.listJoinRequests", listed.body);
    expect(listed.body).toEqual({
      requests: [
        {
          member: dave.did,
          message: "let me in",
          createdAt: expect.any(String)
        }
      ]
    });

    // Naming another group is refused: a session is its own group's.
    await expect(
      asGroup(sandbox, held, "org.atgrp.listJoinRequests", {
        params: { group: open }
      })
    ).resolves.toMatchObject({ status: 403, body: { error: "Forbidden" } });
  });

  it("gives no app the methods from a member who can't admit, and refuses them for lack of the scope", async () => {
    const held = await session(bob, open);

    // Asked for more than bob holds, the app gets less, not a refusal.
    expect(held.scope).toBe("atproto");
    await expect(
      asGroup(sandbox, held, "org.atgrp.listJoinRequests", {})
    ).resolves.toEqual({
      status: 403,
      body: {
        error: "ScopeMissing",
        message:
          "the token's scope does not hold rpc:org.atgrp.listJoinRequests"
      }
    });
  });

  it("takes the power away on the next request once the approving member's roles no longer hold admit", async () => {
    const held = await session(carol, club);

    await expect(
      asGroup(sandbox, held, "org.atgrp.listJoinRequests", {})
    ).resolves.toMatchObject({ status: 200 });

    // Alice makes carol a plain member, as the group.
    const steward = await groupToken(sandbox, alice, club, members(club));
    const demoted = await asGroup(
      sandbox,
      steward,
      "com.atproto.space.putRecord",
      {
        body: {
          repo: club,
          space: members(club),
          collection: "org.atgrp.membership",
          rkey: carol.did,
          record: {
            $type: "org.atgrp.membership",
            roles: ["member"],
            createdAt: new Date().toISOString()
          }
        }
      }
    );

    expect(demoted.status).toBe(200);
    await expect(
      asGroup(sandbox, held, "org.atgrp.listJoinRequests", {})
    ).resolves.toMatchObject({
      status: 403,
      body: { error: "Forbidden", message: "missing admit" }
    });
    await expect(
      asGroup(sandbox, held, "org.atgrp.denyJoinRequest", {
        body: { member: dave.did }
      })
    ).resolves.toMatchObject({ status: 403, body: { error: "Forbidden" } });
  });

  it("turns a request down for an admitting member's app, once", async () => {
    const held = await session(alice, club);

    await expect(
      asGroup(sandbox, held, "org.atgrp.denyJoinRequest", {
        body: { member: dave.did }
      })
    ).resolves.toEqual({ status: 200, body: {} });
    await expect(
      asGroup(sandbox, held, "org.atgrp.listJoinRequests", {})
    ).resolves.toEqual({ status: 200, body: { requests: [] } });
    await expect(
      asGroup(sandbox, held, "org.atgrp.denyJoinRequest", {
        body: { member: dave.did }
      })
    ).resolves.toMatchObject({
      status: 400,
      body: { error: "JoinRequestNotFound" }
    });
  });

  it("still answers a member by their own service auth, naming the group", async () => {
    await expect(
      asMember(sandbox, alice, "org.atgrp.listJoinRequests", {
        params: { group: club }
      })
    ).resolves.toEqual({ status: 200, body: { requests: [] } });
  });
});
