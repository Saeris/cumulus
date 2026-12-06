// oxlint-disable vitest/valid-title -- each test is titled by the claim it verifies, from spec/claims.ts
import { getAtprotoHandle } from "@atcute/identity";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import { chromium } from "playwright-core";
import { asGroup } from "../as-group";
import { consoleSignIn } from "../console-browser";
import { exchange, loopbackClient, push } from "../oauth-app";
import {
  CONSOLE_URL,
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
  membersOf,
  membership,
  metaOf,
  query,
  requestJoin,
  update,
  writeAs,
  type Group
} from "./groups";
import { mayRead, readRecord, readRepo, writers } from "./readers";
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
 * "Creating a group": who may start one is the host's to decide, and what a new group starts with is what every app may count on finding: its DID and handle, its meta and members spaces under their policies, its about and config, an admin role holding everything and the founder holding it, and a default member role. The spec's way to start one is OAuth with `prompt=create`: the creator signs in at their own PDS, the host's approval page makes the group with `org.atgrp.internal.createGroup` (the reference's way, which the rest of these use), and the app gets the new group's session. What a group starts with is read as any member's app reads it.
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

  // ── The spec's way: OAuth with prompt=create ─────────────────────

  /** An app's request to start a group, and the new group's session once alice, signed in to the host at her own PDS, makes it and approves the request for it: the request's answers as it went. */
  const created = async (): Promise<{
    offered: Record<string, unknown>;
    did: string;
    tokens: Record<string, unknown>;
    session: { token: string; key: Parameters<typeof asGroup>[1]["key"] };
  }> => {
    const scope = "atproto include:org.atgrp.authManageAdmin";
    const callback = "http://127.0.0.1/callback";
    const app = loopbackClient(scope, callback);
    const started = await push(sandbox, app, {
      redirect_uri: callback,
      scope,
      prompt: "create"
    });
    const browser = await chromium.launch();
    let cookie: string;

    try {
      ({ cookie } = await consoleSignIn(
        browser,
        sandbox,
        sandbox.accounts["alice"]!
      ));
    } finally {
      await browser.close();
    }

    const asked = async (
      nsid: string,
      init: { params?: Record<string, string>; body?: unknown }
    ): Promise<Record<string, unknown>> =>
      (
        await sandbox.terrarium.fetch(
          new Request(
            `${CONSOLE_URL}/xrpc/${nsid}${init.params === undefined ? "" : `?${new URLSearchParams(init.params).toString()}`}`,
            {
              method: init.body === undefined ? "GET" : "POST",
              headers: {
                cookie,
                origin: CONSOLE_URL,
                ...(init.body !== undefined && {
                  "content-type": "application/json"
                })
              },
              ...(init.body !== undefined && {
                body: JSON.stringify(init.body)
              })
            }
          )
        )
      ).json<Record<string, unknown>>();
    const offered = await asked("org.atgrp.internal.getAuthorization", {
      params: { requestUri: started.requestUri }
    });
    const made = await asked("org.atgrp.internal.createGroup", {
      body: {
        handle: `started${HANDLE_DOMAIN}`,
        displayName: "Started by an app"
      }
    });
    const did = String(made["did"]);
    const approved = await asked("org.atgrp.internal.approveAuthorization", {
      body: { requestUri: started.requestUri, group: did }
    });
    const tokens = await exchange(
      sandbox,
      started,
      new URL(String(approved["redirectUrl"])),
      { client_id: app, redirect_uri: callback }
    );

    return {
      offered,
      did,
      tokens: tokens.body,
      session: { token: String(tokens.body["access_token"]), key: started.key }
    };
  };

  let made: Awaited<ReturnType<typeof created>> | undefined;
  const once = async (): Promise<Awaited<ReturnType<typeof created>>> => {
    made ??= await created();

    return made;
  };

  it(
    claim("creating.oauth-prompt-create"),
    async () => {
      const { offered } = await once();

      // The approval page is told the app asked to start a group, and offered no group she was in before it asked.
      expect(offered).toMatchObject({ prompt: "create", groups: [] });
    },
    60_000
  );

  it(
    claim("creating.returns-session"),
    async () => {
      const { did, tokens, session } = await once();

      expect(tokens).toMatchObject({
        sub: did,
        member: sandbox.accounts["alice"]!.did
      });
      // The session is the new group's, its creator its admin.
      await expect(
        asGroup(sandbox, session, "com.atproto.server.getSession", {})
      ).resolves.toMatchObject({ status: 200, body: { did } });
      await expect(
        readRecord(
          sandbox,
          membersOf(did),
          did,
          "org.atgrp.membership",
          sandbox.accounts["alice"]!.did,
          sandbox.accounts["alice"]
        )
      ).resolves.toMatchObject({ roles: expect.arrayContaining(["admin"]) });
    },
    60_000
  );
});
