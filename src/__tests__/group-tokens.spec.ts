import type { Account } from "@saeris/terrarium";
import * as v from "valibot";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import { lexicons } from "../lexicons";
import {
  askGroupAuth,
  asGroup,
  GET_GROUP_AUTH,
  groupToken,
  prover
} from "./as-group";
import {
  createGroup,
  serviceAuth,
  startSandbox,
  type Sandbox
} from "./sandbox";

/**
 * A group token is how a member's app acts as the group: bought with their own service auth (from either of the sandbox's PDS engines) and a DPoP key, it carries only what their roles let them do there, and it is good only with that key, once per proof, until it lapses or is revoked. Each refusal here is one that keeps a token from acting as the group for someone it wasn't given to.
 */

let sandbox: Sandbox;
let alice: Account;
let bob: Account;
let carol: Account;
let group: string;

const members = (did: string): string =>
  `at:space/${did}/org.atgrp.members/self`;
const meta = (did: string): string => `at:space/${did}/org.atgrp.meta/self`;

const outputIssues = (nsid: string, body: unknown): string[] => {
  const def = lexicons[nsid]?.["main"];
  const schema =
    def?.kind === "definition" && "output" in def
      ? def.output?.schema
      : undefined;

  if (schema === undefined) {
    throw new Error(`no output for ${nsid}`);
  }

  return (v.safeParse(schema, body).issues ?? []).map(
    (issue) => `${v.getDotPath(issue) ?? ""}: ${issue.message}`
  );
};

describe("a group token", () => {
  beforeAll(async () => {
    sandbox = await startSandbox({
      accounts: ["alice", "carol"],
      reference: ["bob"]
    });
    alice = sandbox.accounts["alice"]!;
    bob = sandbox.accounts["bob"]!;
    carol = sandbox.accounts["carol"]!;

    const made = await createGroup(sandbox, alice, {
      handle: "tokens.cumulus.test",
      displayName: "Tokens",
      stewards: [{ did: bob.did }]
    });

    if (!made.ok) {
      throw new Error(await made.text());
    }

    group = (await made.json<{ did: string }>()).did;
  }, 120_000);

  afterAll(async () => {
    await sandbox?.dispose();
  });

  it("asks for the host's nonce first, then gives a steward a token scoped to what their roles write there", async () => {
    // Bob, a steward on the reference PDS: his service auth is that PDS's.
    const answer = await askGroupAuth(
      sandbox,
      prover(),
      bob,
      group,
      members(group)
    );
    const body = await answer.json<Record<string, unknown>>();

    expect(answer.status).toBe(200);
    expect(outputIssues(GET_GROUP_AUTH, body)).toEqual([]);
    expect(body).toMatchObject({
      did: group,
      pds: "https://cumulus.test",
      // The members space's policy grants admins nothing as the group: what they write there is the group's own records, by their roles across the group, which are never published in its repo.
      repoCollections: [],
      collections: expect.arrayContaining([
        { collection: "org.atgrp.membership" },
        { collection: "org.atgrp.role" }
      ])
    });

    const scope = String(body["scope"]);

    // Exactly as the reference (0.8.0) scopes a founder's token for the members space: the group's own records there, by their roles across the group, each read and written; and what their roles may do to the space itself (`deleteSpace` refuses the members space whatever a scope says).
    expect(scope.split(" ")).toEqual([
      "atproto",
      "blob:image/*",
      `space:org.atgrp.members?authority=${group}&skey=self&collection=com.atproto.label.record&action=read&action=create&action=delete&action=update`,
      `space:org.atgrp.members?authority=${group}&skey=self&collection=org.atgrp.labeler&action=read&action=create&action=delete&action=update`,
      `space:org.atgrp.members?authority=${group}&skey=self&collection=org.atgrp.membership&action=read&action=create&action=delete&action=update`,
      `space:org.atgrp.members?authority=${group}&skey=self&collection=org.atgrp.role&action=read&action=create&action=delete&action=update`,
      `space:org.atgrp.members?authority=${group}&skey=self&collection=org.atgrp.rule&action=read&action=create&action=delete&action=update`,
      `space:org.atgrp.members?authority=${group}&skey=self&action=read&manage=update&manage=delete`
    ]);
    expect(new Date(String(body["expiresAt"])).getTime()).toBeGreaterThan(
      Date.now() + 14 * 60_000
    );
  });

  it("is refused without a proof, with a proof spent before, or with a stale nonce", async () => {
    const key = prover();
    const auth = async (): Promise<string> =>
      `Bearer ${await serviceAuth(sandbox, alice, GET_GROUP_AUTH)}`;
    const none = await sandbox.fetch(`/xrpc/${GET_GROUP_AUTH}`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: await auth()
      },
      body: JSON.stringify({ group, space: members(group) })
    });

    expect(none.status).toBe(401);
    await expect(none.json()).resolves.toEqual({
      error: "invalid_dpop_proof",
      message: "DPoP proof required"
    });
    expect(none.headers.get("www-authenticate")).toBe(
      `DPoP error="invalid_dpop_proof", error_description="DPoP proof required"`
    );

    const nonce = none.headers.get("dpop-nonce") ?? "";
    const proof = key.proof("POST", `/xrpc/${GET_GROUP_AUTH}`, nonce);
    const ask = async (dpop: string): Promise<Response> =>
      sandbox.fetch(`/xrpc/${GET_GROUP_AUTH}`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: await auth(),
          dpop
        },
        body: JSON.stringify({ group, space: members(group) })
      });

    expect((await ask(proof)).status).toBe(200);

    const again = await ask(proof);

    expect(again.status).toBe(401);
    await expect(again.json()).resolves.toEqual({
      error: "invalid_dpop_proof",
      message: "a DPoP proof used before"
    });

    const stale = await ask(
      key.proof("POST", `/xrpc/${GET_GROUP_AUTH}`, "not-the-hosts")
    );

    expect(stale.status).toBe(401);
    expect((await stale.json<{ error: string }>()).error).toBe(
      "use_dpop_nonce"
    );
  });

  it("is refused to someone whose roles may do nothing as the group there, and for a space not the group's", async () => {
    const outsider = await askGroupAuth(
      sandbox,
      prover(),
      carol,
      group,
      members(group)
    );

    expect(outsider.status).toBe(403);
    await expect(outsider.json()).resolves.toEqual({
      error: "Forbidden",
      message: "no role of yours may act as the group in this space"
    });

    const elsewhere = await askGroupAuth(
      sandbox,
      prover(),
      alice,
      group,
      `at:space/${carol.did}/org.atgrp.members/self`
    );

    expect(elsewhere.status).toBe(400);
    await expect(elsewhere.json()).resolves.toEqual({
      error: "InvalidRequest",
      message: "not one of this group's spaces"
    });

    const unknown = await askGroupAuth(
      sandbox,
      prover(),
      alice,
      carol.did,
      members(carol.did)
    );

    expect(unknown.status).toBe(400);
    expect((await unknown.json<{ error: string }>()).error).toBe(
      "GroupNotFound"
    );
  });

  it("acts as the group with its own key alone, a proof hashing it, until it is revoked", async () => {
    const held = await groupToken(sandbox, alice, group, meta(group));
    const session = await asGroup(
      sandbox,
      held,
      "com.atproto.server.getSession",
      {
        params: {}
      }
    );

    expect(session).toEqual({
      status: 200,
      body: { did: group, handle: "tokens.cumulus.test", active: true }
    });
    expect(outputIssues("com.atproto.server.getSession", session.body)).toEqual(
      []
    );

    // Another key's proof: the token is bound to the key it was given for.
    const thief = await asGroup(
      sandbox,
      { token: held.token, key: prover() },
      "com.atproto.server.getSession",
      { params: {} }
    );

    expect(thief).toEqual({
      status: 401,
      body: {
        error: "invalid_token",
        message: "the DPoP key is not the token's"
      }
    });

    // A token whose prefix this host didn't make leads nowhere.
    const forged = await asGroup(
      sandbox,
      {
        token: `${held.token.split(".")[0] ?? ""}.AAAA.${"A".repeat(43)}`,
        key: held.key
      },
      "com.atproto.server.getSession",
      { params: {} }
    );

    expect(forged.body).toEqual({
      error: "invalid_token",
      message: "an unknown or lapsed token"
    });

    const bearer = await sandbox.fetch("/xrpc/com.atproto.server.getSession", {
      headers: { authorization: `Bearer ${held.token}` }
    });

    expect(bearer.status).toBe(401);
    expect((await bearer.json<{ error: string }>()).error).toBe("InvalidToken");

    const revoked = await sandbox.fetch("/oauth/revoke", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ token: held.token })
    });

    expect(revoked.status).toBe(200);
    expect(
      (
        await asGroup(sandbox, held, "com.atproto.server.getSession", {
          params: {}
        })
      ).body
    ).toEqual({
      error: "invalid_token",
      message: "an unknown or lapsed token"
    });
  });

  it("names the host as its resource server, as a client looks it up before proving a request", async () => {
    const response = await sandbox.fetch(
      "/.well-known/oauth-protected-resource"
    );

    await expect(response.json()).resolves.toMatchObject({
      resource: "https://cumulus.test",
      authorization_servers: ["https://cumulus.test"]
    });
  });
});
