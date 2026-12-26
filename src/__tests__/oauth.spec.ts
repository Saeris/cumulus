import type { Account } from "@saeris/terrarium";
import * as v from "valibot";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import { lexicons } from "../lexicons";
import { asGroup, prover } from "./as-group";
import {
  approve,
  asMember,
  exchange,
  loopbackClient,
  push,
  signer,
  toServer
} from "./oauth-app";
import { createGroup, HOST_URL, startSandbox, type Sandbox } from "./sandbox";

/**
 * The host is its groups' authorization server: an app signs in as a group as it would as anyone, by atproto OAuth against the PDS the group's DID document names. What it gets is what a member approved, narrowed to their roles, and every refusal here is one that keeps a token from reaching someone it wasn't meant for: a code used twice, by another client or key, without its verifier; a refresh token used twice; a client assertion replayed.
 */

let sandbox: Sandbox;
let alice: Account;
let bob: Account;
let group: string;

const CALLBACK = "http://127.0.0.1/callback";
const SCOPE =
  "atproto space:org.atgrp.meta?action=read space:org.atgrp.members?action=read rpc:org.atgrp.listJoinRequests?aud=* include:org.atgrp.authManageAdmin";
const APP = loopbackClient(SCOPE, CALLBACK);

/** Fails unless `body` is the output the host's own lexicon for `nsid` describes. */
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

/** What the host answers a request for the loopback app with `form` beside a valid one. */
const asked = async (form: Record<string, string>): Promise<unknown> =>
  (
    await toServer(sandbox, prover(), "/oauth/par", {
      client_id: APP,
      response_type: "code",
      redirect_uri: CALLBACK,
      scope: "atproto",
      code_challenge: "a".repeat(43),
      code_challenge_method: "S256",
      ...form
    })
  ).body;

/** A sign-in for the loopback app, approved by `member` for the group and exchanged: the token response, and the key it is bound to. */
const signedIn = async (
  member: Account,
  scope = SCOPE
): Promise<{
  body: Record<string, unknown>;
  key: ReturnType<typeof prover>;
}> => {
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

  expect(tokens.status).toBe(200);

  return { body: tokens.body, key: started.key };
};

describe("the host as its groups' authorization server", () => {
  beforeAll(async () => {
    sandbox = await startSandbox({ accounts: ["alice", "bob"] });
    alice = sandbox.accounts["alice"]!;
    bob = sandbox.accounts["bob"]!;

    const made = await createGroup(sandbox, alice, {
      handle: "signing.cumulus.test",
      displayName: "Signing In",
      joinPolicy: "open"
    });

    if (!made.ok) {
      throw new Error(await made.text());
    }

    group = (await made.json<{ did: string }>()).did;

    const joined = await asMember(sandbox, bob, "org.atgrp.requestJoin", {
      body: { group }
    });

    if (joined.body["status"] !== "admitted") {
      throw new Error(JSON.stringify(joined.body));
    }
  }, 120_000);

  afterAll(async () => {
    await sandbox?.dispose();
  });

  it("describes itself as atproto OAuth has an authorization server do, as the reference host does", async () => {
    const response = await sandbox.fetch(
      "/.well-known/oauth-authorization-server"
    );

    await expect(response.json()).resolves.toEqual({
      issuer: HOST_URL,
      authorization_endpoint: `${HOST_URL}/oauth/authorize`,
      token_endpoint: `${HOST_URL}/oauth/token`,
      pushed_authorization_request_endpoint: `${HOST_URL}/oauth/par`,
      revocation_endpoint: `${HOST_URL}/oauth/revoke`,
      require_pushed_authorization_requests: true,
      scopes_supported: ["atproto"],
      subject_types_supported: ["public"],
      response_types_supported: ["code"],
      response_modes_supported: ["query", "fragment"],
      grant_types_supported: ["authorization_code", "refresh_token"],
      code_challenge_methods_supported: ["S256"],
      ui_locales_supported: ["en-US"],
      display_values_supported: ["page"],
      request_parameter_supported: false,
      request_uri_parameter_supported: true,
      require_request_uri_registration: true,
      authorization_response_iss_parameter_supported: true,
      token_endpoint_auth_methods_supported: ["none", "private_key_jwt"],
      token_endpoint_auth_signing_alg_values_supported: ["ES256", "ES256K"],
      dpop_signing_alg_values_supported: ["ES256", "ES256K"],
      client_id_metadata_document_supported: true,
      protected_resources: [HOST_URL]
    });

    const resource = await sandbox.fetch(
      "/.well-known/oauth-protected-resource"
    );

    await expect(resource.json()).resolves.toMatchObject({
      authorization_servers: [HOST_URL]
    });
  });

  it("takes a pushed request only with a DPoP proof carrying its nonce, and sends the browser on to the console", async () => {
    const key = prover();
    const form = {
      client_id: APP,
      response_type: "code",
      redirect_uri: "http://127.0.0.1:4567/callback",
      scope: "atproto",
      code_challenge: "a".repeat(43),
      code_challenge_method: "S256"
    };
    const bare = await toServer(sandbox, undefined, "/oauth/par", form);

    expect(bare).toMatchObject({
      status: 400,
      body: {
        error: "invalid_dpop_proof",
        error_description: "DPoP proof required"
      }
    });
    // The nonce comes with every answer, a refusal among them, so a client's next proof can carry it.
    expect(bare.headers.get("dpop-nonce")).toMatch(/^[\w-]{43}$/u);

    const first = await sandbox.fetch("/oauth/par", {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        dpop: key.proof("POST", "/oauth/par")
      },
      body: new URLSearchParams(form)
    });

    expect(first.status).toBe(400);
    await expect(first.json()).resolves.toMatchObject({
      error: "use_dpop_nonce"
    });

    // A loopback client's redirect on whatever port the app listens on now is the one it registered.
    const pushed = await toServer(sandbox, key, "/oauth/par", form);

    expect(pushed).toMatchObject({
      status: 201,
      body: {
        request_uri: expect.stringMatching(
          /^urn:ietf:params:oauth:request_uri:req-/u
        ),
        expires_in: 299
      }
    });
    expect(pushed.headers.get("cache-control")).toBe("no-store");

    const requestUri = String(pushed.body["request_uri"]);
    const sent = await sandbox.fetch(
      `/oauth/authorize?${new URLSearchParams({ client_id: APP, request_uri: requestUri }).toString()}`,
      { redirect: "manual" }
    );

    expect(sent.status).toBe(303);
    expect(sent.headers.get("location")).toBe(
      `https://console.internal/authorize?${new URLSearchParams({ request_uri: requestUri }).toString()}`
    );

    // Another client can't send the browser on with it.
    const other = await sandbox.fetch(
      `/oauth/authorize?${new URLSearchParams({ client_id: loopbackClient("atproto", CALLBACK), request_uri: requestUri }).toString()}`,
      { redirect: "manual" }
    );

    expect(other.status).toBe(400);
  });

  it("refuses a request a client didn't register, or without what binds the flow to it", async () => {
    await expect(
      asked({ scope: "atproto repo:com.example.post" })
    ).resolves.toEqual({
      error: "invalid_scope",
      error_description: "not in the client's metadata: repo:com.example.post"
    });
    await expect(
      asked({ scope: "space:org.atgrp.meta?action=read" })
    ).resolves.toMatchObject({
      error: "invalid_scope"
    });
    await expect(
      asked({ redirect_uri: "https://elsewhere.test/callback" })
    ).resolves.toMatchObject({
      error: "invalid_request",
      error_description: "redirect_uri is not one the client registered"
    });
    await expect(
      asked({ code_challenge_method: "plain" })
    ).resolves.toMatchObject({
      error: "invalid_request",
      error_description: "PKCE with S256 is required"
    });
    await expect(asked({ response_type: "token" })).resolves.toMatchObject({
      error: "unsupported_response_type"
    });
    await expect(asked({ dpop_jkt: "not-this-key" })).resolves.toMatchObject({
      error: "invalid_dpop_key_binding"
    });
  });

  it("sends a code nowhere another app may be listening: no client registers a redirect that isn't its own", async () => {
    const host = "redirects.cumulus.internal";
    const id = `https://${host}/client-metadata.json`;
    let registers: Record<string, unknown> = {};
    const unmount = sandbox.terrarium.mount(host, async () =>
      Response.json({
        client_id: id,
        scope: "atproto",
        grant_types: ["authorization_code"],
        response_types: ["code"],
        token_endpoint_auth_method: "none",
        dpop_bound_access_tokens: true,
        ...registers
      })
    );
    /** What the host answers `id`, whose metadata registers `uris`, asking to be sent back to the first. */
    const registering = async (
      kind: string | undefined,
      ...uris: string[]
    ): Promise<string> => {
      registers = {
        ...(kind !== undefined && { application_type: kind }),
        redirect_uris: uris
      };

      const { error } = (await asked({
        client_id: id,
        redirect_uri: uris[0]!
      })) as { error?: string };

      return error ?? "taken";
    };

    try {
      const own = `https://${host}/callback`;

      for (const [kind, ...uris] of [
        ["web", own],
        [undefined, own],
        ["native", own],
        ["native", "internal.cumulus.redirects:/callback"],
        ["native", "http://127.0.0.1/callback"],
        ["native", "http://[::1]:4000/callback"]
      ] as const) {
        // oxlint-disable-next-line eslint/no-await-in-loop -- each in turn
        const said = await registering(kind, ...uris);

        expect([kind, uris, said]).toEqual([kind, uris, "taken"]);
      }

      for (const [kind, ...uris] of [
        // In the clear, or to whatever listens on the person's machine, which a page in a browser is not.
        ["web", "http://redirects.cumulus.internal/callback"],
        ["web", "http://127.0.0.1/callback"],
        ["web", "https://127.0.0.1/callback"],
        ["native", "http://localhost/callback"],
        ["native", "http://127.1/callback"],
        // Written to read as one place and go to another.
        ["web", "https://redirects.cumulus.internal@elsewhere.internal/"],
        ["web", "https://redirects.cumulus.internal\\@elsewhere.internal/"],
        ["web", `${own}#fragment`],
        ["web", `${own}\n`],
        ["web", "https://redirects.cumulus.internal:443/callback"],
        ["web", "https:/redirects.cumulus.internal/callback"],
        // Another app's, or one any app on the device may claim.
        ["native", "https://elsewhere.internal/callback"],
        ["native", "com.example.other:/callback"],
        ["native", "callback:/here"],
        ["native", "internal.cumulus.redirects://callback"],
        ["native", "internal.cumulus.redirects:/"],
        ["web", "internal.cumulus.redirects:/callback"],
        ["web", "data:text/html,here"],
        // One that is not, beside one that is; and a kind of client atproto has none of.
        ["web", own, "http://127.0.0.1/callback"],
        ["desktop", own]
      ] as const) {
        // oxlint-disable-next-line eslint/no-await-in-loop -- each in turn
        const said = await registering(kind, ...uris);

        expect([kind, uris, said]).toEqual([
          kind,
          uris,
          "invalid_client_metadata"
        ]);
      }
    } finally {
      unmount();
    }

    // Nor does an app on the person's own machine come back to it written another way.
    await expect(
      asked({
        client_id: loopbackClient("atproto", "http://127.1/callback"),
        redirect_uri: "http://127.1/callback"
      })
    ).resolves.toMatchObject({ error: "invalid_client_metadata" });
    await expect(
      asked({ redirect_uri: "http://127.1/callback" })
    ).resolves.toMatchObject({ error: "invalid_request" });
  });

  it("gives an app the group's session, naming the member who approved it, and refuses the code a second time", async () => {
    const started = await push(sandbox, APP, {
      redirect_uri: CALLBACK,
      scope: SCOPE,
      login_hint: group
    });
    const shown = await asMember(
      sandbox,
      alice,
      "org.atgrp.internal.getAuthorization",
      { params: { requestUri: started.requestUri } }
    );

    expect(shown.status).toBe(200);
    expect(
      outputIssues("org.atgrp.internal.getAuthorization", shown.body)
    ).toEqual([]);
    expect(shown.body).toMatchObject({
      client: { clientId: APP, name: "An app on this device" },
      loginHint: group,
      groups: [
        {
          did: group,
          handle: "signing.cumulus.test",
          displayName: "Signing In",
          roles: [{ role: "admin" }, { role: "member" }],
          withheld: []
        }
      ],
      labels: expect.arrayContaining([
        {
          scope: "include:org.atgrp.authManageAdmin",
          title: "Group administration",
          text: "Manage everything in the group's info and member list, including its roles and what each role can do."
        }
      ])
    });

    const back = await approve(sandbox, alice, started.requestUri, group);

    expect(`${back.origin}${back.pathname}`).toBe(CALLBACK);
    expect(back.searchParams.get("state")).toBe(started.state);
    expect(back.searchParams.get("iss")).toBe(HOST_URL);

    const tokens = await exchange(sandbox, started, back, {
      client_id: APP,
      redirect_uri: CALLBACK
    });

    expect(tokens).toMatchObject({
      status: 200,
      body: {
        token_type: "DPoP",
        expires_in: 3600,
        sub: group,
        member: alice.did,
        access_token: expect.any(String),
        refresh_token: expect.any(String)
      }
    });
    // An admin's roles hold everything asked: the admin set made concrete for this group, and the reads and the method beside it.
    expect(String(tokens.body["scope"]).split(" ")).toEqual(
      expect.arrayContaining([
        "atproto",
        "space:org.atgrp.meta?action=read",
        "rpc:org.atgrp.listJoinRequests?aud=*",
        `space:org.atgrp.members?authority=${group}&skey=self&collection=org.atgrp.rule&collection=org.atgrp.labeler&collection=org.atgrp.role&collection=org.atgrp.membership&collection=com.atproto.label.record&action=read&action=create&action=update&action=delete`
      ])
    );

    const session = await asGroup(
      sandbox,
      { token: String(tokens.body["access_token"]), key: started.key },
      "com.atproto.server.getSession",
      {}
    );

    expect(session).toEqual({
      status: 200,
      body: { did: group, handle: "signing.cumulus.test", active: true }
    });

    const again = await exchange(sandbox, started, back, {
      client_id: APP,
      redirect_uri: CALLBACK
    });

    expect(again.body).toEqual({
      error: "invalid_grant",
      error_description: "an unknown code"
    });
  });

  it("refuses a code to another key, without its verifier, or answered after the request was", async () => {
    const started = await push(sandbox, APP, {
      redirect_uri: CALLBACK,
      scope: "atproto"
    });
    const back = await approve(sandbox, alice, started.requestUri, group);
    const wrongVerifier = await exchange(sandbox, started, back, {
      client_id: APP,
      redirect_uri: CALLBACK,
      code_verifier: "b".repeat(43)
    });

    expect(wrongVerifier.body).toEqual({
      error: "invalid_grant",
      error_description: "the code_verifier is not the challenge's"
    });

    const other = await push(sandbox, APP, {
      redirect_uri: CALLBACK,
      scope: "atproto"
    });
    const otherBack = await approve(sandbox, alice, other.requestUri, group);
    const anotherKey = await exchange(
      sandbox,
      { ...other, key: prover() },
      otherBack,
      { client_id: APP, redirect_uri: CALLBACK }
    );

    expect(anotherKey.body).toMatchObject({
      error: "invalid_dpop_key_binding"
    });

    // Answered once: approved, it waits on no one, so neither another approval nor a decline answers it again.
    await expect(
      asMember(sandbox, alice, "org.atgrp.internal.approveAuthorization", {
        body: { requestUri: other.requestUri, group }
      })
    ).resolves.toMatchObject({
      status: 400,
      body: { error: "ExpiredRequest" }
    });
    await expect(
      asMember(sandbox, alice, "org.atgrp.internal.declineAuthorization", {
        body: { requestUri: other.requestUri }
      })
    ).resolves.toMatchObject({
      status: 400,
      body: { error: "ExpiredRequest" }
    });
  });

  it("sends the browser back with access_denied when the member declines", async () => {
    const started = await push(sandbox, APP, {
      redirect_uri: CALLBACK,
      scope: "atproto"
    });
    const declined = await asMember(
      sandbox,
      bob,
      "org.atgrp.internal.declineAuthorization",
      { body: { requestUri: started.requestUri } }
    );
    const back = new URL(String(declined.body["redirectUrl"]));

    expect(back.searchParams.get("error")).toBe("access_denied");
    expect(back.searchParams.get("state")).toBe(started.state);
    expect(back.searchParams.get("iss")).toBe(HOST_URL);
  });

  it("refreshes a session once per refresh token, the old tokens ending as it does, and ends it when either token is revoked", async () => {
    const { body, key } = await signedIn(alice, "atproto");
    const refresh = async (
      token: unknown
    ): Promise<{ status: number; body: Record<string, unknown> }> =>
      toServer(sandbox, key, "/oauth/token", {
        grant_type: "refresh_token",
        refresh_token: String(token),
        client_id: APP
      });
    const refreshed = await refresh(body["refresh_token"]);

    expect(refreshed).toMatchObject({
      status: 200,
      body: {
        sub: group,
        member: alice.did,
        scope: body["scope"],
        token_type: "DPoP"
      }
    });
    expect(refreshed.body["refresh_token"]).not.toBe(body["refresh_token"]);
    await expect(refresh(body["refresh_token"])).resolves.toMatchObject({
      body: { error: "invalid_grant" }
    });
    await expect(
      asGroup(
        sandbox,
        { token: String(body["access_token"]), key },
        "com.atproto.server.getSession",
        {}
      )
    ).resolves.toMatchObject({ status: 401, body: { error: "invalid_token" } });

    // Another key can't refresh it.
    await expect(
      toServer(sandbox, prover(), "/oauth/token", {
        grant_type: "refresh_token",
        refresh_token: String(refreshed.body["refresh_token"]),
        client_id: APP
      })
    ).resolves.toMatchObject({ body: { error: "invalid_dpop_key_binding" } });

    // Revoking the refresh token ends the grant, its access token with it.
    const revoked = await sandbox.fetch("/oauth/revoke", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        token: String(refreshed.body["refresh_token"])
      })
    });

    expect(revoked.status).toBe(200);
    await expect(
      asGroup(
        sandbox,
        { token: String(refreshed.body["access_token"]), key },
        "com.atproto.server.getSession",
        {}
      )
    ).resolves.toMatchObject({ status: 401, body: { error: "invalid_token" } });
  });

  it("takes the group an app names by its handle in `login_hint`, as atcute's client names an account it signs in as, and approves it for that group alone", async () => {
    const other = await createGroup(sandbox, alice, {
      handle: "elsewhere.cumulus.test",
      displayName: "Elsewhere"
    });

    if (!other.ok) {
      throw new Error(await other.text());
    }

    const elsewhere = (await other.json<{ did: string }>()).did;
    const started = await push(sandbox, APP, {
      redirect_uri: CALLBACK,
      scope: "atproto",
      login_hint: "signing.cumulus.test"
    });
    const shown = await asMember(
      sandbox,
      alice,
      "org.atgrp.internal.getAuthorization",
      { params: { requestUri: started.requestUri } }
    );

    // Alice holds a role in both: the hint, by handle, is what leaves one.
    expect(
      (shown.body["groups"] as { did: string }[]).map(({ did }) => did)
    ).toEqual([group]);
    await expect(
      asMember(sandbox, alice, "org.atgrp.internal.approveAuthorization", {
        body: { requestUri: started.requestUri, group: elsewhere }
      })
    ).resolves.toMatchObject({ status: 403, body: { error: "Forbidden" } });

    const back = await approve(sandbox, alice, started.requestUri, group);
    const tokens = await exchange(sandbox, started, back, {
      client_id: APP,
      redirect_uri: CALLBACK
    });

    expect(tokens.body).toMatchObject({ sub: group, member: alice.did });
  });

  describe("for a confidential client", () => {
    const CLIENT_HOST = "app.cumulus.internal";
    const CLIENT_ID = `https://${CLIENT_HOST}/client-metadata.json`;
    const REDIRECT = `https://${CLIENT_HOST}/callback`;
    const key = signer();
    let unmount: () => void;

    beforeAll(() => {
      unmount = sandbox.terrarium.mount(CLIENT_HOST, async () =>
        Response.json({
          client_id: CLIENT_ID,
          client_name: "A Confidential App",
          client_uri: `https://${CLIENT_HOST}`,
          redirect_uris: [REDIRECT],
          scope: "atproto",
          grant_types: ["authorization_code", "refresh_token"],
          response_types: ["code"],
          application_type: "web",
          token_endpoint_auth_method: "private_key_jwt",
          token_endpoint_auth_signing_alg: "ES256",
          dpop_bound_access_tokens: true,
          jwks: { keys: [key.jwk] }
        })
      );
    });

    afterAll(() => {
      unmount();
    });

    const assertion = (
      claims?: Record<string, unknown>
    ): Record<string, string> => ({
      client_assertion_type:
        "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      client_assertion: key.assertion(CLIENT_ID, claims)
    });

    it("signs in only with an assertion its own key signed, for this host, used once", async () => {
      await expect(
        toServer(sandbox, prover(), "/oauth/par", {
          client_id: CLIENT_ID,
          response_type: "code",
          redirect_uri: REDIRECT,
          code_challenge: "a".repeat(43),
          code_challenge_method: "S256"
        })
      ).resolves.toMatchObject({
        body: {
          error: "invalid_client",
          error_description: "this client authenticates with private_key_jwt"
        }
      });
      await expect(
        push(sandbox, CLIENT_ID, {
          redirect_uri: REDIRECT,
          ...assertion({ aud: "https://elsewhere.test" })
        })
      ).rejects.toThrow(
        "a client assertion is the client's own, for this host"
      );
      await expect(
        push(sandbox, CLIENT_ID, {
          redirect_uri: REDIRECT,
          client_assertion_type:
            "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
          client_assertion: signer().assertion(CLIENT_ID)
        })
      ).rejects.toThrow("no key of the client signed this");

      const started = await push(sandbox, CLIENT_ID, {
        redirect_uri: REDIRECT,
        ...assertion()
      });
      const shown = await asMember(
        sandbox,
        bob,
        "org.atgrp.internal.getAuthorization",
        {
          params: { requestUri: started.requestUri }
        }
      );

      expect(shown.body["client"]).toEqual({
        clientId: CLIENT_ID,
        name: "A Confidential App",
        uri: `https://${CLIENT_HOST}`
      });

      const back = await approve(sandbox, bob, started.requestUri, group);
      const once = assertion();
      const tokens = await exchange(sandbox, started, back, {
        client_id: CLIENT_ID,
        redirect_uri: REDIRECT,
        ...once
      });

      expect(tokens.body).toMatchObject({
        sub: group,
        member: bob.did,
        scope: "atproto"
      });

      // An assertion replayed is refused, and a public client's form isn't this client's.
      await expect(
        toServer(sandbox, started.key, "/oauth/token", {
          grant_type: "refresh_token",
          refresh_token: String(tokens.body["refresh_token"]),
          client_id: CLIENT_ID,
          ...once
        })
      ).resolves.toMatchObject({ body: { error: "invalid_client" } });
      await expect(
        toServer(sandbox, started.key, "/oauth/token", {
          grant_type: "refresh_token",
          refresh_token: String(tokens.body["refresh_token"]),
          client_id: CLIENT_ID,
          ...assertion()
        })
      ).resolves.toMatchObject({
        status: 200,
        body: { sub: group, member: bob.did }
      });
    });
  });
});
