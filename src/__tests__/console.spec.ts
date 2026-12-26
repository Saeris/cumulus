import type { Account } from "@saeris/terrarium";
import { chromium, type Browser } from "playwright-core";
import * as v from "valibot";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import { lexicons } from "../lexicons";
import { asGroup, prover, proven } from "./as-group";
import { consoleSignIn } from "./console-browser";
import { expectSpecRecord } from "./spec/conforms";
import { asMember, exchange, loopbackClient, push } from "./oauth-app";
import {
  CONSOLE_URL,
  createGroup,
  startSandbox,
  type Sandbox
} from "./sandbox";

/**
 * The spec's second flow: "The group host authenticates the user by acting as an OAuth client to their personal PDS", asking only who they are. The host signs a person in at their own PDS, on either engine, and names them afterwards by a cookie it signed, which every method that takes a person as its caller reads when no service auth is sent. What it must never do is name someone a cookie doesn't: a cookie from a page elsewhere, one it didn't sign, one signed before they signed out, or a sign-in this browser didn't start.
 */

let sandbox: Sandbox;
let browser: Browser;
let alice: Account;
let carol: Account;
let group: string;

const SESSION = "__Host-group_host_session";
const CALLBACK = "http://127.0.0.1/callback";
const APP = loopbackClient("atproto", CALLBACK);

/** `nsid` asked of the host's console address with `cookie`, and the page's `origin` if one is said: its status and body. */
const withCookie = async (
  nsid: string,
  cookie: string,
  {
    params,
    body,
    origin
  }: { params?: Record<string, string>; body?: unknown; origin?: string } = {}
): Promise<{ status: number; body: Record<string, unknown> }> => {
  const response = await sandbox.terrarium.fetch(
    new Request(
      `${CONSOLE_URL}/xrpc/${nsid}${params === undefined ? "" : `?${new URLSearchParams(params).toString()}`}`,
      {
        method: body === undefined ? "GET" : "POST",
        headers: {
          cookie,
          ...(origin !== undefined && { origin }),
          ...(body !== undefined && { "content-type": "application/json" })
        },
        ...(body !== undefined && { body: JSON.stringify(body) })
      }
    )
  );

  return {
    status: response.status,
    body: await response.json<Record<string, unknown>>()
  };
};

/** A form posted to the console's `path` with `cookie`, from a page at `origin`, as a browser posts it: its status, where it sends the browser, and the cookies the browser holds after it. */
const consolePost = async (
  path: string,
  cookie: string,
  origin: string,
  form: Record<string, string> = {}
): Promise<{ status: number; location: string | null; cookie: string }> => {
  const response = await sandbox.terrarium.fetch(
    new Request(`${CONSOLE_URL}${path}`, {
      method: "POST",
      redirect: "manual",
      headers: {
        cookie,
        origin,
        "content-type": "application/x-www-form-urlencoded"
      },
      body: new URLSearchParams(form)
    })
  );
  const held = new Map(
    cookie.split("; ").map((pair) => {
      const at = pair.indexOf("=");

      return [pair.slice(0, at), pair.slice(at + 1)] as const;
    })
  );

  for (const set of response.headers.getSetCookie()) {
    const [pair = ""] = set.split(";");
    const at = pair.indexOf("=");

    if (set.includes("Max-Age=0")) {
      held.delete(pair.slice(0, at));
    } else {
      held.set(pair.slice(0, at), pair.slice(at + 1));
    }
  }

  return {
    status: response.status,
    location: response.headers.get("location"),
    cookie: [...held].map(([name, value]) => `${name}=${value}`).join("; ")
  };
};

/** A request to start signing in to the console. */
const start = async (init: RequestInit, query = ""): Promise<Response> =>
  sandbox.terrarium.fetch(
    new Request(`${CONSOLE_URL}/console/login${query}`, {
      redirect: "manual",
      ...init
    })
  );

const outputIssues = (nsid: string, body: unknown): string[] => {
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

describe("signing a person in to the console", () => {
  beforeAll(async () => {
    sandbox = await startSandbox({ accounts: ["alice"], reference: ["carol"] });
    alice = sandbox.accounts["alice"]!;
    carol = sandbox.accounts["carol"]!;

    const made = await createGroup(sandbox, alice, {
      handle: "console.cumulus.test",
      displayName: "Console",
      joinPolicy: "open"
    });

    if (!made.ok) {
      throw new Error(await made.text());
    }

    group = (await made.json<{ did: string }>()).did;
    await asMember(sandbox, carol, "org.atgrp.requestJoin", {
      body: { group }
    });
    browser = await chromium.launch();
  }, 180_000);

  afterAll(async () => {
    await browser?.close();
    await sandbox?.dispose();
  });

  it("serves its client metadata at its client id, a confidential web client's", async () => {
    const response = await sandbox.terrarium.fetch(
      new Request(`${CONSOLE_URL}/oauth-client-metadata.json`)
    );

    await expect(response.json()).resolves.toMatchObject({
      client_id: `${CONSOLE_URL}/oauth-client-metadata.json`,
      redirect_uris: [`${CONSOLE_URL}/console/callback`],
      scope: "atproto",
      token_endpoint_auth_method: "private_key_jwt",
      token_endpoint_auth_signing_alg: "ES256",
      dpop_bound_access_tokens: true,
      jwks: {
        keys: [{ kty: "EC", crv: "P-256", kid: "console", alg: "ES256" }]
      }
    });
  });

  it("signs a person in at their own PDS, on either engine, and knows them by its cookie alone", async () => {
    for (const account of [alice, carol]) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- one browser, one person after the other
      const { context, cookie } = await consoleSignIn(
        browser,
        sandbox,
        account
      );

      try {
        // oxlint-disable-next-line eslint/no-await-in-loop -- as above
        const session = (await context.cookies(CONSOLE_URL)).find(
          ({ name }) => name === SESSION
        );

        // The console is on https, so its cookie is the console's alone, and unreadable to a page.
        expect(session).toMatchObject({
          httpOnly: true,
          secure: true,
          sameSite: "Lax",
          path: "/"
        });

        // oxlint-disable-next-line eslint/no-await-in-loop -- as above
        const viewer = await withCookie("org.atgrp.internal.getViewer", cookie);

        expect(viewer).toEqual({
          status: 200,
          body: {
            actor: {
              did: account.did,
              handle: account.handle,
              canCreateGroup: true
            }
          }
        });
        expect(
          outputIssues("org.atgrp.internal.getViewer", viewer.body)
        ).toEqual([]);
      } finally {
        // oxlint-disable-next-line eslint/no-await-in-loop -- as above
        await context.close();
      }
    }
  }, 120_000);

  it("knows no one by a cookie from a page elsewhere, or one it didn't sign", async () => {
    const { context, cookie } = await consoleSignIn(browser, sandbox, alice);

    await context.close();

    await expect(
      withCookie("org.atgrp.internal.getViewer", cookie, {
        origin: "https://elsewhere.test"
      })
    ).resolves.toEqual({ status: 200, body: {} });
    await expect(
      withCookie("org.atgrp.internal.getViewer", cookie, {
        origin: CONSOLE_URL
      })
    ).resolves.toMatchObject({ body: { actor: { did: alice.did } } });

    const forged = cookie.replace(
      /(?<kept>__Host-group_host_session=[^.]+)\.[^;]+/u,
      "$<kept>.AAAA"
    );

    await expect(
      withCookie("org.atgrp.internal.getViewer", forged)
    ).resolves.toEqual({
      status: 200,
      body: {}
    });
  }, 60_000);

  it("gives a member a group token by their cookie, as the console's forms write as the group with one, and nobody one by a cookie a page elsewhere sends", async () => {
    const { context, cookie } = await consoleSignIn(browser, sandbox, alice);

    await context.close();

    const meta = `at:space/${group}/org.atgrp.meta/self`;
    const key = prover();
    const ask = async (
      origin?: string
    ): Promise<{ status: number; body: Record<string, unknown> }> => {
      const response = await proven(
        sandbox,
        key,
        "/xrpc/org.atgrp.internal.getGroupAuth",
        {
          headers: {
            "content-type": "application/json",
            cookie,
            ...(origin !== undefined && { origin })
          },
          body: JSON.stringify({ group, space: meta })
        }
      );

      return {
        status: response.status,
        body: await response.json<Record<string, unknown>>()
      };
    };
    const given = await ask();

    expect(given.status).toBe(200);
    expect(outputIssues("org.atgrp.internal.getGroupAuth", given.body)).toEqual(
      []
    );
    // A token that writes as the group, as far as her roles let her: its profile, as the console's settings page saves it.
    await expect(
      asGroup(
        sandbox,
        { token: String(given.body["accessJwt"]), key },
        "com.atproto.space.putRecord",
        {
          body: {
            repo: group,
            space: meta,
            collection: "org.atgrp.about",
            rkey: "self",
            record: { $type: "org.atgrp.about", displayName: "The Console" }
          }
        }
      )
    ).resolves.toMatchObject({ status: 200 });
    await expect(ask("https://elsewhere.test")).resolves.toEqual({
      status: 401,
      body: { error: "AuthMissing", message: "service auth is required" }
    });
  }, 60_000);

  it("approves an app's request as the member its cookie names", async () => {
    const { context, cookie } = await consoleSignIn(browser, sandbox, carol);

    await context.close();

    const started = await push(sandbox, APP, {
      redirect_uri: CALLBACK,
      scope: "atproto"
    });
    const shown = await withCookie(
      "org.atgrp.internal.getAuthorization",
      cookie,
      {
        params: { requestUri: started.requestUri }
      }
    );

    // No group named: every group here where she holds a role.
    expect(shown.body["groups"]).toMatchObject([
      { did: group, roles: [{ role: "member" }] }
    ]);

    const approved = await withCookie(
      "org.atgrp.internal.approveAuthorization",
      cookie,
      {
        body: { requestUri: started.requestUri, group },
        origin: CONSOLE_URL
      }
    );
    const tokens = await exchange(
      sandbox,
      started,
      new URL(String(approved.body["redirectUrl"])),
      {
        client_id: APP,
        redirect_uri: CALLBACK
      }
    );

    expect(tokens.body).toMatchObject({ sub: group, member: carol.did });
  }, 60_000);

  // The spec's "Creating a group": the app starts the OAuth flow with prompt=create, the host authenticates the creator at their PDS, makes the group, and the app gets the new group's session.
  it("makes a group for an app that asks with prompt=create, and gives it the new group's session", async () => {
    const scope = "atproto include:org.atgrp.authManageAdmin";
    const app = loopbackClient(scope, CALLBACK);
    const { context, cookie } = await consoleSignIn(browser, sandbox, carol);

    await context.close();

    const started = await push(sandbox, app, {
      redirect_uri: CALLBACK,
      scope,
      prompt: "create"
    });
    const before = await withCookie(
      "org.atgrp.internal.getAuthorization",
      cookie,
      {
        params: { requestUri: started.requestUri }
      }
    );

    // Not a group she was in before it asked: none yet.
    expect(before.body).toMatchObject({ prompt: "create", groups: [] });
    // A field of cumulus's own, which a client reading the reference's lexicon passes over.
    expect(
      outputIssues("org.atgrp.internal.getAuthorization", before.body)
    ).toEqual([]);
    await expect(
      withCookie("org.atgrp.internal.approveAuthorization", cookie, {
        body: { requestUri: started.requestUri, group },
        origin: CONSOLE_URL
      })
    ).resolves.toMatchObject({ status: 403, body: { error: "Forbidden" } });

    // The approval page makes the group, she its founder, by her cookie.
    const made = await withCookie("org.atgrp.internal.createGroup", cookie, {
      body: { handle: "made.cumulus.test", displayName: "Made For It" },
      origin: CONSOLE_URL
    });

    expect(made.status).toBe(200);

    const created = String(made.body["did"]);
    const shown = await withCookie(
      "org.atgrp.internal.getAuthorization",
      cookie,
      {
        params: { requestUri: started.requestUri }
      }
    );

    expect(shown.body["groups"]).toMatchObject([
      {
        did: created,
        roles: [{ role: "admin" }, { role: "member" }],
        withheld: []
      }
    ]);

    const approved = await withCookie(
      "org.atgrp.internal.approveAuthorization",
      cookie,
      {
        body: { requestUri: started.requestUri, group: created },
        origin: CONSOLE_URL
      }
    );
    const tokens = await exchange(
      sandbox,
      started,
      new URL(String(approved.body["redirectUrl"])),
      {
        client_id: app,
        redirect_uri: CALLBACK
      }
    );

    expect(tokens.body).toMatchObject({ sub: created, member: carol.did });

    // The session writes as the new group: its about record, as the spec has one.
    const about = {
      $type: "org.atgrp.about",
      displayName: "Made For It, Renamed"
    };

    expectSpecRecord("org.atgrp.about", about);
    await expect(
      asGroup(
        sandbox,
        { token: String(tokens.body["access_token"]), key: started.key },
        "com.atproto.space.putRecord",
        {
          body: {
            repo: created,
            space: `at:space/${created}/org.atgrp.meta/self`,
            collection: "org.atgrp.about",
            rkey: "self",
            record: about
          }
        }
      )
    ).resolves.toMatchObject({ status: 200 });
  }, 60_000);

  it("starts a sign-in for its own pages alone, by a form or JSON, however the handle was typed", async () => {
    const typed = ` @${alice.handle.toUpperCase()} `;
    const asked = `?${new URLSearchParams({ handle: typed }).toString()}`;

    // A link on a page elsewhere, or beside the console, would sign whoever follows it in as an account of that page's choosing: a navigation names no Origin, so the browser's own word for where it came from decides.
    for (const site of ["cross-site", "same-site"]) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- one after the other
      const refused = await start(
        { headers: { "sec-fetch-site": site } },
        asked
      );

      expect(refused.status).toBe(403);
      // oxlint-disable-next-line eslint/no-await-in-loop -- as above
      await expect(refused.json()).resolves.toEqual({
        error: "Forbidden",
        message: "That came from another site."
      });
    }

    expect(
      (await start({ headers: { "sec-fetch-site": "none" } }, asked)).status
    ).toBe(303);

    const json = {
      method: "POST",
      headers: { origin: CONSOLE_URL, "content-type": "application/json" },
      body: JSON.stringify({ handle: typed, back: "/somewhere" })
    };
    const started = await start(json);

    expect(started.status).toBe(200);
    expect(started.headers.getSetCookie().join(",")).toContain(
      "group_host_login="
    );
    expect(started.headers.get("cache-control")).toBe("no-store");
    await expect(started.json()).resolves.toMatchObject({
      url: expect.stringContaining("request_uri=")
    });
    expect(
      (
        await start({
          method: "POST",
          headers: { origin: CONSOLE_URL },
          body: new URLSearchParams({ handle: typed })
        })
      ).status
    ).toBe(303);
    expect(
      (
        await start({
          ...json,
          headers: { ...json.headers, origin: "https://elsewhere.test" }
        })
      ).status
    ).toBe(403);
    expect((await start({ ...json, body: "[" })).status).toBe(400);
  }, 60_000);

  it("answers a sign-in's return only in the browser that started it", async () => {
    const response = await sandbox.terrarium.fetch(
      new Request(
        `${CONSOLE_URL}/console/callback?state=someone-elses&iss=x&code=y`
      )
    );

    expect(response.status).toBe(400);
    await expect(response.text()).resolves.toBe(
      "Signing in failed: this browser did not start that sign-in, or it took too long"
    );
  });

  it("fails a sign-in the host refuses where it is refused, in the host's words, rather than handing back the cookie from before", async () => {
    // Alice is signed in already; carol's sign-in is refused at its callback: her PDS won't exchange the code (a request only the host makes), so the host can't sign her in. A page at the console's address is the host's refusal as much as its welcome, so only its answer at the callback says she is signed in.
    const first = await consoleSignIn(browser, sandbox, alice);
    const answer = sandbox.terrarium.fetch.bind(sandbox.terrarium);
    const token = new URL("/oauth/token", carol.endpoint).href;

    Reflect.set(sandbox.terrarium, "fetch", async (request: Request) =>
      request.method === "POST" && request.url === token
        ? Response.json(
            { error: "invalid_grant", error_description: "Code expired" },
            { status: 400 }
          )
        : answer(request)
    );

    try {
      await expect(
        consoleSignIn(browser, sandbox, carol, { context: first.context })
      ).rejects.toThrow(
        `the host refused ${carol.handle}'s sign-in to the console: 403 Signing in failed: ${new URL(carol.endpoint).origin} refused the code: Code expired`
      );
    } finally {
      Reflect.set(sandbox.terrarium, "fetch", answer);
      await first.context.close();
    }
  }, 60_000);

  it("keeps the account used before when another signs in, switches back to it, and signs out every cookie signed before", async () => {
    const first = await consoleSignIn(browser, sandbox, alice);
    const { context, cookie } = await consoleSignIn(browser, sandbox, carol, {
      context: first.context
    });

    try {
      await expect(
        withCookie("org.atgrp.internal.getViewer", cookie)
      ).resolves.toMatchObject({
        body: {
          actor: { did: carol.did },
          accounts: [{ did: alice.did, handle: alice.handle }]
        }
      });

      const switched = await consolePost(
        "/console/switch",
        cookie,
        CONSOLE_URL,
        { did: alice.did, back: "/somewhere" }
      );

      expect({ status: switched.status, to: switched.location }).toEqual({
        status: 303,
        to: "/somewhere"
      });

      const asAlice = switched.cookie;

      // An account this browser isn't signed in to, asked for in JSON, is refused as a method refuses.
      const unknown = await sandbox.terrarium.fetch(
        new Request(`${CONSOLE_URL}/console/switch`, {
          method: "POST",
          headers: {
            cookie: asAlice,
            origin: CONSOLE_URL,
            "content-type": "application/json"
          },
          body: JSON.stringify({ did: "did:web:nobody.test" })
        })
      );

      expect(unknown.status).toBe(400);
      await expect(unknown.json()).resolves.toEqual({
        error: "InvalidRequest",
        message: "That account isn't signed in here."
      });

      await expect(
        withCookie("org.atgrp.internal.getViewer", asAlice)
      ).resolves.toMatchObject({
        body: { actor: { did: alice.did }, accounts: [{ did: carol.did }] }
      });

      // Signing out from a page elsewhere is refused; from the console's own, it ends every cookie of hers.
      await expect(
        consolePost("/console/logout", asAlice, "https://elsewhere.test")
      ).resolves.toMatchObject({ status: 403 });

      const out = await consolePost("/console/logout", asAlice, CONSOLE_URL);

      expect(out.status).toBe(303);
      // The browser goes on as carol, and alice's cookie, kept anywhere, names no one.
      await expect(
        withCookie("org.atgrp.internal.getViewer", out.cookie)
      ).resolves.toMatchObject({ body: { actor: { did: carol.did } } });
      await expect(
        withCookie("org.atgrp.internal.getViewer", asAlice)
      ).resolves.toEqual({
        status: 200,
        body: {}
      });
    } finally {
      await context.close();
    }
  }, 120_000);
});
