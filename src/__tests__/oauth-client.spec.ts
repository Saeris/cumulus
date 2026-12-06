import { once } from "node:events";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import {
  buildAtprotoLoopbackClientMetadata,
  JoseKey,
  NodeOAuthClient,
  requestLocalLock,
  type OAuthSession
} from "@atproto/oauth-client-node";
import type { Account } from "@saeris/terrarium";
import { chromium, type Browser } from "playwright-core";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import { asGroup, groupToken } from "./as-group";
import { consoleSignIn } from "./console-browser";
import { asMember } from "./oauth-app";
import { confirm } from "./spec/groups";
import {
  CONSOLE_URL,
  createGroup,
  HOST_URL,
  startSandbox,
  type Sandbox
} from "./sandbox";
import { expectSpecOutput, expectSpecRecord } from "./spec/conforms";
import { allRecords, reader } from "./spec/readers";

/**
 * An independent client signs in as a group: atproto's own OAuth client (`@atproto/oauth-client-node`, the spaces beta's; the reference's `read-a-group` example uses it, naming the alpha's), as that example runs it, against cumulus. Nothing here is cumulus's code but the host: the client finds the host from the group's DID document, pushes its request, takes the browser's way back, exchanges the code, keeps the session's DPoP key and nonces, refreshes and signs out. The member signs in at their own PDS in a real browser, and approves with the console's cookie, as the reference's console page does.
 *
 * `read-a-group` keeps the session only if its approver's roles hold what `include:org.atgrp.authManageAdmin` grants, and reads the group's members space as the group, then asks for its join requests; the calls here are its, in its order (`spec/flows.ts`). It reads the spaces with `@atproto/lex-space`'s reader; here they are read with `@atcute/space-client`'s, each repo whole and checked against its commit's MAC (`../space-reads.spec.ts` holds the host to both).
 */

let sandbox: Sandbox;
let browser: Browser;
let alice: Account;
let bob: Account;
let dave: Account;
let group: string;

/** What the read-a-group example asks of the group. */
const SCOPE = [
  "atproto",
  "space:org.atgrp.meta?action=read",
  "space:org.atgrp.members?action=read",
  "rpc:org.atgrp.listJoinRequests?aud=*"
].join(" ");

const ADMIN_SET = "include:org.atgrp.authManageAdmin";

/** The collections the example declares in its two spaces: what it reads of each, as it reads them. */
const META = ["org.atgrp.about", "org.atgrp.config"];
const MEMBERS = [
  "org.atgrp.role",
  "org.atgrp.membership",
  "org.atgrp.confirmation"
];

/** What the host's token endpoint answered, each time: the example reads `member` from it, which the client doesn't keep. */
const answers: { grant: string; body: Record<string, unknown> }[] = [];
/** Each answer to the client's `/oauth/revoke`. */
const revoked: number[] = [];

/** Everything the client sends goes through the sandbox, as the network would carry it. */
const fetchInSandbox: typeof fetch = async (input, init) => {
  const request =
    input instanceof Request && init === undefined
      ? input
      : new Request(input, init);
  const sent = request.clone();
  const response = await sandbox.terrarium.fetch(request);
  const url = new URL(request.url);

  if (url.pathname === "/oauth/token" && response.ok) {
    answers.push({
      grant: new URLSearchParams(await sent.text()).get("grant_type") ?? "",
      body: await response.clone().json<Record<string, unknown>>()
    });
  }

  if (url.pathname === "/oauth/revoke") {
    revoked.push(response.status);
  }

  return response;
};

const memory = <T>() => {
  const kept = new Map<string, T>();

  return {
    get: async (key: string) => kept.get(key),
    set: async (key: string, value: T) => {
      kept.set(key, value);
    },
    del: async (key: string) => {
      kept.delete(key);
    }
  };
};

/** An app on this machine, as read-a-group is: atproto's loopback client, coming back to a server it listens on. */
const loopbackApp = async (
  scope: string
): Promise<{ oauth: NodeOAuthClient; close: () => void }> => {
  const server = createServer().listen(0, "127.0.0.1");

  await once(server, "listening");

  const callback = `http://127.0.0.1:${String((server.address() as AddressInfo).port)}/callback`;
  const oauth = new NodeOAuthClient({
    clientMetadata: buildAtprotoLoopbackClientMetadata({
      scope,
      redirect_uris: [callback]
    }),
    stateStore: memory(),
    sessionStore: memory(),
    requestLock: requestLocalLock,
    fetch: fetchInSandbox
  });

  return {
    oauth,
    close: () => {
      server.close();
    }
  };
};

/**
 * `member` signs the app in as the group: the app's authorize URL opened in the member's browser goes to the host and on to its console, where the member, signed in at their own PDS, approves as the console's page does, with its cookie. The session the app's callback gets.
 */
const signInAsGroup = async (
  oauth: NodeOAuthClient,
  member: Account,
  scope: string
): Promise<OAuthSession> => {
  const url = await oauth.authorize(group, { scope });

  expect(url.origin).toBe(HOST_URL);

  const { context, cookie } = await consoleSignIn(browser, sandbox, member);

  try {
    const page = await context.newPage();

    await page.goto(url.href);
    await page.waitForURL(
      (at) => at.origin === CONSOLE_URL && at.pathname === "/authorize"
    );

    const requestUri =
      new URL(page.url()).searchParams.get("request_uri") ?? "";
    const approved = await sandbox.terrarium.fetch(
      new Request(
        `${CONSOLE_URL}/xrpc/org.atgrp.internal.approveAuthorization`,
        {
          method: "POST",
          headers: {
            cookie,
            origin: CONSOLE_URL,
            "content-type": "application/json"
          },
          body: JSON.stringify({ requestUri, group })
        }
      )
    );
    const { redirectUrl } = await approved.json<{ redirectUrl: string }>();
    const { session } = await oauth.callback(new URL(redirectUrl).searchParams);

    return session;
  } finally {
    await context.close();
  }
};

/** The members whose confirmations, read from their own PDSes with the group's credential, the reader found. */
const confirmed = new Set<string>();

/** Delegation tokens the group signs, asked for with `session`, as an app signed in as the group buys a credential. */
const delegatedBy =
  (session: OAuthSession) =>
  async (space: string): Promise<string> =>
    (
      await (
        await session.fetchHandler(
          `/xrpc/com.atproto.space.getDelegationToken?space=${encodeURIComponent(space)}`
        )
      ).json<{ token: string }>()
    ).token;

/** The group's space `type`, read with `@atcute/space-client`'s reader, signed in as the group by `session` or signed out without one: each record of a collection the example declares, checked against the spec. */
const readSpace = async (
  type: "meta" | "members",
  session?: OAuthSession
): Promise<
  { repo: string; collection: string; rkey: string; value: unknown }[]
> => {
  const declared = type === "meta" ? META : MEMBERS;
  const found = (
    await allRecords(
      reader(
        sandbox,
        `at:space/${group}/org.atgrp.${type}/self`,
        session === undefined ? undefined : delegatedBy(session)
      )
    )
  ).filter(({ collection }) => declared.includes(collection));

  for (const { collection, value } of found) {
    expectSpecRecord(collection, value);
  }

  return found;
};

/** Whether the approver's roles hold the admin set, as read-a-group decides it from the members space it read. */
const approverIsAdmin = async (
  session: OAuthSession,
  approver: string
): Promise<boolean> => {
  const roles = new Map<string, readonly string[]>();
  const memberships = new Map<string, readonly string[]>();

  for (const record of await readSpace("members", session)) {
    // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- the spec's lexicon checked it
    const { permissions, roles: held } = record.value as {
      permissions?: string[];
      roles?: string[];
    };

    if (record.collection === "org.atgrp.role") {
      roles.set(record.rkey, permissions ?? []);
    }

    if (record.collection === "org.atgrp.membership") {
      memberships.set(record.rkey, held ?? []);
    }

    if (record.collection === "org.atgrp.confirmation") {
      confirmed.add(record.repo);
    }
  }

  return (memberships.get(approver) ?? []).some((key) =>
    (roles.get(key) ?? []).some(
      (p) => p === ADMIN_SET || p.startsWith(`${ADMIN_SET}?`)
    )
  );
};

/** The group's about record written as the group with `session`: the answer's status. */
const putAbout = async (
  session: OAuthSession,
  about: unknown
): Promise<number> =>
  (
    await session.fetchHandler("/xrpc/com.atproto.space.putRecord", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        repo: group,
        space: `at:space/${group}/org.atgrp.meta/self`,
        collection: "org.atgrp.about",
        rkey: "self",
        record: about
      })
    })
  ).status;

describe("an independent client signing in as a group", () => {
  beforeAll(async () => {
    sandbox = await startSandbox({
      accounts: ["alice", "dave"],
      reference: ["bob"]
    });
    alice = sandbox.accounts["alice"]!;
    bob = sandbox.accounts["bob"]!;
    dave = sandbox.accounts["dave"]!;

    const made = await createGroup(sandbox, alice, {
      handle: "readable.cumulus.test",
      displayName: "Readable",
      joinPolicy: "approval"
    });

    if (!made.ok) {
      throw new Error(await made.text());
    }

    group = (await made.json<{ did: string }>()).did;

    // Bob asks, and alice lets him in as a plain member, as the group; dave asks, and waits.
    await asMember(sandbox, bob, "org.atgrp.requestJoin", { body: { group } });

    const steward = await groupToken(
      sandbox,
      alice,
      group,
      `at:space/${group}/org.atgrp.members/self`
    );
    const admitted = await asGroup(
      sandbox,
      steward,
      "com.atproto.space.putRecord",
      {
        body: {
          repo: group,
          space: `at:space/${group}/org.atgrp.members/self`,
          collection: "org.atgrp.membership",
          rkey: bob.did,
          record: {
            $type: "org.atgrp.membership",
            roles: ["member"],
            createdAt: new Date().toISOString()
          }
        }
      }
    );

    if (admitted.status !== 200) {
      throw new Error(JSON.stringify(admitted.body));
    }

    // Bob confirms at his own PDS, so a reader of the members space reads him there.
    await confirm(sandbox, bob, group);
    await asMember(sandbox, dave, "org.atgrp.requestJoin", {
      body: { group, message: "hello" }
    });
    browser = await chromium.launch();
  }, 180_000);

  afterAll(async () => {
    await browser?.close();
    await sandbox?.dispose();
  });

  it("reads what anyone may of the group, signed out, as read-a-group does first", async () => {
    const shown = (await readSpace("meta")).map(({ collection }) => collection);

    expect(shown.toSorted()).toEqual(["org.atgrp.about", "org.atgrp.config"]);
  });

  it("runs read-a-group for an admin: the group's session, its members space read as the group, its join requests, and the grant given back", async () => {
    const { oauth, close } = await loopbackApp(SCOPE);

    try {
      const session = await signInAsGroup(oauth, alice, SCOPE);
      const [token] = answers.splice(0);

      expect(session.did).toBe(group);
      expect(token?.body).toMatchObject({
        sub: group,
        member: alice.did,
        token_type: "DPoP"
      });
      // Narrowed to an admin's roles: all she asked for.
      expect(String(token?.body["scope"]).split(" ")).toEqual(SCOPE.split(" "));
      await expect(approverIsAdmin(session, alice.did)).resolves.toBe(true);
      // Bob's confirmation, read at his own PDS with a credential the group's host issued.
      expect([...confirmed]).toContain(bob.did);

      // What its members see of its meta space, read as the group.
      const shown = (await readSpace("meta", session)).map(
        ({ collection }) => collection
      );

      expect(shown.toSorted()).toEqual(["org.atgrp.about", "org.atgrp.config"]);

      // The host's own method, with no parameters: the session names the group.
      const requests = await session.fetchHandler(
        "/xrpc/org.atgrp.listJoinRequests"
      );
      const body = await requests.json();

      expect(requests.status).toBe(200);
      expectSpecOutput("org.atgrp.listJoinRequests", body);
      expect(body).toEqual({
        requests: [
          { member: dave.did, message: "hello", createdAt: expect.any(String) }
        ]
      });

      await session.signOut();
      expect(revoked).toEqual([200]);
      await expect(oauth.restore(group)).rejects.toThrow();
    } finally {
      revoked.splice(0);
      close();
    }
  }, 120_000);

  it("gives a plain member's approval less, which read-a-group's own rule then gives back", async () => {
    const { oauth, close } = await loopbackApp(SCOPE);

    try {
      // Bob is on the reference PDS: the console signs him in there.
      const session = await signInAsGroup(oauth, bob, SCOPE);
      const [token] = answers.splice(0);

      expect(token?.body).toMatchObject({ sub: group, member: bob.did });
      // He reads both spaces, and may admit no one: the method is withheld, not refused.
      expect(String(token?.body["scope"]).split(" ")).toEqual([
        "atproto",
        "space:org.atgrp.meta?action=read",
        "space:org.atgrp.members?action=read"
      ]);

      const requests = await session.fetchHandler(
        "/xrpc/org.atgrp.listJoinRequests"
      );

      expect(requests.status).toBe(403);
      await expect(requests.json()).resolves.toMatchObject({
        error: "ScopeMissing"
      });

      // The example's rule: an approver who isn't an admin gives the session back.
      await expect(approverIsAdmin(session, bob.did)).resolves.toBe(false);
      await session.signOut();
      expect(revoked).toEqual([200]);
    } finally {
      revoked.splice(0);
      close();
    }
  }, 120_000);

  it("writes as the group and refreshes, for a public client and a confidential one", async () => {
    const scope = "atproto include:org.atgrp.authManageBasic";
    const host = "app.cumulus.internal";
    const key = await JoseKey.generate(["ES256"], "app-key");
    const confidential = new NodeOAuthClient({
      clientMetadata: {
        client_id: `https://${host}/client-metadata.json`,
        client_name: "A Confidential App",
        client_uri: `https://${host}`,
        redirect_uris: [`https://${host}/callback`],
        scope,
        grant_types: ["authorization_code", "refresh_token"],
        response_types: ["code"],
        application_type: "web",
        token_endpoint_auth_method: "private_key_jwt",
        token_endpoint_auth_signing_alg: "ES256",
        dpop_bound_access_tokens: true,
        jwks_uri: `https://${host}/jwks.json`
      },
      keyset: [key],
      stateStore: memory(),
      sessionStore: memory(),
      requestLock: requestLocalLock,
      fetch: fetchInSandbox
    });
    const unmount = sandbox.terrarium.mount(host, async (request) =>
      Response.json(
        new URL(request.url).pathname === "/jwks.json"
          ? confidential.jwks
          : confidential.clientMetadata
      )
    );
    const loopback = await loopbackApp(scope);

    try {
      for (const oauth of [loopback.oauth, confidential]) {
        // oxlint-disable-next-line eslint/no-await-in-loop -- one app, then the other
        const session = await signInAsGroup(oauth, alice, scope);
        const about = {
          $type: "org.atgrp.about",
          displayName: "Written by an app"
        };

        expectSpecRecord("org.atgrp.about", about);

        // oxlint-disable-next-line eslint/no-await-in-loop -- as above
        await expect(putAbout(session, about)).resolves.toBe(200);
        // oxlint-disable-next-line eslint/no-await-in-loop -- as above
        await session.getTokenInfo(true);
        // oxlint-disable-next-line eslint/no-await-in-loop -- as above
        await expect(putAbout(session, about)).resolves.toBe(200);
        expect(
          answers
            .splice(0)
            .map(({ grant, body }) => [grant, body["sub"], body["member"]])
        ).toEqual([
          ["authorization_code", group, alice.did],
          ["refresh_token", group, alice.did]
        ]);
        // oxlint-disable-next-line eslint/no-await-in-loop -- as above
        await session.signOut();
      }
    } finally {
      unmount();
      loopback.close();
    }
  }, 180_000);
});
