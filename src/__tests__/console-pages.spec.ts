import { Secp256k1PrivateKeyExportable } from "@atcute/crypto";
import {
  createTerrarium,
  membersSpace,
  type Account,
  type Group,
  type Terrarium
} from "@saeris/terrarium";
import { route } from "@saeris/terrarium/playwright";
import { chromium, type Browser } from "playwright-core";
import * as v from "valibot";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import { lexicons } from "../lexicons";
import type { Write } from "../repo/records";
import { asGroup } from "./as-group";
import { signInToConsole } from "./console-sign-in";
import { loopbackClient, groupSession } from "./oauth-app";
import {
  createGroup,
  HANDLE_DOMAIN,
  serviceAuth,
  startSandbox,
  terrariumHost,
  type Sandbox
} from "./sandbox";
import { call, makeInbox } from "./spec/groups";
import { GROUP_CONSOLE_URL, WORKER } from "./worker-host";

/** A 1×1 PNG, a picture a browser draws. */
const PNG = Buffer.from(
  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII=",
  "base64"
);

/**
 * The reference's console draws each page from the host's methods, and a page fails whole ("Something went wrong on the host") when any it asks isn't answered: its group page asks `listConnectedApps` of every member, which this host didn't answer, so no member could open their group's page. These are the methods the console asks that are the reference's own and not the spec's, which this host answers with what is true here (`src/absent.ts`, and `checkAddress` and `getActor`, which it has what they are about for), asked as the console asks them, each answer checked against the reference's lexicon for it. Then the console's own group page, drawn by the reference's console against the built bundle, for a plain member.
 */

/** Each answer, checked against its method's lexicon: where it isn't what the lexicon says, which issues. */
const issues = (nsid: string, body: unknown): string[] => {
  const def = lexicons[nsid]?.["main"];

  if (def?.kind !== "definition" || !("output" in def)) {
    throw new Error(`no method lexicon for ${nsid}`);
  }

  const schema = def.output?.schema;

  return schema === undefined
    ? [`no output for ${nsid}`]
    : (v.safeParse(schema, body).issues ?? []).map(
        (issue) => `${v.getDotPath(issue) ?? ""}: ${issue.message}`
      );
};

const refusal = (
  error: string,
  message?: string
): { status: number; body: Record<string, unknown> } => ({
  status: error === "Forbidden" ? 403 : error === "AuthMissing" ? 401 : 400,
  body:
    message === undefined
      ? { error, message: expect.any(String) }
      : { error, message }
});

describe("the methods the reference's console asks, beyond the spec's", () => {
  let sandbox: Sandbox;
  let alice: Account;
  let bob: Account;
  let carol: Account;
  let dave: Account;
  let club: string;

  /** `lxm` asked as `who` (or no one), by GET with `params` or POST with `body`; its status and body, checked against the lexicon when it answers 200. */
  const ask = async (
    who: Account | undefined,
    lxm: string,
    { params, body }: { params?: Record<string, string>; body?: unknown } = {}
  ): Promise<{ status: number; body: Record<string, unknown> }> => {
    const headers: Record<string, string> =
      who === undefined
        ? {}
        : { authorization: `Bearer ${await serviceAuth(sandbox, who, lxm)}` };
    const response =
      body === undefined
        ? await sandbox.fetch(
            `/xrpc/${lxm}?${new URLSearchParams(params).toString()}`,
            { headers }
          )
        : await sandbox.fetch(`/xrpc/${lxm}`, {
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

  /** Writes as `club` in its members space, as `member` may, or throws. */
  const writeAs = async (member: Account, writes: Write[]): Promise<void> => {
    const done = await sandbox.call<{ refused?: unknown }>(
      "GROUP",
      club,
      "writeAs",
      member.did,
      membersSpace(club),
      writes
    );

    if (done.refused !== undefined) {
      throw new Error(JSON.stringify(done.refused));
    }
  };

  beforeAll(async () => {
    sandbox = await startSandbox({
      accounts: ["alice", "bob", "carol", "dave"]
    });
    alice = sandbox.accounts["alice"]!;
    bob = sandbox.accounts["bob"]!;
    carol = sandbox.accounts["carol"]!;
    dave = sandbox.accounts["dave"]!;

    const made = await createGroup(sandbox, alice, {
      handle: `club${HANDLE_DOMAIN}`,
      displayName: "Club",
      joinPolicy: "open"
    });

    if (!made.ok) {
      throw new Error(await made.text());
    }

    club = (await made.json<{ did: string }>()).did;

    // Bob, a plain member; Dave, a member whose role writes every collection of the group's public repo, and configures nothing.
    for (const member of [bob, dave]) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- one after the other
      await ask(member, "org.atgrp.requestJoin", { body: { group: club } });
    }

    await writeAs(alice, [
      {
        action: "create",
        collection: "org.atgrp.role",
        rkey: "publisher",
        value: {
          $type: "org.atgrp.role",
          displayName: "Publisher",
          permissions: ["repo:*"],
          canAssign: []
        }
      },
      {
        action: "update",
        collection: "org.atgrp.membership",
        rkey: dave.did,
        value: {
          $type: "org.atgrp.membership",
          roles: ["member", "publisher"],
          createdAt: "2026-12-02T00:00:00.000Z"
        }
      }
    ]);
  }, 180_000);

  afterAll(async () => {
    await sandbox?.dispose();
  });

  it("answers every call the console's group page makes, for a plain member, for someone not in the group and for an admin", async () => {
    // The page's load, as `web/src/routes/g/[handle]/+page.server.ts` makes it: the group by its handle, then by what `getGroup` says of the viewer.
    const resolved = await sandbox.fetch(
      `/xrpc/com.atproto.identity.resolveHandle?handle=club${HANDLE_DOMAIN}`
    );

    await expect(resolved.json()).resolves.toEqual({ did: club });

    for (const [who, member, invites] of [
      [bob, true, false],
      [carol, false, false],
      [alice, true, true]
    ] as const) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each viewer in turn
      const view = await ask(who, "org.atgrp.internal.getGroup", {
        params: { group: club }
      });
      const { viewer, memberCount } = view.body["group"] as {
        viewer: { member: boolean; actions: string[] };
        memberCount?: number;
      };

      expect(view.status).toBe(200);
      expect(viewer.member).toBe(member);
      expect(viewer.actions.includes("invite")).toBe(invites);

      const asked: [string, Record<string, string>][] = [];

      if (memberCount !== undefined) {
        asked.push([
          "org.atgrp.internal.listMembers",
          { group: club, limit: "5" }
        ]);
      }

      if (invites) {
        asked.push(["org.atgrp.internal.listInvites", { group: club }]);
      }

      asked.push(
        member
          ? ["org.atgrp.internal.listConnectedApps", { group: club }]
          : ["org.atgrp.internal.getActorInvites", { group: club }]
      );

      for (const [lxm, params] of asked) {
        // oxlint-disable-next-line eslint/no-await-in-loop -- as the page asks them, one after another
        await expect(ask(who, lxm, { params })).resolves.toMatchObject({
          status: 200
        });
      }
    }
  });

  it("lists no AI apps a member connected, as this host has nowhere to connect one, and disconnecting one leaves none", async () => {
    for (const who of [bob, carol]) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each in turn
      await expect(
        ask(who, "org.atgrp.internal.listConnectedApps", {
          params: { group: club }
        })
      ).resolves.toEqual({ status: 200, body: { apps: [] } });
    }

    await expect(
      ask(bob, "org.atgrp.internal.revokeConnectedApp", {
        body: { group: club, clientId: "https://app.example/client.json" }
      })
    ).resolves.toEqual({ status: 200, body: {} });
    await expect(
      ask(undefined, "org.atgrp.internal.listConnectedApps", {
        params: { group: club }
      })
    ).resolves.toEqual(refusal("AuthMissing", "service auth is required"));
    await expect(
      ask(bob, "org.atgrp.internal.listConnectedApps", {
        params: { group: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa" }
      })
    ).resolves.toEqual(refusal("GroupNotFound", "no such group here"));
    await expect(
      ask(bob, "org.atgrp.internal.revokeConnectedApp", {
        body: { group: club }
      })
    ).resolves.toMatchObject(refusal("InvalidRequest"));
  });

  it("lists no app passwords to whoever configures the group or may make one, and makes none, which would be a password nothing here takes", async () => {
    // Alice configures it; Dave's role writes every collection as it, as making one asks.
    for (const who of [alice, dave]) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each in turn
      await expect(
        ask(who, "org.atgrp.internal.listAppPasswords", {
          params: { group: club }
        })
      ).resolves.toEqual({ status: 200, body: { passwords: [] } });
      // oxlint-disable-next-line eslint/no-await-in-loop -- as above
      await expect(
        ask(who, "org.atgrp.internal.createAppPassword", {
          body: { group: club, name: "Phone" }
        })
      ).resolves.toEqual(
        refusal(
          "TooManyAppPasswords",
          "a group holds no app passwords here: this host makes none"
        )
      );
    }

    // A plain member may do neither, as the reference has it.
    await expect(
      ask(bob, "org.atgrp.internal.listAppPasswords", {
        params: { group: club }
      })
    ).resolves.toEqual(refusal("Forbidden", "missing group.configure"));
    await expect(
      ask(bob, "org.atgrp.internal.createAppPassword", {
        body: { group: club, name: "Phone" }
      })
    ).resolves.toEqual(
      refusal(
        "Forbidden",
        "an app password is for whoever may do anything as the group"
      )
    );
    await expect(
      ask(alice, "org.atgrp.internal.createAppPassword", {
        body: { group: club, name: "  " }
      })
    ).resolves.toEqual(refusal("InvalidName", "a name of 1 to 64 characters"));
    await expect(
      ask(alice, "org.atgrp.internal.revokeAppPassword", {
        body: { group: club, name: "Phone" }
      })
    ).resolves.toEqual(refusal("NotFound", "no app password by that name"));
    // And none was made by asking.
    await expect(
      ask(alice, "org.atgrp.internal.listAppPasswords", {
        params: { group: club }
      })
    ).resolves.toEqual({ status: 200, body: { passwords: [] } });
  });

  it("has no account signed in for anyone to move here from the console, so none moves", async () => {
    await expect(
      ask(bob, "org.atgrp.internal.getAccountMove")
    ).resolves.toEqual({ status: 200, body: {} });

    const none = refusal(
      "NotFound",
      "no account is signed in for you to move: this host moves none in from the console"
    );

    await expect(
      ask(bob, "org.atgrp.internal.startAccountMove", { body: {} })
    ).resolves.toEqual(none);
    await expect(
      ask(bob, "org.atgrp.internal.finishAccountMove", {
        body: { code: "ABCDE-12345" }
      })
    ).resolves.toEqual(none);
    await expect(
      ask(bob, "org.atgrp.internal.cancelAccountMove", { body: {} })
    ).resolves.toEqual(none);
    await expect(
      ask(bob, "org.atgrp.internal.finishAccountMove", { body: {} })
    ).resolves.toMatchObject(refusal("InvalidRequest"));
    await expect(
      ask(undefined, "org.atgrp.internal.getAccountMove")
    ).resolves.toEqual(refusal("AuthMissing", "service auth is required"));
  });

  it("finds nobody by what is typed, as its lexicon has a host with nowhere to look answer, to anyone", async () => {
    for (const who of [bob, undefined]) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each in turn
      await expect(
        ask(who, "org.atgrp.internal.searchActors", {
          params: { q: bob.handle.slice(0, 3) }
        })
      ).resolves.toEqual({ status: 200, body: { actors: [] } });
    }

    await expect(
      ask(undefined, "org.atgrp.internal.searchActors", {
        params: { q: "bo", limit: "26" }
      })
    ).resolves.toMatchObject(refusal("InvalidRequest"));
  });

  it("says whether a new group may take an address as createGroup would take it, to anyone", async () => {
    // The console offers the next free address from these answers, so they must agree with what making the group does.
    await expect(
      ask(undefined, "org.atgrp.internal.checkAddress", {
        params: { address: `CLUB${HANDLE_DOMAIN}` }
      })
    ).resolves.toEqual({
      status: 200,
      body: { address: `club${HANDLE_DOMAIN}`, available: false }
    });
    await expect(
      ask(undefined, "org.atgrp.internal.checkAddress", {
        params: { address: `club-2${HANDLE_DOMAIN}` }
      })
    ).resolves.toEqual({
      status: 200,
      body: { address: `club-2${HANDLE_DOMAIN}`, available: true }
    });

    const made = await createGroup(sandbox, carol, {
      handle: `club-2${HANDLE_DOMAIN}`,
      displayName: "Club 2"
    });

    expect(made.status).toBe(200);
    await expect(
      ask(bob, "org.atgrp.internal.checkAddress", {
        params: { address: `club-2${HANDLE_DOMAIN}` }
      })
    ).resolves.toMatchObject({ body: { available: false } });

    // Nothing a group here could be named.
    for (const address of [`a.club${HANDLE_DOMAIN}`, "club.elsewhere.test"]) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each in turn
      await expect(
        ask(undefined, "org.atgrp.internal.checkAddress", {
          params: { address }
        })
      ).resolves.toEqual(
        refusal(
          "InvalidRequest",
          `an address is one label under ${HANDLE_DOMAIN}`
        )
      );
    }
  });

  it("finds a person by their handle for someone signed in, as the console finds whom to invite, and has no stranger send it to ask anyone", async () => {
    const lxm = "com.atproto.identity.resolveHandle";
    const resolve = async (
      handle: string,
      headers: Record<string, string> = {}
    ): Promise<{ status: number; body: unknown }> => {
      const response = await sandbox.fetch(
        `/xrpc/${lxm}?${new URLSearchParams({ handle }).toString()}`,
        { headers }
      );

      return { status: response.status, body: await response.json() };
    };
    const signedIn = {
      authorization: `Bearer ${await serviceAuth(sandbox, alice, lxm)}`
    };
    const asked: string[] = [];

    sandbox.intercept = (request) => {
      asked.push(request.url);

      return undefined;
    };

    try {
      await expect(resolve(bob.handle)).resolves.toMatchObject(
        refusal("HandleNotFound")
      );
      expect(asked).toEqual([]);
    } finally {
      sandbox.intercept = undefined;
    }

    await expect(resolve(bob.handle.toUpperCase(), signedIn)).resolves.toEqual({
      status: 200,
      body: { did: bob.did }
    });
    await expect(
      resolve("nobody.example.test", signedIn)
    ).resolves.toMatchObject(refusal("HandleNotFound"));
  });

  it("names someone to whoever is signed in: themselves, or a member of a group here, and nobody else", async () => {
    await expect(
      ask(alice, "org.atgrp.internal.getActor", {
        params: { actor: alice.did }
      })
    ).resolves.toEqual({
      status: 200,
      body: { did: alice.did, handle: alice.handle, canCreateGroup: true }
    });
    await expect(
      ask(alice, "org.atgrp.internal.getActor", { params: { actor: bob.did } })
    ).resolves.toEqual({
      status: 200,
      body: { did: bob.did, handle: bob.handle }
    });

    const nobody = await sandbox.terrarium.createAccount({ name: "erin" });

    await expect(
      ask(alice, "org.atgrp.internal.getActor", {
        params: { actor: nobody.did }
      })
    ).resolves.toEqual(
      refusal("ActorNotFound", `no one here by ${nobody.did}`)
    );
    await expect(
      ask(nobody, "org.atgrp.internal.getActor", {
        params: { actor: nobody.did }
      })
    ).resolves.toEqual({
      status: 200,
      body: { did: nobody.did, handle: nobody.handle, canCreateGroup: true }
    });
    await expect(
      ask(undefined, "org.atgrp.internal.getActor", {
        params: { actor: bob.did }
      })
    ).resolves.toEqual(refusal("AuthMissing", "service auth is required"));
  });
});

/** A build of the reference's console (its `web/build`), as the examples' end-to-end runs take it (`e2e/harness.ts`): without one, the console's own pages aren't drawn. */
const CONSOLE_BUILD = process.env["CUMULUS_GROUP_CONSOLE"];

describe.skipIf(CONSOLE_BUILD === undefined)(
  "the reference's console, drawing a group's page from the built bundle",
  () => {
    let terrarium: Terrarium;
    let browser: Browser;
    let club: Group;
    let alice: Account;
    let bob: Account;

    beforeAll(async () => {
      terrarium = await createTerrarium({
        groupHost: { worker: WORKER, console: ["node", CONSOLE_BUILD ?? ""] }
      });
      alice = await terrarium.createAccount({ name: "alice" });
      bob = await terrarium.createAccount({ name: "bob" });
      club = await terrarium.createGroup({
        name: "club",
        founder: "alice",
        displayName: "Picnic Club",
        joinPolicy: "approval",
        members: { bob: [] }
      });
      browser = await chromium.launch();
    }, 240_000);

    afterAll(async () => {
      await browser?.close();
      await terrarium?.dispose();
    });

    it("draws it for a plain member, whom it asks the AI apps they connected", async () => {
      const context = await browser.newContext();

      await route(context, terrarium, { unowned: "refuse" });

      try {
        const page = await context.newPage();
        const at = `/g/${club.handle}`;

        // Signed in at his own PDS through the console, which sends him on to the group's page.
        await signInToConsole(page, GROUP_CONSOLE_URL, bob, at);

        const shown = await page.locator("body").innerText();

        // The group's page, not the console's "Something went wrong on the host": its name, that he is in it, and who else is.
        expect(shown).not.toContain("Something went wrong");
        expect(shown).toContain("Picnic Club");
        expect(shown).toContain("You're a member.");
        expect(shown).toContain(alice.handle);
      } finally {
        await context.close();
      }
    }, 120_000);

    it("invites someone by their handle, whose PDS is elsewhere, from the group's page", async () => {
      const erin = await terrarium.createAccount({ name: "erin" });
      const host = terrariumHost(terrarium, { alice, erin }, "groups");

      await expect(makeInbox(host, erin)).resolves.toMatchObject({
        status: 200
      });

      const context = await browser.newContext();

      await route(context, terrarium, { unowned: "refuse" });

      try {
        const page = await context.newPage();

        await signInToConsole(
          page,
          GROUP_CONSOLE_URL,
          alice,
          `/g/${club.handle}`
        );
        await page.getByRole("button", { name: "Invite someone" }).click();
        await page.locator('#invite input[name="handle"]').fill(erin.handle);
        await page
          .locator("#invite")
          .getByRole("button", { name: "Send invite" })
          .click();
        await page.getByText("Invites waiting").waitFor();
        await page.getByText(erin.handle).first().waitFor();
      } finally {
        await context.close();
      }

      await expect(
        call(host, erin, "org.atgrp.internal.getActorInvites")
      ).resolves.toMatchObject({
        body: { invites: [{ group: { did: club.did } }] }
      });
    }, 120_000);

    it("keeps a group's avatar when an admin saves its profile there, and draws it", async () => {
      const host = terrariumHost(terrarium, { alice }, "groups");
      // What the group's about record says now, as getGroup shows it to its admin.
      const about = async (): Promise<Record<string, unknown>> => {
        const response = await host.fetch(
          `/xrpc/org.atgrp.internal.getGroup?group=${club.did}`,
          {
            headers: {
              authorization: `Bearer ${await serviceAuth(host, alice, "org.atgrp.internal.getGroup")}`
            }
          }
        );

        return (await response.json<{ group: Record<string, unknown> }>())
          .group;
      };
      const context = await browser.newContext();

      await route(context, terrarium, { unowned: "refuse" });

      try {
        const page = await context.newPage();

        await signInToConsole(
          page,
          GROUP_CONSOLE_URL,
          alice,
          `/g/${club.handle}/settings`
        );

        // The avatar added from the settings page's dialog, as an admin adds one.
        await page.getByRole("button", { name: "Add the avatar" }).click();
        await page.locator('#picture-avatar input[name="file"]').setInputFiles({
          name: "avatar.png",
          mimeType: "image/png",
          buffer: PNG
        });
        await page
          .locator("#picture-avatar")
          .getByRole("button", { name: "Add the avatar" })
          .click();
        await page.getByRole("button", { name: "Change the avatar" }).waitFor();

        const { avatar } = await about();

        expect(avatar).toEqual(expect.stringMatching(/^bafkrei/u));
        // Drawn from the host, as the console draws a group's picture: decoded, a picture one pixel wide, where the console draws an initial in place of one it can't load.
        await expect(
          page
            .locator(`img[src="/img/${club.did}/${String(avatar)}"]`)
            .evaluate(
              async (img: {
                decode: () => Promise<void>;
                naturalWidth: number;
              }) => {
                await img.decode();

                return img.naturalWidth;
              }
            )
        ).resolves.toBe(1);

        // Then its profile saved, which writes its about record back whole, the picture as the host serves it among it.
        await page
          .locator('textarea[name="description"]')
          .fill("Sandwiches on Sundays");
        await page.getByRole("button", { name: "Save the profile" }).click();
        await page
          .locator('form[action="?/profile"] [role="status"]')
          .filter({ hasText: "Saved" })
          .waitFor();

        await expect(about()).resolves.toMatchObject({
          description: "Sandwiches on Sundays",
          avatar
        });
      } finally {
        await context.close();
      }
    }, 120_000);

    it("draws a group's apps for an admin, with what they did as it, and revokes one there", async () => {
      const host = terrariumHost(terrarium, { alice }, "groups");
      const scope = "atproto repo:com.example.post";
      const clientId = loopbackClient(scope, "http://127.0.0.1/callback");
      const tokens = async (): Promise<{
        sessions: Record<string, unknown>[];
        activity: Record<string, unknown>[];
      }> =>
        (
          await host.fetch(
            `/xrpc/org.atgrp.internal.listGroupTokens?group=${club.did}`,
            {
              headers: {
                authorization: `Bearer ${await serviceAuth(host, alice, "org.atgrp.internal.listGroupTokens")}`
              }
            }
          )
        ).json();
      // An app alice signed in as the group, which posts as it.
      const app = await groupSession(host, alice, club.did, scope);
      const posted = await asGroup(host, app, "com.atproto.repo.createRecord", {
        body: {
          repo: club.did,
          collection: "com.example.post",
          record: { $type: "com.example.post", text: "Picnic on Sunday" }
        }
      });

      expect(posted.status).toBe(200);

      const context = await browser.newContext();

      await route(context, terrarium, { unowned: "refuse" });

      try {
        const page = await context.newPage();

        await signInToConsole(
          page,
          GROUP_CONSOLE_URL,
          alice,
          `/g/${club.handle}/settings/apps`
        );

        const shown = await page.locator("body").innerText();

        // The page, not "Something went wrong on the host": the apps acting as the group, the app among them, and what was done as it.
        expect(shown).not.toContain("Something went wrong");
        expect(shown).toContain("Apps acting as the group");
        expect(shown).not.toContain("No apps are signed in as this group");
        expect(shown).toContain("Changes made as the group");
        expect(shown).not.toContain("No changes made as the group yet");

        const revoke = page.getByRole("button", {
          name: `Revoke ${clientId}'s access`
        });

        await revoke.click();

        // Asked to be sure, then revoked: the console's form action, which asks the host.
        const [done] = await Promise.all([
          page.waitForResponse((response) =>
            response.url().includes("?/revoke")
          ),
          page.getByRole("button", { name: "Revoke", exact: true }).click()
        ]);

        expect(done.ok()).toBe(true);
        await revoke.waitFor({ state: "detached" });
      } finally {
        await context.close();
      }

      // The app's grant is ended, its token refused, and the log says alice ended it.
      const after = await tokens();

      expect(
        after.sessions.map((session) => session["clientId"])
      ).not.toContain(clientId);
      expect(after.activity[0]).toMatchObject({
        member: alice.did,
        action: `revoked ${alice.did}'s grant to ${clientId}`
      });
      expect(
        (
          await asGroup(host, app, "com.atproto.repo.createRecord", {
            body: {
              repo: club.did,
              collection: "com.example.post",
              record: { $type: "com.example.post", text: "again" }
            }
          })
        ).status
      ).toBe(401);
    }, 120_000);

    it("adds a steward's recovery key to a group, says whose it is, and takes it off again", async () => {
      const key = await (
        await Secp256k1PrivateKeyExportable.createKeypair()
      ).exportPublicKey("did");
      const lists = async (): Promise<string[]> =>
        (
          await (
            await terrarium.fetch(
              new Request(`https://plc.directory/${club.did}/data`)
            )
          ).json<{ rotationKeys: string[] }>()
        ).rotationKeys;
      const [host] = await lists();
      const context = await browser.newContext();

      await route(context, terrarium, { unowned: "refuse" });

      try {
        const page = await context.newPage();
        const keys = page.locator(".recovery-keys li");

        await signInToConsole(
          page,
          GROUP_CONSOLE_URL,
          alice,
          `/g/${club.handle}/settings/recovery`
        );

        // The host's own key, and not "This host keeps no keys here", which the page says where the host doesn't answer.
        await expect(keys.allInnerTexts()).resolves.toEqual([
          expect.stringContaining("This host")
        ]);
        await page.getByRole("button", { name: "Add a recovery key" }).click();
        await page.getByLabel("A key of yours, as a did:key").fill(key);
        await page
          .locator("#add-key")
          .getByRole("button", { name: "Add", exact: true })
          .click();
        await keys.filter({ hasText: key }).waitFor();
        await expect(keys.allInnerTexts()).resolves.toEqual([
          expect.stringContaining("A steward's, added by"),
          expect.stringContaining("This host")
        ]);
        await expect(lists()).resolves.toEqual([key, host]);

        const steward = keys.filter({ hasText: key });

        await steward.getByRole("button", { name: "Remove" }).first().click();
        // Asked to be sure of.
        await page
          .locator("#unkey-0")
          .getByRole("button", { name: "Remove", exact: true })
          .click();
        await steward.waitFor({ state: "detached" });
        await expect(lists()).resolves.toEqual([host]);
      } finally {
        await context.close();
      }
    }, 120_000);
  }
);
