import type { Account } from "@saeris/terrarium";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import { proven } from "./as-group";
import { groupSession } from "./oauth-app";
import { startSandbox, type Sandbox } from "./sandbox";
import {
  admit,
  makeGroup,
  membersOf,
  writeAs,
  type Group
} from "./spec/groups";

/**
 * Bluesky's apps keep an account's preferences (saved feeds, muted words, what to show) at its PDS, not at the AppView, and a Bluesky client signed in as a group asks the group's host for them before it loads any feed: so the host keeps a group's, as the reference does from v0.12.0, read and replaced whole by an app signed in as the group whose scope may call them at the AppView, for a member who still acts as the group anywhere. None acting as a group has a PDS's full access, so a birth date is never set.
 */

const APPVIEW = "did:web:api.bsky.app#bsky_appview";
const GET = "app.bsky.actor.getPreferences";
const PUT = "app.bsky.actor.putPreferences";
const SCOPE = `atproto rpc:${GET}?aud=${encodeURIComponent(APPVIEW)} rpc:${PUT}?aud=${encodeURIComponent(APPVIEW)}`;

const SAVED_FEEDS = {
  $type: "app.bsky.actor.defs#savedFeedsPrefV2",
  items: [
    {
      id: "3l6ovcmm2vd2j",
      type: "timeline",
      value: "following",
      pinned: true
    }
  ]
};

describe("a group's preferences in Bluesky's apps", () => {
  let sandbox: Sandbox;
  let alice: Account;
  let bob: Account;
  let club: Group;

  beforeAll(async () => {
    sandbox = await startSandbox({ accounts: ["alice", "bob"] });
    alice = sandbox.accounts["alice"]!;
    bob = sandbox.accounts["bob"]!;
    club = await makeGroup(sandbox, "alice", "club");
    await admit(sandbox, alice, club.did, [bob], ["member", "admin"]);
  }, 120_000);

  afterAll(async () => {
    await sandbox?.dispose();
  });

  type Session = Awaited<ReturnType<typeof groupSession>>;

  /** `lxm` asked as the club with `session`, sent through a PDS to the AppView as a Bluesky client sends it (`atproto-proxy`), unless `proxy` says otherwise. */
  const ask = async (
    session: Session,
    lxm: string,
    body?: unknown,
    proxy: string | undefined = APPVIEW
  ): Promise<{ status: number; text: string }> => {
    const response = await proven(sandbox, session.key, `/xrpc/${lxm}`, {
      method: body === undefined ? "GET" : "POST",
      headers: {
        ...(proxy !== undefined && { "atproto-proxy": proxy }),
        ...(body !== undefined && { "content-type": "application/json" })
      },
      ...(body !== undefined && { body: JSON.stringify(body) }),
      token: session.token
    });

    return { status: response.status, text: await response.text() };
  };
  const preferences = async (session: Session): Promise<unknown> =>
    JSON.parse((await ask(session, GET)).text) as unknown;

  it("keeps them whole as an app puts them, and gives them back in order, with or without naming the AppView", async () => {
    const app = await groupSession(sandbox, alice, club.did, SCOPE);

    await expect(preferences(app)).resolves.toEqual({ preferences: [] });

    const put = await ask(app, PUT, {
      preferences: [
        SAVED_FEEDS,
        { $type: "app.bsky.actor.defs#adultContentPref", enabled: false },
        // An age a PDS works out from a birth date: not kept.
        { $type: "app.bsky.actor.defs#declaredAgePref", isOverAge18: true }
      ]
    });

    // Nothing, as atproto's PDS answers a procedure with no output.
    expect(put).toEqual({ status: 200, text: "" });
    await expect(preferences(app)).resolves.toEqual({
      preferences: [
        SAVED_FEEDS,
        { $type: "app.bsky.actor.defs#adultContentPref", enabled: false }
      ]
    });
    expect(
      JSON.parse((await ask(app, GET, undefined, undefined)).text)
    ).toMatchObject({ preferences: [SAVED_FEEDS, expect.anything()] });

    // Replaced whole.
    await ask(app, PUT, { preferences: [SAVED_FEEDS] });
    await expect(preferences(app)).resolves.toEqual({
      preferences: [SAVED_FEEDS]
    });
  });

  it("sets no birth date, nor anything outside Bluesky's own, nor anything unnamed, and keeps what it had", async () => {
    const app = await groupSession(sandbox, alice, club.did, SCOPE);

    for (const preference of [
      {
        $type: "app.bsky.actor.defs#personalDetailsPref",
        birthDate: "2000-01-01"
      },
      { $type: "com.example.pref", on: true },
      { on: true }
    ]) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- one refusal at a time
      const refused = await ask(app, PUT, { preferences: [preference] });

      expect(refused.status).toBe(400);
      expect(JSON.parse(refused.text)).toMatchObject({
        error: "InvalidRequest"
      });
    }

    await expect(preferences(app)).resolves.toEqual({
      preferences: [SAVED_FEEDS]
    });
  });

  it("answers only an app whose scope may call them at the AppView, for a member who still acts as the group anywhere", async () => {
    const reader = await groupSession(
      sandbox,
      alice,
      club.did,
      `atproto rpc:${GET}?aud=${encodeURIComponent(APPVIEW)}`
    );

    await expect(
      ask(reader, PUT, { preferences: [] }).then(({ status, text }) => ({
        status,
        error: (JSON.parse(text) as { error: string }).error
      }))
    ).resolves.toEqual({ status: 403, error: "ScopeMissing" });

    // Another service's preferences are its own: this host sends nothing on.
    expect(
      (await ask(reader, GET, undefined, "did:web:elsewhere.test#bsky_chat"))
        .status
    ).toBe(501);

    // Bob, an admin when his app was signed in, no longer acts as the club once he is only a member.
    const bobs = await groupSession(sandbox, bob, club.did, SCOPE);

    expect((await ask(bobs, GET)).status).toBe(200);

    const demoted = await writeAs(
      sandbox,
      alice,
      club.did,
      membersOf(club.did),
      [
        {
          $type: "com.atproto.space.applyWrites#update",
          collection: "org.atgrp.membership",
          rkey: bob.did,
          value: {
            $type: "org.atgrp.membership",
            roles: ["member"],
            createdAt: new Date().toISOString()
          }
        }
      ]
    );

    expect(demoted.status).toBe(200);
    expect((await ask(bobs, GET)).status).toBe(403);
  });
});
