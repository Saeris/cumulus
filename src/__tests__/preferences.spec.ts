import type { Account } from "@saeris/terrarium";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import { isOver } from "../preferences";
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
 * Bluesky's apps keep an account's preferences (saved feeds, muted words, what to show) at its PDS, not at the AppView, and a Bluesky client signed in as a group asks the group's host for them before it loads any feed: so the host keeps a group's, as the reference does from v0.12.0, read and replaced whole by an app signed in as the group whose scope may call them at the AppView, for a member who still acts as the group anywhere. Acting as the group anywhere is a PDS's full access, so a birth date is set as well, as the reference has it from v0.16.0.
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

const bornYearsAgo = (years: number): Record<string, unknown> => {
  const birth = new Date();

  birth.setUTCFullYear(birth.getUTCFullYear() - years);
  // A day before, so it is past midnight on the birthday whenever this runs.
  birth.setUTCDate(birth.getUTCDate() - 1);

  return {
    $type: "app.bsky.actor.defs#personalDetailsPref",
    birthDate: birth.toISOString()
  };
};

describe("the age a birth date makes someone", () => {
  it.each([
    ["2008-12-22T00:00:00.000Z", "2026-12-21T23:59:59.999Z", false],
    ["2008-12-22T18:00:00.000Z", "2026-12-22T00:00:00.000Z", true],
    ["2008-02-29T12:00:00.000Z", "2026-02-28T23:00:00.000Z", false],
    ["2008-02-29T12:00:00.000Z", "2026-03-01T00:00:00.000Z", true]
  ])("born %s, eighteen at %s: %s", (birth, now, adult) => {
    expect(isOver(new Date(birth), 18, new Date(now))).toBe(adult);
  });
});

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
        // An age, which a PDS works out from a birth date itself: not kept.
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

  it("keeps a birth date, without which Bluesky's apps take whoever is signed in for a child, and says from it how old they are", async () => {
    const app = await groupSession(sandbox, alice, club.did, SCOPE);

    for (const [years, ...over] of [
      [12, false, false, false],
      [15, true, false, false],
      [17, true, true, false],
      [40, true, true, true]
    ] as const) {
      const birth = bornYearsAgo(years);

      // oxlint-disable-next-line eslint/no-await-in-loop -- each in place of the last
      await expect(ask(app, PUT, { preferences: [birth] })).resolves.toEqual({
        status: 200,
        text: ""
      });
      // oxlint-disable-next-line eslint/no-await-in-loop -- as above
      await expect(preferences(app)).resolves.toEqual({
        preferences: [
          birth,
          {
            $type: "app.bsky.actor.defs#declaredAgePref",
            isOverAge13: over[0],
            isOverAge16: over[1],
            isOverAge18: over[2]
          }
        ]
      });
    }

    await ask(app, PUT, { preferences: [SAVED_FEEDS] });
  });

  it("sets no birth date that is no date, nor anything outside Bluesky's own, nor anything unnamed, and keeps what it had", async () => {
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
