// oxlint-disable vitest/valid-title -- each test is titled by the claim it shows, from spec/experimental.ts
import { readFileSync } from "node:fs";
import { join } from "node:path";
import * as TID from "@atcute/tid";
import type { Account } from "@saeris/terrarium";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import { claims as specClaims } from "../../spec/claims";
import { claims, departs, FLAG, TEST } from "../../spec/experimental";
import { groupToken, proven } from "./as-group";
import {
  serviceAuth,
  startSandbox,
  terrariumHost,
  type HostReach,
  type Sandbox
} from "./sandbox";
import {
  admit,
  create,
  makeGroup,
  manage,
  membersOf,
  membership,
  spaceOf,
  update,
  writeAs,
  type Answer,
  type Group,
  type Token
} from "./spec/groups";
import { WORKER } from "./worker-host";

/**
 * An experiment, off unless `EXPERIMENTAL_GROUP_INBOXES` is `true` and no part of the spec (`spec/experimental.ts`, `src/experimental/inboxes.ts`): a group keeps typed inboxes that accounts outside it write in, as a person keeps an inbox for groups' invites, so that two organisations, each with its staff, may ask things of each other privately without either joining the other. Each inbox has a narrow purpose of its own (scheduling on a calendar, applying to join), so abuse of one reaches no further. Shown end to end, in a sandbox: this suite's own host with the experiment on, and a host of Terrarium's own, the same bundle, with it off.
 */

const ROOT = join(import.meta.dirname, "../..");

/** A test's title: the experiment's claim it shows, by its id, then its words. */
const claim = (id: string): string => {
  const found = claims.find((each) => each.id === id);

  if (found === undefined) {
    throw new Error(`${id} is no claim of spec/experimental.ts`);
  }

  return `${id}: ${found.says}`;
};

describe("the experiment's register", () => {
  const source = readFileSync(join(ROOT, TEST), "utf8");
  const shown = [...source.matchAll(/\bit\(\s*claim\(\s*"(?<id>[^"]+)"/gu)].map(
    (match) => match.groups?.["id"] ?? ""
  );

  it.each(claims)(
    "$id is shown by one test, in the file it names",
    ({ id }) => {
      expect(shown.filter((each) => each === id)).toEqual([id]);
    }
  );

  it("departs only from claims the spec's register has, and says how", () => {
    expect(
      departs.filter(
        ({ claim: id, how }) =>
          !specClaims.some((each) => each.id === id) || how.trim() === ""
      )
    ).toEqual([]);
  });
});

const POLICY = "org.atgrp.policy";
/** A venue's inbox for scheduling on its calendar, and what it takes. */
const CALENDAR = "com.example.calendar.inbox";
const REQUEST = "com.example.calendar.request";
/** What the venue's staff write in it as the venue. */
const NOTE = "com.example.calendar.note";
/** A venue's inbox for applying to join its community, and what it takes. */
const APPLICATIONS = "com.example.community.applications";
const APPLICATION = "com.example.community.application";

const SET = "/experimental/inboxes/set";
const CLOSE = "/experimental/inboxes/close";
const LIST = "/experimental/inboxes";

/** Fails the setting up of the file unless `answer` is a success. */
const ok = (what: string, { status, body }: Answer): void => {
  if (status !== 200) {
    throw new Error(`${what} refused: ${JSON.stringify(body)}`);
  }
};

/** One of the experiment's routes at `host`, asked with `body` as the group with `token`: its answer. */
const route = async (
  host: HostReach,
  token: Token,
  path: string,
  body: unknown
): Promise<Answer> => {
  const response = await proven(host, token.key, path, {
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
    token: token.token
  });

  return {
    status: response.status,
    body: await response.json<Record<string, unknown>>()
  };
};

/** The digest of a repo that holds something, as a repo host tells it. */
const HOLDING = {
  $bytes: Buffer.alloc(32, 7).toString("base64").replace(/[=]+$/u, "")
};

/** `notifyRepoUpdate` of a write of `who`'s in `space`, as their own PDS sends it to the space's authority at `host`: the answer. */
const notify = async (
  host: HostReach,
  who: Account,
  space: string
): Promise<Answer> => {
  const authority = space.split("/")[1] ?? "";
  const response = await host.fetch(
    "/xrpc/com.atproto.space.notifyRepoUpdate",
    {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${await serviceAuth(host, who, "com.atproto.space.notifyRepoUpdate", authority)}`
      },
      body: JSON.stringify({
        space,
        repo: who.did,
        repoRev: TID.now(),
        data: HOLDING
      })
    }
  );

  return {
    status: response.status,
    body: await response.json<Record<string, unknown>>()
  };
};

describe("a group's inboxes, an experiment", () => {
  let sandbox: Sandbox;
  let plain: HostReach;
  let alice: Account;
  let bob: Account;
  let carol: Account;
  let dave: Account;
  let venue: Group;
  let calendar: string;
  let applications: string;

  /** The inboxes the group `did` advertises, as anyone lists them at `host`. */
  const listed = async (did: string, host: HostReach = sandbox) =>
    (await host.fetch(`${LIST}?group=${did}`)).json();

  /** `path` asked with `body` as the venue, with a token Alice, its founder, buys for `space`. */
  const asAlice = async (
    space: string,
    path: string,
    body: unknown
  ): Promise<Answer> =>
    route(
      sandbox,
      await groupToken(sandbox, alice, venue.did, space),
      path,
      body
    );

  beforeAll(async () => {
    sandbox = await startSandbox({
      accounts: ["alice", "bob", "carol", "dave"],
      vars: { [FLAG]: "true" },
      // The same host, as Terrarium runs a Worker, with the experiment off.
      groupHost: [{ name: "plain", worker: WORKER }]
    });
    plain = terrariumHost(sandbox.terrarium, sandbox.accounts, "plain");
    alice = sandbox.accounts["alice"]!;
    bob = sandbox.accounts["bob"]!;
    carol = sandbox.accounts["carol"]!;
    dave = sandbox.accounts["dave"]!;
    venue = await makeGroup(sandbox, "alice", "venue");
    calendar = spaceOf(venue.did, CALENDAR);
    applications = spaceOf(venue.did, APPLICATIONS);

    // The venue's bookers, Bob among them; Carol is a member and no more.
    ok(
      "the booker role",
      await writeAs(sandbox, alice, venue.did, membersOf(venue.did), [
        create("org.atgrp.role", "booker", { displayName: "Booker" })
      ])
    );
    await admit(sandbox, alice, venue.did, [bob], ["member", "booker"]);
    await admit(sandbox, alice, venue.did, [carol]);

    // Its calendar inbox, which its admins and bookers read, its bookers writing notes there as the venue; its applications inbox, which its admins alone read. Each is an ordinary space under an org.atgrp.policy.
    ok(
      "the calendar inbox",
      await manage(
        sandbox,
        alice,
        venue.did,
        calendar,
        "com.atproto.space.createSpace",
        {
          spaceType: CALENDAR,
          skey: "self",
          policy: {
            $type: POLICY,
            grants: [
              { role: "admin", read: true },
              {
                role: "booker",
                read: true,
                permissions: [`space:${CALENDAR}?collection=${NOTE}`]
              }
            ]
          }
        }
      )
    );
    ok(
      "the applications inbox",
      await manage(
        sandbox,
        alice,
        venue.did,
        applications,
        "com.atproto.space.createSpace",
        {
          spaceType: APPLICATIONS,
          skey: "self",
          policy: { $type: POLICY, grants: [{ role: "admin", read: true }] }
        }
      )
    );

    // Alice makes each an inbox: the calendar's advertised, the applications' not.
    ok(
      "opening the calendar inbox",
      await asAlice(calendar, SET, {
        space: calendar,
        collections: [REQUEST],
        advertised: true
      })
    );
    ok(
      "opening the applications inbox",
      await asAlice(applications, SET, {
        space: applications,
        collections: [APPLICATION]
      })
    );
  }, 180_000);

  afterAll(async () => {
    await sandbox.dispose();
  });

  it(claim("inboxes.admin-level"), async () => {
    const settings = { space: calendar, collections: [REQUEST] };

    // Bob's session writes notes as the venue in its calendar inbox, but may not change the space: it changes no inbox, nor ends one.
    const bobs = await groupToken(sandbox, bob, venue.did, calendar);

    for (const [path, body] of [
      [SET, settings],
      [CLOSE, { space: calendar }]
    ] as const) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each route in turn
      await expect(route(sandbox, bobs, path, body)).resolves.toMatchObject({
        status: 403,
        body: { error: "ScopeMissing" }
      });
    }

    // Nor does Alice's session for another space reach this one.
    await expect(
      route(
        sandbox,
        await groupToken(sandbox, alice, venue.did, membersOf(venue.did)),
        SET,
        settings
      )
    ).resolves.toMatchObject({ status: 403, body: { error: "ScopeMissing" } });

    // Carol is given a session that may change it while her roles may; once they may not, it changes nothing, as her roles are asked again at each change.
    const keeper = `space:${CALENDAR}?manage=update`;

    ok(
      "the keeper role",
      await writeAs(sandbox, alice, venue.did, membersOf(venue.did), [
        create("org.atgrp.role", "keeper", { permissions: [keeper] }),
        update(
          "org.atgrp.membership",
          carol.did,
          membership(["member", "keeper"])
        )
      ])
    );

    const carols = await groupToken(sandbox, carol, venue.did, calendar);

    expect(carols.scope).toContain("manage=update");
    ok(
      "Carol's keeper role taken away",
      await writeAs(sandbox, alice, venue.did, membersOf(venue.did), [
        update("org.atgrp.membership", carol.did, membership(["member"]))
      ])
    );
    await expect(route(sandbox, carols, SET, settings)).resolves.toEqual({
      status: 403,
      body: {
        error: "NotAuthorized",
        message: "no role of yours may change this space"
      }
    });

    // Through all of it, the inbox is as Alice opened it.
    await expect(listed(venue.did)).resolves.toEqual({
      inboxes: [
        { space: calendar, spaceType: CALENDAR, collections: [REQUEST] }
      ]
    });

    // The meta and members spaces are never inboxes, even to an admin.
    await expect(
      asAlice(membersOf(venue.did), SET, {
        space: membersOf(venue.did),
        collections: [REQUEST]
      })
    ).resolves.toMatchObject({ status: 400 });
  });

  it(claim("inboxes.advertised-only"), async () => {
    // Anyone, signed out, finds the calendar inbox the venue advertises and what it takes; of its applications inbox, which it does not, nothing.
    const advertised = {
      space: calendar,
      spaceType: CALENDAR,
      collections: [REQUEST]
    };

    await expect(listed(venue.did)).resolves.toEqual({
      inboxes: [advertised]
    });
    await expect(listed(venue.handle)).resolves.toEqual({
      inboxes: [advertised]
    });

    // Advertised, it is listed; no longer advertised, it is not.
    const opened = { space: applications, collections: [APPLICATION] };

    ok(
      "advertising applications",
      await asAlice(applications, SET, { ...opened, advertised: true })
    );
    await expect(listed(venue.did)).resolves.toEqual({
      inboxes: [
        advertised,
        {
          space: applications,
          spaceType: APPLICATIONS,
          collections: [APPLICATION]
        }
      ].toSorted((a, b) => (a.space < b.space ? -1 : 1))
    });
    ok(
      "no longer advertising applications",
      await asAlice(applications, SET, opened)
    );
    await expect(listed(venue.did)).resolves.toEqual({
      inboxes: [advertised]
    });

    // Closed, an advertised inbox is listed no more.
    ok(
      "closing the calendar inbox",
      await asAlice(calendar, CLOSE, { space: calendar })
    );
    await expect(listed(venue.did)).resolves.toEqual({ inboxes: [] });
    ok(
      "opening the calendar inbox again",
      await asAlice(calendar, SET, {
        space: calendar,
        collections: [REQUEST],
        advertised: true
      })
    );
  });

  it(claim("inboxes.off-by-default"), async () => {
    // A group on the host with the experiment off, and a space of the calendar inbox's type.
    const quiet = await makeGroup(plain, "alice", "quiet");
    const space = spaceOf(quiet.did, CALENDAR);

    ok(
      "the quiet group's calendar space",
      await manage(
        plain,
        alice,
        quiet.did,
        space,
        "com.atproto.space.createSpace",
        {
          spaceType: CALENDAR,
          skey: "self",
          policy: { $type: POLICY, grants: [{ role: "admin", read: true }] }
        }
      )
    );

    // Each of the experiment's routes answers as a path the host never had, signed out or as the group, its admin's session in hand.
    const never = await plain.fetch("/experimental/never");
    const absent = { status: 404, text: await never.text() };
    const alices = await groupToken(plain, alice, quiet.did, space);
    const asked = [
      await plain.fetch(`${LIST}?group=${quiet.did}`),
      ...(await Promise.all(
        [SET, CLOSE].map(async (path) =>
          proven(plain, alices.key, path, {
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ space, collections: [REQUEST] }),
            token: alices.token
          })
        )
      ))
    ];

    expect(never.status).toBe(404);

    for (const response of asked) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each answer's body in turn
      expect({ status: response.status, text: await response.text() }).toEqual(
        absent
      );
    }

    // And the space takes no word of a write of Dave's, who is no member, as before.
    await expect(notify(plain, dave, space)).resolves.toEqual({
      status: 403,
      body: {
        error: "Forbidden",
        message: "the repo may not write in this space"
      }
    });
  });
});
