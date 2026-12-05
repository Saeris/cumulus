// oxlint-disable vitest/valid-title -- each test is titled by the claim it shows, from spec/experimental.ts
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { P256PrivateKeyExportable } from "@atcute/crypto";
import * as TID from "@atcute/tid";
import type { Account } from "@saeris/terrarium";
import * as valicon from "@saeris/valicon";
import * as v from "valibot";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import { claims as specClaims } from "../../spec/claims";
import { claims, departs, FLAG, LEXICONS, TEST } from "../../spec/experimental";
import { WRITERS_AT_MOST, WRITES_AT_MOST } from "../experimental/inboxes";
import { asGroup, groupToken, proven, type Prover } from "./as-group";
import { readLexicons } from "./spec/lexicons";
import { approve, asMember, exchange, loopbackClient, push } from "./oauth-app";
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
  eventually,
  fromPds,
  inboxOf,
  makeGroup,
  makeInbox,
  manage,
  mayRead,
  membersOf,
  membership,
  metaOf,
  readRepo,
  spaceOf,
  update,
  writeAs,
  writeOwn,
  writers,
  type Answer,
  type Group,
  type Token
} from "./spec/groups";
import { WORKER } from "./worker-host";

/**
 * An experiment, off unless `EXPERIMENTAL_GROUP_INBOXES` is `true` and no part of the spec (`spec/experimental.ts`, `src/experimental/inboxes.ts`): a group keeps typed inboxes that accounts outside it write in, as a person keeps an inbox for groups' invites, so that two organisations, each with its staff, may ask things of each other privately without either joining the other. Each inbox has a narrow purpose of its own (scheduling on a calendar, applying to join), so abuse of one reaches no further. Shown end to end, in a sandbox: this suite's own host with the experiment on, and two hosts of Terrarium's own, the same bundle, one with it on (another organisation's host) and one with it off.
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

/** The experiment's methods, in its test namespace: `cumulus.test` as a domain, under `.test`, which nobody can register (RFC 6761), so no lexicon anyone publishes can be named so. */
const PUT = "test.cumulus.inbox.putInbox";
const CLOSE = "test.cumulus.inbox.closeInbox";
const LIST = "test.cumulus.inbox.listAdvertised";

/** The experiment's lexicons, read from disk as the spec's are, so a file added there is seen without anyone listing it. */
const ours = () => readLexicons(join(ROOT, LEXICONS));

/** The method `nsid` as Valicon compiles the experiment's lexicons, as the host compiles its own. */
const methodOf = (
  nsid: string
): Extract<valicon.XrpcDefinition, { type: "query" | "procedure" }> => {
  const def = valicon.compileLexicons(
    [...ours().values()].map(({ doc }) => doc)
  )[nsid]?.["main"];

  if (
    def?.kind !== "definition" ||
    (def.type !== "query" && def.type !== "procedure")
  ) {
    throw new Error(`no method lexicon for ${nsid}`);
  }

  return def;
};

/** Whether `answer`, `nsid`'s, is as its lexicon describes: a success, with the output it describes, or a refusal it names. */
const asDescribed = (nsid: string, { status, body }: Answer): boolean => {
  const def = methodOf(nsid);

  return status === 200
    ? def.output?.schema !== undefined && v.is(def.output.schema, body)
    : (def.errors ?? []).some(({ name }) => name === body["error"]);
};

/** A refusal of input its lexicon does not describe, saying `where` it is wrong, then what. */
const refusedAt = (where: string) => ({
  status: 400,
  body: {
    error: "InvalidRequest",
    message: expect.stringMatching(new RegExp(`^${where} \\S`, "u")) as unknown
  }
});

/** Whether `one`, part of a lexicon document, says what it is. */
const described = (one: unknown): boolean =>
  typeof one === "object" &&
  one !== null &&
  String(Reflect.get(one, "description") ?? "").trim() !== "";

/** Where `node`, part of a lexicon document at `at`, leaves something undescribed: a property of an object or of parameters, or an error it names. */
const undescribed = (node: unknown, at: string): string[] => {
  if (typeof node !== "object" || node === null) {
    return [];
  }

  const named = (key: string): [string, unknown][] => {
    const part: unknown = Reflect.get(node, key);

    return typeof part === "object" && part !== null
      ? Object.entries(part)
      : [];
  };

  return [
    ...named("properties").flatMap(([name, one]) =>
      described(one) ? [] : [`${at}/properties/${name}`]
    ),
    ...named("errors").flatMap(([index, one]) =>
      described(one) ? [] : [`${at}/errors/${index}`]
    ),
    ...Object.entries(node).flatMap(([key, one]) =>
      undescribed(one, `${at}/${key}`)
    )
  ];
};

/** A method's lexicon is what an app is built from: where it isn't valid, or leaves something unsaid, an app can't be written to it without reading cumulus's code. */
describe("the experiment's lexicons", () => {
  it("are its three methods' documents, each at the path its NSID names, in the test namespace", () => {
    const read = ours();

    // Read in the order of their paths.
    expect([...read].map(([nsid, { path }]) => [nsid, path])).toEqual([
      [CLOSE, "test/cumulus/inbox/closeInbox.json"],
      [LIST, "test/cumulus/inbox/listAdvertised.json"],
      [PUT, "test/cumulus/inbox/putInbox.json"]
    ]);

    for (const nsid of read.keys()) {
      expect(v.is(v.pipe(v.string(), valicon.nsid()), nsid)).toBe(true);
    }
  });

  it("compile by Valicon, as the host's own do, each method of its kind", () => {
    expect(
      Object.fromEntries(
        [PUT, CLOSE, LIST].map((nsid) => [nsid, methodOf(nsid).type])
      )
    ).toEqual({ [PUT]: "procedure", [CLOSE]: "procedure", [LIST]: "query" });
  });

  it("describe every definition, everything each takes and gives, and every error each names", () => {
    const read = ours();

    expect(
      [...read].flatMap(([nsid, { doc }]) => [
        ...Object.entries(doc.defs).flatMap(([name, def]) =>
          described(def) ? [] : [`${nsid}#${name}`]
        ),
        ...undescribed(doc.defs, nsid)
      ])
    ).toEqual([]);
  });
});

const POLICY = "org.atgrp.policy";
/** A venue's inbox for scheduling on its calendar, and what it takes. */
const CALENDAR = "com.example.calendar.inbox";
const REQUEST = "com.example.calendar.request";
/** What a calendar inbox of someone else's takes from the venue, its answer. */
const ANSWER = "com.example.calendar.answer";
/** What the venue's staff write in it as the venue. */
const NOTE = "com.example.calendar.note";
/** What a calendar inbox of someone else's takes from the venue, its private decline. */
const DECLINE = "com.example.calendar.decline";
/** Declining as the venue in anyone's calendar inbox, and nothing more. */
const DECLINING = `space:${CALENDAR}?authority=*&collection=${DECLINE}&action=create`;
/** What the venue's schedulers may do as the venue, and what its calendar app asks for: decline in anyone's calendar inbox, and read back the venue's own records there, to know which requests it has answered. */
const SCHEDULING = `space:${CALENDAR}?authority=*&collection=${DECLINE}&action=read_self&action=create`;
/** A venue's inbox for applying to join its community, and what it takes. */
const APPLICATIONS = "com.example.community.applications";
const APPLICATION = "com.example.community.application";

/** Fails the setting up of the file unless `answer` is a success. */
const ok = (what: string, { status, body }: Answer): void => {
  if (status !== 200) {
    throw new Error(`${what} refused: ${JSON.stringify(body)}`);
  }
};

/** `nsid` asked at `host` by nobody: a POST of `body` as JSON, or a GET with `params`. Its answer. */
const signedOut = async (
  host: HostReach,
  nsid: string,
  { body, params }: { body?: unknown; params?: Record<string, string> }
): Promise<Answer> => {
  const response =
    body === undefined
      ? await host.fetch(
          `/xrpc/${nsid}?${new URLSearchParams(params).toString()}`
        )
      : await host.fetch(`/xrpc/${nsid}`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(body)
        });

  return {
    status: response.status,
    body: await response.json<Record<string, unknown>>()
  };
};

/** An app on this machine signed in as a group: its session, as `asGroup` takes it; the scope it was given; and the group as the approval page showed it to the member who approved it. */
interface SignedIn {
  readonly token: string;
  readonly key: Prover;
  readonly scope: string;
  readonly offered: Record<string, unknown>;
}

/** Where the app comes back to. */
const CALLBACK = "http://127.0.0.1/callback";

/** An app on this machine signs in as `group` at `host`, asking for `scope`, approved by `member` with their own service auth, as `oauth.spec.ts`'s app does: what it got. */
const signIn = async (
  host: HostReach,
  member: Account,
  group: string,
  scope = `atproto ${SCHEDULING}`
): Promise<SignedIn> => {
  const app = loopbackClient(scope, CALLBACK);
  const started = await push(host, app, {
    redirect_uri: CALLBACK,
    scope,
    login_hint: group
  });
  const shown = await asMember(
    host,
    member,
    "org.atgrp.internal.getAuthorization",
    { params: { requestUri: started.requestUri } }
  );
  const back = await approve(host, member, started.requestUri, group);
  const tokens = await exchange(host, started, back, {
    client_id: app,
    redirect_uri: CALLBACK
  });

  if (tokens.status !== 200) {
    throw new Error(`no session: ${JSON.stringify(tokens.body)}`);
  }

  // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- getAuthorization's groups, the one the app named
  const [offered = {}] = shown.body["groups"] as Record<string, unknown>[];

  return {
    token: String(tokens.body["access_token"]),
    key: started.key,
    scope: String(tokens.body["scope"]),
    offered
  };
};

/** The digest of a repo that holds something, as a repo host tells it. */
const HOLDING_BYTES = Buffer.alloc(32, 7);
const HOLDING = {
  $bytes: HOLDING_BYTES.toString("base64").replace(/[=]+$/u, "")
};
/** The digest of an empty repo: one whose records are all deleted. */
const EMPTY_BYTES = Buffer.from(
  "5aAKqZkayKXuMQmETYSlVYO9IFcq0//NQnkvPDaxg60",
  "base64"
);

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
  let other: HostReach;
  let plain: HostReach;
  let alice: Account;
  let bob: Account;
  let carol: Account;
  let dave: Account;
  let pat: Account;
  let rita: Account;
  let venue: Group;
  let calendar: string;
  let applications: string;

  /** The inboxes the group `did` advertises, as anyone lists them at `host`. */
  const listed = async (did: string, host: HostReach = sandbox) =>
    (await host.fetch(`/xrpc/${LIST}?group=${did}`)).json();

  /** The procedure `nsid` asked with `body` as the venue, with a token Alice, its founder, buys for `space`. */
  const asAlice = async (
    space: string,
    nsid: string,
    body: unknown
  ): Promise<Answer> =>
    asGroup(sandbox, await groupToken(sandbox, alice, venue.did, space), nsid, {
      body
    });

  /** A space of the calendar inbox's type at `skey`, which only the venue's admins read, made an inbox that takes anyone by Alice. */
  const openInbox = async (skey: string): Promise<string> => {
    const space = spaceOf(venue.did, CALENDAR, skey);

    ok(
      `the ${skey} space`,
      await manage(
        sandbox,
        alice,
        venue.did,
        space,
        "com.atproto.space.createSpace",
        {
          spaceType: CALENDAR,
          skey,
          policy: { $type: POLICY, grants: [{ role: "admin", read: true }] }
        }
      )
    );
    ok(
      `opening the ${skey} inbox`,
      await asAlice(space, PUT, { space, collections: [REQUEST] })
    );

    return space;
  };

  /** Word of a write of `repo`'s in `space`, its digest `data`, given the venue's object as the host gives it once the repo's own PDS has proved who it is: its answer. */
  const told = async (
    space: string,
    repo: string,
    data: Buffer = HOLDING_BYTES
  ): Promise<unknown> =>
    sandbox.call(
      "GROUP",
      venue.did,
      "notifyRepoUpdate",
      space,
      repo,
      TID.now(),
      new Uint8Array(data)
    );

  beforeAll(async () => {
    sandbox = await startSandbox({
      accounts: ["alice", "bob", "carol", "dave", "pat", "vic"],
      reference: ["rita"],
      vars: { [FLAG]: "true" },
      // The same host twice more, as Terrarium runs a Worker: with the experiment on, for a second organisation, and off.
      groupHost: [
        { name: "groups", worker: { ...WORKER, vars: { [FLAG]: "true" } } },
        { name: "plain", worker: WORKER }
      ]
    });
    other = terrariumHost(sandbox.terrarium, sandbox.accounts, "groups");
    plain = terrariumHost(sandbox.terrarium, sandbox.accounts, "plain");
    alice = sandbox.accounts["alice"]!;
    bob = sandbox.accounts["bob"]!;
    carol = sandbox.accounts["carol"]!;
    dave = sandbox.accounts["dave"]!;
    pat = sandbox.accounts["pat"]!;
    rita = sandbox.accounts["rita"]!;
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
      await asAlice(calendar, PUT, {
        space: calendar,
        collections: [REQUEST],
        advertised: true
      })
    );
    ok(
      "opening the applications inbox",
      await asAlice(applications, PUT, {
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

    for (const [nsid, body] of [
      [PUT, settings],
      [CLOSE, { space: calendar }]
    ] as const) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each method in turn
      await expect(
        asGroup(sandbox, bobs, nsid, { body })
      ).resolves.toMatchObject({
        status: 403,
        body: { error: "ScopeMissing" }
      });
    }

    // Nor does Alice's session for another space reach this one.
    await expect(
      asGroup(
        sandbox,
        await groupToken(sandbox, alice, venue.did, membersOf(venue.did)),
        PUT,
        { body: settings }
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
    await expect(
      asGroup(sandbox, carols, PUT, { body: settings })
    ).resolves.toEqual({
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
      asAlice(membersOf(venue.did), PUT, {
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
      await asAlice(applications, PUT, { ...opened, advertised: true })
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
      await asAlice(applications, PUT, opened)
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
      await asAlice(calendar, PUT, {
        space: calendar,
        collections: [REQUEST],
        advertised: true
      })
    );
  });

  /** Everything built for atproto reaches a host's methods by `/xrpc/` (a reverse proxy sends the host nothing else of the kind), and knows a method a host lacks by its `MethodNotImplemented`: so an app can call the experiment, or learn that a host hasn't it, only through methods an app can be written to from their lexicons. */
  it(claim("inboxes.methods"), async () => {
    const space = spaceOf(venue.did, CALENDAR, "methods");

    ok(
      "the methods space",
      await manage(
        sandbox,
        alice,
        venue.did,
        space,
        "com.atproto.space.createSpace",
        {
          spaceType: CALENDAR,
          skey: "methods",
          policy: { $type: POLICY, grants: [{ role: "admin", read: true }] }
        }
      )
    );

    // An app Alice signs in as the venue, asking to change spaces of the calendar inbox's type and nothing more, no `rpc:` permission among it, opens the space as an inbox, finds it listed, and closes it, each answer as its method's lexicon describes it.
    const app = await signIn(
      sandbox,
      alice,
      venue.did,
      `atproto space:${CALENDAR}?manage=update`
    );
    const put = await asGroup(sandbox, app, PUT, {
      body: { space, collections: [REQUEST], advertised: true }
    });
    const list = await signedOut(sandbox, LIST, {
      params: { group: venue.did }
    });
    const close = await asGroup(sandbox, app, CLOSE, { body: { space } });

    expect(app.scope).not.toContain("rpc:");
    expect([put, list, close].map(({ status }) => status)).toEqual([
      200, 200, 200
    ]);
    expect(list.body["inboxes"]).toContainEqual({
      space,
      spaceType: CALENDAR,
      collections: [REQUEST]
    });
    expect({
      [PUT]: asDescribed(PUT, put),
      [LIST]: asDescribed(LIST, list),
      [CLOSE]: asDescribed(CLOSE, close)
    }).toEqual({ [PUT]: true, [LIST]: true, [CLOSE]: true });

    // Each refuses with an error its lexicon names: a space the venue hasn't, one of a type the app's scope may not change, a group the host hasn't.
    const nowhere = spaceOf(venue.did, CALENDAR, "nowhere");
    const refused = [
      [
        PUT,
        await asGroup(sandbox, app, PUT, {
          body: { space: nowhere, collections: [REQUEST] }
        })
      ],
      [CLOSE, await asGroup(sandbox, app, CLOSE, { body: { space: nowhere } })],
      [
        PUT,
        await asGroup(sandbox, app, PUT, {
          body: { space: applications, collections: [APPLICATION] }
        })
      ],
      [
        LIST,
        await signedOut(sandbox, LIST, {
          params: { group: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa" }
        })
      ]
    ] as const;

    expect(
      refused.map(([nsid, answer]) => [
        nsid,
        answer.body["error"],
        asDescribed(nsid, answer)
      ])
    ).toEqual([
      [PUT, "SpaceNotFound", true],
      [CLOSE, "SpaceNotFound", true],
      [PUT, "ScopeMissing", true],
      [LIST, "RepoNotFound", true]
    ]);

    // The plain routes it was once called by are gone, with it on: each answers as a path the host never had.
    const never = await sandbox.fetch("/never");
    const gone = { status: never.status, text: await never.text() };

    expect(gone.status).toBe(404);

    for (const [path, method] of [
      ["/experimental/inboxes/set", "POST"],
      ["/experimental/inboxes/close", "POST"],
      [`/experimental/inboxes?group=${venue.did}`, "GET"]
    ] as const) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each route in turn
      const response = await sandbox.fetch(path, { method });

      // oxlint-disable-next-line eslint/no-await-in-loop -- as above
      expect({ status: response.status, text: await response.text() }).toEqual(
        gone
      );
    }
  });

  /** An app is written to a method's lexicon: input it doesn't describe is the app's mistake, told as one, before the host spends anything on who calls. */
  it(claim("inboxes.methods-input"), async () => {
    const settings = { space: calendar, collections: [REQUEST] };

    // Each sent by nobody, with no token at all.
    for (const [nsid, body, where] of [
      [PUT, { space: calendar }, "Input/collections"],
      [PUT, { ...settings, collections: [] }, "Input/collections"],
      [PUT, { ...settings, collections: ["a request"] }, "Input/collections/0"],
      [PUT, { ...settings, space: "the calendar" }, "Input/space"],
      [PUT, { ...settings, writers: ["pat"] }, "Input/writers/0"],
      [PUT, { ...settings, blocked: ["dave"] }, "Input/blocked/0"],
      [PUT, { ...settings, advertised: "yes" }, "Input/advertised"],
      [CLOSE, {}, "Input/space"],
      [CLOSE, { space: `at://${venue.did}/${CALENDAR}/self` }, "Input/space"]
    ] as const) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each input in turn
      await expect(signedOut(sandbox, nsid, { body })).resolves.toMatchObject(
        refusedAt(where)
      );
    }

    await expect(signedOut(sandbox, LIST, {})).resolves.toEqual({
      status: 400,
      body: {
        error: "InvalidRequest",
        message: 'Error: Params must have the property "group"'
      }
    });
    await expect(
      signedOut(sandbox, LIST, { params: { group: "not a handle" } })
    ).resolves.toMatchObject(refusedAt("Params/group"));

    // Input as the lexicon describes it goes on to ask who calls: here, nobody.
    await expect(
      signedOut(sandbox, PUT, { body: settings })
    ).resolves.toMatchObject({ status: 401, body: { error: "AuthMissing" } });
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

    // Each of the experiment's methods answers exactly as a method the host never had, so nobody can tell from outside that the experiment exists: asked by either HTTP method, signed out or as the group with its admin's session in hand, its status, its type and every byte of its body are an unknown method's.
    const alices = await groupToken(plain, alice, quiet.did, space);
    /** `nsid` asked at `host` by `method`, signed out or with `session`: its status, type and body as sent. */
    const asked = async (
      host: HostReach,
      nsid: string,
      method: string,
      session?: Token
    ): Promise<Record<string, unknown>> => {
      const path =
        method === "GET" ? `/xrpc/${nsid}?group=${quiet.did}` : `/xrpc/${nsid}`;
      const init = {
        method,
        ...(method === "POST" && {
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ space, collections: [REQUEST] })
        })
      };
      const response =
        session === undefined
          ? await host.fetch(path, init)
          : await proven(host, session.key, path, {
              ...init,
              token: session.token
            });

      return {
        status: response.status,
        type: response.headers.get("content-type"),
        text: await response.text()
      };
    };

    for (const nsid of [PUT, CLOSE, LIST]) {
      for (const method of ["GET", "POST"]) {
        for (const session of [undefined, alices]) {
          // oxlint-disable-next-line eslint/no-await-in-loop -- each asking in turn
          const unknown = await asked(
            plain,
            "test.cumulus.inbox.noSuchMethod",
            method,
            session
          );

          expect(unknown["status"]).toBe(501);
          // oxlint-disable-next-line eslint/no-await-in-loop -- as above
          await expect(asked(plain, nsid, method, session)).resolves.toEqual(
            unknown
          );
        }

        // Asked so of the host with the experiment on, it is answered otherwise: the comparison above would see a difference.
        // oxlint-disable-next-line eslint/no-await-in-loop -- as above
        await expect(asked(sandbox, nsid, method)).resolves.not.toMatchObject({
          status: 501
        });
      }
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

  it(claim("inboxes.outsiders-write"), async () => {
    // Bob's syncer, registered for the calendar inbox with a credential his roles buy, is told of each change to who writes there.
    const heard: unknown[] = [];
    const unmount = sandbox.terrarium.mount("syncer.test", async (request) => {
      const body = await request.json<Record<string, unknown>>();

      if (request.url.endsWith("com.atproto.space.confirmRegistration")) {
        return Response.json({ challenge: body["challenge"] });
      }

      heard.push(body);

      return Response.json({});
    });
    const requests = new Map([
      [pat, "2027-03-14"],
      [rita, "2027-04-01"]
    ]);

    try {
      const key = await P256PrivateKeyExportable.createKeypair();
      const authorized = await sandbox.fetch(
        "/xrpc/com.atproto.space.authorizeSpaceSync",
        {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            space: calendar,
            credentialKey: await key.exportPublicKey("did"),
            delegationToken: await fromPds(sandbox, bob)(calendar),
            notify: { endpoint: "https://syncer.test", token: "bobs-syncer" }
          })
        }
      );

      expect(authorized.status).toBe(200);

      // Pat, on Cirrus, and Rita, on the reference PDS, neither of them a member, each write a request in it from their own PDS, which tells the venue.
      for (const [person, date] of requests) {
        ok(
          `${person.handle}'s request`,
          // oxlint-disable-next-line eslint/no-await-in-loop -- each person in turn
          await writeOwn(sandbox, person, calendar, REQUEST, TID.now(), {
            date,
            message: `May we have the hall on ${date}?`
          })
        );
      }

      await expect
        .poll(() => heard, { timeout: 10_000 })
        .toEqual(
          expect.arrayContaining(
            [pat, rita].map((person) => ({
              space: calendar,
              token: "bobs-syncer",
              update: expect.objectContaining({
                $type: "com.atproto.space.defs#repoWrite",
                repo: person.did
              }) as unknown
            }))
          )
        );
    } finally {
      unmount();
    }

    // Bob, whose roles read the inbox, finds both among its writers, and reads each request at its writer's own PDS with the credential the venue gives him.
    await expect(writers(sandbox, calendar, bob)).resolves.toEqual(
      expect.arrayContaining([pat.did, rita.did])
    );

    for (const [person, date] of requests) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each writer in turn
      const read = await readRepo(sandbox, calendar, person.did, bob);

      expect([...read.values()]).toMatchObject([{ $type: REQUEST, date }]);
    }

    // Carol, a member whose roles don't read it, Dave, who is no member, and Pat and Rita themselves are given no credential for it: a writer reads nobody's request but their own, at their own PDS.
    for (const person of [carol, dave, pat, rita]) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each person in turn
      await expect(mayRead(sandbox, calendar, person)).resolves.toBe(
        "SpaceNotFound"
      );
    }
  });

  it(claim("inboxes.group-writes-elsewhere"), async () => {
    // Pat's own calendar inbox, at his PDS, made as a person makes their inbox for invites: under the baseline memberspace policy, with publicWrite and no members.
    const patsInbox = spaceOf(pat.did, CALENDAR);

    ok("Pat's calendar inbox", await makeInbox(sandbox, pat, CALENDAR));

    // Alice, whose admin role writes as the venue in anyone's spaces, lets its bookers answer in others' calendar inboxes, and nothing more.
    const bookers = async (roles: string[]) =>
      writeAs(sandbox, alice, venue.did, membersOf(venue.did), [
        update("org.atgrp.membership", bob.did, membership(roles))
      ]);

    ok(
      "letting bookers answer",
      await writeAs(sandbox, alice, venue.did, membersOf(venue.did), [
        update("org.atgrp.role", "booker", {
          displayName: "Booker",
          permissions: [
            `space:${CALENDAR}?authority=*&collection=${ANSWER}&action=create`
          ]
        })
      ])
    );

    // Bob's session for Pat's inbox writes answers there, and nothing else.
    const bobs = await groupToken(sandbox, bob, venue.did, patsInbox);
    const answer = async (collection: string) =>
      asGroup(sandbox, bobs, "com.atproto.space.createRecord", {
        body: {
          repo: venue.did,
          space: patsInbox,
          collection,
          record: { $type: collection, date: "2027-03-14", answer: "yes" }
        }
      });

    expect(bobs.scope).toBe(
      `atproto space:${CALENDAR}?authority=${pat.did}&skey=self&collection=${ANSWER}&action=create`
    );
    await expect(answer(ANSWER)).resolves.toMatchObject({ status: 200 });
    await expect(answer(REQUEST)).resolves.toMatchObject({
      status: 403,
      body: { error: "ScopeMissing" }
    });

    // Pat's PDS was told, and lists the venue among his inbox's writers; Pat reads its answer there, in the venue's repo at its host, with a credential from his own PDS.
    await expect(
      eventually(async () =>
        (await writers(sandbox, patsInbox, pat)).includes(venue.did)
      )
    ).resolves.toBe(true);
    await expect(
      readRepo(sandbox, patsInbox, venue.did, pat).then((read) => [
        ...read.values()
      ])
    ).resolves.toMatchObject([{ $type: ANSWER, answer: "yes" }]);

    // Carol, whose roles grant no such write, is given no session there; Bob's writes no more once his booker role is taken away, as his roles are asked again at each write.
    await expect(
      groupToken(sandbox, carol, venue.did, patsInbox)
    ).rejects.toThrow("no role of yours may write as the group in this space");
    ok("Bob no longer a booker", await bookers(["member"]));
    await expect(answer(ANSWER)).resolves.toMatchObject({
      status: 403,
      body: { error: "Forbidden" }
    });
    ok("Bob a booker again", await bookers(["member", "booker"]));

    // Invites are as they were: Bob, who may not invite, is given no session for Pat's inbox for invites, and it takes nothing of Alice's but an invite.
    await expect(
      groupToken(sandbox, bob, venue.did, inboxOf(pat.did))
    ).rejects.toThrow("no role of yours may invite");
    await expect(
      asGroup(
        sandbox,
        await groupToken(sandbox, alice, venue.did, inboxOf(pat.did)),
        "com.atproto.space.createRecord",
        {
          body: {
            repo: venue.did,
            space: inboxOf(pat.did),
            collection: ANSWER,
            record: { $type: ANSWER, answer: "yes" }
          }
        }
      )
    ).resolves.toEqual({
      status: 400,
      body: {
        error: "InvalidRequest",
        message:
          "an inbox, at self, holds org.atgrp.invite records, and no other"
      }
    });
  });

  it(claim("inboxes.group-to-group"), async () => {
    const vic = sandbox.accounts["vic"]!;
    // A promoter, on another host with the experiment on, run by Vic: its calendar inbox, which its admins read, takes answers from the venue alone.
    const promoter = await makeGroup(other, "vic", "promoter");
    const promoters = spaceOf(promoter.did, CALENDAR);

    ok(
      "the promoter's calendar inbox",
      await manage(
        other,
        vic,
        promoter.did,
        promoters,
        "com.atproto.space.createSpace",
        {
          spaceType: CALENDAR,
          skey: "self",
          policy: { $type: POLICY, grants: [{ role: "admin", read: true }] }
        }
      )
    );
    ok(
      "opening the promoter's calendar inbox",
      await asGroup(
        other,
        await groupToken(other, vic, promoter.did, promoters),
        PUT,
        {
          body: {
            space: promoters,
            collections: [ANSWER],
            writers: [venue.did]
          }
        }
      )
    );

    // Vic asks for a date as the promoter, in the venue's calendar inbox, from his host to the venue's.
    const asked = await asGroup(
      other,
      await groupToken(other, vic, promoter.did, calendar),
      "com.atproto.space.createRecord",
      {
        body: {
          repo: promoter.did,
          space: calendar,
          collection: REQUEST,
          record: { $type: REQUEST, date: "2027-06-21", message: "Midsummer?" }
        }
      }
    );

    expect(asked.status).toBe(200);

    // Bob, a booker at the venue, finds the promoter among its writers and reads the request at the promoter's host.
    await expect(
      eventually(async () =>
        (await writers(sandbox, calendar, bob)).includes(promoter.did)
      )
    ).resolves.toBe(true);
    await expect(
      readRepo(sandbox, calendar, promoter.did, bob).then((read) => [
        ...read.values()
      ])
    ).resolves.toMatchObject([{ $type: REQUEST, date: "2027-06-21" }]);

    // He answers as the venue, in the promoter's calendar inbox, from the venue's host to the promoter's; Vic reads the answer at the venue's host. Neither group joined the other.
    const answered = await asGroup(
      sandbox,
      await groupToken(sandbox, bob, venue.did, promoters),
      "com.atproto.space.createRecord",
      {
        body: {
          repo: venue.did,
          space: promoters,
          collection: ANSWER,
          record: { $type: ANSWER, date: "2027-06-21", answer: "yes" }
        }
      }
    );

    expect(answered.status).toBe(200);
    await expect(
      eventually(async () =>
        (await writers(other, promoters, vic)).includes(venue.did)
      )
    ).resolves.toBe(true);
    await expect(
      readRepo(other, promoters, venue.did, vic).then((read) => [
        ...read.values()
      ])
    ).resolves.toMatchObject([{ $type: ANSWER, answer: "yes" }]);

    // Its inbox names the venue alone: Pat, whose answer would be anyone's, is refused there.
    await expect(notify(other, pat, promoters)).resolves.toMatchObject({
      status: 403,
      body: { error: "Forbidden" }
    });
  });

  it(claim("inboxes.blocked-stays-out"), async () => {
    const pitch = { date: "2027-05-05", message: "Buy my mixtape" };

    // Dave writes in the calendar inbox, and is among its writers.
    ok(
      "Dave's first pitch",
      await writeOwn(sandbox, dave, calendar, REQUEST, TID.now(), pitch)
    );
    await expect(
      eventually(async () =>
        (await writers(sandbox, calendar, bob)).includes(dave.did)
      )
    ).resolves.toBe(true);

    // Alice blocks him: he is taken out of its writer set at once, and nobody else is.
    ok(
      "blocking Dave",
      await asAlice(calendar, PUT, {
        space: calendar,
        collections: [REQUEST],
        advertised: true,
        blocked: [dave.did]
      })
    );

    const after = await writers(sandbox, calendar, bob);

    expect(after).not.toContain(dave.did);
    expect(after).toEqual(expect.arrayContaining([pat.did, rita.did]));

    // However often he writes after, from his PDS or asking himself, the venue takes no word of it, and he stays out.
    await writeOwn(sandbox, dave, calendar, REQUEST, TID.now(), pitch);

    for (let tries = 0; tries < 3; tries++) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each try in turn
      await expect(notify(sandbox, dave, calendar)).resolves.toEqual({
        status: 403,
        body: { error: "Forbidden", message: "the inbox has blocked this repo" }
      });
    }

    await expect(writers(sandbox, calendar, bob)).resolves.not.toContain(
      dave.did
    );
  });

  it(claim("inboxes.allow-list"), async () => {
    const opened = { space: applications, collections: [APPLICATION] };

    // The applications inbox, naming Pat alone, takes his writes and not Dave's.
    ok(
      "naming Pat",
      await asAlice(applications, PUT, { ...opened, writers: [pat.did] })
    );
    await expect(notify(sandbox, pat, applications)).resolves.toEqual({
      status: 200,
      body: {}
    });
    await expect(notify(sandbox, dave, applications)).resolves.toEqual({
      status: 403,
      body: {
        error: "Forbidden",
        message: "the inbox takes writes only from the repos it names"
      }
    });
    await expect(writers(sandbox, applications, alice)).resolves.toContain(
      pat.did
    );

    // Naming Rita in his place takes Pat out, and keeps him out.
    ok(
      "naming Rita",
      await asAlice(applications, PUT, { ...opened, writers: [rita.did] })
    );
    await expect(writers(sandbox, applications, alice)).resolves.not.toContain(
      pat.did
    );
    await expect(notify(sandbox, pat, applications)).resolves.toMatchObject({
      status: 403
    });
  });

  it(claim("inboxes.writer-cap"), async () => {
    const busy = await openInbox("busy");

    // As many writers as an inbox keeps are let in, each as its own PDS would tell of it.
    for (let writer = 0; writer < WRITERS_AT_MOST; writer++) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each writer in turn
      await expect(
        told(busy, `did:web:writer-${String(writer)}.test`)
      ).resolves.toEqual({});
    }

    // One more is refused, while those it holds write on.
    const refused = {
      refused: {
        status: 403,
        error: "Forbidden",
        message: `the inbox holds as many writers as it keeps: ${String(WRITERS_AT_MOST)}`
      }
    };

    await expect(told(busy, "did:web:one-more.test")).resolves.toEqual(refused);
    await expect(told(busy, "did:web:writer-0.test")).resolves.toEqual({});

    // A writer whose repo there is empty again holds no place, and the next is let in.
    await expect(
      told(busy, "did:web:writer-1.test", EMPTY_BYTES)
    ).resolves.toEqual({});
    await expect(told(busy, "did:web:one-more.test")).resolves.toEqual({});
    await expect(told(busy, "did:web:and-another.test")).resolves.toEqual(
      refused
    );
  });

  it(claim("inboxes.rate"), async () => {
    const eager = await openInbox("eager");
    const [, most, per] = WRITES_AT_MOST[0]!;

    // As many writes of one account in an hour as the venue's inboxes take are let in; the next is refused, saying when to write again.
    for (let write = 0; write < most; write++) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each write in turn
      await expect(told(eager, "did:web:eager.test")).resolves.toEqual({});
    }

    await expect(told(eager, "did:web:eager.test")).resolves.toMatchObject({
      refused: {
        status: 429,
        error: "RateLimitExceeded",
        message: expect.stringContaining(
          `took ${String(most)} writes of this repo in the last ${per}: write again after `
        ) as unknown
      }
    });

    // The venue's inboxes count them together: the calendar inbox, which takes anyone, refuses the next too. Anyone else writes on.
    await expect(told(calendar, "did:web:eager.test")).resolves.toMatchObject({
      refused: { status: 429 }
    });
    await expect(told(eager, "did:web:patient.test")).resolves.toEqual({});
  });

  it(claim("inboxes.other-spaces-closed"), async () => {
    // A space of the venue's that is no inbox, which its members read and write in.
    const forum = spaceOf(venue.did, "com.example.forum", "main");

    ok(
      "the forum",
      await manage(
        sandbox,
        alice,
        venue.did,
        forum,
        "com.atproto.space.createSpace",
        {
          spaceType: "com.example.forum",
          skey: "main",
          policy: {
            $type: POLICY,
            grants: [{ role: "member", read: true, write: true }]
          }
        }
      )
    );

    // Neither Dave nor Pat, who writes in the calendar inbox, is let write in it, nor in the venue's meta or members space, with the experiment on.
    for (const person of [dave, pat]) {
      for (const space of [forum, metaOf(venue.did), membersOf(venue.did)]) {
        // oxlint-disable-next-line eslint/no-await-in-loop -- each in turn
        await expect(notify(sandbox, person, space)).resolves.toEqual({
          status: 403,
          body: {
            error: "Forbidden",
            message: "the repo may not write in this space"
          }
        });
      }
    }

    // Nor in an inbox once it is closed: the space takes only those its policy lets write, as before, Rita, whom it named, among those it refuses.
    ok(
      "closing the applications inbox",
      await asAlice(applications, CLOSE, { space: applications })
    );
    await expect(notify(sandbox, rita, applications)).resolves.toEqual({
      status: 403,
      body: {
        error: "Forbidden",
        message: "the repo may not write in this space"
      }
    });
  });

  /** Real apps sign in as the group by OAuth, a member approving them, rather than buying a group token for one space: so writing in others' inboxes is of use to an app only once its session may be given a scope for it. A venue's calendar app, signed in as the venue, declines a promoter's request privately, in the promoter's own calendar inbox. */
  describe("an app signed in as the group", () => {
    /** Rita's own calendar inbox, at her PDS on the reference engine, and a public-write space of hers of another type. */
    let ritasCalendar: string;
    let ritasApplications: string;
    /** Carol's app, which she signed in as the venue. */
    let carols: SignedIn;

    beforeAll(async () => {
      ritasCalendar = spaceOf(rita.did, CALENDAR);
      ritasApplications = spaceOf(rita.did, APPLICATIONS);
      ok("Rita's calendar inbox", await makeInbox(sandbox, rita, CALENDAR));
      ok(
        "Rita's applications space",
        await makeInbox(sandbox, rita, APPLICATIONS)
      );

      // Alice lets the venue's schedulers decline in others' calendar inboxes, and makes Carol one. Bob, a booker, answers there but declines nothing.
      ok(
        "the scheduler role",
        await writeAs(sandbox, alice, venue.did, membersOf(venue.did), [
          create("org.atgrp.role", "scheduler", { permissions: [SCHEDULING] }),
          update(
            "org.atgrp.membership",
            carol.did,
            membership(["member", "scheduler"])
          )
        ])
      );
      carols = await signIn(sandbox, carol, venue.did);
    });

    /** `collection` written as the venue in `space` with `session`: the answer. */
    const decline = async (
      session: SignedIn,
      space = ritasCalendar,
      collection = DECLINE
    ): Promise<Answer> =>
      asGroup(sandbox, session, "com.atproto.space.createRecord", {
        body: {
          repo: venue.did,
          space,
          collection,
          record: { $type: collection, date: "2027-08-01", reason: "Booked" }
        }
      });

    /** `com.atproto.space.<nsid>` of `repo`'s records in Rita's calendar inbox, asked at the venue's host with `session`: the answer. */
    const readBack = async (
      session: SignedIn,
      nsid: "getRecord" | "listRecords",
      params: Record<string, string>,
      repo = venue.did
    ): Promise<Answer> =>
      asGroup(sandbox, session, `com.atproto.space.${nsid}`, {
        params: { space: ritasCalendar, repo, ...params }
      });

    it(claim("inboxes.app-writes-elsewhere"), async () => {
      // Carol, whose role grants it, was offered the scope as the app asked it, and nothing was withheld; the app was given it.
      expect(carols.offered).toMatchObject({
        did: venue.did,
        granted: [{ scope: "atproto" }, { scope: SCHEDULING }],
        withheld: []
      });
      expect(carols.scope).toBe(`atproto ${SCHEDULING}`);

      // With it the app declines Rita's request in her own calendar inbox, as the venue.
      await expect(decline(carols)).resolves.toMatchObject({ status: 200 });

      // Rita's PDS was told, and lists the venue among her inbox's writers; she reads the decline there, in the venue's repo at its host, with a credential from her own PDS.
      await expect(
        eventually(async () =>
          (await writers(sandbox, ritasCalendar, rita)).includes(venue.did)
        )
      ).resolves.toBe(true);
      await expect(
        readRepo(sandbox, ritasCalendar, venue.did, rita).then((read) => [
          ...read.values()
        ])
      ).resolves.toMatchObject([{ $type: DECLINE, reason: "Booked" }]);
    });

    it(claim("inboxes.app-reads-back"), async () => {
      // Carol's app declines a request of Rita's, then reads back as the venue, at the venue's own host and with no credential, what it wrote there: the decline, and the venue's declines there listed, so it knows which requests it has answered.
      const written = await decline(carols);
      const uri = String(written.body["uri"]);
      const rkey = uri.split("/").at(-1) ?? "";

      expect(written.status).toBe(200);
      await expect(
        readBack(carols, "getRecord", { collection: DECLINE, rkey })
      ).resolves.toMatchObject({
        status: 200,
        body: { uri, value: { $type: DECLINE, reason: "Booked" } }
      });
      await expect(
        readBack(carols, "listRecords", { collection: DECLINE })
      ).resolves.toMatchObject({
        status: 200,
        body: {
          records: expect.arrayContaining([
            expect.objectContaining({ collection: DECLINE, rkey })
          ]) as unknown
        }
      });

      // An app Carol signs in to decline and nothing more reads none of it back.
      const declining = await signIn(
        sandbox,
        carol,
        venue.did,
        `atproto ${DECLINING}`
      );

      expect(declining.scope).toBe(`atproto ${DECLINING}`);

      for (const [nsid, params] of [
        ["getRecord", { collection: DECLINE, rkey }],
        ["listRecords", {}]
      ] as const) {
        // oxlint-disable-next-line eslint/no-await-in-loop -- each read in turn
        await expect(readBack(declining, nsid, params)).resolves.toMatchObject({
          status: 403,
          body: { error: "NotAuthorized" }
        });
      }

      // Nor does any session read another account's repo there at the venue's host: Rita's records are hers, read at her own PDS.
      await expect(
        readBack(carols, "listRecords", {}, rita.did)
      ).resolves.toMatchObject({ status: 401 });
    });

    it(claim("inboxes.app-scope-by-role"), async () => {
      // Bob's roles write answers in others' calendar inboxes, but no declines: the scope is withheld from his app, which is given nothing but to know whom it signed in as.
      const bobs = await signIn(sandbox, bob, venue.did);

      expect(bobs.offered).toMatchObject({
        granted: [{ scope: "atproto" }],
        withheld: [{ scope: SCHEDULING }]
      });
      expect(bobs.scope).toBe("atproto");
      await expect(decline(bobs)).resolves.toMatchObject({
        status: 403,
        body: { error: "ScopeMissing" }
      });
    });

    it(claim("inboxes.app-scope-reach"), async () => {
      // Carol's scope names calendar inboxes and declines: it writes no decline in a space of Rita's of another type, and nothing else in her calendar inbox.
      await expect(decline(carols, ritasApplications)).resolves.toMatchObject({
        status: 403,
        body: { error: "ScopeMissing" }
      });
      await expect(
        decline(carols, ritasCalendar, ANSWER)
      ).resolves.toMatchObject({
        status: 403,
        body: { error: "ScopeMissing" }
      });
    });

    it(claim("inboxes.app-session-narrows"), async () => {
      // Alice takes the scheduler role's permission away: the next decline with the session Carol signed in is refused, and so is reading back, as her roles are asked again at each request.
      ok(
        "the scheduler role, emptied",
        await writeAs(sandbox, alice, venue.did, membersOf(venue.did), [
          update("org.atgrp.role", "scheduler", { permissions: [] })
        ])
      );
      await expect(decline(carols)).resolves.toMatchObject({
        status: 403,
        body: { error: "Forbidden" }
      });
      await expect(readBack(carols, "listRecords", {})).resolves.toMatchObject({
        status: 403,
        body: { error: "NotAuthorized" }
      });
    });

    it(claim("inboxes.app-scope-off"), async () => {
      // On the host with the experiment off, a group's admin signs the same app in: the scope is withheld, and the app writes nothing in Rita's inbox as the group.
      const quiet = await makeGroup(plain, "alice", "hushed");
      const alices = await signIn(plain, alice, quiet.did);

      expect(alices.offered).toMatchObject({
        granted: [{ scope: "atproto" }],
        withheld: [{ scope: SCHEDULING }]
      });
      expect(alices.scope).toBe("atproto");
      await expect(
        asGroup(plain, alices, "com.atproto.space.createRecord", {
          body: {
            repo: quiet.did,
            space: ritasCalendar,
            collection: DECLINE,
            record: { $type: DECLINE, reason: "Booked" }
          }
        })
      ).resolves.toMatchObject({ status: 400 });
    });
  });
});
