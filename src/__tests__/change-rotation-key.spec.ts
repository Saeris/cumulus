import { Secp256k1PrivateKeyExportable } from "@atcute/crypto";
import {
  signOperation,
  signTombstone,
  type Operation,
  type UnsignedOperation
} from "@atcute/did-plc";
import { verifyRepoCar } from "@atproto/repo";
import type { Account } from "@saeris/terrarium";
import { chromium, type Browser } from "playwright-core";
import { afterAll, beforeAll, describe, expect, it, vi } from "vite-plus/test";
import { changeRotation, type RotationReport } from "../../scripts/change-keys";
import type { RotationOutcome } from "../change-keys";
import { asGroup } from "./as-group";
import { consoleSignIn } from "./console-browser";
import {
  answerOf,
  arriving,
  move,
  MOVING,
  ok,
  sessionPost,
  type Session
} from "./moving";
import { groupSession, loopbackClient, toServer } from "./oauth-app";
import {
  CONSOLE_URL,
  createGroup,
  startSandbox,
  subscribe,
  terrariumHost,
  type HostReach,
  type Sandbox
} from "./sandbox";
import { call, makeGroup, query, type Answer, type Group } from "./spec/groups";
import type { Upset } from "./stored-keys-host";
import { WORKER } from "./worker-host";

/**
 * Whoever holds the host's rotation key can take every group's identity, and can sign in to the console as anyone, an operator among them. So where it may have got out it must be possible to put another in its place, and from then on the one before must buy nothing: no group lists it, and no cookie made under it names anyone. And what the change must not cost is everyone else's place: a steward's key keeps its rank, an app stays signed in, a group on its way here arrives, and nothing is lost by taking the previous secret away too early but until it is put back.
 *
 * The sandbox's directory checks every operation as plc.directory does: signed by a key the one before lists, and in place of another only by a key of higher rank.
 */

const ENTRY = "src/__tests__/stored-keys-host.ts";
const CHANGE = "test.cumulus.changeRotationKey";

const HOUR_MS = 60 * 60 * 1000;

interface Logged {
  readonly cid: string;
  readonly createdAt: string;
  readonly nullified: boolean;
  readonly operation: UnsignedOperation;
}

let sandbox: Sandbox;
let elsewhere: HostReach;
let alice: Account;
let oscar: Account;
let old: Secp256k1PrivateKeyExportable;
let oldDid: string;
let newDid: string;
let secrets: Readonly<
  Record<"before" | "changing" | "after", Readonly<Record<string, string>>>
>;
let writes = 0;

/** The host started again as an operator's secrets have it: `before` the change, `changing`, with both keys, or `after`, the one before taken away. */
const under = async (when: keyof typeof secrets): Promise<void> =>
  sandbox.restart(false, secrets[when]);

const directory = async (path: string, init?: RequestInit): Promise<Response> =>
  sandbox.terrarium.fetch(new Request(`https://plc.directory/${path}`, init));

const audit = async (did: string): Promise<Logged[]> =>
  (await directory(`${did}/log/audit`)).json<Logged[]>();

const lists = async (did: string): Promise<string[]> =>
  (
    await (
      await directory(`${did}/data`)
    ).json<{
      rotationKeys: string[];
    }>()
  ).rotationKeys;

/** `operation` posted to the directory by whoever holds it: its status. */
const post = async (did: string, operation: unknown): Promise<number> =>
  (
    await directory(did, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(operation)
    })
  ).status;

/** An operation built on `on`, saying what that says but for `asked`, signed by `key`. */
const after = async (
  on: Logged,
  asked: Partial<UnsignedOperation>,
  key: Secp256k1PrivateKeyExportable
): Promise<Operation> => {
  const { rotationKeys, alsoKnownAs, verificationMethods, services } =
    on.operation;

  return signOperation(
    {
      type: "plc_operation",
      prev: on.cid,
      rotationKeys,
      alsoKnownAs,
      verificationMethods,
      services,
      ...asked
    },
    key
  );
};

/** One group's key changed, or with `check` only read, as the operator's method asks its object. */
const change = async (
  did: string,
  check = false
): Promise<RotationOutcome | undefined> =>
  sandbox.call("GROUP", did, "changeRotationKey", check);

const upset = async (did: string, how: Upset): Promise<void> => {
  await sandbox.call("GROUP", did, "upsetNext", how);
};

const outstanding = async (did: string): Promise<unknown[]> =>
  sandbox.call("GROUP", did, "rows", "SELECT cid FROM plc_outstanding");

/** Every group, as the command the runbook names asks, signed in at the operator's own PDS. */
const all = async (check: boolean): Promise<RotationReport> =>
  changeRotation(
    sandbox.url,
    check,
    {
      pds: oscar.endpoint,
      identifier: oscar.handle,
      password: oscar.password
    },
    async (input, init) => sandbox.terrarium.fetch(new Request(input, init))
  );

/** The group writes, and its whole repo checks against the signing key the directory names. */
const works = async (did: string): Promise<void> => {
  writes += 1;
  await sandbox.call("GROUP", did, "write", [
    {
      action: "create",
      collection: "com.example.note",
      rkey: `n${String(writes)}`,
      value: { $type: "com.example.note" }
    }
  ]);

  const { verificationMethods } = await (
    await directory(`${did}/data`)
  ).json<{ verificationMethods: Record<string, string> }>();
  const car = await query(sandbox, "com.atproto.sync.getRepo", { did });

  expect(car.status).toBe(200);
  await verifyRepoCar(
    new Uint8Array(await car.arrayBuffer()),
    did,
    verificationMethods["atproto"]
  );
};

/** `group`'s next operation, as `signPlcOperation` hands it to `app`. */
const handedOut = async (
  app: Session,
  asked: Record<string, unknown>,
  host: HostReach = sandbox
): Promise<Operation> => {
  const answer = await asGroup(
    host,
    app,
    "com.atproto.identity.signPlcOperation",
    { body: asked }
  );

  ok("signPlcOperation", answer);

  return answer.body["operation"] as Operation;
};

const session = async (did: string): Promise<Session> =>
  groupSession(sandbox, alice, did, MOVING);

/** What an app's session reads of its group, as it asks for its own account: whether it is still signed in. */
const signedIn = async (app: Session): Promise<Answer> =>
  asGroup(sandbox, app, "com.atproto.server.checkAccountStatus", {
    params: {}
  });

/** Whom the console's own page is told `cookie` names. */
const viewer = async (cookie: string): Promise<Record<string, unknown>> =>
  (
    await sandbox.terrarium.fetch(
      new Request(`${CONSOLE_URL}/xrpc/org.atgrp.internal.getViewer`, {
        headers: { cookie, origin: CONSOLE_URL }
      })
    )
  ).json<Record<string, unknown>>();

describe("another rotation key for the host", { timeout: 120_000 }, () => {
  let browser: Browser;

  beforeAll(async () => {
    sandbox = await startSandbox({
      accounts: ["alice", "oscar"],
      admins: ["oscar"],
      entry: ENTRY,
      groupHost: { worker: WORKER }
    });
    alice = sandbox.accounts["alice"]!;
    oscar = sandbox.accounts["oscar"]!;
    elsewhere = terrariumHost(sandbox.terrarium, sandbox.accounts, "groups");
    old = await Secp256k1PrivateKeyExportable.createKeypair();

    const fresh = await Secp256k1PrivateKeyExportable.createKeypair();
    const [was, now] = await Promise.all([
      old.exportPrivateKey("rawHex"),
      fresh.exportPrivateKey("rawHex")
    ]);

    oldDid = await old.exportPublicKey("did");
    newDid = await fresh.exportPublicKey("did");
    secrets = {
      before: { PLC_ROTATION_KEY: was },
      changing: { PLC_ROTATION_KEY: now, PLC_ROTATION_KEY_PREVIOUS: was },
      after: { PLC_ROTATION_KEY: now }
    };
    browser = await chromium.launch();
  }, 180_000);

  afterAll(async () => {
    await browser?.close();
    await sandbox?.dispose();
  });

  it("is put in the place of the one before by the command the runbook names, which says when no group needs that any more, and changes none twice", async () => {
    await under("before");

    const groups: Group[] = [];

    for (const label of ["ash", "birch", "cedar"]) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- one after the other
      groups.push(await makeGroup(sandbox, "alice", label));
    }

    await expect(all(true)).resolves.toEqual({
      current: oldDid,
      groups: 3,
      states: { current: 3 },
      arriving: [],
      elsewhere: [],
      uncontrolled: [],
      others: [],
      failed: [],
      done: true
    });
    await under("changing");

    const both = { current: newDid, previous: oldDid, groups: 3 };

    await expect(all(true)).resolves.toMatchObject({
      ...both,
      states: { previous: 3 },
      done: false
    });
    await expect(
      call(sandbox, alice, CHANGE, { body: {} })
    ).resolves.toMatchObject({ status: 403, body: { error: "Forbidden" } });

    // A page at a time, stopped after the first.
    const page = await call(sandbox, oscar, CHANGE, { body: { limit: 2 } });

    expect(page).toMatchObject({
      status: 200,
      body: { ...both, groups: 2, states: [{ state: "current", groups: 2 }] }
    });
    expect(page.body["cursor"]).toBeTypeOf("string");
    await expect(all(true)).resolves.toMatchObject({
      states: { previous: 1, current: 2 },
      done: false
    });

    for (const check of [false, false, true]) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- one after the other
      await expect(all(check)).resolves.toMatchObject({
        ...both,
        states: { current: 3 },
        others: [],
        done: true
      });
    }

    for (const { did } of groups) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each in turn
      await expect(audit(did)).resolves.toHaveLength(2);
    }

    await under("after");
    await expect(all(true)).resolves.toMatchObject({
      current: newDid,
      states: { current: 3 },
      done: true
    });
    await works(groups[0]!.did);
  });

  it("leaves the one before no power over a group, on top of the change or in its place, and nothing else of it changed or told", async () => {
    await under("before");

    const { did } = await makeGroup(sandbox, "alice", "dogwood");

    await under("changing");

    const firehose = await subscribe(sandbox);

    try {
      await expect(change(did)).resolves.toEqual({ state: "current" });
      // Rotation keys are in no DID document, so there is nothing for the network to read again.
      await expect(firehose.quiet(300)).resolves.toBe(true);
    } finally {
      firehose.close();
    }

    const log = await audit(did);
    const [made, changed] = log;

    expect(changed?.operation).toMatchObject({ rotationKeys: [newDid] });
    expect({ ...changed?.operation, rotationKeys: [], prev: "" }).toMatchObject(
      {
        alsoKnownAs: made?.operation.alsoKnownAs,
        verificationMethods: made?.operation.verificationMethods,
        services: made?.operation.services
      }
    );

    // Never both, not for a moment: whoever got the old key out would keep its power while they were.
    expect(log.map(({ operation }) => operation.rotationKeys)).toEqual([
      [oldDid],
      [newDid]
    ]);

    const stolen = { alsoKnownAs: ["at://stolen.example.com"] };

    for (const on of [changed!, made!]) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each in turn
      await expect(post(did, await after(on, stolen, old))).resolves.not.toBe(
        200
      );
    }

    await expect(audit(did)).resolves.toHaveLength(2);
    await works(did);
  });

  it("keeps every steward's key, and its rank before or after the host's, though the DID has as many as it may, and names the group with them all", async () => {
    await under("before");

    const { did } = await makeGroup(sandbox, "alice", "elder");
    const stewards = await Promise.all(
      Array.from({ length: 4 }, async () =>
        Secp256k1PrivateKeyExportable.createKeypair()
      )
    );
    const [first, second, third, fourth] = await Promise.all(
      stewards.map(async (key) => key.exportPublicKey("did"))
    );

    await expect(
      post(
        did,
        await handedOut(await session(did), {
          rotationKeys: [first, oldDid, second, third, fourth]
        })
      )
    ).resolves.toBe(200);
    await under("changing");

    const was = [first, oldDid, second, third, fourth];
    const is = [first, newDid, second, third, fourth];
    const named = async (check: boolean): Promise<unknown> => {
      const { others } = await all(check);

      return others.filter((group) => group.did === did);
    };

    // Whoever got the host's key out could have put one of their own there, and the change keeps it as it keeps a steward's: so an operator is shown them all, and where each ranks.
    await expect(named(true)).resolves.toEqual([{ did, rotationKeys: was }]);
    await expect(change(did)).resolves.toEqual({
      state: "current",
      rotationKeys: is
    });
    await expect(lists(did)).resolves.toEqual(is);

    // The groups before it list the one before still: changed, every group is done, though this one is named.
    const report = await all(false);

    expect(report.others).toContainEqual({ did, rotationKeys: is });
    expect(report).toMatchObject({ failed: [], done: true });

    // The first ranks before the host, so what the host signed is theirs to undo for 72 hours, which puts the one before back in force: the host needs it until then. Those after it can't.
    const [, theirs, changed] = await audit(did);
    const undone = await after(theirs!, {}, stewards[0]!);

    await expect(
      post(did, await after(theirs!, {}, stewards[1]!))
    ).resolves.not.toBe(200);

    vi.useFakeTimers({ toFake: ["Date"] });

    try {
      vi.setSystemTime(Date.parse(changed!.createdAt) + 72 * HOUR_MS + 1000);
      await expect(post(did, undone)).resolves.not.toBe(200);
    } finally {
      vi.useRealTimers();
    }

    await expect(post(did, undone)).resolves.toBe(200);

    await expect(change(did, true)).resolves.toEqual({
      state: "previous",
      rotationKeys: was
    });
    await expect(all(true)).resolves.toMatchObject({
      states: { previous: 1 },
      done: false
    });

    // And it is the host's to do again.
    await expect(change(did)).resolves.toEqual({
      state: "current",
      rotationKeys: is
    });
    await expect(lists(did)).resolves.toEqual(is);
    await works(did);
  });

  it("halfway through, does everything for a group with either: new keys of its own, and the operation a move asks for", async () => {
    await under("before");

    const unchanged = await makeGroup(sandbox, "alice", "fir");
    const changed = await makeGroup(sandbox, "alice", "grove");

    await under("changing");
    await expect(change(changed.did)).resolves.toEqual({ state: "current" });

    // One made now is given the new one alone.
    const made = await makeGroup(sandbox, "alice", "hazel");

    await expect(lists(made.did)).resolves.toEqual([newDid]);

    for (const [{ did }, listed] of [
      [unchanged, oldDid],
      [changed, newDid],
      [made, newDid]
    ] as const) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each group in turn
      const before = (await audit(did)).at(-1);

      // oxlint-disable-next-line eslint/no-await-in-loop -- each group in turn
      await expect(
        sandbox.call("GROUP", did, "changeKeys", Date.now(), false)
      ).resolves.toEqual({ state: "current" });
      // oxlint-disable-next-line eslint/no-await-in-loop -- as above
      await expect(lists(did)).resolves.toEqual([listed]);
      // oxlint-disable-next-line eslint/no-await-in-loop -- as above
      const given = (await audit(did)).at(-1);

      expect(given?.operation.verificationMethods).not.toEqual(
        before?.operation.verificationMethods
      );
      // oxlint-disable-next-line eslint/no-await-in-loop -- as above
      await works(did);

      // oxlint-disable-next-line eslint/no-await-in-loop -- as above
      const app = await session(did);

      // It says so of itself too, as a move's tool asks before it goes on.
      // oxlint-disable-next-line eslint/no-await-in-loop -- as above
      await expect(signedIn(app)).resolves.toMatchObject({
        status: 200,
        body: { validDid: true }
      });

      // Signed, then signed again, which withdraws the first by an operation of the host's own; and the directory takes the second.
      // oxlint-disable-next-line eslint/no-await-in-loop -- as above
      const stale = await handedOut(app, {
        alsoKnownAs: ["at://one.example.com"]
      });
      // oxlint-disable-next-line eslint/no-await-in-loop -- as above
      const signed = await handedOut(app, {
        alsoKnownAs: ["at://two.example.com"]
      });

      // oxlint-disable-next-line eslint/no-await-in-loop -- as above
      await expect(post(did, stale)).resolves.not.toBe(200);
      // oxlint-disable-next-line eslint/no-await-in-loop -- as above
      await expect(post(did, signed)).resolves.toBe(200);
    }

    // And given new keys of its own first, a group is given the host's after.
    await expect(change(unchanged.did)).resolves.toEqual({ state: "current" });
    await expect(lists(unchanged.did)).resolves.toEqual([newDid]);
    await works(unchanged.did);
  });

  it("halfway through, ends the DID of a group half made, and gives its handle back", async () => {
    await under("changing");

    const firehose = await subscribe(sandbox);
    const refused = await createGroup(sandbox, alice, {
      handle: `undone${sandbox.handleDomain}`,
      displayName: "Undone",
      // Too long to be a record's key: the account is made, and its set-up isn't.
      stewards: [{ did: `did:web:${"a".repeat(600)}.com` }]
    });
    const undone = String((await firehose.next()).body["did"]);

    firehose.close();
    expect(refused.status).toBe(400);
    expect((await audit(undone)).at(-1)?.operation.type).toBe("plc_tombstone");
    await makeGroup(sandbox, "alice", "undone");
  });

  it("settles by the directory whether an operation was taken, and says why where it was refused, the group as it was", async () => {
    await under("before");

    const lost = await makeGroup(sandbox, "alice", "ivy");
    const refused = await makeGroup(sandbox, "alice", "juniper");

    await under("changing");
    await upset(lost.did, "lost");
    await expect(change(lost.did)).resolves.toEqual({ state: "current" });
    await expect(audit(lost.did)).resolves.toHaveLength(2);

    const path = `/${refused.did}`;

    sandbox.intercept = (request) =>
      request.method === "POST" && request.url.endsWith(path)
        ? new Response("too many operations", { status: 429 })
        : undefined;

    try {
      await expect(change(refused.did)).resolves.toEqual({
        message: expect.stringMatching(
          /the PLC directory refused .* \(429\): too many operations/u
        ) as unknown
      });
      await expect(all(true)).resolves.toMatchObject({ done: false });
    } finally {
      sandbox.intercept = undefined;
    }

    await works(refused.did);
    await expect(change(refused.did, true)).resolves.toEqual({
      state: "previous"
    });
    await expect(change(refused.did)).resolves.toEqual({ state: "current" });
  });

  it("takes the operation handed out to a member before it out of the directory's reach, and forgets it, though a key ranks after the host's", async () => {
    await under("before");

    const { did } = await makeGroup(sandbox, "alice", "kiwi");
    const app = await session(did);
    const steward = await (
      await Secp256k1PrivateKeyExportable.createKeypair()
    ).exportPublicKey("did");

    await expect(
      post(did, await handedOut(app, { rotationKeys: [oldDid, steward] }))
    ).resolves.toBe(200);
    // The one before is forgotten as the next is signed.
    const stale = await handedOut(app, {
      alsoKnownAs: ["at://stolen.example.com"]
    });

    await expect(outstanding(did)).resolves.toHaveLength(1);
    await under("changing");
    await expect(change(did)).resolves.toEqual({
      state: "current",
      rotationKeys: [newDid, steward]
    });
    await expect(outstanding(did)).resolves.toEqual([]);
    await expect(post(did, stale)).resolves.not.toBe(200);
    // They ask for another, and it is signed at once.
    await expect(
      post(
        did,
        await handedOut(await session(did), {
          alsoKnownAs: [`at://kiwi${sandbox.handleDomain}`]
        })
      )
    ).resolves.toBe(200);
  });

  it("ends every console session at once, and no app's, whose tokens are good and renewed under the new one", async () => {
    await under("before");

    const { did } = await makeGroup(sandbox, "alice", "larch");
    const app = await session(did);
    const stale = await session(did);
    const { context, cookie } = await consoleSignIn(browser, sandbox, oscar);

    await context.close();
    await expect(viewer(cookie)).resolves.toMatchObject({
      actor: { did: oscar.did }
    });
    await expect(signedIn(app)).resolves.toMatchObject({ status: 200 });
    await under("changing");
    // Whoever has the old key can make such a cookie for anyone, this host's operators among them.
    await expect(viewer(cookie)).resolves.toEqual({});
    await expect(signedIn(app)).resolves.toMatchObject({ status: 200 });

    const client = loopbackClient(MOVING, "http://127.0.0.1/callback");
    const renewed = await toServer(sandbox, app.key, "/oauth/token", {
      grant_type: "refresh_token",
      refresh_token: String(app.body["refresh_token"]),
      client_id: client
    });

    expect(renewed.status).toBe(200);

    const fresh = {
      ...app,
      token: String(renewed.body["access_token"])
    };

    await expect(change(did)).resolves.toEqual({ state: "current" });
    await expect(signedIn(fresh)).resolves.toMatchObject({ status: 200 });
    await under("after");
    // The one before gone, the app that renewed its tokens is signed in still, and one that hasn't is not.
    await expect(signedIn(fresh)).resolves.toMatchObject({ status: 200 });
    await expect(signedIn(stale)).resolves.toMatchObject({ status: 401 });

    // And people sign in to the console again. Alice does here, whose PDS hasn't met it: oscar's keeps the console's client metadata, with its key from before, for up to an hour, and refuses it until then (docs/keys.md).
    const again = await consoleSignIn(browser, sandbox, alice);

    await again.context.close();
    await expect(viewer(again.cookie)).resolves.toMatchObject({
      actor: { did: alice.did }
    });
  });

  it("lets a group on its way here arrive with the session it began with, and is not done until it has", async () => {
    await under("before");

    const waiting = await makeGroup(elsewhere, "alice", "maple");
    const submitted = await makeGroup(elsewhere, "alice", "nettle");
    const movers = {
      waiting: await groupSession(elsewhere, alice, waiting.did, MOVING),
      submitted: await groupSession(elsewhere, alice, submitted.did, MOVING)
    };
    const hosts = { from: elsewhere, to: sandbox };
    const early = await move(
      hosts,
      waiting,
      movers.waiting,
      `maple${sandbox.handleDomain}`,
      "signed"
    );
    const late = await move(
      hosts,
      submitted,
      movers.submitted,
      `nettle${sandbox.handleDomain}`,
      "submitted"
    );
    const activate = async (token: string): Promise<Answer> =>
      answerOf(
        await arriving(sandbox, token, "com.atproto.server.activateAccount", {
          json: {}
        })
      );
    const submit = async (operation: unknown): Promise<Answer> =>
      answerOf(
        await arriving(
          sandbox,
          early.token,
          "com.atproto.identity.submitPlcOperation",
          { json: { operation } }
        )
      );

    await under("changing");
    await expect(change(submitted.did, true)).resolves.toEqual({
      state: "previous"
    });

    const report = await all(false);

    expect(report).toMatchObject({ failed: [], done: false });
    expect(report.arriving.toSorted()).toEqual(
      [waiting.did, submitted.did].toSorted()
    );
    await expect(lists(submitted.did)).resolves.toEqual([newDid]);
    ok("activateAccount", await activate(late.token));
    await expect(change(submitted.did, true)).resolves.toEqual({
      state: "current"
    });

    // The operation its old host signed names the key before: asked for again, it names the one the host has.
    await expect(submit(early.operation)).resolves.toMatchObject({
      status: 400,
      body: {
        message: "Rotation keys do not include server's rotation key"
      }
    });

    const recommended = await answerOf(
      await arriving(
        sandbox,
        early.token,
        "com.atproto.identity.getRecommendedDidCredentials"
      )
    );

    expect(recommended.body["rotationKeys"]).toEqual([newDid]);
    ok(
      "requestPlcOperationSignature",
      await sessionPost(
        elsewhere,
        movers.waiting,
        "com.atproto.identity.requestPlcOperationSignature"
      )
    );
    ok(
      "submitPlcOperation",
      await submit(await handedOut(movers.waiting, recommended.body, elsewhere))
    );
    ok("activateAccount", await activate(early.token));
    await works(waiting.did);
    await works(submitted.did);
    await expect(all(true)).resolves.toMatchObject({ arriving: [] });
  });

  it("is put in a group switched off or taken down, and in one that moved away and lists the one before; not in one elsewhere or ended", async () => {
    await under("before");

    const [off, down, moved, kept, ended] = [
      await makeGroup(sandbox, "alice", "olive"),
      await makeGroup(sandbox, "alice", "poplar"),
      await makeGroup(sandbox, "alice", "quince"),
      await makeGroup(sandbox, "alice", "rowan"),
      await makeGroup(sandbox, "alice", "spruce")
    ];

    ok(
      "deactivateAccount",
      await asGroup(
        sandbox,
        await session(off.did),
        "com.atproto.server.deactivateAccount",
        { body: {} }
      )
    );

    const takedown = async (did: string): Promise<void> => {
      ok(
        "the takedown",
        await call(sandbox, oscar, "com.atproto.admin.updateSubjectStatus", {
          body: {
            subject: { $type: "com.atproto.admin.defs#repoRef", did },
            takedown: { applied: true }
          }
        })
      );
    };

    await takedown(down.did);

    const [theirs] = await audit(moved.did);
    const services = {
      atproto_pds: {
        type: "AtprotoPersonalDataServer",
        endpoint: "https://elsewhere.test"
      }
    };
    const steward = await Secp256k1PrivateKeyExportable.createKeypair();

    await expect(
      post(
        moved.did,
        await after(
          theirs!,
          { services, rotationKeys: [await steward.exportPublicKey("did")] },
          old
        )
      )
    ).resolves.toBe(200);
    await expect(
      post(
        kept.did,
        await after((await audit(kept.did))[0]!, { services }, old)
      )
    ).resolves.toBe(200);
    await expect(
      post(
        ended.did,
        await signTombstone(
          { type: "plc_tombstone", prev: (await audit(ended.did))[0]!.cid },
          old
        )
      )
    ).resolves.toBe(200);
    await under("changing");

    for (const [{ did }, state] of [
      [off, "current"],
      [down, "current"],
      [kept, "current"],
      [ended, "ended"]
    ] as const) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each in turn
      await expect(change(did)).resolves.toEqual({ state });
    }

    // Whoever took a group with the key that got out leaves it just so: its document names another host, and this one has it switched on. So it is listed, by its DID, for an operator to ask whether anyone moved it, though there is nothing left for this host to do.
    await expect(change(moved.did)).resolves.toEqual({
      state: "elsewhere",
      status: "active"
    });

    const report = await all(true);

    expect(report.states).toMatchObject({ elsewhere: 1 });
    expect(report.elsewhere).toEqual([{ did: moved.did, status: "active" }]);
    await takedown(moved.did);
    await expect(all(true)).resolves.toMatchObject({
      elsewhere: [{ did: moved.did, status: "takendown" }]
    });

    for (const { did } of [off, down, kept]) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each in turn
      await expect(lists(did)).resolves.toEqual([newDid]);
    }
  });

  it("loses nothing where the one before is taken away too early, but until it is put back", async () => {
    await under("before");

    const { did } = await makeGroup(sandbox, "alice", "tamarind");
    const app = await session(did);

    await under("after");

    const report = await all(true);

    // Named with the keys it lists, so an operator can see it is the one before that is missing.
    expect(report.uncontrolled).toEqual([{ did, rotationKeys: [oldDid] }]);
    expect(report.done).toBe(false);
    await expect(change(did)).resolves.toMatchObject({
      state: "uncontrolled"
    });
    await expect(signedIn(app)).resolves.toMatchObject({ status: 401 });
    // It writes all the same: its own keys are its own.
    await works(did);
    await under("changing");
    await expect(signedIn(app)).resolves.toMatchObject({ status: 200 });
    await expect(change(did)).resolves.toEqual({ state: "current" });
    await expect(lists(did)).resolves.toEqual([newDid]);
    await works(did);
  });

  it("is gone back from by the two swapped, while the host has both", async () => {
    await under("before");

    const { did } = await makeGroup(sandbox, "alice", "umbel");

    await under("changing");
    await expect(change(did)).resolves.toEqual({ state: "current" });
    await sandbox.restart(false, {
      PLC_ROTATION_KEY: secrets.changing["PLC_ROTATION_KEY_PREVIOUS"]!,
      PLC_ROTATION_KEY_PREVIOUS: secrets.changing["PLC_ROTATION_KEY"]!
    });
    await expect(change(did)).resolves.toEqual({ state: "current" });
    await expect(lists(did)).resolves.toEqual([oldDid]);
    await works(did);
  });
});
