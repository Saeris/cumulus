import {
  P256PrivateKeyExportable,
  Secp256k1PrivateKeyExportable
} from "@atcute/crypto";
import {
  signOperation,
  signTombstone,
  type Operation,
  type UnsignedOperation
} from "@atcute/did-plc";
import type { Account } from "@saeris/terrarium";
import {
  afterAll,
  afterEach,
  beforeAll,
  describe,
  expect,
  it,
  vi
} from "vite-plus/test";
import { asGroup } from "./as-group";
import { MOVING, ok } from "./moving";
import { groupSession } from "./oauth-app";
import { startSandbox, subscribe, type Sandbox } from "./sandbox";
import { admit, call, makeGroup, type Answer, type Group } from "./spec/groups";
import type { Upset } from "./stored-keys-host";

/**
 * A group is only as safe as its host while the host alone holds a rotation key of its DID: one that fails, turns on its groups, or lets its key out, takes them all with it. A steward's own key, ranked above the host's, is the way back from each, so what is held here is that it always is above it, that it does what it is for against a directory that checks as plc.directory does, that the host never says a key is there which isn't, and that nobody but who configures the group puts one there or takes one off.
 */

const ADD = "org.atgrp.internal.addRecoveryKey";
const REMOVE = "org.atgrp.internal.removeRecoveryKey";
const LIST = "org.atgrp.internal.listRecoveryKeys";

const HOUR_MS = 60 * 60 * 1000;

interface Logged {
  readonly cid: string;
  readonly createdAt: string;
  readonly nullified: boolean;
  readonly operation: UnsignedOperation;
}

/** A key a steward holds, whose private half never leaves them. */
interface Held {
  readonly key: Secp256k1PrivateKeyExportable;
  readonly did: `did:key:${string}`;
}

let sandbox: Sandbox;
let alice: Account;
let bob: Account;
let carol: Account;
let oscar: Account;
let oldDid: Held["did"];
let newDid: Held["did"];
let secrets: Readonly<
  Record<"before" | "changing", Readonly<Record<string, string>>>
>;

const held = async (): Promise<Held> => {
  const key = await Secp256k1PrivateKeyExportable.createKeypair();

  return { key, did: await key.exportPublicKey("did") };
};

const directory = async (path: string, init?: RequestInit): Promise<Response> =>
  sandbox.terrarium.fetch(new Request(`https://plc.directory/${path}`, init));

const audit = async (did: string): Promise<Logged[]> =>
  (await directory(`${did}/log/audit`)).json<Logged[]>();

/** The rotation keys `did` lists, the highest rank first, as the directory has them. */
const lists = async (did: string): Promise<string[]> =>
  (await (await directory(`${did}/data`)).json<{ rotationKeys: string[] }>())
    .rotationKeys;

/** `operation` posted to the directory by whoever holds it: its status. */
const post = async (did: string, operation: unknown): Promise<number> =>
  (
    await directory(did, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(operation)
    })
  ).status;

/** An operation built on `on`, saying what that says but for `asked`, signed by `key`, as a steward signs one with no host's help. */
const after = async (
  on: Logged,
  asked: Partial<UnsignedOperation>,
  { key }: Held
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

const add = async (
  { did }: Group,
  key: string,
  who: Account = alice
): Promise<Answer> => call(sandbox, who, ADD, { body: { group: did, key } });

const remove = async (
  { did }: Group,
  key: string,
  who: Account = alice
): Promise<Answer> => call(sandbox, who, REMOVE, { body: { group: did, key } });

const list = async ({ did }: Group, who: Account = alice): Promise<Answer> =>
  call(sandbox, who, LIST, { params: { group: did } });

const refusal = (error: string, status = 400): Record<string, unknown> => ({
  status,
  body: { error, message: expect.any(String) as unknown }
});

const done = { status: 200, body: {} };

/** What the group's log says was done to its recovery keys, the first first. */
const logged = async ({ did }: Group): Promise<unknown[]> =>
  (
    (
      await call(sandbox, alice, "org.atgrp.internal.listGroupTokens", {
        params: { group: did }
      })
    ).body["activity"] as Record<string, unknown>[]
  )
    .filter(({ action }) => String(action).endsWith("recovery key"))
    .map(({ member, action, clientId }) => ({ member, action, clientId }))
    .toReversed();

/** A key added or taken off as if at `at`, by the group's object, as the method asks it: its error, or none. */
const changedAt = async (
  { did }: Group,
  how: "add" | "remove",
  key: string,
  at: number
): Promise<{ error: string; message: string } | undefined> =>
  (
    await sandbox.call<{
      refused?: { error: string; message: string };
    }>("GROUP", did, "changeRecoveryKeys", alice.did, how, key, at)
  ).refused;

const upset = async (did: string, how: Upset): Promise<void> => {
  await sandbox.call("GROUP", did, "upsetNext", how);
};

const operates = async (
  method: "takeDownGroup" | "restoreGroup",
  { did }: Group
): Promise<void> => {
  ok(
    method,
    await call(sandbox, oscar, `org.atgrp.internal.${method}`, {
      body: { group: did }
    })
  );
};

/** The group's next operation as the host signs it for an app of alice's. */
const signed = async (
  { did }: Group,
  asked: Record<string, unknown>
): Promise<Answer> =>
  asGroup(
    sandbox,
    await groupSession(sandbox, alice, did, MOVING),
    "com.atproto.identity.signPlcOperation",
    { body: asked }
  );

describe("recovery keys", { timeout: 60_000 }, () => {
  beforeAll(async () => {
    sandbox = await startSandbox({
      accounts: ["alice", "bob", "carol", "oscar"],
      admins: ["oscar"],
      entry: "src/__tests__/stored-keys-host.ts"
    });
    alice = sandbox.accounts["alice"]!;
    bob = sandbox.accounts["bob"]!;
    carol = sandbox.accounts["carol"]!;
    oscar = sandbox.accounts["oscar"]!;

    const [old, fresh] = await Promise.all([held(), held()]);
    const [was, now] = await Promise.all([
      old.key.exportPrivateKey("rawHex"),
      fresh.key.exportPrivateKey("rawHex")
    ]);

    oldDid = old.did;
    newDid = fresh.did;
    secrets = {
      before: { PLC_ROTATION_KEY: was },
      changing: { PLC_ROTATION_KEY: now, PLC_ROTATION_KEY_PREVIOUS: was }
    };
    await sandbox.restart(false, secrets.before);
  }, 180_000);

  afterEach(() => {
    sandbox.intercept = undefined;
  });

  afterAll(async () => {
    await sandbox?.dispose();
  });

  it("are added after one another and above the host's, and taken off, the rest keeping their order, with who added each, and nothing else of the group's identity changed or told", async () => {
    const group = await makeGroup(sandbox, "alice", "ash");
    const [first, second] = await Promise.all([held(), held()]);
    // The directory takes P-256 keys as it does secp256k1's.
    const third = await (
      await P256PrivateKeyExportable.createKeypair()
    ).exportPublicKey("did");
    const host = { key: oldDid, holder: "host" };

    await expect(list(group)).resolves.toEqual({
      status: 200,
      body: { keys: [host], hostHolds: true, max: 4 }
    });

    const firehose = await subscribe(sandbox);

    try {
      for (const key of [first.did, second.did, third]) {
        // oxlint-disable-next-line eslint/no-await-in-loop -- one after the other
        await expect(add(group, key)).resolves.toEqual(done);
      }

      await expect(list(group)).resolves.toEqual({
        status: 200,
        body: {
          keys: [
            ...[first.did, second.did, third].map((key) => ({
              key,
              holder: "steward",
              addedBy: alice.did,
              addedAt: expect.stringMatching(
                /^\d{4}-\d\d-\d\dT.*Z$/u
              ) as unknown
            })),
            host
          ],
          hostHolds: true,
          max: 4
        }
      });
      await expect(remove(group, second.did)).resolves.toEqual(done);
      // Rotation keys are in no DID document, so there is nothing for the network to read again.
      await expect(firehose.quiet(300)).resolves.toBe(true);
    } finally {
      firehose.close();
    }

    await expect(lists(group.did)).resolves.toEqual([first.did, third, oldDid]);

    const log = await audit(group.did);

    expect(log).toHaveLength(5);

    for (const { operation, nullified } of log) {
      expect(nullified).toBe(false);
      expect(operation).toMatchObject({
        alsoKnownAs: log[0]?.operation.alsoKnownAs,
        verificationMethods: log[0]?.operation.verificationMethods,
        services: log[0]?.operation.services
      });
    }

    // Done by the member, through no app.
    await expect(logged(group)).resolves.toEqual(
      ["added", "added", "added", "removed"].map((what) => ({
        member: alice.did,
        action: `${what} a recovery key`,
        clientId: undefined
      }))
    );
  });

  it("undo what the host signed: a steward takes the group's identity back from whoever took it with the host's own key, with theirs and no host", async () => {
    const group = await makeGroup(sandbox, "alice", "birch");
    const [steward, stranger, thief] = await Promise.all([
      held(),
      held(),
      held()
    ]);

    await expect(add(group, steward.did)).resolves.toEqual(done);

    const good = (await audit(group.did)).at(-1)!;

    // The host signs the group away: its rotation keys all another's, its handle and its PDS elsewhere. The directory takes it, as the host's key is one the group lists.
    const stolen = await signed(group, {
      rotationKeys: [thief.did],
      alsoKnownAs: ["at://stolen.example.com"]
    });

    ok("signPlcOperation", stolen);
    await expect(post(group.did, stolen.body["operation"])).resolves.toBe(200);
    await expect(lists(group.did)).resolves.toEqual([thief.did]);
    await expect(list(group)).resolves.toMatchObject({
      status: 200,
      body: {
        keys: [{ key: thief.did, holder: "steward" }],
        hostHolds: false
      }
    });
    await expect(add(group, stranger.did)).resolves.toMatchObject(
      refusal("NotController")
    );

    // A key the group never listed undoes nothing. The steward's does, built on the last operation that was right.
    await expect(
      post(group.did, await after(good, {}, stranger))
    ).resolves.not.toBe(200);
    await expect(post(group.did, await after(good, {}, steward))).resolves.toBe(
      200
    );

    const log = await audit(group.did);

    expect(log.map(({ nullified }) => nullified)).toEqual([
      false,
      false,
      true,
      false
    ]);
    expect(log.at(-1)?.operation).toMatchObject({
      rotationKeys: [steward.did, oldDid],
      alsoKnownAs: good.operation.alsoKnownAs
    });

    // The thief's key buys nothing now, and the host does the group's bidding again.
    await expect(
      post(group.did, await after(log[2]!, {}, thief))
    ).resolves.not.toBe(200);
    await expect(add(group, stranger.did)).resolves.toEqual(done);
    await expect(lists(group.did)).resolves.toEqual([
      steward.did,
      stranger.did,
      oldDid
    ]);
  });

  it("taken off by the host, can be put back by whoever holds one for 72 hours, as the host's ranks below it, but not once another steward's that ranks above it took it off", async () => {
    const group = await makeGroup(sandbox, "alice", "bramble");
    const [high, low] = await Promise.all([held(), held()]);

    await expect(add(group, high.did)).resolves.toEqual(done);
    await expect(add(group, low.did)).resolves.toEqual(done);

    const both = (await audit(group.did)).at(-1)!;

    await expect(remove(group, low.did)).resolves.toEqual(done);

    const removed = (await audit(group.did)).at(-1)!;
    const back = await after(both, {}, low);

    vi.useFakeTimers({ toFake: ["Date"] });

    try {
      vi.setSystemTime(Date.parse(removed.createdAt) + 72 * HOUR_MS + 1000);
      await expect(post(group.did, back)).resolves.not.toBe(200);
    } finally {
      vi.useRealTimers();
    }

    await expect(post(group.did, back)).resolves.toBe(200);
    await expect(lists(group.did)).resolves.toEqual([
      high.did,
      low.did,
      oldDid
    ]);

    const again = (await audit(group.did)).at(-1)!;

    await expect(
      post(
        group.did,
        await after(again, { rotationKeys: [high.did, oldDid] }, high)
      )
    ).resolves.toBe(200);
    await expect(
      post(group.did, await after(again, {}, low))
    ).resolves.not.toBe(200);
    await expect(lists(group.did)).resolves.toEqual([high.did, oldDid]);
  });

  it("are moved above the host's where one was below it, at the next change, as below it one could undo nothing", async () => {
    const group = await makeGroup(sandbox, "alice", "cedar");
    const [high, low, more] = await Promise.all([held(), held(), held()]);

    await expect(add(group, high.did)).resolves.toEqual(done);

    const last = (await audit(group.did)).at(-1)!;

    await expect(
      post(
        group.did,
        await after(last, { rotationKeys: [high.did, oldDid, low.did] }, high)
      )
    ).resolves.toBe(200);
    // Put there without the host, so it can't say who by.
    await expect(list(group)).resolves.toMatchObject({
      body: {
        keys: [
          { key: high.did, holder: "steward", addedBy: alice.did },
          { key: oldDid, holder: "host" },
          { key: low.did, holder: "steward" }
        ]
      }
    });
    await expect(add(group, more.did)).resolves.toEqual(done);
    await expect(lists(group.did)).resolves.toEqual([
      high.did,
      low.did,
      more.did,
      oldDid
    ]);
  });

  it("are never either of the host's own keys while those are being changed, and leave the one the group lists last", async () => {
    const group = await makeGroup(sandbox, "alice", "dogwood");
    const steward = await held();

    await sandbox.restart(false, secrets.changing);

    try {
      // Were the one before added while it is replaced, whoever got it out would rank above the host for good.
      const refused = async (): Promise<void> => {
        for (const key of [oldDid, newDid]) {
          // oxlint-disable-next-line eslint/no-await-in-loop -- each in turn
          await expect(add(group, key)).resolves.toMatchObject(
            refusal("AlreadyAdded")
          );
          // oxlint-disable-next-line eslint/no-await-in-loop -- each in turn
          await expect(remove(group, key)).resolves.toMatchObject(
            refusal("HostKey")
          );
        }
      };

      await refused();
      await expect(add(group, steward.did)).resolves.toEqual(done);
      await expect(lists(group.did)).resolves.toEqual([steward.did, oldDid]);
      await expect(list(group)).resolves.toMatchObject({
        body: {
          keys: [
            { key: steward.did, holder: "steward" },
            { key: oldDid, holder: "host" }
          ],
          hostHolds: true
        }
      });
      await sandbox.call("GROUP", group.did, "changeRotationKey", false);
      await expect(lists(group.did)).resolves.toEqual([steward.did, newDid]);
      await refused();
      await expect(remove(group, steward.did)).resolves.toEqual(done);
      await expect(lists(group.did)).resolves.toEqual([newDid]);
    } finally {
      await sandbox.restart(false, secrets.before);
    }
  });

  it("are refused where they can't be, or aren't, with nothing sent: a fifth, one there already, one not there, and what is no key the directory takes", async () => {
    const group = await makeGroup(sandbox, "alice", "elder");
    const keys = await Promise.all(Array.from({ length: 5 }, held));
    // Ed25519, which atproto signs nothing with: a key did:key's own spec has for an example.
    const ed25519 = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";

    for (const key of ["did:key:zNotOne", "did:web:x.test", ed25519]) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each in turn
      await expect(add(group, key)).resolves.toMatchObject(
        refusal("InvalidKey")
      );
    }

    await expect(add(group, "not a key")).resolves.toMatchObject(
      refusal("InvalidRequest")
    );
    await expect(remove(group, keys[0]!.did)).resolves.toMatchObject(
      refusal("UnknownKey")
    );

    for (const { did } of keys.slice(0, 4)) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- one after the other
      await expect(add(group, did)).resolves.toEqual(done);
    }

    await expect(add(group, keys[4]!.did)).resolves.toMatchObject(
      refusal("TooManyKeys")
    );
    await expect(add(group, keys[3]!.did)).resolves.toMatchObject(
      refusal("AlreadyAdded")
    );
    await expect(audit(group.did)).resolves.toHaveLength(5);
  });

  it("are shown to and changed by those whose roles configure the group alone, asked before the directory is", async () => {
    const group = await makeGroup(sandbox, "alice", "fir");
    const { did } = await held();

    await admit(sandbox, alice, group.did, [bob]);

    let asked = 0;

    sandbox.intercept = (request) => {
      asked += request.url.includes(group.did) ? 1 : 0;

      return undefined;
    };

    // A plain member, and one who isn't.
    for (const who of [bob, carol]) {
      for (const answer of [
        // oxlint-disable-next-line eslint/no-await-in-loop -- each in turn
        await list(group, who),
        // oxlint-disable-next-line eslint/no-await-in-loop -- each in turn
        await add(group, did, who),
        // oxlint-disable-next-line eslint/no-await-in-loop -- each in turn
        await remove(group, did, who)
      ]) {
        expect(answer).toMatchObject(refusal("Forbidden", 403));
      }
    }

    expect(asked).toBe(0);
    await expect(audit(group.did)).resolves.toHaveLength(1);
  });

  it("added at once are all there after, each built on the one before", async () => {
    const group = await makeGroup(sandbox, "alice", "grove");
    const keys = await Promise.all([held(), held(), held()]);

    await expect(
      Promise.all(keys.map(async ({ did }) => add(group, did)))
    ).resolves.toEqual([done, done, done]);

    const listed = await lists(group.did);

    expect(listed.at(-1)).toBe(oldDid);
    expect(listed.toSorted()).toEqual(
      [...keys.map(({ did }) => did), oldDid].toSorted()
    );
  });

  it("changed, leave an operation handed out before no good, and nothing kept of it", async () => {
    const group = await makeGroup(sandbox, "alice", "hazel");
    const [steward, thief] = await Promise.all([held(), held()]);
    const handedOut = await signed(group, { rotationKeys: [thief.did] });
    const outstanding = async (): Promise<unknown[]> =>
      sandbox.call(
        "GROUP",
        group.did,
        "rows",
        "SELECT cid FROM plc_outstanding"
      );

    ok("signPlcOperation", handedOut);
    await expect(outstanding()).resolves.toHaveLength(1);
    await expect(add(group, steward.did)).resolves.toEqual(done);
    await expect(outstanding()).resolves.toEqual([]);
    await expect(
      post(group.did, handedOut.body["operation"])
    ).resolves.not.toBe(200);
    await expect(lists(group.did)).resolves.toEqual([steward.did, oldDid]);
  });

  it("are changed five times in an hour, ten in a day and thirty in a week at most, whatever is refused besides, and apart from what signPlcOperation may sign", async () => {
    const group = await makeGroup(sandbox, "alice", "iris");
    const { did } = await held();
    const now = Date.now();
    let there = false;
    /** The key put there or taken off again, whichever is next, `count` times, as if `ago` before now. */
    const toggle = async (count: number, ago: number): Promise<void> => {
      for (let n = 0; n < count; n++) {
        // oxlint-disable-next-line eslint/no-await-in-loop -- one after the other
        await expect(
          changedAt(group, there ? "remove" : "add", did, now - ago)
        ).resolves.toBeUndefined();
        there = !there;
      }
    };
    const refused = async (per: string): Promise<void> => {
      await expect(
        call(sandbox, alice, there ? REMOVE : ADD, {
          body: { group: group.did, key: did }
        })
      ).resolves.toEqual({
        status: 429,
        body: {
          error: "RateLimitExceeded",
          message: expect.stringContaining(`in the last ${per}: `) as unknown
        }
      });
    };

    // Ten a day for three days, each older than a day before the next.
    for (const days of [6, 4, 2]) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- the oldest first
      await toggle(5, days * 24 * HOUR_MS);
      // oxlint-disable-next-line eslint/no-await-in-loop -- as above
      await toggle(5, days * 24 * HOUR_MS - 2 * HOUR_MS);
    }

    await refused("week");

    const daily = await makeGroup(sandbox, "alice", "jasmine");
    const [one, other] = await Promise.all([held(), held()]);

    for (const [index, ago] of [3, 3, 3, 3, 3, 2, 2, 2, 2].entries()) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- one after the other
      await expect(
        changedAt(
          daily,
          index % 2 === 0 ? "add" : "remove",
          one.did,
          now - ago * HOUR_MS
        )
      ).resolves.toBeUndefined();
    }

    await expect(add(daily, other.did)).resolves.toEqual(done);
    await expect(remove(daily, other.did)).resolves.toMatchObject({
      status: 429,
      body: { message: expect.stringContaining("in the last day: ") as unknown }
    });

    const hourly = await makeGroup(sandbox, "alice", "kudzu");

    // As many operations as the host signs in an hour for a member to send, first.
    for (let n = 0; n < 3; n++) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- one after the other
      ok("signPlcOperation", await signed(hourly, {}));
    }

    await expect(signed(hourly, {})).resolves.toMatchObject({ status: 429 });

    for (const change of [add, remove, add, remove, add]) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- one after the other
      await expect(change(hourly, did)).resolves.toEqual(done);
      // One refused for itself spends nothing.
      // oxlint-disable-next-line eslint/no-await-in-loop -- one after the other
      await expect(add(hourly, oldDid)).resolves.toMatchObject(
        refusal("AlreadyAdded")
      );
    }

    await expect(remove(hourly, did)).resolves.toMatchObject({
      status: 429,
      body: {
        message: expect.stringContaining(
          "5 times in the last hour: "
        ) as unknown
      }
    });
    // The five, and the two that withdrew what was signed before the last: within the ten the directory takes in an hour.
    await expect(audit(hourly.did)).resolves.toHaveLength(8);
  });

  it("are only listed while the group is taken down, and changed again once it is back; and are changed while it is switched off", async () => {
    const group = await makeGroup(sandbox, "alice", "laurel");
    const [first, second] = await Promise.all([held(), held()]);

    await expect(add(group, first.did)).resolves.toEqual(done);
    await operates("takeDownGroup", group);
    await expect(add(group, second.did)).resolves.toMatchObject(
      refusal("RepoTakendown")
    );
    await expect(remove(group, first.did)).resolves.toMatchObject(
      refusal("RepoTakendown")
    );
    await expect(list(group)).resolves.toMatchObject({
      status: 200,
      body: { keys: [{ key: first.did }, { key: oldDid }], hostHolds: true }
    });
    await expect(audit(group.did)).resolves.toHaveLength(2);
    await operates("restoreGroup", group);
    ok(
      "deactivateAccount",
      await asGroup(
        sandbox,
        await groupSession(sandbox, alice, group.did, MOVING),
        "com.atproto.server.deactivateAccount",
        { body: {} }
      )
    );
    await expect(add(group, second.did)).resolves.toEqual(done);
    await expect(lists(group.did)).resolves.toEqual([
      first.did,
      second.did,
      oldDid
    ]);
  });

  it("are there when the directory took them, though its answer was lost, and are not said to be when it didn't", async () => {
    const group = await makeGroup(sandbox, "alice", "maple");
    const [first, second] = await Promise.all([held(), held()]);

    await upset(group.did, "lost");
    await expect(add(group, first.did)).resolves.toEqual(done);
    await expect(audit(group.did)).resolves.toHaveLength(2);
    await expect(list(group)).resolves.toMatchObject({
      body: { keys: [{ key: first.did, addedBy: alice.did }, { key: oldDid }] }
    });

    /** The directory answering `method` for this group with `status`. */
    const failing = (method: string, status: number): void => {
      sandbox.intercept = (request) =>
        request.method === method && request.url.includes(group.did)
          ? Response.json({ message: "not today" }, { status })
          : undefined;
    };

    for (const [method, status, answer] of [
      ["POST", 500, refusal("UpstreamFailure", 502)],
      ["GET", 500, refusal("UpstreamFailure", 502)],
      [
        "POST",
        400,
        {
          status: 400,
          body: {
            error: "InvalidOperation",
            message: expect.stringContaining("not today") as unknown
          }
        }
      ]
    ] as const) {
      failing(method, status);
      // oxlint-disable-next-line eslint/no-await-in-loop -- each in turn
      await expect(add(group, second.did)).resolves.toMatchObject(answer);
    }

    sandbox.intercept = undefined;
    await expect(lists(group.did)).resolves.toEqual([first.did, oldDid]);
    await expect(logged(group)).resolves.toHaveLength(1);
    // The one that may have been taken was counted, and the one the directory refused wasn't.
    await expect(
      sandbox.call("GROUP", group.did, "rows", "SELECT at FROM recovery_change")
    ).resolves.toHaveLength(2);
  });

  it("are no longer the group's to change here once its DID is ended", async () => {
    const group = await makeGroup(sandbox, "alice", "nettle");
    const steward = await held();

    await expect(add(group, steward.did)).resolves.toEqual(done);

    const { cid } = (await audit(group.did)).at(-1)!;

    await expect(
      post(
        group.did,
        await signTombstone({ type: "plc_tombstone", prev: cid }, steward.key)
      )
    ).resolves.toBe(200);

    for (const answer of [
      await list(group),
      await add(group, (await held()).did),
      await remove(group, steward.did)
    ]) {
      expect(answer).toMatchObject(refusal("NotController"));
    }
  });
});
