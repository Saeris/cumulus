import { fromBytes, type Bytes } from "@atcute/cbor";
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
import {
  PlcDidDocumentResolver,
  type DidDocumentResolver
} from "@atcute/identity-resolver";
import type { Did, SpaceRef } from "@atcute/lexicons/syntax";
import { XrpcSpaceCredentialResolver } from "@atcute/space-client/credentials";
import { SpaceReader } from "@atcute/space-client/reader";
import {
  def,
  MemoryBlockstore,
  readCarWithRoot,
  verifyCommitSig,
  verifyRepoCar
} from "@atproto/repo";
import type { Account } from "@saeris/terrarium";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import {
  changeGroups,
  everyGroup,
  type Report
} from "../../scripts/change-keys";
import type { Changed, KeysOutcome } from "../change-keys";
import { keyId } from "../sealed-keys";
import { asGroup } from "./as-group";
import { answerOf, arriving, move, MOVING, ok } from "./moving";
import { groupSession } from "./oauth-app";
import {
  startSandbox,
  subscribe,
  terrariumHost,
  type HostReach,
  type Sandbox,
  type Subscription
} from "./sandbox";
import {
  call,
  makeGroup,
  metaOf,
  query,
  type Answer,
  type Group
} from "./spec/groups";
import { fromPds, readRecord } from "./spec/readers";
import type { Upset } from "./stored-keys-host";
import { WORKER } from "./worker-host";

/**
 * Whoever holds a group's private keys is the group, and a group whose keys are lost can sign nothing again. So where they may have got out, or were lost, every group must be able to be given others, and be the same group after: its DID document names the new keys, and what it signs, its repo's latest commit among it, is signed with the key the document names, whatever stops the change halfway. What everyone who checks a signature relies on is that the two never part: a key the directory names and nobody holds would end the group, and a commit signed with a key it does not name is one no relay takes.
 *
 * Every signature here is checked with atproto's own `@atproto/repo`, or atcute's reader of spaces, against the key the sandbox's directory names.
 */

const ENTRY = "src/__tests__/stored-keys-host.ts";
const CHANGE = "test.cumulus.changeGroupKeys";
const RESEAL = "test.cumulus.resealGroupKeys";
const OLD = "a1".repeat(32);
const NEW = "b2".repeat(32);

/** What the directory's `/data` says of a DID. */
interface Data {
  readonly rotationKeys: string[];
  readonly alsoKnownAs: string[];
  readonly verificationMethods: Record<string, string>;
  readonly services: Record<string, { type: string; endpoint: string }>;
}

interface Logged {
  readonly cid: string;
  readonly operation: UnsignedOperation;
}

let sandbox: Sandbox;
let elsewhere: HostReach;
let alice: Account;
let oscar: Account;
let writes = 0;
/** The one group here that moves away, its DID. */
let hazel: string;

const now = (): string => new Date().toISOString();

const plc = async <T>(path: string): Promise<T> =>
  (
    await sandbox.terrarium.fetch(new Request(`https://plc.directory/${path}`))
  ).json<T>();

const data = async (did: string): Promise<Data> => plc(`${did}/data`);

const audit = async (did: string): Promise<Logged[]> => plc(`${did}/log/audit`);

/** `operation` posted to the directory by whoever holds it: its status. */
const post = async (did: string, operation: unknown): Promise<number> =>
  (
    await sandbox.terrarium.fetch(
      new Request(`https://plc.directory/${did}`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(operation)
      })
    )
  ).status;

/** What the group's object stores, as `sql` finds it. */
const rows = async (
  did: string,
  sql: string
): Promise<Record<string, unknown>[]> =>
  sandbox.call("GROUP", did, "rows", sql);

const state = async (did: string): Promise<unknown> =>
  (await rows(did, "SELECT state FROM key_change"))[0]?.["state"];

/** The keys of one group changed, as the operator's method asks its object. */
const change = async (
  did: string,
  before = now(),
  check = false
): Promise<KeysOutcome | undefined> =>
  sandbox.call("GROUP", did, "changeKeys", Date.parse(before), check);

const upset = async (did: string, how: Upset): Promise<void> => {
  await sandbox.call("GROUP", did, "upsetNext", how);
};

const alarm = async (did: string): Promise<void> => {
  await sandbox.call("GROUP", did, "runAlarm");
};

/** A page of the method, as `who` asks it. */
const ask = async (
  body: Record<string, unknown>,
  who = oscar
): Promise<Answer> => call(sandbox, who, CHANGE, { body });

/** Every group, as the command an operator runs asks, a few to a page so that it pages. */
const all = async (before: string, check: boolean): Promise<Report> =>
  everyGroup(
    async (input) => {
      const answer = await ask({ ...input, limit: 2 });

      expect(answer).toMatchObject({ status: 200 });

      return answer.body as unknown as Changed;
    },
    { before, check }
  );

const write = async (did: string): Promise<void> => {
  writes += 1;
  await sandbox.call("GROUP", did, "write", [
    {
      action: "create",
      collection: "com.example.note",
      rkey: `n${String(writes)}`,
      value: { $type: "com.example.note" }
    }
  ]);
};

/** The group is whole: its repo's latest commit, and every record in it, checks against the signing key the directory names; its about record is read with a credential it signs and a MAC under the KEM key named there; and it signs another commit, which checks too. */
const works = async (did: string): Promise<void> => {
  for (const next of ["as it is", "after a write"]) {
    if (next === "after a write") {
      // oxlint-disable-next-line eslint/no-await-in-loop -- one after the other
      await write(did);
    }

    // oxlint-disable-next-line eslint/no-await-in-loop -- as above
    const { verificationMethods } = await data(did);
    // oxlint-disable-next-line eslint/no-await-in-loop -- as above
    const car = await query(sandbox, "com.atproto.sync.getRepo", { did });

    expect(car.status).toBe(200);
    // oxlint-disable-next-line eslint/no-await-in-loop -- as above
    await verifyRepoCar(
      // oxlint-disable-next-line eslint/no-await-in-loop -- as above
      new Uint8Array(await car.arrayBuffer()),
      did,
      verificationMethods["atproto"]
    );
  }

  await expect(
    readRecord(sandbox, metaOf(did), did, "org.atgrp.about", "self")
  ).resolves.toMatchObject({ $type: "org.atgrp.about" });
};

/** The next `count` events of `did` the firehose carries. */
const eventsOf = async (
  firehose: Subscription,
  did: string,
  count: number
): Promise<{ t: string | undefined; body: Record<string, unknown> }[]> => {
  const seen: { t: string | undefined; body: Record<string, unknown> }[] = [];

  while (seen.length < count) {
    // oxlint-disable-next-line eslint/no-await-in-loop -- each frame in turn
    const { header, body } = await firehose.next();

    if (body["did"] === did || body["repo"] === did) {
      seen.push({ t: header.t, body });
    }
  }

  return seen;
};

/** The commit a `#sync` carries, checked as a relay checks it: signed by the key the directory names now. */
const synced = async (
  body: Record<string, unknown>
): Promise<{ cid: string; rev: string; data: string }> => {
  const { root, blocks } = await readCarWithRoot(
    fromBytes(body["blocks"] as Bytes)
  );
  const commit = await new MemoryBlockstore(blocks).readObj(root, def.commit);
  const { verificationMethods } = await data(commit.did);

  expect(commit).toMatchObject({ did: body["did"], rev: body["rev"] });
  await expect(
    verifyCommitSig(commit, verificationMethods["atproto"]!)
  ).resolves.toBe(true);

  return {
    cid: root.toString(),
    rev: commit.rev,
    data: commit.data.toString()
  };
};

/** The host started again with these key-encryption keys. */
const restart = async (current?: string, previous?: string): Promise<void> =>
  sandbox.restart(false, {
    ...(current !== undefined && { KEY_ENCRYPTION_KEY: current }),
    ...(previous !== undefined && { KEY_ENCRYPTION_KEY_PREVIOUS: previous })
  });

/** `group`'s next operation, as `signPlcOperation` hands it to alice's app. */
const handedOut = async (
  group: Group,
  asked: Record<string, unknown>
): Promise<Operation> => {
  const answer = await asGroup(
    sandbox,
    await groupSession(sandbox, alice, group.did, MOVING),
    "com.atproto.identity.signPlcOperation",
    { body: asked }
  );

  ok("signPlcOperation", answer);

  return answer.body["operation"] as Operation;
};

const makeElsewhere = async (label: string): Promise<Group> =>
  makeGroup(elsewhere, "alice", label);

describe("new keys for a host's groups", () => {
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
  }, 180_000);

  afterAll(async () => {
    await sandbox?.dispose();
  });

  describe("where a change of keys stands", () => {
    it("moves only as it may, so no key is named before it is stored, nor taken before it is named", async () => {
      const scratch = "scratch";
      const moves = async (
        ...asked: [from: string, to: string, keyed: boolean][]
      ): Promise<string[]> =>
        sandbox.call("GROUP", scratch, "keyChangeMoves", asked);

      await expect(
        moves(
          ["none", "sent", true],
          ["none", "done", false],
          ["none", "made", false],
          ["none", "made", true],
          // Not from a state it is not in.
          ["sent", "done", false],
          ["made", "sent", false],
          ["sent", "sent", false],
          // Refused by the directory, the same keys are tried again.
          ["sent", "made", false],
          ["made", "sent", false],
          ["sent", "done", false],
          ["done", "sent", false],
          // Another change is of other keys.
          ["done", "made", false],
          ["done", "made", true]
        )
      ).resolves.toEqual([
        "a change of keys that is none is not moved from none to sent",
        "a change of keys that is none is not moved from none to done",
        "a change of keys that is none is not moved from none to made",
        "made",
        "a change of keys that is made is not moved from sent to done",
        "sent",
        "a change of keys that is sent is not moved from sent to sent",
        "made",
        "sent",
        "done",
        "a change of keys that is done is not moved from done to sent",
        "a change of keys that is done is not moved from done to made",
        "made"
      ]);

      // The table itself holds the private keys exactly until it is done.
      for (const sql of [
        "UPDATE key_change SET state = 'done'",
        "UPDATE key_change SET kem_key = NULL",
        "UPDATE key_change SET state = 'elsewhere'"
      ]) {
        // oxlint-disable-next-line eslint/no-await-in-loop -- each in turn
        await expect(rows(scratch, sql)).rejects.toThrow("CHECK constraint");
      }
    });
  });

  describe("a group given new keys", { timeout: 90_000 }, () => {
    it("is asked by the host's operators alone, of keys made before a time that is not to come", async () => {
      await expect(ask({ before: now() }, alice)).resolves.toMatchObject({
        status: 403,
        body: { error: "Forbidden" }
      });
      await expect(
        ask({ before: new Date(Date.now() + 3_600_000).toISOString() })
      ).resolves.toMatchObject({
        status: 400,
        body: { error: "InvalidRequest" }
      });
      await expect(ask({})).resolves.toMatchObject({ status: 400 });
      await expect(
        ask({ before: now(), group: "did:plc:nobodynobodynobodynobody" })
      ).resolves.toMatchObject({ body: { error: "GroupNotFound" } });
    });

    it("has both named in its DID document and nothing else there changed, and tells the network who it is before the commit it signed again, its records untouched", async () => {
      const group = await makeGroup(sandbox, "alice", "ash");

      await write(group.did);

      const before = await data(group.did);
      const [head] = await rows(group.did, "SELECT cid, rev, data FROM head");
      const firehose = await subscribe(sandbox);

      try {
        await expect(change(group.did)).resolves.toEqual({ state: "current" });

        const events = await eventsOf(firehose, group.did, 2);

        // In this order: a relay reads the document again at an #identity, and checks a #sync against the one it has.
        expect(events.map(({ t }) => t)).toEqual(["#identity", "#sync"]);
        expect(events[0]?.body).toMatchObject({ handle: group.handle });

        const commit = await synced(events[1]!.body);

        expect(commit.data).toBe(head?.["data"]);
        expect(commit.cid).not.toBe(head?.["cid"]);
        expect([commit.rev, String(head?.["rev"])].toSorted()).toEqual([
          String(head?.["rev"]),
          commit.rev
        ]);
        await expect(
          (
            await query(sandbox, "com.atproto.sync.getLatestCommit", {
              did: group.did
            })
          ).json()
        ).resolves.toEqual({ cid: commit.cid, rev: commit.rev });
      } finally {
        firehose.close();
      }

      const after = await data(group.did);

      expect(Object.keys(after.verificationMethods).toSorted()).toEqual([
        "atproto",
        "atproto_kem"
      ]);

      for (const name of ["atproto", "atproto_kem"]) {
        expect(after.verificationMethods[name]).not.toBe(
          before.verificationMethods[name]
        );
      }

      expect({ ...after, verificationMethods: {} }).toEqual({
        ...before,
        verificationMethods: {}
      });
      // The private keys from before are kept nowhere, nor are the new ones twice.
      await expect(
        rows(
          group.did,
          "SELECT signing_key, kem_key, signing_did, kem_did FROM key_change"
        )
      ).resolves.toEqual([
        {
          signing_key: null,
          kem_key: null,
          signing_did: after.verificationMethods["atproto"],
          kem_did: after.verificationMethods["atproto_kem"]
        }
      ]);
      await works(group.did);
    });

    it("is given them once for a time asked, however often it is asked", async () => {
      const group = await makeGroup(sandbox, "alice", "birch");
      const before = now();

      await expect(change(group.did, before, true)).resolves.toEqual({
        state: "old"
      });
      await expect(audit(group.did)).resolves.toHaveLength(1);

      for (let asked = 0; asked < 3; asked += 1) {
        // oxlint-disable-next-line eslint/no-await-in-loop -- one after the other
        await expect(change(group.did, before)).resolves.toEqual({
          state: "current"
        });
      }

      await expect(audit(group.did)).resolves.toHaveLength(2);
      // Asked of a later time, it is another change.
      await expect(change(group.did)).resolves.toEqual({ state: "current" });
      await expect(audit(group.did)).resolves.toHaveLength(3);
      await works(group.did);
    });

    it.each([
      ["before its operation left", "unsent", 1],
      [
        "once the directory had it, before the keys were the group's",
        "unheard",
        2
      ]
    ] as const)(
      "stopped %s, goes on by itself as the host starts again",
      async (_when, how, sent) => {
        const group = await makeGroup(sandbox, "alice", how);

        await upset(group.did, how);

        const stopped = Promise.allSettled([change(group.did)]);

        await expect
          .poll(async () => (await audit(group.did)).length, {
            timeout: 10_000
          })
          .toBe(sent);
        await expect.poll(async () => state(group.did)).toBe("sent");
        await restart();
        await expect(stopped).resolves.toMatchObject([{ status: "rejected" }]);
        // By the alarm it set before it changed anything.
        await expect
          .poll(async () => state(group.did), { timeout: 20_000 })
          .toBe("done");
        await expect(audit(group.did)).resolves.toHaveLength(2);
        await works(group.did);
      }
    );

    it("whose directory took the operation and was not heard to, is said to be changing, and finished by the alarm, with no operation sent twice", async () => {
      const group = await makeGroup(sandbox, "alice", "cedar");
      const before = now();

      await upset(group.did, "lost");
      await expect(change(group.did, before)).resolves.toEqual({
        state: "changing"
      });
      await expect(change(group.did, before, true)).resolves.toEqual({
        state: "changing"
      });
      await expect(state(group.did)).resolves.toBe("sent");
      await alarm(group.did);
      await expect(state(group.did)).resolves.toBe("done");
      await expect(audit(group.did)).resolves.toHaveLength(2);
      await works(group.did);
    });

    it("whose directory fails as it is sent the operation is not taken for refused, as it may have it all the same", async () => {
      const group = await makeGroup(sandbox, "alice", "cypress");
      const path = `/${group.did}`;

      sandbox.intercept = (request) =>
        request.method === "POST" && request.url.endsWith(path)
          ? new Response("", { status: 503 })
          : undefined;

      try {
        await expect(change(group.did)).resolves.toEqual({ state: "changing" });
        await expect(state(group.did)).resolves.toBe("sent");
        await works(group.did);
      } finally {
        sandbox.intercept = undefined;
      }

      await alarm(group.did);
      await expect(state(group.did)).resolves.toBe("done");
      await works(group.did);
    });

    it("is given them though its object was made before there was a way to, and has no table of it", async () => {
      const group = await makeGroup(sandbox, "alice", "yew");

      await rows(group.did, "DROP TABLE key_change");
      await restart();
      await expect(change(group.did)).resolves.toEqual({ state: "current" });
      await works(group.did);
    });

    it("whose directory refuses the operation keeps the keys it has, says why, and is given the same new ones when asked again", async () => {
      const group = await makeGroup(sandbox, "alice", "dogwood");
      const path = `/${group.did}`;

      sandbox.intercept = (request) =>
        request.method === "POST" && request.url.endsWith(path)
          ? new Response("too many operations", { status: 429 })
          : undefined;

      try {
        await expect(change(group.did)).resolves.toEqual({
          message: expect.stringMatching(
            /the PLC directory refused .* \(429\): too many operations/u
          ) as unknown
        });
      } finally {
        sandbox.intercept = undefined;
      }

      await expect(state(group.did)).resolves.toBe("made");

      const [made] = await rows(
        group.did,
        "SELECT signing_did FROM key_change"
      );

      await works(group.did);
      await expect(change(group.did)).resolves.toEqual({ state: "current" });
      expect((await data(group.did)).verificationMethods["atproto"]).toBe(
        made?.["signing_did"]
      );
      await works(group.did);
    });

    it("goes on writing and being read as they change, by a reader who holds the document from before too", async () => {
      const group = await makeGroup(sandbox, "alice", "elder");
      const space = metaOf(group.did) as SpaceRef;
      const fetcher: typeof fetch = async (input, init) =>
        sandbox.terrarium.fetch(new Request(input, init));
      const directory = new PlcDidDocumentResolver({ fetch: fetcher });
      const kept = new Map<
        string,
        Awaited<ReturnType<typeof directory.resolve>>
      >();
      /** Keeps each document it read, and reads it again only when asked for a fresh one, as readers' resolvers do. */
      const didResolver: DidDocumentResolver = {
        async resolve(did, options) {
          const held = kept.get(did);

          if (held !== undefined && options?.noCache !== true) {
            return held;
          }

          const read = await directory.resolve(did as Did<"plc">, options);

          kept.set(did, read);

          return read;
        }
      };
      const reader = new SpaceReader({
        space,
        didResolver,
        fetch: fetcher,
        credentialResolver: new XrpcSpaceCredentialResolver({
          didResolver,
          fetch: fetcher,
          delegationTokenProvider: fromPds(sandbox, alice)
        })
      });
      const about = async (): Promise<unknown> =>
        (await reader.getRecord(group.did as Did, "org.atgrp.about", "self"))
          ?.value;

      await expect(about()).resolves.toMatchObject({ displayName: "elder" });
      await Promise.all([
        ...Array.from({ length: 6 }, async () => write(group.did)),
        change(group.did),
        ...Array.from({ length: 6 }, async () => write(group.did))
      ]);
      await expect(state(group.did)).resolves.toBe("done");
      await expect(about()).resolves.toMatchObject({ displayName: "elder" });
      await works(group.did);
    });

    it("takes the operation handed out to a member before it out of the directory's reach, and forgets it", async () => {
      const group = await makeGroup(sandbox, "alice", "fir");
      const stale = await handedOut(group, {
        alsoKnownAs: ["at://stolen.example.com"]
      });

      await expect(
        rows(group.did, "SELECT id FROM plc_outstanding")
      ).resolves.toHaveLength(1);
      await expect(change(group.did)).resolves.toEqual({ state: "current" });
      await expect(
        rows(group.did, "SELECT id FROM plc_outstanding")
      ).resolves.toEqual([]);
      await expect(post(group.did, stale)).resolves.not.toBe(200);
      // Nothing more is sent to withdraw it.
      await alarm(group.did);
      await expect(audit(group.did)).resolves.toHaveLength(2);
      await works(group.did);
    });
  });

  describe(
    "the keys of a group that is not simply here",
    { timeout: 120_000 },
    () => {
      it("are changed while it is switched off, and while it is taken down, and it is as it was after", async () => {
        const group = await makeGroup(sandbox, "alice", "grove");
        const takedown = async (applied: boolean): Promise<void> => {
          ok(
            "the takedown",
            await call(
              sandbox,
              oscar,
              "com.atproto.admin.updateSubjectStatus",
              {
                body: {
                  subject: {
                    $type: "com.atproto.admin.defs#repoRef",
                    did: group.did
                  },
                  takedown: { applied }
                }
              }
            )
          );
        };

        await takedown(true);
        await expect(change(group.did)).resolves.toEqual({ state: "current" });
        await takedown(false);
        await works(group.did);

        const app = await groupSession(sandbox, alice, group.did, MOVING);

        ok(
          "switching it off",
          await asGroup(sandbox, app, "com.atproto.server.deactivateAccount", {
            body: {}
          })
        );

        const firehose = await subscribe(sandbox);

        try {
          await expect(change(group.did)).resolves.toEqual({
            state: "current"
          });

          const events = await eventsOf(firehose, group.did, 2);

          expect(events.map(({ t }) => t)).toEqual(["#identity", "#sync"]);
          await synced(events[1]!.body);
        } finally {
          firehose.close();
        }

        await expect(
          sandbox.call("GROUP", group.did, "activate", alice.did)
        ).resolves.not.toHaveProperty("refused");
        await works(group.did);
      });

      it("are left alone on its way here until its DID document names this host, changed after, and it is switched on with them", async () => {
        const group = await makeElsewhere("arrivals");
        const mover = await groupSession(elsewhere, alice, group.did, MOVING);
        const moved = await move(
          { from: elsewhere, to: sandbox },
          group,
          mover,
          `arrived${sandbox.handleDomain}`,
          "signed"
        );

        await expect(change(group.did)).resolves.toEqual({ state: "arriving" });
        await expect(ask({ before: now(), limit: 25 })).resolves.toMatchObject({
          body: { arriving: [group.did] }
        });
        ok(
          "submitPlcOperation",
          await answerOf(
            await arriving(
              sandbox,
              moved.token,
              "com.atproto.identity.submitPlcOperation",
              { json: { operation: moved.operation } }
            )
          )
        );

        const firehose = await subscribe(sandbox);

        try {
          await expect(change(group.did)).resolves.toEqual({
            state: "current"
          });
          ok(
            "activateAccount",
            await answerOf(
              await arriving(
                sandbox,
                moved.token,
                "com.atproto.server.activateAccount",
                { json: {} }
              )
            )
          );

          const events = await eventsOf(firehose, group.did, 4);

          // Its repo is first declared as it is switched on, by a commit signed with the key it has now.
          expect(events.map(({ t }) => t)).toEqual([
            "#identity",
            "#account",
            "#identity",
            "#sync"
          ]);
          await synced(events[3]!.body);
        } finally {
          firehose.close();
        }

        await works(group.did);
      });

      it("are another host's once it has moved there, and nobody's once its DID is ended", async () => {
        const group = await makeGroup(sandbox, "alice", "hazel");
        const mover = await groupSession(sandbox, alice, group.did, MOVING);

        hazel = group.did;
        await move(
          { from: sandbox, to: elsewhere },
          group,
          mover,
          `hazel${elsewhere.handleDomain}`,
          "activated"
        );
        // Named by another host, and switched on here still: a move with its last step to come, or a group someone took, is told from one that is over.
        await expect(change(group.did)).resolves.toEqual({
          state: "elsewhere",
          status: "active"
        });
        ok(
          "switching it off",
          await asGroup(
            sandbox,
            mover,
            "com.atproto.server.deactivateAccount",
            { body: {} }
          )
        );
        await expect(change(group.did)).resolves.toEqual({
          state: "elsewhere",
          status: "deactivated"
        });

        const ended = await makeGroup(sandbox, "alice", "ivy");
        const key = await Secp256k1PrivateKeyExportable.createKeypair();
        const recovery = await handedOut(ended, {
          rotationKeys: [await key.exportPublicKey("did"), sandbox.rotationKey]
        });

        await expect(post(ended.did, recovery)).resolves.toBe(200);

        const last = (await audit(ended.did)).at(-1)!;

        await expect(
          post(
            ended.did,
            await signTombstone({ type: "plc_tombstone", prev: last.cid }, key)
          )
        ).resolves.toBe(200);
        await expect(change(ended.did)).resolves.toEqual({ state: "ended" });
      });

      it("are not this host's to change where its rotation key is listed no more, are changed where another key is named beside or in place of them, and nothing a steward put in its document is lost", async () => {
        const group = await makeGroup(sandbox, "alice", "juniper");
        const steward = await Secp256k1PrivateKeyExportable.createKeypair();
        const stewards = await steward.exportPublicKey("did");
        const other = await (
          await P256PrivateKeyExportable.createKeypair()
        ).exportPublicKey("did");
        /** An operation of the steward's own after the last, saying what it says but for `asked`. */
        const says = async (
          asked: Partial<UnsignedOperation>
        ): Promise<void> => {
          const last = (await audit(group.did)).at(-1)!;
          const { rotationKeys, alsoKnownAs, verificationMethods, services } =
            last.operation;

          await expect(
            post(
              group.did,
              await signOperation(
                {
                  type: "plc_operation",
                  prev: last.cid,
                  rotationKeys,
                  alsoKnownAs,
                  verificationMethods,
                  services,
                  ...asked
                },
                steward
              )
            )
          ).resolves.toBe(200);
        };

        await expect(
          post(
            group.did,
            await handedOut(group, {
              rotationKeys: [stewards, sandbox.rotationKey]
            })
          )
        ).resolves.toBe(200);

        const before = now();

        await expect(change(group.did, before)).resolves.toEqual({
          state: "current"
        });

        // The document made to name a key this host hasn't: put right though its keys are newer than the time asked.
        const { verificationMethods } = await data(group.did);

        await says({
          verificationMethods: {
            ...verificationMethods,
            atproto: stewards,
            example: other
          }
        });
        await expect(change(group.did, before, true)).resolves.toEqual({
          state: "astray"
        });
        await expect(change(group.did, before)).resolves.toEqual({
          state: "current"
        });

        const put = await data(group.did);

        expect(put.verificationMethods).toMatchObject({ example: other });
        expect(put.rotationKeys).toEqual([stewards, sandbox.rotationKey]);
        await works(group.did);

        await says({
          rotationKeys: [stewards] as UnsignedOperation["rotationKeys"]
        });
        await expect(change(group.did)).resolves.toEqual({
          state: "uncontrolled"
        });
        await expect(ask({ before: now(), limit: 25 })).resolves.toMatchObject({
          body: { uncontrolled: [group.did] }
        });
        // It has the keys it had, and works with them.
        await works(group.did);
      });

      it("are asked of every group by the command the runbook names, signed in at the operator's own PDS, which says what is left to do", async () => {
        const before = now();
        const secrets = {
          pds: oscar.endpoint,
          identifier: oscar.handle,
          password: oscar.password
        };
        const checked = await all(before, true);

        expect(checked).toMatchObject({ failed: [], done: false });
        expect(checked.states["old"]).toBeGreaterThan(2);

        const report = await changeGroups(
          sandbox.url,
          { before, check: false },
          secrets,
          async (input, init) =>
            sandbox.terrarium.fetch(new Request(input, init))
        );

        // Every group but the one the steward took this host's key from.
        expect(report).toMatchObject({
          before,
          groups: checked.groups,
          states: { elsewhere: 1, ended: 1, uncontrolled: 1 },
          // By its DID, for an operator to ask whether anyone moved it.
          elsewhere: [{ did: hazel, status: "deactivated" }],
          failed: [],
          done: false
        });
        expect(report.states["old"]).toBeUndefined();
        await expect(all(before, true)).resolves.toEqual(report);

        // Of one group alone, it says of that one alone.
        const kiwi = await makeGroup(sandbox, "alice", "kiwi");

        await expect(
          changeGroups(
            sandbox.url,
            { before: now(), group: kiwi.did, check: false },
            secrets,
            async (input, init) =>
              sandbox.terrarium.fetch(new Request(input, init))
          )
        ).resolves.toMatchObject({
          groups: 1,
          states: { current: 1 },
          done: true
        });
      });
    }
  );

  describe("a group's new keys, sealed", { timeout: 120_000 }, () => {
    it("are asked for as they change, and it never goes back to signing with the one before", async () => {
      const group = await makeGroup(sandbox, "alice", "larch");

      // Sealed, so that opening the key takes a while; and the host started again, so nothing remembers it.
      await restart(OLD);
      await write(group.did);
      await restart(OLD);

      const { changed, asked, after } = await sandbox.call<{
        changed: unknown;
        asked: string;
        after: string;
      }>("GROUP", group.did, "signerAcrossChange", Date.now());
      const { atproto } = (await data(group.did)).verificationMethods;

      expect(changed).toEqual({ state: "current" });
      expect(after).toBe(atproto);
      expect(asked).toBe(atproto);
      await works(group.did);
    });

    it("replace those lost with the key they were sealed under, so the group writes again", async () => {
      const group = await makeGroup(sandbox, "alice", "maple");
      const made = now();

      // The secret it was sealed under is gone for good.
      await restart(NEW);
      await expect(write(group.did)).rejects.toThrow();

      // Its keys no older than the time asked, it is said to need that secret, and nothing is changed.
      const since = new Date(Date.parse(made) - 3_600_000).toISOString();

      await expect(change(group.did, since)).resolves.toEqual({
        message: expect.stringContaining(
          `is sealed under the key-encryption key ${await keyId(OLD)}`
        ) as unknown
      });
      await expect(audit(group.did)).resolves.toHaveLength(1);
      await expect(change(group.did)).resolves.toEqual({ state: "current" });
      await works(group.did);
    });

    it("are stored again with the group's own while its change is under way, and counted, so the key they are sealed under is not taken away while they need it", async () => {
      const group = await makeGroup(sandbox, "alice", "nettle");
      const reseal = async (check: boolean): Promise<string[]> =>
        (
          await sandbox.call<{ under: string[] }>(
            "GROUP",
            group.did,
            "storeKeys",
            !check
          )
        ).under;
      const [old, fresh] = await Promise.all([keyId(OLD), keyId(NEW)]);

      // Made under NEW, as the host is now, and the directory's answer lost.
      await upset(group.did, "lost");
      await expect(change(group.did)).resolves.toEqual({ state: "changing" });
      await restart(OLD, NEW);
      // The group's own keys stored again as they are used; the new ones aren't used yet.
      await expect(reseal(true)).resolves.toEqual([fresh, fresh, fresh, fresh]);
      await expect(reseal(false)).resolves.toEqual([old, old, old, old]);
      await restart(OLD);
      await expect
        .poll(async () => state(group.did), { timeout: 20_000 })
        .toBe("done");
      await works(group.did);
    });

    it("are made again where the key they were sealed under is lost before they are the group's, though the directory names them", async () => {
      const group = await makeGroup(sandbox, "alice", "olive");

      await upset(group.did, "lost");
      await expect(change(group.did)).resolves.toEqual({ state: "changing" });
      await restart(NEW);
      // The operation it goes on with is the third: the keys the second names open no more.
      await expect
        .poll(async () => state(group.did), { timeout: 20_000 })
        .toBe("done");
      await expect(audit(group.did)).resolves.toHaveLength(3);
      await works(group.did);
    });

    it("are gone with a group deleted as they were being changed", async () => {
      const group = await makeGroup(sandbox, "alice", "poplar");

      await upset(group.did, "lost");
      await change(group.did);
      await sandbox.call("GROUP", group.did, "forget");
      await expect(
        rows(group.did, "SELECT id FROM key_change")
      ).resolves.toEqual([]);
      // None, as the call between Workers has it.
      await expect(change(group.did)).resolves.toBeNull();
      await expect(
        call(sandbox, oscar, RESEAL, { body: { check: true, limit: 100 } })
      ).resolves.toMatchObject({ status: 200 });
    });
  });
});
