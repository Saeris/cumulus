import type { Account } from "@saeris/terrarium";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import { everyGroup, storeKeys, type Report } from "../../scripts/group-keys";
import type { Resealed } from "../group-keys";
import { keyId, open, seal, under } from "../sealed-keys";
import { startSandbox, type Sandbox } from "./sandbox";
import { call, makeGroup, metaOf, type Answer } from "./spec/groups";
import { readRecord } from "./spec/readers";

/**
 * Whoever holds a group's private keys is the group: they sign its repo, its credentials and its service auth. So where the host has a key-encryption key, a copy of what a group's object stores must not give them away; and turning that on, changing the key or turning it off again, over groups made before, may never lose a group its keys: they work before, during and after, whatever stops it halfway, and a key-encryption key missing or wrong is said to be, with nothing stored changed, so putting the right one back puts the group right. An operator must be able to know, not guess, when the key before is needed no more.
 */

const ENTRY = "src/__tests__/stored-keys-host.ts";
const RESEAL = "test.cumulus.resealGroupKeys";
const OLD = "a1".repeat(32);
const NEW = "b2".repeat(32);
const OTHER = "c3".repeat(32);

interface Stored {
  readonly signing: number[];
  readonly kem: number[];
}

/** A host's key-encryption keys. */
const held = (
  current?: string,
  previous?: string
): { current: string | undefined; previous: string | undefined } => ({
  current,
  previous
});

/** `bytes` with the last of them changed. */
const damaged = <T extends Uint8Array | number[]>(bytes: T): T => {
  const changed = bytes.slice() as T;

  changed[changed.length - 1] = (changed.at(-1) ?? 0) ^ 1;

  return changed;
};

describe("a group's keys, sealed", () => {
  const did = "did:plc:club";
  const raw = crypto.getRandomValues(new Uint8Array(32));
  it("open under the key they were sealed under, for the group and the use they were sealed for, and hold nothing of the key as they are", async () => {
    const sealed = await seal(held(OLD), did, "signing", raw);

    expect(Buffer.from(sealed)).not.toContain(Buffer.from(raw));
    // Whichever of the host's two keys it is.
    await expect(open(held(OLD), did, "signing", sealed)).resolves.toEqual(raw);
    await expect(open(held(NEW, OLD), did, "signing", sealed)).resolves.toEqual(
      raw
    );
    // Another group's, or its own other key, put in its place opens as neither.
    await expect(
      open(held(OLD), "did:plc:other", "signing", sealed)
    ).rejects.toThrow(/is damaged/u);
    await expect(open(held(OLD), did, "kem", sealed)).rejects.toThrow(
      /is damaged/u
    );
    // A key stored before there was one to seal it under is read as it is, and stored so where there is none.
    await expect(open(held(OLD), did, "signing", raw)).resolves.toEqual(raw);
    await expect(seal(held(), did, "signing", raw)).resolves.toEqual(raw);
  });

  it("say which key they are sealed under, so a secret that isn't it is told from a stored key that was damaged", async () => {
    const sealed = await seal(held(OLD), did, "signing", raw);
    const [old, other] = await Promise.all([keyId(OLD), keyId(OTHER)]);

    expect(under(sealed)).toBe(old);
    expect(under(raw)).toBe("unsealed");
    expect(old).toMatch(/^[\da-f]{16}$/u);
    await expect(open(held(), did, "signing", sealed)).rejects.toThrow(
      `did:plc:club's signing key is sealed under the key-encryption key ${old}, and this host holds none: set the secret it was sealed under again, as KEY_ENCRYPTION_KEY_PREVIOUS`
    );
    await expect(open(held(OTHER), did, "signing", sealed)).rejects.toThrow(
      `is sealed under the key-encryption key ${old}, and this host holds only ${other}`
    );

    await expect(
      open(held(OLD), did, "signing", damaged(sealed))
    ).rejects.toThrow(
      `did:plc:club's signing key is damaged: it is sealed under ${old}, which this host holds, and does not open`
    );
  });
});

describe("a host's key-encryption key", { timeout: 120_000 }, () => {
  let sandbox: Sandbox;
  let oscar: Account;
  let ids: Record<"old" | "new" | "other", string>;
  /** Each group's DID, by its name. */
  const groups: Record<string, string> = {};
  let writes = 0;

  const stored = async (did: string): Promise<Stored> =>
    sandbox.call("GROUP", did, "storedKeys");

  const everyStored = async (): Promise<Stored[]> =>
    Promise.all(Object.values(groups).map(stored));

  /** What each of a group's two keys is stored under, read from what is stored. */
  const storedUnder = async (did: string): Promise<string[]> => {
    const { signing, kem } = await stored(did);

    return [signing, kem].map((bytes) => under(new Uint8Array(bytes)));
  };

  const start = async (name: string): Promise<string> => {
    groups[name] = (await makeGroup(sandbox, "oscar", name)).did;

    return groups[name];
  };

  /** The host started again with these key-encryption keys. */
  const restart = async (current?: string, previous?: string): Promise<void> =>
    sandbox.restart(false, {
      ...(current !== undefined && { KEY_ENCRYPTION_KEY: current }),
      ...(previous !== undefined && { KEY_ENCRYPTION_KEY_PREVIOUS: previous })
    });

  /** The group signs a commit, and its about record is read with a credential it signs and a MAC under its KEM key: both its keys used, each checked against its DID document. */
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
    await expect(
      readRecord(sandbox, metaOf(did), did, "org.atgrp.about", "self")
    ).resolves.toMatchObject({ $type: "org.atgrp.about" });
  };

  /** A page of the operation, as an operator asks it. */
  const reseal = async (body: Record<string, unknown>): Promise<Resealed> => {
    const answer: Answer = await call(sandbox, oscar, RESEAL, { body });

    expect(answer).toMatchObject({ status: 200 });

    return answer.body as unknown as Resealed;
  };

  /** Every group, by the command an operator runs, a group to a page so that it pages. */
  const all = async (check: boolean): Promise<Report> =>
    everyGroup(async (input) => reseal({ ...input, limit: 1 }), check);

  beforeAll(async () => {
    sandbox = await startSandbox({
      accounts: ["oscar", "carol"],
      admins: ["oscar"],
      entry: ENTRY
    });
    oscar = sandbox.accounts["oscar"]!;
    ids = {
      old: await keyId(OLD),
      new: await keyId(NEW),
      other: await keyId(OTHER)
    };

    for (const name of ["ash", "birch", "cedar"]) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- one group at a time
      await start(name);
    }
  }, 180_000);

  afterAll(async () => {
    await sandbox?.dispose();
  });

  it("is asked of every group by the host's operators alone", async () => {
    const carol = sandbox.accounts["carol"]!;

    await expect(
      call(sandbox, carol, RESEAL, { body: {} })
    ).resolves.toMatchObject({ status: 403, body: { error: "Forbidden" } });

    const signedOut = await sandbox.fetch(`/xrpc/${RESEAL}`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: "{}"
    });

    expect(signedOut.status).toBe(401);
    // With none set, there is nothing to do.
    await expect(all(false)).resolves.toEqual({
      storing: "unsealed",
      previous: undefined,
      groups: 3,
      stored: { unsealed: 3 },
      failed: [],
      done: true
    });
  });

  it("turned on, seals a group's keys as they are next used, the same keys before and after, those of a group made since from the first, and everyone else's when asked", async () => {
    const ash = groups["ash"]!;
    const key = async (): Promise<string> =>
      sandbox.call("GROUP", ash, "signingKey");

    await works(ash);

    const before = await key();
    const plain = await stored(ash);

    await restart(OLD);
    // A check changes nothing, and says what there is to do.
    await expect(all(true)).resolves.toMatchObject({
      storing: ids.old,
      stored: { unsealed: 3 },
      done: false
    });
    await expect(stored(ash)).resolves.toEqual(plain);

    await works(ash);
    await expect(storedUnder(ash)).resolves.toEqual([ids.old, ids.old]);
    await expect(key()).resolves.toBe(before);
    await expect(storedUnder(await start("dogwood"))).resolves.toEqual([
      ids.old,
      ids.old
    ]);
    await expect(all(true)).resolves.toMatchObject({
      stored: { unsealed: 2, [ids.old]: 2 },
      done: false
    });
    await expect(all(false)).resolves.toMatchObject({
      groups: 4,
      stored: { [ids.old]: 4 },
      failed: [],
      done: true
    });

    // Asked again, it does over nothing already done; and one key left unsealed, however it came to be, is sealed again.
    const sealed = await everyStored();

    await all(false);
    await expect(everyStored()).resolves.toEqual(sealed);
    await sandbox.call("GROUP", ash, "storeSigningKey", plain.signing);
    await expect(all(true)).resolves.toMatchObject({
      stored: { unsealed: 1, [ids.old]: 4 },
      done: false
    });
    await expect(all(false)).resolves.toMatchObject({ done: true });
    await restart(OLD);
    await works(ash);
    await expect(key()).resolves.toBe(before);
  });

  it("changed, stopped halfway and gone on with, leaves no group under the one before, a group made meanwhile under the new one, and every group working throughout", async () => {
    await restart(NEW, OLD);

    const first = await reseal({ limit: 1 });

    expect(first).toMatchObject({
      storing: ids.new,
      previous: ids.old,
      groups: 1,
      stored: [{ under: ids.new, groups: 1 }]
    });

    // Stopped here: the host started again, some groups under each, and every one works.
    await restart(NEW, OLD);
    await expect(all(true)).resolves.toMatchObject({
      stored: { [ids.new]: 1, [ids.old]: 3 },
      done: false
    });
    await expect(storedUnder(await start("elder"))).resolves.toEqual([
      ids.new,
      ids.new
    ]);

    // Gone on with from where it stopped.
    let cursor = first.cursor;

    while (cursor !== undefined) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each page after the one before
      ({ cursor } = await reseal({ limit: 1, cursor }));
    }

    await expect(all(true)).resolves.toMatchObject({
      groups: 5,
      stored: { [ids.new]: 5 },
      failed: [],
      done: true
    });

    // The one before is needed no more, as the check says.
    await restart(NEW);

    for (const did of Object.values(groups)) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each in turn
      await works(did);
    }
  });

  it("changed while a group signs, stops none of what it signs", async () => {
    const birch = groups["birch"]!;

    await restart(OLD, NEW);
    await Promise.all([
      ...Array.from({ length: 8 }, async () => works(birch)),
      ...Array.from({ length: 4 }, async () => reseal({}))
    ]);
    await works(birch);
    await expect(storedUnder(birch)).resolves.toEqual([ids.old, ids.old]);
    await expect(all(true)).resolves.toMatchObject({ done: true });
  });

  it("not the one meant, beside the right one before, stops nothing: it says what keys are under, and is put right by another change", async () => {
    const cedar = groups["cedar"]!;

    // OTHER typed where NEW was meant.
    await restart(OTHER, OLD);
    await works(cedar);
    await expect(all(false)).resolves.toMatchObject({
      storing: ids.other,
      stored: { [ids.other]: 5 },
      done: true
    });
    await restart(NEW, OTHER);
    await expect(all(false)).resolves.toMatchObject({
      storing: ids.new,
      stored: { [ids.new]: 5 },
      done: true
    });
    await works(cedar);
  });

  it("with the one before taken away too early, or neither the right one, stops the groups still under it, says which key they need, changes nothing stored, and puts them right when it is back", async () => {
    const ash = groups["ash"]!;

    // Every group under NEW; one moved on to OLD, and NEW taken away.
    await restart(OLD, NEW);
    await works(ash);

    const before = await everyStored();

    for (const [current, previous, holds] of [
      [OLD, undefined, `only ${ids.old}`],
      [OTHER, OLD, `only ${ids.other} and ${ids.old}`],
      ["off", undefined, "none"],
      [undefined, undefined, "none"]
    ] as const) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- the host started again with each
      await restart(current, previous);
      // oxlint-disable-next-line eslint/no-await-in-loop -- as above
      await expect(works(groups["birch"]!)).rejects.toThrow();

      // oxlint-disable-next-line eslint/no-await-in-loop -- as above
      const report = await all(true);

      expect(report.done).toBe(false);
      expect(report.failed).toContainEqual({
        did: groups["birch"],
        message: `${String(groups["birch"])}'s signing key is sealed under the key-encryption key ${ids.new}, and this host holds ${holds}: set the secret it was sealed under again, as KEY_ENCRYPTION_KEY_PREVIOUS`
      });
      // Its public repo needs no key to be read.
      // oxlint-disable-next-line eslint/no-await-in-loop -- as above
      const repo = await sandbox.fetch(
        `/xrpc/com.atproto.sync.getRepo?did=${String(groups["birch"])}`
      );

      expect(repo.status).toBe(200);
      // oxlint-disable-next-line eslint/no-await-in-loop -- as above
      await expect(everyStored()).resolves.toEqual(before);
    }

    // Storing what can be stored again leaves what can't as it was.
    await restart(OLD);
    await expect(all(false)).resolves.toMatchObject({
      stored: { [ids.old]: 1 },
      failed: [{}, {}, {}, {}],
      done: false
    });
    await expect(everyStored()).resolves.toEqual(before);
    await works(ash);

    await restart(OLD, NEW);
    await expect(all(false)).resolves.toMatchObject({
      stored: { [ids.old]: 5 },
      failed: [],
      done: true
    });
    await works(groups["birch"]!);
  });

  it("says a stored key is damaged, and not that a secret is missing, and stops at no such group", async () => {
    const ash = groups["ash"]!;
    const { signing } = await stored(ash);

    await sandbox.call("GROUP", ash, "storeSigningKey", damaged(signing));
    await expect(all(true)).resolves.toMatchObject({
      stored: { [ids.old]: 4 },
      failed: [{ did: ash, message: expect.stringMatching(/is damaged/u) }],
      done: false
    });
    await sandbox.call("GROUP", ash, "storeSigningKey", signing);
    await expect(all(true)).resolves.toMatchObject({ done: true });
  });

  it("is run by the command the runbook names, signed in at the operator's own PDS", async () => {
    const secrets = {
      pds: oscar.endpoint,
      identifier: oscar.handle,
      password: oscar.password
    };

    await expect(
      storeKeys(sandbox.url, true, secrets, async (input, init) =>
        sandbox.terrarium.fetch(new Request(input, init))
      )
    ).resolves.toEqual({
      storing: ids.old,
      previous: ids.new,
      groups: 5,
      stored: { [ids.old]: 5 },
      failed: [],
      done: true
    });
  });

  it("turned off, stores every group's keys unsealed again, so a host that knows no sealed key can take over", async () => {
    await restart("off", OLD);
    await expect(all(false)).resolves.toMatchObject({
      storing: "unsealed",
      previous: ids.old,
      stored: { unsealed: 5 },
      failed: [],
      done: true
    });
    // As they were stored before there was a key at all: 32 bytes each.
    expect(
      (await everyStored()).flatMap(({ signing, kem }) => [
        signing.length,
        kem.length
      ])
    ).toEqual(Array.from({ length: 10 }, () => 32));

    await restart();

    for (const did of Object.values(groups)) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each in turn
      await works(did);
    }
  });

  it("seals the keys of a group arriving from another host from the first, and counts them", async () => {
    const did = "did:plc:arrivingarrivingarriving";

    await restart(OLD);
    await sandbox.call("HOST", "host", "arrive", did, "arriving.cumulus.test");
    await sandbox.call("GROUP", did, "arrive", {
      account: {
        did,
        handle: "arriving.cumulus.test",
        signingKey: new Uint8Array(32).fill(1),
        kemKey: new Uint8Array(32).fill(2)
      },
      tokenHash: "hash",
      lapsesAt: Date.now() + 60_000
    });
    await expect(storedUnder(did)).resolves.toEqual([ids.old, ids.old]);
    await expect(all(true)).resolves.toMatchObject({
      groups: 6,
      stored: { unsealed: 5, [ids.old]: 1 }
    });
  });
});
