import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import { ConfigError } from "../config";
import { isRaw, open, seal } from "../sealed-keys";
import { startSandbox, type Sandbox } from "./sandbox";
import { makeGroup, metaOf } from "./spec/groups";
import { readRecord } from "./spec/readers";

/**
 * Whoever holds a group's private keys is the group: they sign its repo, its credentials and its service auth. So where the host has a key-encryption key, a copy of what a group's object stores must not give them away; and turning that on, over groups made before it, may never lose a group its keys: they work before and after, whatever stops it halfway, and a key-encryption key missing or wrong is said to be, with nothing stored changed, so putting the right one back puts the group right.
 */

const ENTRY = "src/__tests__/stored-keys-host.ts";
const SECRET = "a1".repeat(32);
const OTHER = "b2".repeat(32);

const RAW = 32;
const SEALED = 61;

interface Stored {
  readonly signing: number[];
  readonly kem: number[];
}

describe("a group's keys, sealed", () => {
  const did = "did:plc:club";
  const raw = crypto.getRandomValues(new Uint8Array(RAW));

  it("open under the key they were sealed under, for the group and the use they were sealed for, and hold nothing of the key as they are", async () => {
    const sealed = await seal(SECRET, did, "signing", raw);

    expect(isRaw(sealed)).toBe(false);
    expect(Buffer.from(sealed)).not.toContain(Buffer.from(raw));
    await expect(open(SECRET, did, "signing", sealed)).resolves.toEqual(raw);
    // Another group's, or its own other key, put in its place opens as neither.
    await expect(
      open(SECRET, "did:plc:other", "signing", sealed)
    ).rejects.toThrow(ConfigError);
    await expect(open(SECRET, did, "kem", sealed)).rejects.toThrow(ConfigError);
    // A key stored before there was one to seal it under is read as it is.
    await expect(open(SECRET, did, "signing", raw)).resolves.toEqual(raw);
  });

  it("say what is wrong when the key-encryption key is missing, wrong, or no key", async () => {
    const sealed = await seal(SECRET, did, "signing", raw);

    await expect(open(undefined, did, "signing", sealed)).rejects.toThrow(
      "did:plc:club's signing key is sealed, and KEY_ENCRYPTION_KEY, which it is sealed under, is not set"
    );
    await expect(open(OTHER, did, "signing", sealed)).rejects.toThrow(
      "did:plc:club's signing key does not open under KEY_ENCRYPTION_KEY"
    );
  });
});

describe("a host's key-encryption key", { timeout: 60_000 }, () => {
  let sandbox: Sandbox;
  let group: string;
  let writes = 0;

  const stored = async (did = group): Promise<Stored> =>
    sandbox.call("GROUP", did, "storedKeys");

  const sizes = async (did = group): Promise<[number, number]> => {
    const { signing, kem } = await stored(did);

    return [signing.length, kem.length];
  };

  /** The group's signing key, public, as its object has it. */
  const signingKey = async (): Promise<string> =>
    sandbox.call("GROUP", group, "signingKey");

  /** The group signs a commit, and its about record is read with a credential it signs and a MAC under its KEM key: both its keys used, each checked against its DID document. */
  const works = async (): Promise<void> => {
    writes += 1;
    await sandbox.call("GROUP", group, "write", [
      {
        action: "create",
        collection: "com.example.note",
        rkey: `n${String(writes)}`,
        value: { $type: "com.example.note" }
      }
    ]);
    await expect(
      readRecord(sandbox, metaOf(group), group, "org.atgrp.about", "self")
    ).resolves.toMatchObject({ displayName: "vault" });
  };

  beforeAll(async () => {
    sandbox = await startSandbox({ accounts: ["alice"], entry: ENTRY });
    group = (await makeGroup(sandbox, "alice", "vault")).did;
  }, 180_000);

  afterAll(async () => {
    await sandbox?.dispose();
  });

  it("seals the keys of groups made before it as they are used, the same keys before and after, and those of groups made since from the first", async () => {
    // Without one, as the reference host stores them, and however often they are used.
    await works();
    await expect(sizes()).resolves.toEqual([RAW, RAW]);

    const before = await signingKey();
    const plain = await stored();

    await sandbox.restart(false, SECRET);
    await expect(sizes()).resolves.toEqual([RAW, RAW]);
    await works();
    await expect(sizes()).resolves.toEqual([SEALED, SEALED]);
    await expect(signingKey()).resolves.toBe(before);

    const sealed = await stored();

    // Read again from what is stored, and not sealed twice.
    await sandbox.restart(false, SECRET);
    await works();
    await expect(stored()).resolves.toEqual(sealed);
    await expect(signingKey()).resolves.toBe(before);

    // One key as it was and the other sealed, however they came to be so: read, and sealed again.
    await sandbox.call("GROUP", group, "storeSigningKey", plain.signing);
    await sandbox.restart(false, SECRET);
    await works();
    await expect(sizes()).resolves.toEqual([SEALED, SEALED]);
    await expect(signingKey()).resolves.toBe(before);

    const since = await makeGroup(sandbox, "alice", "since");

    await expect(sizes(since.did)).resolves.toEqual([SEALED, SEALED]);
  });

  it("seals the keys of a group arriving from another host from the first", async () => {
    const did = "did:plc:arrivingarrivingarriving";

    await sandbox.restart(false, SECRET);
    await sandbox.call("GROUP", did, "arrive", {
      account: {
        did,
        handle: "arriving.cumulus.test",
        signingKey: new Uint8Array(RAW).fill(1),
        kemKey: new Uint8Array(RAW).fill(2)
      },
      tokenHash: "hash",
      lapsesAt: Date.now() + 60_000
    });
    await expect(sizes(did)).resolves.toEqual([SEALED, SEALED]);
  });

  it("missing or wrong, stops the group signing and changes nothing stored, its public repo still read, and put right puts the group right", async () => {
    const sealed = await stored();

    for (const wrong of [null, OTHER]) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- the host started again with each
      await sandbox.restart(false, wrong);
      // oxlint-disable-next-line eslint/no-await-in-loop -- as above
      await expect(works()).rejects.toThrow();
      // oxlint-disable-next-line eslint/no-await-in-loop -- as above
      await expect(stored()).resolves.toEqual(sealed);

      // oxlint-disable-next-line eslint/no-await-in-loop -- as above
      const repo = await sandbox.fetch(
        `/xrpc/com.atproto.sync.getRepo?did=${group}`
      );

      expect(repo.status).toBe(200);
    }

    await sandbox.restart(false, SECRET);
    await works();
    await expect(stored()).resolves.toEqual(sealed);
  });
});
