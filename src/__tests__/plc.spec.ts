import {
  P256PrivateKeyExportable,
  Secp256k1PrivateKeyExportable
} from "@atcute/crypto";
import {
  deriveDidFromGenesisOp,
  isSignedOperationValid,
  validateIncomingOp
} from "@atcute/did-plc";
import { createTerrarium, type Terrarium } from "@saeris/terrarium";
import {
  afterAll,
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi
} from "vite-plus/test";
import { genesis, publish, submit, tombstone, updateOperation } from "../plc";
import type { RotationKeys } from "../rotation-keys";

/**
 * A group's identity is its genesis operation: whoever signs it controls the DID, so it must be signed by the host's rotation key alone, name the group's own signing key (which its commits are checked against), its handle and this host as its PDS, and carry the KEM key a space's syncer needs. A directory refusing it must say so, as `AccountCreationFailed`, with the directory's own words, since nothing else explains why no group was made.
 */

const make = async (): Promise<{
  rotation: Secp256k1PrivateKeyExportable;
  signing: Secp256k1PrivateKeyExportable;
  kem: P256PrivateKeyExportable;
}> => ({
  rotation: await Secp256k1PrivateKeyExportable.createKeypair(),
  signing: await Secp256k1PrivateKeyExportable.createKeypair(),
  kem: await P256PrivateKeyExportable.createKeypair()
});

/** `current` as the host's rotation key, and the only one it has. */
const held = async (
  current: Secp256k1PrivateKeyExportable
): Promise<RotationKeys> => ({
  current: { did: await current.exportPublicKey("did"), key: current },
  previous: undefined
});

describe("a group's genesis operation", () => {
  it("is signed by the host's rotation key, and only it can change the DID", async () => {
    const { rotation, signing, kem } = await make();
    const { did, operation } = await genesis({
      signingKey: await signing.exportPublicKey("did"),
      kemKey: await kem.exportPublicKey("did"),
      handle: "riders.groups.test",
      pds: "https://host.test",
      rotationKey: rotation
    });
    const rotationKey = await rotation.exportPublicKey("did");

    expect(operation.rotationKeys).toEqual([rotationKey]);
    await expect(
      isSignedOperationValid([rotationKey], operation)
    ).resolves.toBe(rotationKey);
    // The DID is the operation's hash: anyone can check it was made from this operation.
    expect(did).toBe(await deriveDidFromGenesisOp(operation));
    expect(did).toMatch(/^did:plc:[a-z2-7]{24}$/u);
  });

  it("names the group's keys, its handle and this host as its PDS", async () => {
    const { rotation, signing, kem } = await make();
    const { operation } = await genesis({
      signingKey: await signing.exportPublicKey("did"),
      kemKey: await kem.exportPublicKey("did"),
      handle: "riders.groups.test",
      pds: "https://host.test",
      rotationKey: rotation
    });

    expect(operation).toMatchObject({
      type: "plc_operation",
      prev: null,
      verificationMethods: {
        atproto: await signing.exportPublicKey("did"),
        atproto_kem: await kem.exportPublicKey("did")
      },
      alsoKnownAs: ["at://riders.groups.test"],
      services: {
        atproto_pds: {
          type: "AtprotoPersonalDataServer",
          endpoint: "https://host.test"
        }
      }
    });
    // Within what plc.directory takes: a size or a count over its limits would be refused there.
    expect(() => {
      validateIncomingOp(operation);
    }).not.toThrow();
  });
});

describe("publishing it", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("says what the directory said when it refuses", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response("handle too long", { status: 400 }))
    );

    const { rotation, signing, kem } = await make();
    const { did, operation } = await genesis({
      signingKey: await signing.exportPublicKey("did"),
      kemKey: await kem.exportPublicKey("did"),
      handle: "riders.groups.test",
      pds: "https://host.test",
      rotationKey: rotation
    });

    await expect(
      publish("https://plc.test", did, operation)
    ).rejects.toMatchObject({
      status: 502,
      error: "AccountCreationFailed",
      message: `${did}'s operation: the PLC directory refused it (400): handle too long`
    });
  });

  it("says so when the directory can't be reached", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => {
        throw new TypeError("connection refused");
      })
    );

    const { rotation, signing, kem } = await make();
    const { did, operation } = await genesis({
      signingKey: await signing.exportPublicKey("did"),
      kemKey: await kem.exportPublicKey("did"),
      handle: "riders.groups.test",
      pds: "https://host.test",
      rotationKey: rotation
    });

    await expect(
      publish("https://plc.test", did, operation)
    ).rejects.toMatchObject({
      error: "AccountCreationFailed",
      message: `${did}'s operation: connection refused`
    });
  });
});

describe("moving a group's DID to another host", () => {
  /** The sandbox's PLC directory, which checks each operation as plc.directory does: its signature by a rotation key the last operation lists, and its `prev`. */
  let terrarium: Terrarium;
  const PLC = "https://plc.directory";
  const HERE = "https://host.test";

  beforeAll(async () => {
    terrarium = await createTerrarium();
  });

  beforeEach(() => {
    vi.stubGlobal(
      "fetch",
      async (input: RequestInfo | URL, init?: RequestInit) =>
        terrarium.fetch(new Request(input, init))
    );
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  afterAll(async () => {
    await terrarium.dispose();
  });

  /** A group's DID, published as this host publishes one, with its keys. */
  const published = async (): Promise<{
    did: string;
    keys: Awaited<ReturnType<typeof make>>;
  }> => {
    const keys = await make();
    const { did, operation } = await genesis({
      signingKey: await keys.signing.exportPublicKey("did"),
      kemKey: await keys.kem.exportPublicKey("did"),
      handle: "riders.groups.test",
      pds: HERE,
      rotationKey: keys.rotation
    });

    await publish(PLC, did, operation);

    return { did, keys };
  };

  /** `did`'s document data, as the directory serves it now. */
  const data = async (did: string): Promise<Record<string, unknown>> =>
    (await fetch(`${PLC}/${did}/data`)).json<Record<string, unknown>>();

  it("signs the operation after the last with the host's rotation key, naming what the new host recommends and keeping the rest, which the directory takes", async () => {
    const { did, keys } = await published();
    const next = await make();
    const moved = {
      rotationKeys: [await next.rotation.exportPublicKey("did")],
      verificationMethods: {
        atproto: await next.signing.exportPublicKey("did"),
        atproto_kem: await next.kem.exportPublicKey("did")
      },
      services: {
        atproto_pds: {
          type: "AtprotoPersonalDataServer",
          endpoint: "https://elsewhere.test"
        }
      }
    };
    const operation = await updateOperation(
      PLC,
      did,
      await held(keys.rotation),
      moved,
      HERE
    );
    const ours = await keys.rotation.exportPublicKey("did");
    const [genesisEntry] = await (
      await fetch(`${PLC}/${did}/log/audit`)
    ).json<{ cid: string }[]>();

    // After the genesis, by its CID, and signed by the key the genesis lists: the only one that can change the DID.
    expect(operation.prev).toBe(genesisEntry?.cid);
    await expect(isSignedOperationValid([ours], operation)).resolves.toBe(ours);

    await submit(PLC, did, operation);

    // The directory took it: the new host's keys and address, the group's handle kept as it was, as nothing asked to change it.
    await expect(data(did)).resolves.toEqual({
      did,
      ...moved,
      alsoKnownAs: ["at://riders.groups.test"]
    });

    // This host's key is listed no more, so it can't move the group again: the directory refuses what it signs, and says why.
    await expect(
      submit(
        PLC,
        did,
        await updateOperation(
          PLC,
          did,
          await held(keys.rotation),
          { alsoKnownAs: ["at://taken.groups.test"] },
          HERE
        )
      )
    ).rejects.toMatchObject({
      status: 400,
      error: "InvalidRequest",
      message: expect.stringContaining("the PLC directory refused") as unknown
    });
  });

  it("ends a DID that lists either of the host's rotation keys while they are changed, and none a steward holds a key to", async () => {
    const steward = await Secp256k1PrivateKeyExportable.createKeypair();
    const next = await make();
    const ends = async (theirs: boolean): Promise<unknown> => {
      const { did, keys } = await published();
      const ours = await held(keys.rotation);

      if (theirs) {
        await submit(
          PLC,
          did,
          await updateOperation(
            PLC,
            did,
            ours,
            {
              rotationKeys: [
                ours.current.did,
                await steward.exportPublicKey("did")
              ]
            },
            HERE
          )
        );
      }

      return tombstone(PLC, did, {
        ...(await held(next.rotation)),
        previous: ours.current
      });
    };

    await expect(ends(false)).resolves.toBe(true);
    await expect(ends(true)).resolves.toBe(false);
  });

  it("refuses an operation no directory would take, and a DID that is ended", async () => {
    const { did, keys } = await published();

    // The input's verification methods and services are anything a caller sends: what isn't an operation's is refused here, not signed.
    await expect(
      updateOperation(
        PLC,
        did,
        await held(keys.rotation),
        { verificationMethods: { atproto: "not a key" } },
        HERE
      )
    ).rejects.toMatchObject({ status: 400, error: "InvalidRequest" });

    await expect(tombstone(PLC, did, await held(keys.rotation))).resolves.toBe(
      true
    );
    await expect(
      updateOperation(PLC, did, await held(keys.rotation), {}, HERE)
    ).rejects.toMatchObject({
      status: 400,
      error: "InvalidRequest",
      message: `${did} is tombstoned`
    });
  });
});
