import {
  P256PrivateKeyExportable,
  Secp256k1PrivateKeyExportable
} from "@atcute/crypto";
import {
  deriveDidFromGenesisOp,
  isSignedOperationValid,
  validateIncomingOp
} from "@atcute/did-plc";
import { afterEach, describe, expect, it, vi } from "vite-plus/test";
import { genesis, publish } from "../plc";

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
