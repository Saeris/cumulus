import { P256Keypair, parseDidKey, Secp256k1Keypair } from "@atproto/crypto";
import { decapsulate, encapsulate } from "@atproto/space";
import { describe, expect, it } from "vite-plus/test";
import { agreement, decapsulated, importKem } from "../kem";

/**
 * A reader checks a space read's MAC under a secret it agreed with the group's `#atproto_kem` key. The host now makes that agreement with WebCrypto rather than `@atproto/crypto`'s pure-JavaScript P-256: if the two ever differed by a bit, every MAC the host made would fail every reader's check. So the agreement and the secret made from it are compared with `@atproto/crypto`'s and `decapsulate`'s over many keys, and with the secret the reader's side (`encapsulate`) arrives at.
 */
describe("the secret agreed with a group's KEM key", () => {
  it("is the one @atproto/crypto and decapsulate agree, and the reader's, for any keys", async () => {
    for (let pair = 0; pair < 32; pair++) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- one pair at a time, each checked on its own
      const group = await P256Keypair.create({ exportable: true });
      // oxlint-disable-next-line eslint/no-await-in-loop -- as above
      const kem = await importKem(await group.export());
      // oxlint-disable-next-line eslint/no-await-in-loop -- as above
      const reader = await encapsulate(
        // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- a P-256 did:key
        group.did() as `did:key:${string}`
      );

      expect(kem.did).toBe(group.did());
      // oxlint-disable-next-line eslint/no-await-in-loop -- as above
      await expect(agreement(kem, reader.keyShare)).resolves.toEqual(
        group.ecdh(parseDidKey(reader.keyShare).keyBytes)
      );

      // oxlint-disable-next-line eslint/no-await-in-loop -- as above
      const secret = await decapsulated(kem, reader.keyShare);

      expect(secret).toEqual(decapsulate(group, reader.keyShare));
      expect(secret).toEqual(reader.sharedSecret);
    }
  });

  it("is refused for a key share that is no P-256 key, as decapsulate refuses it", async () => {
    const group = await P256Keypair.create({ exportable: true });
    const kem = await importKem(await group.export());
    // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- a did:key, of another curve
    const other = (
      await Secp256k1Keypair.create()
    ).did() as `did:key:${string}`;

    expect(() => decapsulate(group, other)).toThrow(
      "KEM key must be a P-256 did:key"
    );
    await expect(decapsulated(kem, other)).rejects.toThrow(
      "KEM key must be a P-256 did:key"
    );
    await expect(decapsulated(kem, "did:plc:nobody")).rejects.toThrow(
      "invalid KEM key"
    );
  });
});
