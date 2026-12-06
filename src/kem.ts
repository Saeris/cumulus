/**
 * The group's `#atproto_kem` key, as the secret a space read's MAC is made under is agreed with it (`@atcute/space`'s `decapsulate`): imported for WebCrypto once, as a key no one can read back out of it, and handed to `decapsulate` with its `did:key`.
 */
import { P256PrivateKey, uncompressP256Point } from "@atcute/crypto";
import { toBase64Url } from "@atcute/multibase";
import { decapsulate } from "@atcute/space/kem";

/** A KEM key imported for WebCrypto, and its `did:key`. */
export interface Kem {
  readonly did: string;
  readonly key: CryptoKey;
}

/** `raw`, a P-256 private key, imported to agree secrets with. */
export const importKem = async (raw: Uint8Array): Promise<Kem> => {
  const pair = await P256PrivateKey.importRaw(raw);
  // Uncompressed: 0x04, then x and y.
  const point = uncompressP256Point(await pair.exportPublicKey("raw"));

  return {
    did: await pair.exportPublicKey("did"),
    key: await crypto.subtle.importKey(
      "jwk",
      {
        kty: "EC",
        crv: "P-256",
        d: toBase64Url(raw),
        x: toBase64Url(point.subarray(1, 33)),
        y: toBase64Url(point.subarray(33))
      },
      { name: "ECDH", namedCurve: "P-256" },
      false,
      ["deriveBits"]
    )
  };
};

/** The secret `decapsulate` derives for `keyShare`, a reader's P-256 `did:key`, with `kem`. A key share that is no P-256 key is refused as `decapsulate` refuses it. */
export const decapsulated = async (
  kem: Kem,
  keyShare: string
): Promise<Uint8Array> => decapsulate(kem.key, keyShare, kem.did);
