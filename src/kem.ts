/**
 * The group's `#atproto_kem` key, as the secret a space read's MAC is made under is agreed with it (`@atproto/space`'s `decapsulate`): the ECDH agreement made by WebCrypto, which takes microseconds where `@atproto/crypto`'s pure-JavaScript P-256 takes milliseconds, and every step after it `decapsulate`'s own.
 */
import { toBase64Url } from "@atcute/multibase";
import { P256Keypair, parseDidKey } from "@atproto/crypto";
import { decapsulate } from "@atproto/space";

/** A KEM key imported for WebCrypto, and its `did:key`. */
export interface Kem {
  readonly did: string;
  readonly key: CryptoKey;
}

const P256 = { name: "ECDH", namedCurve: "P-256" } as const;

/** `raw`, a P-256 private key, imported to agree secrets with. */
export const importKem = async (raw: Uint8Array): Promise<Kem> => {
  const did = (await P256Keypair.import(raw)).did();
  // Uncompressed: 0x04, then x and y.
  const point = parseDidKey(did).keyBytes;

  return {
    did,
    key: await crypto.subtle.importKey(
      "jwk",
      {
        kty: "EC",
        crv: "P-256",
        d: toBase64Url(raw),
        x: toBase64Url(point.subarray(1, 33)),
        y: toBase64Url(point.subarray(33))
      },
      P256,
      false,
      ["deriveBits"]
    )
  };
};

/** The ECDH agreement of `kem` with `keyShare`, a P-256 `did:key`: the shared point's x-coordinate, as `P256Keypair.ecdh` answers it. */
export const agreement = async (
  kem: Kem,
  keyShare: string
): Promise<Uint8Array> => {
  const peer = await crypto.subtle.importKey(
    "raw",
    parseDidKey(keyShare).keyBytes,
    P256,
    false,
    []
  );
  // WebCrypto's own name for the peer's key, which the Workers types spell `$public`.
  const ecdh = { name: "ECDH", public: peer };

  return new Uint8Array(await crypto.subtle.deriveBits(ecdh, kem.key, 256));
};

/** The secret `decapsulate` derives for `keyShare` with `kem`, from WebCrypto's agreement. A key share WebCrypto can't agree with is refused as `decapsulate` refuses it. */
export const decapsulated = async (
  kem: Kem,
  keyShare: `did:${string}:${string}`
): Promise<Uint8Array> => {
  let shared: Uint8Array | undefined;

  try {
    shared = await agreement(kem, keyShare);
  } catch {
    // `decapsulate` reads the key share before it agrees anything, and refuses it there.
  }

  return decapsulate(
    // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- all `decapsulate` asks of the key it is given is its `did:key` and its agreement with the key share, made above
    {
      did: () => kem.did,
      ecdh: () => {
        if (shared === undefined) {
          throw new Error("no agreement with the key share");
        }

        return shared;
      }
    } as unknown as P256Keypair,
    keyShare
  );
};
