/**
 * A group's private keys as its Durable Object stores them: sealed under the host's key-encryption key (`KEY_ENCRYPTION_KEY`, a secret of the Worker's), where it has one, so that what is stored signs nothing by itself. Without one they are stored as they are, as the reference group host stores them.
 *
 * A sealed key is a version byte, the id of the key it is sealed under, a nonce of its own, and the key under AES-256-GCM, bound to the group and to which of its keys it is, so one group's can't be put in place of another's. The id, the start of a hash of the key-encryption key, tells a secret that is not the one asked for from a stored key that was damaged, and says which secrets are still needed. An unsealed key is 32 bytes and a sealed one 69, which tells them apart.
 *
 * The host may hold a second secret, the one it sealed under before (`KEY_ENCRYPTION_KEY_PREVIOUS`): a key sealed under either is read, and stored again as the settings say now when it is next used (`Repo`) or when an operator asks it of every group (`src/group-keys.ts`).
 */
import { fromBase16, toBase16 } from "@atcute/multibase";
import { concat, encodeUtf8 } from "@atcute/uint8array";
import { ConfigError, type KeyEncryption } from "./config";

/** The keys a group has: the K256 key it signs with, and the P-256 key others agree secrets with. */
export type KeyName = "signing" | "kem";

/** What a key stored as it is is said to be under, where a sealed one is said by its key-encryption key's id. */
export const UNSEALED = "unsealed";

const RAW_BYTES = 32;
const VERSION = 1;
const ID_BYTES = 8;
const NONCE_BYTES = 12;
const NONCE_AT = 1 + ID_BYTES;
const SEALED_AT = NONCE_AT + NONCE_BYTES;
const SEALED_BYTES = SEALED_AT + RAW_BYTES + 16;

const cipher = (
  did: string,
  name: KeyName,
  nonce: Uint8Array<ArrayBuffer>
): SubtleCryptoEncryptAlgorithm => ({
  name: "AES-GCM",
  iv: nonce,
  additionalData: encodeUtf8(`${did}#${name}`)
});

const sealing = async (secret: string): Promise<CryptoKey> =>
  crypto.subtle.importKey("raw", fromBase16(secret), "AES-GCM", false, [
    "encrypt",
    "decrypt"
  ]);

/** The id of the key-encryption key `secret`: the first 8 bytes, as hex, of the SHA-256 of what it is for and itself, which says nothing of a random key. */
export const keyId = async (secret: string): Promise<string> =>
  toBase16(
    new Uint8Array(
      await crypto.subtle.digest(
        "SHA-256",
        concat([encodeUtf8("cumulus key-encryption key\0"), fromBase16(secret)])
      )
    ).subarray(0, ID_BYTES)
  );

/** What `stored`, a key as it is stored, is under: a key-encryption key's id, or `UNSEALED`. */
export const under = (stored: Uint8Array): string => {
  if (stored.length === RAW_BYTES) {
    return UNSEALED;
  }

  if (stored.length !== SEALED_BYTES || stored[0] !== VERSION) {
    throw new Error("a key is stored as nothing this host reads");
  }

  return toBase16(stored.slice(1, NONCE_AT));
};

/** What the host stores keys under now, as `under` says it. */
export const storing = async ({ current }: KeyEncryption): Promise<string> =>
  current === undefined ? UNSEALED : keyId(current);

/** `did`'s key `name`, `raw`, as the host stores it now: sealed under its key-encryption key, or as it is without one. */
export const seal = async (
  { current }: KeyEncryption,
  did: string,
  name: KeyName,
  raw: Uint8Array<ArrayBuffer>
): Promise<Uint8Array<ArrayBuffer>> => {
  if (current === undefined) {
    return raw;
  }

  const nonce = crypto.getRandomValues(new Uint8Array(NONCE_BYTES));

  return concat([
    new Uint8Array([VERSION]),
    fromBase16(await keyId(current)),
    nonce,
    new Uint8Array(
      await crypto.subtle.encrypt(
        cipher(did, name, nonce),
        await sealing(current),
        raw
      )
    )
  ]);
};

/** `did`'s key `name`, as it is, from `stored`: refused, as the host's configuration at fault, where neither secret the host holds is the one it is sealed under, and as damaged where one is and it doesn't open. */
export const open = async (
  { current, previous }: KeyEncryption,
  did: string,
  name: KeyName,
  stored: Uint8Array<ArrayBuffer>
): Promise<Uint8Array<ArrayBuffer>> => {
  const sealer = under(stored);

  if (sealer === UNSEALED) {
    return stored;
  }

  const held: string[] = [];

  for (const secret of [current, previous]) {
    if (secret === undefined) {
      continue;
    }

    // oxlint-disable-next-line eslint/no-await-in-loop -- two at most, the first most often the one
    const id = await keyId(secret);

    held.push(id);

    if (id !== sealer) {
      continue;
    }

    try {
      return new Uint8Array(
        // oxlint-disable-next-line eslint/no-await-in-loop -- as above
        await crypto.subtle.decrypt(
          cipher(did, name, stored.slice(NONCE_AT, SEALED_AT)),
          // oxlint-disable-next-line eslint/no-await-in-loop -- as above
          await sealing(secret),
          stored.slice(SEALED_AT)
        )
      );
    } catch {
      throw new Error(
        `${did}'s ${name} key is damaged: it is sealed under ${sealer}, which this host holds, and does not open`
      );
    }
  }

  throw new ConfigError(
    `${did}'s ${name} key is sealed under the key-encryption key ${sealer}, and this host holds ${held.length === 0 ? "none" : `only ${held.join(" and ")}`}: set the secret it was sealed under again, as KEY_ENCRYPTION_KEY_PREVIOUS`
  );
};
