/**
 * A group's private keys as its Durable Object stores them: sealed under the host's key-encryption key (`KEY_ENCRYPTION_KEY`, a secret of the Worker's), where it has one, so that what is stored signs nothing by itself. Without one they are stored as they are, as the reference group host stores them.
 *
 * A sealed key is a version byte, a nonce of its own and the key under AES-256-GCM, bound to the group and to which of its keys it is, so one group's can't be put in place of another's. A raw key is 32 bytes and a sealed one 61, which tells them apart: those stored before the host had a key-encryption key are read as they are, and sealed when next used (`Repo`).
 */
import { fromBase16 } from "@atcute/multibase";
import { concat, encodeUtf8 } from "@atcute/uint8array";
import { ConfigError } from "./config";

/** The keys a group has: the K256 key it signs with, and the P-256 key others agree secrets with. */
export type KeyName = "signing" | "kem";

const RAW_BYTES = 32;
const VERSION = 1;
const NONCE_BYTES = 12;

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

/** Whether `stored` is a key as it is, not sealed. */
export const isRaw = (stored: Uint8Array): boolean =>
  stored.length === RAW_BYTES;

/** `did`'s key `name`, `raw`, sealed under `secret`. */
export const seal = async (
  secret: string,
  did: string,
  name: KeyName,
  raw: Uint8Array<ArrayBuffer>
): Promise<Uint8Array<ArrayBuffer>> => {
  const nonce = crypto.getRandomValues(new Uint8Array(NONCE_BYTES));

  return concat([
    new Uint8Array([VERSION]),
    nonce,
    new Uint8Array(
      await crypto.subtle.encrypt(
        cipher(did, name, nonce),
        await sealing(secret),
        raw
      )
    )
  ]);
};

/** `did`'s key `name`, as it is, from `stored`: refused as the host's configuration at fault where it is sealed and `secret` is missing or doesn't open it. */
export const open = async (
  secret: string | undefined,
  did: string,
  name: KeyName,
  stored: Uint8Array<ArrayBuffer>
): Promise<Uint8Array<ArrayBuffer>> => {
  if (isRaw(stored)) {
    return stored;
  }

  if (stored[0] !== VERSION) {
    throw new Error(
      `${did}'s ${name} key is stored as nothing this host reads`
    );
  }

  if (secret === undefined) {
    throw new ConfigError(
      `${did}'s ${name} key is sealed, and KEY_ENCRYPTION_KEY, which it is sealed under, is not set`
    );
  }

  try {
    return new Uint8Array(
      await crypto.subtle.decrypt(
        cipher(did, name, stored.slice(1, 1 + NONCE_BYTES)),
        await sealing(secret),
        stored.slice(1 + NONCE_BYTES)
      )
    );
  } catch {
    throw new ConfigError(
      `${did}'s ${name} key does not open under KEY_ENCRYPTION_KEY: it is not the key it was sealed under, or what is stored was changed`
    );
  }
};
