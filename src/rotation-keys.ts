import { Secp256k1PrivateKey, type PrivateKey } from "@atcute/crypto";
import type { DidKeyString } from "@atcute/did-plc";
import { fromBase16 } from "@atcute/multibase";
import type { Config } from "./config";

/** One of the host's rotation keys, and the `did:key` a DID's operations list it as. */
export interface RotationKey {
  readonly did: DidKeyString;
  readonly key: PrivateKey;
}

/** The host's rotation keys: the one it has (`PLC_ROTATION_KEY`), which new groups and arrivals are given; and while it is being changed the one before (`PLC_ROTATION_KEY_PREVIOUS`), which signs for the groups that list it still. Both are the host's own: whatever asks whether a key is this host's asks it of the two. */
export interface RotationKeys {
  readonly current: RotationKey;
  readonly previous: RotationKey | undefined;
}

const keyFrom = async (hex: string): Promise<RotationKey> => {
  const key = await Secp256k1PrivateKey.importRaw(fromBase16(hex));

  return { did: await key.exportPublicKey("did"), key };
};

/** The rotation keys `config` gives the host. */
export const rotationKeysOf = async ({
  rotationKey,
  previousRotationKey
}: Pick<
  Config,
  "rotationKey" | "previousRotationKey"
>): Promise<RotationKeys> => ({
  current: await keyFrom(rotationKey),
  previous:
    previousRotationKey === undefined
      ? undefined
      : await keyFrom(previousRotationKey)
});

/** The host's rotation key among `listed`, a DID's rotation keys: the only one of its keys the directory takes an operation of that DID's by. None if they name neither; the one of higher rank, should they name both, which nothing this host writes does. */
export const listedKey = (
  { current, previous }: RotationKeys,
  listed: readonly string[]
): RotationKey | undefined =>
  listed
    .map((did) => [current, previous].find((ours) => ours?.did === did))
    .find((ours) => ours !== undefined);
