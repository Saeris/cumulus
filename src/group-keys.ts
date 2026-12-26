/**
 * Storing every group's private keys as the host's settings say now, for one of its operators (`test.cumulus.resealGroupKeys`, a method of this host's own, as the reference seals no key): after its key-encryption key is set, changed or turned off, so that nothing is left under the one before, and an operator knows it before taking that one away. docs/keys.md is how it is used.
 *
 * A page of groups at a time, in DID order, each group's keys stored again by its own object, in one step or not at all. So it may be stopped anywhere and asked again, from its last cursor or from the start, and does over nothing already done.
 */
import { operator } from "./admin";
import { checked, type Sent } from "./lexicons";
import type { Asking } from "./membership";
import { groupObject, hostObject } from "./objects";
import { keyId, storing } from "./sealed-keys";

export const RESEAL = "test.cumulus.resealGroupKeys";

/** What a page found: how the host stores keys now, and how those groups' are stored after it. */
export interface Resealed {
  readonly storing: string;
  readonly previous?: string;
  readonly groups: number;
  readonly stored: ReadonlyArray<{
    readonly under: string;
    readonly groups: number;
  }>;
  readonly failed: ReadonlyArray<{
    readonly did: string;
    readonly message: string;
  }>;
  readonly cursor?: string;
}

/** What became of one group's keys: what they are under now, or why they can't be read. A group gone since it was listed has none. */
type Outcome =
  | { readonly did: string; readonly under: readonly string[] }
  | { readonly did: string; readonly message: string };

export const resealGroupKeys = async (
  asking: Asking,
  sent: Sent
): Promise<Resealed> => {
  await operator(asking, RESEAL);

  const body = checked(RESEAL, sent);

  // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- its lexicon has checked it
  const asked = body as { check?: boolean; cursor?: string; limit?: number };
  const { check = false, cursor = "", limit = 25 } = asked;
  const { env, config } = asking;
  const dids = await hostObject(env).keyHolders(cursor, limit);
  const outcomes = await Promise.all(
    dids.map(async (did): Promise<Outcome> => {
      try {
        return { did, ...(await groupObject(env, did).storeKeys(!check)) };
      } catch (cause) {
        // One group's object failing stops no other's.
        return {
          did,
          message: cause instanceof Error ? cause.message : String(cause)
        };
      }
    })
  );
  const counts = new Map<string, number>();

  for (const outcome of outcomes) {
    for (const under of new Set("under" in outcome ? outcome.under : [])) {
      counts.set(under, (counts.get(under) ?? 0) + 1);
    }
  }

  const { previous } = config.keyEncryption;
  const last = dids.at(-1);

  return {
    storing: await storing(config.keyEncryption),
    ...(previous !== undefined && { previous: await keyId(previous) }),
    groups: dids.length,
    stored: [...counts].map(([under, groups]) => ({ under, groups })),
    failed: outcomes.flatMap((outcome) =>
      "message" in outcome
        ? [{ did: outcome.did, message: outcome.message }]
        : []
    ),
    ...(last !== undefined && dids.length === limit && { cursor: last })
  };
};
