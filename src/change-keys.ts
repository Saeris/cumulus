/**
 * Giving every group new keys, for one of the host's operators (`test.cumulus.changeGroupKeys`, a method of this host's own): where the keys the groups have may have got out, or were lost with the key-encryption key they were sealed under. docs/keys.md is how it is used.
 *
 * A page of groups at a time, in DID order, each group's keys changed by its own object (`GroupDO.changeKeys`). Every group whose keys were made before the time asked is given new ones, and one whose keys were made since is left alone: so it may be stopped anywhere and asked again with the same time, and changes no group's keys twice.
 */
import { operator } from "./admin";
import { checked, type Sent } from "./lexicons";
import { groupAt, type Asking } from "./membership";
import { groupObject, hostObject } from "./objects";
import { invalid } from "./core/xrpc-error";

export const CHANGE_KEYS = "test.cumulus.changeGroupKeys";

/**
 * How a group's keys stand:
 * - `current`: made since the time asked, and those its DID document names.
 * - `old`: made before it, to be changed.
 * - `astray`: made since, but its DID document names others: to be changed too, whatever the time asked.
 * - `changing`: new ones made, and not yet known to be in its DID document. Its object asks the directory again each minute if it may have them.
 * - `arriving`: the group is on its way here from another host, and its DID document doesn't name this one yet.
 * - `elsewhere`: its DID document names another host, whose keys it has.
 * - `ended`: its DID is ended.
 * - `uncontrolled`: its DID document names this host, but not this host's rotation key, so this host can't change it.
 */
export type KeysState =
  | "current"
  | "old"
  | "astray"
  | "changing"
  | "arriving"
  | "elsewhere"
  | "ended"
  | "uncontrolled";

/** What became of one group's keys: how they stand now, or why they could not be read or changed. */
export type KeysOutcome =
  | { readonly state: KeysState }
  | { readonly message: string };

/** What a page found: how its groups' keys stand after it. */
export interface Changed {
  readonly groups: number;
  readonly states: ReadonlyArray<{
    readonly state: KeysState;
    readonly groups: number;
  }>;
  readonly arriving: readonly string[];
  readonly uncontrolled: readonly string[];
  readonly failed: ReadonlyArray<{
    readonly did: string;
    readonly message: string;
  }>;
  readonly cursor?: string;
}

export const changeGroupKeys = async (
  asking: Asking,
  sent: Sent
): Promise<Changed> => {
  await operator(asking, CHANGE_KEYS);

  const body = checked(CHANGE_KEYS, sent);

  // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- its lexicon has checked it
  const asked = body as {
    before: string;
    group?: string;
    check?: boolean;
    cursor?: string;
    limit?: number;
  };
  const { check = false, cursor = "", limit = 10 } = asked;
  const before = Date.parse(asked.before);
  const { env } = asking;

  // The keys made for a group now would be older than it: each time it was asked would change them again.
  if (before > Date.now()) {
    throw invalid(`before is a time to come: ${asked.before}`);
  }

  const dids =
    asked.group === undefined
      ? await hostObject(env).keyHolders(cursor, limit)
      : [(await groupAt(env, asked.group)).did];
  const outcomes = await Promise.all(
    dids.map(async (did) => {
      try {
        return {
          did,
          is: await groupObject(env, did).changeKeys(before, check)
        };
      } catch (cause) {
        // One group's object failing stops no other's.
        return {
          did,
          is: {
            message: cause instanceof Error ? cause.message : String(cause)
          }
        };
      }
    })
  );
  const states = new Map<KeysState, string[]>();
  const failed: Array<{ did: string; message: string }> = [];

  for (const { did, is } of outcomes) {
    // One being made, or deleted since it was listed, has no keys to change.
    if (is === undefined) {
      continue;
    }

    if ("message" in is) {
      failed.push({ did, message: is.message });
    } else {
      states.set(is.state, [...(states.get(is.state) ?? []), did]);
    }
  }

  const last = dids.at(-1);

  return {
    groups: dids.length,
    states: [...states].map(([state, { length }]) => ({
      state,
      groups: length
    })),
    arriving: states.get("arriving") ?? [],
    uncontrolled: states.get("uncontrolled") ?? [],
    failed,
    ...(asked.group === undefined &&
      last !== undefined &&
      dids.length === limit && { cursor: last })
  };
};
