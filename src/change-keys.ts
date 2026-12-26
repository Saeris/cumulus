/**
 * Changing keys across every group, for one of the host's operators, by methods of this host's own. docs/keys.md is how each is used. Both go a page of groups at a time, in DID order, each group's part done by its own object, and may be stopped anywhere and asked again.
 *
 * `test.cumulus.changeGroupKeys` gives groups new keys of their own (`GroupDO.changeKeys`): where the keys they have may have got out, or were lost with the key-encryption key they were sealed under. Every group whose keys were made before the time asked is given new ones, and one whose keys were made since is left alone: so asked again with the same time, it changes no group's keys twice.
 *
 * `test.cumulus.changeRotationKey` puts the host's rotation key in the place of the one before it in every group's DID document that lists that still (`GroupDO.changeRotationKey`): the directory says which do, so asked again it changes none twice.
 */
import { operator } from "./admin";
import { checked, type Sent } from "./lexicons";
import { groupAt, type Asking } from "./membership";
import { groupObject, hostObject } from "./objects";
import { rotationKeysOf } from "./rotation-keys";
import type { Env } from "./config";
import type { GroupDO } from "./group-do";
import { invalid } from "./core/xrpc-error";

export const CHANGE_KEYS = "test.cumulus.changeGroupKeys";
export const CHANGE_ROTATION = "test.cumulus.changeRotationKey";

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
export type KeysOutcome = KeysStand | { readonly message: string };

/** A group whose DID document names another host: its account's status here, which says whether this host still has it switched on (`active`), or it is `deactivated`, as a move leaves it at its end, or `takendown`. A document that names another host while the account here is active is a move not finished, or a group someone took. */
interface Elsewhere {
  readonly state: "elsewhere";
  readonly status: string;
}

/** A group listed as elsewhere, by its DID. */
export interface Moved {
  readonly did: string;
  readonly status: string;
}

/** How a group's keys stand: its state, and what its account is here where that is `elsewhere`. */
export type KeysStand =
  | { readonly state: Exclude<KeysState, "elsewhere"> }
  | Elsewhere;

/** What a page found: how its groups' keys stand after it. */
export interface Changed {
  readonly groups: number;
  readonly states: ReadonlyArray<{
    readonly state: KeysState;
    readonly groups: number;
  }>;
  readonly arriving: readonly string[];
  readonly elsewhere: readonly Moved[];
  readonly uncontrolled: readonly string[];
  readonly failed: ReadonlyArray<{
    readonly did: string;
    readonly message: string;
  }>;
  readonly cursor?: string;
}

/**
 * Which of the host's rotation keys a group's DID document lists:
 * - `previous`: the one before, to be replaced by the one the host has now.
 * - `current`: the one the host has now, and not the one before.
 * - `arriving`: the group is on its way here from another host. It lists neither yet, or its key is changed and the session that brings it needs the one before all the same.
 * - `elsewhere`: neither, and another host as its PDS.
 * - `ended`: its DID is ended.
 */
export type RotationState =
  | "previous"
  | "current"
  | "arriving"
  | "elsewhere"
  | "ended"
  | "uncontrolled";

/** How a group's DID document stands: its state, with what its account is here where that is `elsewhere`; or `uncontrolled`, naming this host as its PDS and neither of its keys, so this host can't change it, with the rotation keys it lists. One that lists a key of this host's says them too, where any is another's. */
export type RotationStands =
  | {
      readonly state: "previous" | "current";
      readonly rotationKeys?: readonly string[];
    }
  | { readonly state: "arriving" | "ended" }
  | Elsewhere
  | {
      readonly state: "uncontrolled";
      readonly rotationKeys: readonly string[];
    };

/** What became of one group's: how it stands now, or why it could not be read or changed. */
export type RotationOutcome = RotationStands | { readonly message: string };

/** A group and the rotation keys its DID document lists, as `did:key`s, the highest rank first. */
export interface Listing {
  readonly did: string;
  readonly rotationKeys: readonly string[];
}

/** What a page found: the host's two keys, as `did:key`s, and how its groups' DID documents stand after it. `others` are the groups that list one of the two and a key that is neither: a steward's, or a stranger's, which this host can't tell apart. */
export interface RotationChanged {
  readonly current: string;
  readonly previous?: string;
  readonly groups: number;
  readonly states: ReadonlyArray<{
    readonly state: RotationState;
    readonly groups: number;
  }>;
  readonly arriving: readonly string[];
  readonly elsewhere: readonly Moved[];
  readonly uncontrolled: readonly Listing[];
  readonly others: readonly Listing[];
  readonly failed: ReadonlyArray<{
    readonly did: string;
    readonly message: string;
  }>;
  readonly cursor?: string;
}

/** What `ask` answers of each of `dids`, in order, those it failed for apart. One being made, or deleted since it was listed, has nothing to change, and is in neither. */
const askEach = async <T extends { readonly state: string }>(
  env: Env,
  dids: readonly string[],
  ask: (
    group: DurableObjectStub<GroupDO>
  ) => Promise<T | { readonly message: string } | undefined>
): Promise<{
  stand: Array<{ did: string; is: T }>;
  failed: Array<{ did: string; message: string }>;
}> => {
  const stand: Array<{ did: string; is: T }> = [];
  const failed: Array<{ did: string; message: string }> = [];
  const outcomes = await Promise.all(
    dids.map(async (did) => {
      try {
        return { did, is: await ask(groupObject(env, did)) };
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

  for (const { did, is } of outcomes) {
    if (is === undefined) {
      continue;
    }

    if ("message" in is) {
      failed.push({ did, message: is.message });
    } else {
      stand.push({ did, is });
    }
  }

  return { stand, failed };
};

/** How many of `states` there are of each. */
const counted = <S extends string>(
  states: readonly S[]
): Array<{ state: S; groups: number }> => {
  const counts = new Map<S, number>();

  for (const state of states) {
    counts.set(state, (counts.get(state) ?? 0) + 1);
  }

  return [...counts].map(([state, groups]) => ({ state, groups }));
};

/** Those of `stand` whose DID documents name another host. */
const moved = (
  stand: ReadonlyArray<{
    readonly did: string;
    readonly is: KeysStand | RotationStands;
  }>
): Moved[] =>
  stand.flatMap(({ did, is }) =>
    is.state === "elsewhere" ? [{ did, status: is.status }] : []
  );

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
  const { stand, failed } = await askEach<KeysStand>(env, dids, async (group) =>
    group.changeKeys(before, check)
  );
  const those = (state: KeysState): string[] =>
    stand.filter(({ is }) => is.state === state).map(({ did }) => did);
  const last = dids.at(-1);

  return {
    groups: dids.length,
    states: counted(stand.map(({ is }) => is.state)),
    arriving: those("arriving"),
    elsewhere: moved(stand),
    uncontrolled: those("uncontrolled"),
    failed,
    ...(asked.group === undefined &&
      last !== undefined &&
      dids.length === limit && { cursor: last })
  };
};

export const changeRotationKey = async (
  asking: Asking,
  sent: Sent
): Promise<RotationChanged> => {
  await operator(asking, CHANGE_ROTATION);

  const body = checked(CHANGE_ROTATION, sent);

  // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- its lexicon has checked it
  const asked = body as { check?: boolean; cursor?: string; limit?: number };
  const { check = false, cursor = "", limit = 10 } = asked;
  const { env, config } = asking;
  const { current, previous } = await rotationKeysOf(config);
  const dids = await hostObject(env).keyHolders(cursor, limit);
  const { stand, failed } = await askEach<RotationStands>(
    env,
    dids,
    async (group) => group.changeRotationKey(check)
  );
  const last = dids.at(-1);

  return {
    current: current.did,
    ...(previous !== undefined && { previous: previous.did }),
    groups: dids.length,
    states: counted(stand.map(({ is }) => is.state)),
    arriving: stand
      .filter(({ is }) => is.state === "arriving")
      .map(({ did }) => did),
    elsewhere: moved(stand),
    uncontrolled: stand.flatMap(({ did, is }) =>
      is.state === "uncontrolled"
        ? [{ did, rotationKeys: is.rotationKeys }]
        : []
    ),
    others: stand.flatMap(({ did, is }) =>
      (is.state === "current" || is.state === "previous") &&
      is.rotationKeys !== undefined
        ? [{ did, rotationKeys: is.rotationKeys }]
        : []
    ),
    failed,
    ...(last !== undefined && dids.length === limit && { cursor: last })
  };
};
