/**
 * What an app signing in as a group gets, as the reference group host narrows it at approval (`oauth_scope.rs`): of the scope the app asked for, the parts the approving member's roles grant at that moment, then made concrete (`concrete` in `src/scopes.ts`), so the token never depends on how a scope is read later. Pure functions over what the roles hold: the group's object reads that from its records (`Group.narrow`).
 *
 * The standard's permission sets (`org.atgrp.authManageBasic`, `authManageMembers`, `authModerate`, `authManageAdmin`, and `authParticipate`) are read from the spec's own lexicons, each an upper bound, of which the parts the roles grant are kept, under a set's name when they make up a whole one. Other apps' sets are read as they publish them (`src/permission-sets.ts`), their repo and rpc parts kept as `repo:` and `rpc:` scopes would be.
 */
import {
  AccountPermission,
  BlobPermission,
  IdentityPermission,
  RepoPermission,
  RpcPermission,
  SpacePermission
} from "@atproto/oauth-scopes";
import {
  NS,
  Permissions,
  WRITES,
  covers,
  included,
  otherInclude,
  permissionSetOf,
  scopesOf,
  type OtherSets,
  type PermissionSet
} from "./scopes";
import { mayWrite, type Action, type Writes } from "./rbac";

/** The standard's permission sets a group's session may be given, by name: the admin set holds the first three. */
export const TIERS = [
  "authManageBasic",
  "authManageMembers",
  "authModerate",
  "authManageAdmin",
  "authParticipate"
] as const;

/** The action each of the host's methods a permission set lists asks of the member who signed the app in: the spec's methods alone, as its sets list no other. */
export const ASKS: ReadonlyMap<string, Action> = new Map([
  [`${NS}.listJoinRequests`, "admit"],
  [`${NS}.denyJoinRequest`, "admit"],
  [`${NS}.mod.querySubjects`, "mod.read"],
  [`${NS}.mod.querySubjectHistory`, "mod.read"],
  [`${NS}.mod.updateSubject`, "mod.resolve"]
]);

/** One of the group's spaces, and what the approving member's roles may do in it. */
export interface Room {
  readonly kind: string;
  readonly skey: string;
  readonly readable: boolean;
  /** What they may write there as the group, by collection (`*` for every one). */
  readonly writable: Writes;
  /** What they may do to the space itself (`update`, `delete`), by their roles across the group or its policy's grants. */
  readonly manages: ReadonlySet<string>;
}

/** What the approving member holds in the group, as narrowing reads it. */
export interface Holding {
  readonly group: string;
  /** The actions their roles carry. */
  readonly actions: ReadonlySet<Action>;
  /** The spec's methods a group session calls ({@link ASKS}) that their roles' own `rpc:` permissions let them call at this host. */
  readonly calls: ReadonlySet<string>;
  /** The public-repo collections their roles let them write (`*` for every one). */
  readonly repo: readonly string[];
  readonly rooms: readonly Room[];
  /** The `identity:` and `account:` permissions their roles grant across the group: what moving the group asks. */
  readonly account: readonly string[];
  /** Whether an audience is this host's: its DID, or one of its services. */
  readonly forHost: (aud: string) => boolean;
  /** With the experiment on (`src/experimental/inboxes.ts`), the permissions their roles grant across the group, which writing as the group in other accounts' spaces is held to; none with it off. */
  readonly elsewhere?: readonly string[] | undefined;
}

/** The parts of a `space:` scope that decide whether a role may have it. */
interface SpaceScope {
  readonly kind: string;
  readonly authority: string;
  readonly skey: string;
  readonly collections: readonly string[];
  /** The writes asked for: every one, when it names none. */
  readonly writes: readonly string[];
  /** Whether it asks only to read. */
  readonly readOnly: boolean;
  readonly manage: readonly string[];
}

/** `scope`, if it is a space scope, as atproto reads one. */
const spaceScope = (scope: string): SpaceScope | undefined => {
  const space = SpacePermission.fromString(scope);

  if (space === null) {
    return undefined;
  }

  const actions: readonly string[] = space.action;
  const named = WRITES.filter((write) => actions.includes(write));
  const manage: readonly string[] = space.manage ?? [];

  return {
    kind: space.spaceType,
    authority: space.authority,
    skey: space.skey,
    collections: space.collection ?? [],
    writes: named.length === 0 ? [...WRITES] : named,
    readOnly:
      manage.length === 0 &&
      actions.every((action) => action === "read" || action === "read_self"),
    manage
  };
};

/** Whether a space scope may be for `group`'s spaces. */
const forGroup = (want: SpaceScope, group: string): boolean =>
  ["*", "self", group].includes(want.authority);

/** With the experiment on, whether `scope`, `want`, writes as the group in other accounts' spaces of a type it names, every part of it held by the permissions `held.elsewhere`, as each write there asks them again (`src/experimental/inboxes.ts`). */
const writesElsewhere = (
  held: Holding,
  scope: string,
  want: SpaceScope
): boolean =>
  held.elsewhere !== undefined &&
  want.kind !== "*" &&
  want.manage.length === 0 &&
  !["self", held.group].includes(want.authority) &&
  covers(held.elsewhere, scope, held.group);

/** The standard's set `scope` includes, if it is one of {@link TIERS}. */
const tierOf = (scope: string): PermissionSet | undefined =>
  TIERS.some((tier) => scope === `include:${NS}.${tier}`)
    ? permissionSetOf(scope)
    : undefined;

/** What `actions` let their holder do to any of the group's spaces itself. */
export const managing = (actions: ReadonlySet<Action>): Set<string> =>
  new Set(
    (
      [
        ["space.create", "create"],
        ["space.configure", "update"],
        ["space.delete", "delete"]
      ] as const
    )
      .filter(([action]) => actions.has(action))
      .map(([, op]) => op)
  );

/** Whether a holder of `actions`, with `rooms`, may have `want`, which manages spaces: each thing it asks to do to spaces of its type they may do to any of the group's spaces, or, to one of a type named, by the policy of one of that type it names. */
const manages = (
  want: SpaceScope,
  actions: ReadonlySet<Action>,
  rooms: readonly Room[]
): boolean => {
  const across = managing(actions);
  const named = rooms.filter(
    (room) =>
      room.kind === want.kind && (want.skey === "*" || room.skey === want.skey)
  );

  return want.manage.every(
    (op) => across.has(op) || named.some((room) => room.manages.has(op))
  );
};

/** Whether `room` is a space `want` names. */
const isOf = (want: SpaceScope, room: Room): boolean =>
  room.kind === want.kind && (want.skey === "*" || room.skey === want.skey);

/** Whether `room` lets the roles have `want`. */
const allows = (want: SpaceScope, room: Room): boolean => {
  if (!isOf(want, room)) {
    return false;
  }

  if (want.readOnly) {
    return room.readable;
  }

  const wanted = want.collections.length === 0 ? ["*"] : want.collections;

  return wanted.every((collection) =>
    want.writes.every((write) => mayWrite(room.writable, collection, write))
  );
};

/** Whether a kind of record and a kind of space are one app's: the same first two segments, as `org.atgrp`. */
const sameApp = (a: string, b: string): boolean =>
  a.split(".").slice(0, 2).join(".") === b.split(".").slice(0, 2).join(".");

/** A scope for spaces of every type, made into one for each of the group's spaces the roles read: writing what they may write there of what it asks, or reading, if reading is all it asks. A grant of every collection is as wide as what was asked, and of an app's records only in that app's own kind of space. */
const anyKind = (
  group: string,
  want: SpaceScope,
  rooms: readonly Room[]
): string[] => {
  const asked = (collection: string): boolean =>
    want.collections.length === 0 ||
    want.collections.some((one) => one === "*" || one === collection);
  const out: string[] = [];

  for (const room of rooms.filter((one) => one.readable)) {
    if (want.skey !== "*" && room.skey !== want.skey) {
      continue;
    }

    const at = `space:${room.kind}?authority=${group}&skey=${room.skey}`;
    let writes = false;

    for (const [collection, actions] of want.readOnly ? [] : room.writable) {
      const both = want.writes.filter((write) => actions.has(write));
      const collections =
        collection === "*"
          ? asked("*")
            ? ["*"]
            : want.collections.filter((one) => sameApp(one, room.kind))
          : asked(collection)
            ? [collection]
            : [];

      for (const one of both.length === 0 ? [] : collections) {
        out.push(
          `${at}&collection=${one}&action=read${both.map((write) => `&action=${write}`).join("")}`
        );
        writes = true;
      }
    }

    if (!writes && want.readOnly) {
      out.push(`${at}&action=read`);
    }
  }

  return out;
};

/** Of `want`, a set's space permission, what `room` lets the roles write of each collection it names, as one scope for each set of writes, naming the collections written so. */
const written = (want: SpaceScope, room: Room): string[] => {
  const by: Array<{ writes: string[]; collections: string[] }> = [];

  for (const collection of want.collections) {
    const writes = want.writes.filter((write) =>
      mayWrite(room.writable, collection, write)
    );

    if (writes.length === 0) {
      continue;
    }

    const same = by.find(
      (entry) => entry.writes.join(",") === writes.join(",")
    );

    if (same === undefined) {
      by.push({ writes, collections: [collection] });
    } else {
      same.collections.push(collection);
    }
  }

  const at = `space:${want.kind}?authority=${want.authority}&skey=${want.skey}`;

  return by.map(
    ({ writes, collections }) =>
      `${at}${collections.map((one) => `&collection=${one}`).join("")}&action=read${writes.map((write) => `&action=${write}`).join("")}`
  );
};

/** Whether a holder of `actions`, whose roles' `rpc:` permissions let them call `calls`, may give an app `lxm`, one of the spec's methods: by the action it asks of them, or by their roles' own permission for it. */
const mayGive = (
  lxm: string,
  actions: ReadonlySet<Action>,
  calls: ReadonlySet<string>
): boolean => {
  const action = ASKS.get(lxm);

  return calls.has(lxm) || (action !== undefined && actions.has(action));
};

/** Of `set`, one of {@link TIERS}, what holders of `actions`, whose roles' `rpc:` permissions let them call `calls`, with `rooms`, grant: each of its methods they may give ({@link mayGive}); of its space permissions, what they may write of each collection it names, and do to the space itself. All they grant of a set is that set, and all they grant of another within it, as a moderator's of the admin set, is that other. */
const parts = (
  set: PermissionSet,
  actions: ReadonlySet<Action>,
  calls: ReadonlySet<string>,
  rooms: readonly Room[]
): string[] => {
  const out: string[] = [];

  for (const scope of scopesOf(set.permissions)) {
    const rpc = RpcPermission.fromString(scope);

    if (rpc !== null) {
      if (rpc.lxm.every((lxm) => mayGive(lxm, actions, calls))) {
        out.push(scope);
      }

      continue;
    }

    const want = spaceScope(scope);

    if (want === undefined) {
      continue;
    }

    let whole = false;

    if (want.manage.length > 0) {
      whole = manages(want, actions, rooms);
    } else if (want.kind === `${NS}.inbox`) {
      whole = actions.has("invite");
    } else {
      const room = rooms.find((one) => one.kind === want.kind);

      out.push(...(room === undefined ? [] : written(want, room)));
    }

    if (whole) {
      out.push(scope);
    }
  }

  const granted = new Set(out);
  const tier = TIERS.map((name) => `include:${NS}.${name}`).find((name) => {
    const listed = new Set(scopesOf(permissionSetOf(name)?.permissions ?? []));

    return (
      listed.size === granted.size &&
      [...listed].every((one) => granted.has(one))
    );
  });

  return tier === undefined ? out : [tier];
};

/** The collections `scope` names, if it is a repo scope. */
const repoCollections = (scope: string): readonly string[] | undefined =>
  RepoPermission.fromString(scope)?.collection;

/**
 * The scopes of `requested` a member holding `held` may give an app acting as the group, in the order asked, each once:
 *
 * - `atproto`, always;
 * - one of the standard's permission sets ({@link TIERS}), as far as the roles grant it ({@link parts});
 * - another app's permission set, read as `sets` holds it, as far as the roles grant its parts, each collection as `repo:C` is (and each method only to roles writing every collection): the whole set when they grant every part, else the parts they grant;
 * - `repo:C`, for roles whose grants hold `repo:C` or `repo:*`;
 * - `transition:generic` and `transition:chat.bsky`, for roles with `repo:*`;
 * - `rpc:M`, a method of another service, for roles with `repo:*`; or one of the spec's own a group session calls ({@link ASKS}), for this host or any, for roles holding the action it asks or an `rpc:` permission for it, checked again at each call;
 * - `space:T?…&manage=…`, managing spaces of type `T`, for roles that may do each to the group's spaces across it, or by a space's own policy, one of type `T`;
 * - `space:org.atgrp.inbox?…`, people's inboxes, for roles that may invite, as far as it asks for invites;
 * - `space:*?…`, made into one scope for each of the group's spaces the roles read;
 * - `space:T?…`, where some space of the group's of type `T` lets the roles write each collection asked for, as asked; or read it, if reading is all it asks; and a scope that only reads where the group has no such space yet, as each credential asks again;
 * - `space:T?authority=…`, for another account's spaces of type `T` or anyone's, with the experiment on (`src/experimental/inboxes.ts`), where the permissions the roles grant across the group hold all of it, as each write there asks them again;
 * - `identity:` and `account:`, for roles whose own permissions grant all each asks (the admin role every group starts with grants `identity:*` and `account:status?action=manage`, what the standard migration flow asks of the account it moves);
 * - `blob:`, beside anything above that writes.
 *
 * Everything else is withheld: `identity:` and `account:` beyond what the roles grant, and any other space scope for another authority.
 */
export const narrow = (
  held: Holding,
  requested: readonly string[],
  sets: OtherSets
): string[] => {
  const { group, actions, calls, repo, rooms } = held;
  const everything = repo.includes("*");
  const each: string[][] = [];

  for (const scope of requested) {
    const tier = tierOf(scope);
    const theirs = sets.get(scope);
    const space = spaceScope(scope);
    const ours = space !== undefined && forGroup(space, group);
    const rpc = RpcPermission.fromString(scope);
    const repoAsked = repoCollections(scope);
    const identity = IdentityPermission.fromString(scope);
    const account = AccountPermission.fromString(scope);

    if (tier !== undefined) {
      each.push(parts(tier, actions, calls, rooms));
      continue;
    }

    if (theirs !== undefined && otherInclude(scope) !== undefined) {
      const all = included(scope, theirs);
      const kept = all.filter((part) => {
        const collections = repoCollections(part);

        return (
          everything ||
          collections?.every((collection) => repo.includes(collection)) === true
        );
      });

      each.push(all.length > 0 && kept.length === all.length ? [scope] : kept);
      continue;
    }

    if (ours && space.kind === "*" && space.manage.length === 0) {
      each.push(anyKind(group, space, rooms));
      continue;
    }

    let keep: boolean;

    if (scope === "atproto") {
      keep = true;
    } else if (
      scope === "transition:generic" ||
      scope === "transition:chat.bsky"
    ) {
      keep = everything;
    } else if (identity !== null) {
      keep = new Permissions(held.account, group).identity(identity.attr);
    } else if (account !== null) {
      keep = account.action.every((action) =>
        new Permissions(held.account, group).account(account.attr, action)
      );
    } else if (repoAsked !== undefined) {
      keep =
        everything ||
        repoAsked.every((collection) => repo.includes(collection));
    } else if (rpc !== null) {
      keep = rpc.lxm.every((lxm) => {
        if (lxm.startsWith(`${NS}.`)) {
          return (
            mayGive(lxm, actions, calls) &&
            (rpc.aud === "*" || held.forHost(rpc.aud))
          );
        }

        return everything && lxm !== "*";
      });
    } else if (ours && space.manage.length > 0) {
      keep = manages(space, actions, rooms);
    } else if (space?.kind === `${NS}.inbox`) {
      keep =
        actions.has("invite") &&
        space.collections.every((collection) => collection === `${NS}.invite`);
    } else if (ours) {
      keep =
        (rooms.some((room) => isOf(space, room))
          ? rooms.some((room) => allows(space, room))
          : space.readOnly) || writesElsewhere(held, scope, space);
    } else {
      keep = space !== undefined && writesElsewhere(held, scope, space);
    }

    each.push(keep ? [scope] : []);
  }

  const writes = (scope: string): boolean => {
    const theirs = sets.get(scope);

    return (
      tierOf(scope) !== undefined ||
      scope === "transition:generic" ||
      (theirs !== undefined &&
        included(scope, theirs).some(
          (part) => repoCollections(part) !== undefined
        )) ||
      repoCollections(scope) !== undefined ||
      spaceScope(scope)?.readOnly === false
    );
  };
  const anyWrite = each.flat().some(writes);
  const out: string[] = [];

  requested.forEach((scope, index) => {
    const gives = [...(each[index] ?? [])];

    if (anyWrite && BlobPermission.fromString(scope) !== null) {
      gives.push(scope);
    }

    for (const one of gives) {
      if (!out.includes(one)) {
        out.push(one);
      }
    }
  });

  return out;
};
