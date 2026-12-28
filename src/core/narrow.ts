/**
 * What an app signing in as a group gets, as the reference group host narrows it at approval (`oauth_scope.rs`): of the scope the app asked for, the parts the approving member's roles grant at that moment, then made concrete (`concrete` in `src/core/scopes.ts`), so the token never depends on how a scope is read later. Pure functions over what the roles hold: the group's object reads that from its records (`Group.narrow`).
 *
 * The standard's permission sets (`org.atgrp.authManageBasic`, `authManageMembers`, `authModerate`, `authManageAdmin`, and `authParticipate`) are read from the spec's own lexicons, each an upper bound, of which the parts the roles grant are kept, under a set's name when they make up a whole one. Other apps' sets are read as they publish them (`src/permission-sets.ts`), each part kept as the same scope asked for alone would be: a collection as `repo:` is, a method as `rpc:` is, a space permission as `space:` is (the reference's from v0.14.0).
 */
import { SpacePermission } from "@atproto/oauth-scopes";
import {
  NS,
  Permissions,
  accountPermission,
  blobPermission,
  covers,
  identityPermission,
  included,
  otherInclude,
  permissionSetOf,
  repoPermission,
  rpcPermission,
  scopesOf,
  separated,
  spacePermission,
  WRITES,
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

/** The action each of the host's methods an app acting as the group calls asks of the member who signed the app in: the spec's, which its permission sets list, and this host's own, which none does, so an app asks for it by name. */
export const ASKS: ReadonlyMap<string, Action> = new Map([
  [`${NS}.listJoinRequests`, "admit"],
  [`${NS}.denyJoinRequest`, "admit"],
  [`${NS}.mod.querySubjects`, "mod.read"],
  [`${NS}.mod.querySubjectHistory`, "mod.read"],
  [`${NS}.mod.updateSubject`, "mod.resolve"],
  ["test.cumulus.forgetMember", "mod.resolve"]
]);

/** One of the group's spaces, and what the approving member's roles may do in it. */
export interface Room {
  readonly kind: string;
  readonly skey: string;
  readonly readable: boolean;
  /** What they may write there as the group, by collection (`*` for every one). */
  readonly writable: Writes;
  /** What they may do to the space itself (`create`, `update`, `delete`), by their roles across the group or its policy's grants. */
  readonly manages: ReadonlySet<string>;
}

/** What the approving member holds in the group, as narrowing reads it. */
export interface Holding {
  readonly group: string;
  /** The actions their roles carry. */
  readonly actions: ReadonlySet<Action>;
  /** The methods a group session calls ({@link ASKS}) that their roles' own `rpc:` permissions let them call at this host. */
  readonly calls: ReadonlySet<string>;
  /** What their roles' own records let them write in the public repo, by collection (`*` for every one). */
  readonly repo: Writes;
  readonly rooms: readonly Room[];
  /** The permissions their roles grant across the group: among them the `identity:` and `account:` ones moving the group asks, and the `space:` ones that reach spaces the group has none of yet. */
  readonly permissions: readonly string[];
  /** The files their roles let them upload, as `blob:` scopes. */
  readonly uploads: readonly string[];
  /** Whether an audience is this host's: its DID, or one of its services. */
  readonly forHost: (aud: string) => boolean;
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
  const space = spacePermission(scope);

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

/** The standard's set `scope` includes, if it is one of {@link TIERS}. */
const tierOf = (scope: string): PermissionSet | undefined =>
  TIERS.some((tier) => scope === `include:${NS}.${tier}`)
    ? permissionSetOf(scope)
    : undefined;

/** Whether `held` may give `scope` (`want`), which manages spaces: their roles' own permissions cover all it names, or it names one of the group's spaces, whose policy or whose management by their roles gives each thing it asks. One space managed is never every space of its type, nor one of any authority. */
const manages = (scope: string, want: SpaceScope, held: Holding): boolean =>
  forGroup(want, held.group) &&
  want.collections.length === 0 &&
  (covers(held.permissions, scope, held.group) ||
    (want.authority !== "*" &&
      held.rooms.some(
        (room) =>
          room.kind === want.kind &&
          room.skey === want.skey &&
          want.manage.every((op) => room.manages.has(op))
      )));

/** Whether `room` is a space `want` names. */
const isOf = (want: SpaceScope, room: Room): boolean =>
  room.kind === want.kind && (want.skey === "*" || room.skey === want.skey);

/** Whether `room`, a space `want` names, lets the roles have `want`. */
const allows = (want: SpaceScope, room: Room): boolean => {
  if (want.readOnly) {
    return room.readable;
  }

  const wanted = want.collections.length === 0 ? ["*"] : want.collections;

  return wanted.every((collection) =>
    want.writes.every((write) => mayWrite(room.writable, collection, write))
  );
};

/**
 * What `scope` (`want`), for the group's spaces of one type, gives `held`: itself, where it only reads, names one space, or their roles' own permissions hold it in every one; else a scope for each space they may write what it asks in, so an app's token names the spaces its member writes in and no other, and, if it asks to read, reading the type, which is not cut to the spaces read now, as each credential asks whether the member reads the space then. Where the group has no such space yet, one that only reads, or that their roles hold, so an app may write in a space it is about to make.
 */
const anyOf = (scope: string, want: SpaceScope, held: Holding): string[] => {
  const asked = spacePermission(scope);
  const there = held.rooms.filter((room) => isOf(want, room));
  const allowed = there.filter((room) => allows(want, room));
  const whole =
    there.length === 0
      ? want.readOnly || covers(held.permissions, scope, held.group)
      : allowed.length > 0 &&
        (want.readOnly ||
          (want.skey !== "*" && want.authority !== "*") ||
          covers(held.permissions, scope, held.group));

  if (whole || asked === null) {
    return whole ? [scope] : [];
  }

  const at = (
    skey: string,
    collection: SpacePermission["collection"],
    action: SpacePermission["action"]
  ): string =>
    new SpacePermission(
      // oxlint-disable typescript/no-unsafe-type-assertion -- a group is a DID, and a space's key is as its URI has it
      held.group as SpacePermission["authority"],
      asked.spaceType,
      skey,
      // oxlint-enable typescript/no-unsafe-type-assertion
      collection,
      action,
      undefined
    ).toString();
  const reads =
    want.skey === "*" &&
    allowed.length > 0 &&
    asked.action.some((action) => action === "read") &&
    there.some((room) => room.readable);

  return [
    ...allowed.map((room) => at(room.skey, asked.collection, asked.action)),
    ...(reads ? [at("*", undefined, ["read"])] : [])
  ];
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

/** Of `set`, one of {@link TIERS}, what `held` grants: each of its methods they may give ({@link mayGive}); of its space permissions, what they may write of each collection it names, and do to the space itself. All they grant of a set is that set, and all they grant of another within it, as a moderator's of the admin set, is that other. */
const parts = (set: PermissionSet, held: Holding): string[] => {
  const { actions, calls, rooms } = held;
  const out: string[] = [];

  for (const scope of scopesOf(set.permissions)) {
    const rpc = rpcPermission(scope);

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
      whole = manages(scope, want, held);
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

/** Whether `scope` writes: in the group's repo, or in a space. */
const writing = (scope: string): boolean => {
  const space = spaceScope(scope);

  return (
    repoPermission(scope) !== null ||
    (space?.manage.length === 0 && !space.readOnly)
  );
};

/**
 * The scopes of `requested` a member holding `held` may give an app acting as the group, in the order asked, each once:
 *
 * - `atproto`, always;
 * - one of the standard's permission sets ({@link TIERS}), as far as the roles grant it ({@link parts});
 * - another app's permission set, read as `sets` holds it, as far as the roles grant its parts, each judged as the same scope asked for alone is below (a collection as `repo:C`, a method as `rpc:M`, a space permission as `space:`): the whole set when they grant every part, else the parts they grant;
 * - `repo:C`, for roles whose own records' grants hold each write it asks of `C`, by `repo:C` or `repo:*`: a space's policy grants nothing beyond its space;
 * - `transition:generic` and `transition:chat.bsky`, for roles with `repo:*`;
 * - `rpc:M`, a method of another service, for roles with `repo:*`; or one of the spec's own, or this host's, a group session calls ({@link ASKS}), for this host or any, for roles holding the action it asks or an `rpc:` permission for it, checked again at each call;
 * - `rpc:*`, every method of one service named by its DID and `#fragment`, neither this host nor the group itself, for roles with `repo:*` (from the reference's v0.16.0);
 * - `space:T?…&manage=…`, managing spaces, for roles whose own permissions cover all it names, or, naming one space, by that space's own policy ({@link manages}). One that names records too is decided as two, the records and the managing;
 * - `space:org.atgrp.inbox?…`, people's inboxes, for roles that may invite, as far as it asks for invites;
 * - `space:T?authority=…`, of another authority than the group, or any (`*`): the group's own repo in others' spaces, for roles with `repo:*`, who may act as the group anywhere, as an account on a PDS does (from the reference's v0.14.0);
 * - `space:*?…`, made into one scope for each of the group's spaces the roles read;
 * - `space:T?…`, for the group's spaces of type `T` ({@link anyOf}): made into one scope for each that lets the roles write what it asks, unless it names one space or the roles' own permissions hold it in every one (the reference's from v0.16.0); or as asked, if reading is all it asks and some such space is read;
 * - `identity:` and `account:`, for roles whose own permissions grant all each asks (the admin role every group starts with grants `identity:*` and `account:status?action=manage`, what the standard migration flow asks of the account it moves);
 * - `blob:`, beside anything above that writes, of the types the roles' own records let them upload.
 *
 * Everything else is withheld: `identity:` and `account:` beyond what the roles grant, and a space scope for another authority to roles without `repo:*`.
 */
export const narrow = (
  held: Holding,
  requested: readonly string[],
  sets: OtherSets
): string[] => {
  const { group, actions, calls, repo, rooms } = held;
  const everything = repo.has("*");
  const mine = new Permissions(held.permissions, group);
  /** What `scope`, neither one of the standard's sets nor another app's, gives. */
  const gives = (scope: string): string[] => {
    const space = spaceScope(scope);
    const ours = space !== undefined && forGroup(space, group);
    // Spaces of others, as any space of a type: the group's own repo there, for roles that may act as the group anywhere.
    const beyond =
      space !== undefined &&
      space.authority !== "self" &&
      space.authority !== group;
    const rpc = rpcPermission(scope);
    const repoAsked = repoPermission(scope);
    const identity = identityPermission(scope);
    const account = accountPermission(scope);

    if (
      ours &&
      space.kind === "*" &&
      space.manage.length === 0 &&
      !(beyond && everything)
    ) {
      return anyKind(group, space, rooms);
    }

    // The group's own spaces of one type, neither managed nor a person's inbox.
    if (
      ours &&
      space.manage.length === 0 &&
      space.kind !== `${NS}.inbox` &&
      !(beyond && everything)
    ) {
      return anyOf(scope, space, held);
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
      keep = mine.identity(identity.attr);
    } else if (account !== null) {
      keep = account.action.every((action) =>
        mine.account(account.attr, action)
      );
    } else if (repoAsked !== null) {
      keep = repoAsked.collection.every((collection) =>
        repoAsked.action.every((action) => mayWrite(repo, collection, action))
      );
    } else if (rpc !== null) {
      keep = rpc.lxm.every((lxm) => {
        if (lxm.startsWith(`${NS}.`) || ASKS.has(lxm)) {
          return (
            mayGive(lxm, actions, calls) &&
            (rpc.aud === "*" || held.forHost(rpc.aud))
          );
        }

        // Every method, only of one service, and none that is this host or the group itself, whose own methods ask each its own permission.
        if (lxm === "*") {
          const [did = "", service] = rpc.aud.split("#");

          return (
            everything &&
            service !== undefined &&
            did !== group &&
            !held.forHost(did)
          );
        }

        return everything;
      });
    } else if (space !== undefined && space.manage.length > 0) {
      keep = manages(scope, space, held);
    } else if (space?.kind === `${NS}.inbox`) {
      keep =
        actions.has("invite") &&
        space.collections.every((collection) => collection === `${NS}.invite`);
    } else {
      keep = beyond && everything;
    }

    return keep ? [scope] : [];
  };
  const each: string[][] = [];

  for (const scope of requested) {
    const tier = tierOf(scope);
    const theirs = sets.get(scope);

    if (tier !== undefined) {
      each.push(parts(tier, held));
    } else if (theirs !== undefined && otherInclude(scope) !== undefined) {
      const all = included(scope, theirs);
      const kept = all.flatMap(separated).flatMap(gives);

      each.push(
        all.length > 0 &&
          kept.length === all.length &&
          kept.every((one, index) => one === all[index])
          ? [scope]
          : kept
      );
    } else {
      each.push(separated(scope).flatMap(gives));
    }
  }

  const writes = (scope: string): boolean => {
    const theirs = sets.get(scope);

    return (
      tierOf(scope) !== undefined ||
      scope === "transition:generic" ||
      (theirs !== undefined && included(scope, theirs).some(writing)) ||
      writing(scope)
    );
  };
  const anyWrite = each.flat().some(writes);
  const out: string[] = [];

  requested.forEach((scope, index) => {
    const given = [...(each[index] ?? [])];

    if (
      anyWrite &&
      blobPermission(scope) !== null &&
      covers(held.uploads, scope, group)
    ) {
      given.push(scope);
    }

    for (const one of given) {
      if (!out.includes(one)) {
        out.push(one);
      }
    }
  });

  return out;
};
