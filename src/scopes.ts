/**
 * Permissions as the group's roles and policies hold them: atproto's permission scopes (`repo:`, `rpc:`, `blob:`, `space:`, `include:`), read by `@atproto/oauth-scopes` as atproto reads them, and the group's own permission sets (`include:org.atgrp.authManageAdmin` and the rest), read from their lexicons as the permissions they list.
 *
 * As the reference group host reads them (`oauth_scope.rs`, `scopes.rs`): a space scope's authority is `self`, the group, unless named; a space scope naming no action grants every one but `read_self`, which `read` holds; and a scope whose grammar atproto doesn't take grants nothing.
 */
import {
  BlobPermission,
  IncludeScope,
  RepoPermission,
  RpcPermission,
  SpacePermission,
  type SpacePermissionMatch
} from "@atproto/oauth-scopes";
import authManageAdmin from "../lexicons/org/atgrp/authManageAdmin.json";
import authManageBasic from "../lexicons/org/atgrp/authManageBasic.json";
import authManageMembers from "../lexicons/org/atgrp/authManageMembers.json";
import authModerate from "../lexicons/org/atgrp/authModerate.json";

export const NS = "org.atgrp";

/** A space, as a scope is asked of it: its authority, its type and its key, each `*` in a scope that spans several. */
export interface SpaceAt {
  readonly authority: string;
  readonly spaceType: string;
  readonly skey: string;
}

/** The writes a space scope or a repo scope may name. */
export const WRITES = ["create", "update", "delete"] as const;

/** A permission of a permission set, as its lexicon lists it. */
interface Listed {
  readonly resource: string;
  readonly [param: string]: unknown;
}

/** The group's own permission sets, by NSID. */
const SETS: ReadonlyMap<string, readonly Listed[]> = new Map(
  [authManageAdmin, authManageBasic, authManageMembers, authModerate].map(
    (doc) => [doc.id, doc.defs.main.permissions]
  )
);

/** The permissions of the group's own permission set that `scope` includes, if it is one: `include:org.atgrp.authModerate`. */
export const setOf = (scope: string): readonly Listed[] | undefined => {
  const nsid = IncludeScope.fromString(scope)?.nsid;

  return nsid === undefined || scope !== `include:${nsid}`
    ? undefined
    : SETS.get(nsid);
};

const strings = (value: unknown): string[] =>
  Array.isArray(value)
    ? value.filter((item): item is string => typeof item === "string")
    : [];

const text = (value: unknown): string =>
  typeof value === "string" ? value : "";

/**
 * The scopes a permission set lists: a space permission as a space scope, or two where it both writes records and manages the space (the second reading, and managing), and an rpc one as a scope for each of its methods.
 */
export const scopesOf = (set: readonly Listed[]): string[] => {
  const out: string[] = [];

  for (const permission of set) {
    if (permission.resource === "rpc") {
      const aud = text(permission["aud"]);

      out.push(
        ...strings(permission["lxm"]).map((lxm) => `rpc:${lxm}?aud=${aud}`)
      );
      continue;
    }

    const space = (query: readonly string[]): string =>
      `space:${text(permission["spaceType"])}?${query.join("&")}`;
    const listed = (key: string): string[] =>
      strings(permission[key]).map((value) => `${key}=${value}`);
    const at = [
      `authority=${text(permission["authority"])}`,
      `skey=${text(permission["skey"])}`
    ];
    let query = [...at, ...listed("collection"), ...listed("action")];
    const manage = listed("manage");

    if (manage.length > 0 && Array.isArray(permission["collection"])) {
      out.push(space(query));
      query = [...at, "action=read"];
    }

    out.push(space([...query, ...manage]));
  }

  return out;
};

/** The permissions `scope` is: a permission set of the group's as those it lists, any other as itself. */
export const expanded = (scope: string): string[] => {
  const set = setOf(scope);

  return set === undefined ? [scope] : scopesOf(set);
};

/** A space scope read, with an authority of `self` made `group`. */
const spaceScope = (
  scope: string,
  group: string
): SpacePermission | undefined => {
  const parsed = SpacePermission.fromString(scope) ?? undefined;

  // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- a group is a DID
  return parsed?.withResolvedAuthority(group as `did:${string}:${string}`);
};

/**
 * `granted` made concrete for `group`, as a token is issued with them: each permission set of the group's as the scopes it lists, `authority=self` as the group, and a space scope that names no collection, manages nothing and does more than read made to write every collection (`collection=*`), as atproto's default for a space of no declared collections would leave it writing none. Each once, in order.
 */
export const concrete = (
  granted: readonly string[],
  group: string
): string[] => {
  const out: string[] = [];

  for (const scope of granted.flatMap(expanded)) {
    let made = scope.replaceAll("authority=self", `authority=${group}`);
    const space = SpacePermission.fromString(made);
    const readOnly =
      space !== null &&
      space.manage === undefined &&
      space.action.every(
        (action) => action === "read" || action === "read_self"
      );

    if (
      space !== null &&
      space.manage === undefined &&
      space.collection === undefined &&
      !readOnly
    ) {
      made += made.includes("?") ? "&collection=*" : "?collection=*";
    }

    const blob = BlobPermission.fromString(made);
    const each =
      blob === null
        ? [made]
        : blob.accept.map((accept) => `blob:${accept.toLowerCase()}`);

    for (const one of each) {
      if (!out.includes(one)) {
        out.push(one);
      }
    }
  }

  return out;
};

/** The target of a space check: `space`, and the action asked, of a `collection` for a write. */
const target = (
  space: SpaceAt,
  action: string,
  collection: string | undefined
): SpacePermissionMatch =>
  // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- the space's parts and the action are as `@atproto/oauth-scopes` matches them; one it doesn't know matches nothing
  ({
    ...space,
    action,
    ...(action === "read" || action === "read_self" ? {} : { collection })
  }) as unknown as SpacePermissionMatch;

/** Whether a blob scope among `held` takes uploads of `accept`, a type or a pattern of them: one naming it, or a pattern holding it. */
const takes = (held: readonly string[], accept: string): boolean =>
  held.some((scope) =>
    (BlobPermission.fromString(scope)?.accept ?? []).some((pattern) => {
      const kind = pattern.endsWith("/*") ? pattern.slice(0, -1) : undefined;

      return (
        pattern === "*/*" ||
        pattern === accept ||
        (kind !== undefined && accept.startsWith(kind))
      );
    })
  );

/** What a set of scopes, for a group, lets their holder do: write a collection's records in the group's repo, and read, write or manage in a space. */
export class Permissions {
  readonly #spaces: readonly SpacePermission[];
  readonly #repos: readonly RepoPermission[];
  readonly #blobs: readonly string[];

  constructor(scopes: readonly string[], group: string) {
    this.#blobs = scopes.filter(
      (scope) => BlobPermission.fromString(scope) !== null
    );
    this.#spaces = scopes.flatMap((scope) => spaceScope(scope, group) ?? []);
    this.#repos = scopes.flatMap(
      (scope) => RepoPermission.fromString(scope) ?? []
    );
  }

  /** May they `action` (`read`, `read_self`, `create`, `update`, `delete`) in `space`, on a `collection` record for a write? */
  space(
    space: SpaceAt,
    collection: string | undefined,
    action: string
  ): boolean {
    const asked = target(space, action, collection);

    return this.#spaces.some((scope) => scope.matches(asked));
  }

  /** May they `op` (`create`, `update`, `delete`) `space` itself? */
  manages(space: SpaceAt, op: string): boolean {
    // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- an op it doesn't know matches nothing
    const asked = { ...space, manage: op } as unknown as SpacePermissionMatch;

    return this.#spaces.some((scope) => scope.matches(asked));
  }

  /** May they upload a file of type `mime`? */
  blob(mime: string): boolean {
    return takes(this.#blobs, mime);
  }

  /** May they `action` a `collection` record in the group's repo? */
  repo(collection: string, action: string): boolean {
    return this.#repos.some(
      (scope) =>
        scope.action.some((held) => held === action) &&
        scope.collection.some((held) => held === "*" || held === collection)
    );
  }
}

/** `scope` as written for comparison: `self` made `group`, then as `@atproto/oauth-scopes` writes it. */
const written = (scope: string, group: string): string =>
  spaceScope(scope, group)?.toString() ??
  RepoPermission.fromString(scope)?.toString() ??
  RpcPermission.fromString(scope)?.toString() ??
  BlobPermission.fromString(scope)?.toString() ??
  scope;

/**
 * Whether the scopes `held` grant all that `scope` does, for `group`: the same scope, or one as wide or wider. A permission set is made into its scopes first, on both sides. A scope of a kind not read here is held only as written. A scope that manages spaces reads and writes nothing here.
 */
export const covers = (
  held: readonly string[],
  scope: string,
  group: string
): boolean => {
  const want = written(scope, group);

  if (held.some((one) => written(one, group) === want)) {
    return true;
  }

  const holding = held.filter(
    (one) => SpacePermission.fromString(one)?.manage === undefined
  );
  const permissions = new Permissions(holding, group);
  const repo = RepoPermission.fromString(scope);

  if (repo !== null) {
    return repo.collection.every((collection) =>
      repo.action.every((action) => permissions.repo(collection, action))
    );
  }

  const rpc = RpcPermission.fromString(scope);

  if (rpc !== null) {
    return rpc.lxm.every((lxm) =>
      held.some((one) => {
        const theirs = RpcPermission.fromString(one);

        return (
          theirs !== null &&
          theirs.lxm.some((mine) => mine === lxm || mine === "*") &&
          (theirs.aud === "*" || theirs.aud === rpc.aud)
        );
      })
    );
  }

  const blob = BlobPermission.fromString(scope);

  if (blob !== null) {
    return blob.accept.every((accept) => takes(holding, accept));
  }

  const space = spaceScope(scope, group);

  if (space === undefined) {
    return false;
  }

  const at: SpaceAt = {
    authority: space.authority,
    spaceType: space.spaceType,
    skey: space.skey
  };

  if (space.manage !== undefined) {
    return space.manage.every((op) =>
      held.some((one) => {
        const theirs = SpacePermission.fromString(one);

        return (
          theirs !== null &&
          (theirs.spaceType === "*" || theirs.spaceType === space.spaceType) &&
          (theirs.manage ?? []).some((mine) => mine === op)
        );
      })
    );
  }

  const collections = space.collection ?? ["*"];

  return space.action.every((action) =>
    collections.every((collection) => permissions.space(at, collection, action))
  );
};
