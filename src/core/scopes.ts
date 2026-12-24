/**
 * Permissions as the group's roles and policies hold them: atproto's permission scopes (`repo:`, `rpc:`, `blob:`, `space:`, `include:`), read by `@atproto/oauth-scopes` as atproto reads them, and the standard's own permission sets (`include:org.atgrp.authManageAdmin` and the rest), read from the spec's lexicons (`spec/upstream`) as the permissions they list: not the reference host's copies, which add its `org.atgrp.internal.*` methods.
 *
 * As the reference group host reads them (`oauth_scope.rs`, `scopes.rs`): a space scope's authority is `self`, the group, unless named; a space scope naming no action grants every one but `read_self`, which `read` holds; and a scope whose grammar atproto doesn't take grants nothing.
 */
import {
  AccountPermission,
  BlobPermission,
  IdentityPermission,
  IncludeScope,
  RepoPermission,
  RpcPermission,
  SpacePermission,
  type AccountAttribute,
  type IdentityAttribute,
  type SpacePermissionMatch
} from "@atproto/oauth-scopes";
import authManageAdmin from "../../spec/upstream/lexicons/org/atgrp/authManageAdmin.json";
import authManageBasic from "../../spec/upstream/lexicons/org/atgrp/authManageBasic.json";
import authManageMembers from "../../spec/upstream/lexicons/org/atgrp/authManageMembers.json";
import authModerate from "../../spec/upstream/lexicons/org/atgrp/authModerate.json";
import authParticipate from "../../spec/upstream/lexicons/org/atgrp/authParticipate.json";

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

/** A permission set as its lexicon has it: what it is called, what it says it is for, and what it lists. */
export interface PermissionSet {
  readonly title?: string;
  readonly detail?: string;
  readonly permissions: readonly Listed[];
}

/** How many scope strings each reading of {@link once} keeps. */
export const READ_KEPT = 1024;

/**
 * `read`, as it reads a scope string, with each string read once: a permission is decided many times over the same few strings, which reading again cost most of a decision. Scope strings come from clients, so only the last {@link READ_KEPT} strings read are kept, the oldest let go first; and what is kept is what the string alone says, nothing of the group or the caller asking.
 */
export const once = <T>(
  read: (scope: string) => T | null
): ((scope: string) => T | null) => {
  const kept = new Map<string, T | null>();

  return (scope) => {
    if (kept.has(scope)) {
      return kept.get(scope) ?? null;
    }

    const parsed = read(scope);
    const oldest = kept.keys().next();

    if (kept.size >= READ_KEPT && oldest.done !== true) {
      kept.delete(oldest.value);
    }

    kept.set(scope, parsed);

    return parsed;
  };
};

/** `scope` read as each kind of permission atproto has, or `null` for one it is not: each string read once ({@link once}). */
export const spacePermission = once((scope) =>
  SpacePermission.fromString(scope)
);
export const repoPermission = once((scope) => RepoPermission.fromString(scope));
export const rpcPermission = once((scope) => RpcPermission.fromString(scope));
export const blobPermission = once((scope) => BlobPermission.fromString(scope));
export const identityPermission = once((scope) =>
  IdentityPermission.fromString(scope)
);
export const accountPermission = once((scope) =>
  AccountPermission.fromString(scope)
);
export const includeScope = once((scope) => IncludeScope.fromString(scope));

/** The standard's permission sets, by NSID. */
const SETS: ReadonlyMap<string, PermissionSet> = new Map(
  [
    authManageAdmin,
    authManageBasic,
    authManageMembers,
    authModerate,
    authParticipate
  ].map((doc) => [doc.id, doc.defs.main])
);

/** The standard's permission set that `scope` includes, if it is one: `include:org.atgrp.authModerate`. */
export const permissionSetOf = (scope: string): PermissionSet | undefined => {
  const nsid = includeScope(scope)?.nsid;

  return nsid === undefined || scope !== `include:${nsid}`
    ? undefined
    : SETS.get(nsid);
};

/** The permissions of the standard's permission set that `scope` includes, if it is one. */
export const setOf = (scope: string): readonly Listed[] | undefined =>
  permissionSetOf(scope)?.permissions;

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

/** Another app's permission set, as its lexicon's `main` has it. */
export type OtherSet = Parameters<IncludeScope["toPermissions"]>[0];

/** Other apps' permission sets an app asked for, each by the `include:` scope that asked for it. */
export type OtherSets = ReadonlyMap<string, OtherSet>;

/** The `include:` scope `scope` is, if it is of another app's set: none of the standard's. */
export const otherInclude = (scope: string): IncludeScope | undefined => {
  const include = includeScope(scope) ?? undefined;

  return include === undefined || include.nsid.startsWith(`${NS}.`)
    ? undefined
    : include;
};

/**
 * What the `include:` scope `scope` gives of `set`, another app's, as atproto expands one (its `repo` permissions' collections and its `rpc` permissions' methods within the set's own namespace, an audience inherited as the include names it, and its `space` permissions of a space type in that namespace): a scope for each collection or method, and each space permission as it is, which a group's session has as far as its member's roles reach (`src/core/narrow.ts`), as the reference reads one from v0.14.0 (`permission_sets.rs`).
 */
export const included = (scope: string, set: OtherSet): string[] => {
  const include = otherInclude(scope);

  if (include === undefined) {
    return [];
  }

  return include
    .toPermissions(set)
    .flatMap((permission) =>
      permission instanceof RepoPermission
        ? permission.collection.map((collection) =>
            new RepoPermission([collection], permission.action).toString()
          )
        : permission instanceof RpcPermission
          ? permission.lxm.map((lxm) =>
              new RpcPermission(permission.aud, [lxm]).toString()
            )
          : [permission.toString()]
    );
};

/** `blob` as a scope for each type it takes, as atproto writes one. */
export const typedBlobs = (blob: BlobPermission): string[] =>
  blob.accept.map((accept) => `blob:${accept.toLowerCase()}`);

/** A space scope read, with an authority of `self` made `group`. */
const spaceScope = (
  scope: string,
  group: string
): SpacePermission | undefined => {
  const parsed = spacePermission(scope) ?? undefined;

  // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- a group is a DID
  return parsed?.withResolvedAuthority(group as `did:${string}:${string}`);
};

/**
 * `granted` made concrete for `group`, as a token is issued with them: each permission set of the group's as the scopes it lists, another app's as what `sets` holds of it gives, `authority=self` as the group, and a space scope that names no collection, manages nothing and does more than read made to write every collection (`collection=*`), as atproto's default for a space of no declared collections would leave it writing none. Each once, in order.
 */
export const concrete = (
  granted: readonly string[],
  group: string,
  sets: OtherSets = new Map()
): string[] => {
  const out: string[] = [];
  const listed = (scope: string): string[] => {
    const theirs = sets.get(scope);

    return theirs === undefined ? expanded(scope) : included(scope, theirs);
  };

  for (const scope of granted.flatMap(listed)) {
    let made = scope.replaceAll("authority=self", `authority=${group}`);
    const space = spacePermission(made);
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

    const blob = blobPermission(made);
    const each = blob === null ? [made] : typedBlobs(blob);

    for (const one of each) {
      if (!out.includes(one)) {
        out.push(one);
      }
    }
  }

  return out;
};

/** The target of a space check: `space`, and the action asked, of a `collection` for a write, or the op managing it. Every target has every part, in one order, `undefined` where nothing is asked, so the matcher sees objects of one shape. */
const target = (
  space: SpaceAt,
  action: string | undefined,
  collection: string | undefined,
  manage: string | undefined
): SpacePermissionMatch =>
  // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- the space's parts, the action and the op are as `@atproto/oauth-scopes` matches them; one it doesn't know matches nothing
  ({
    spaceType: space.spaceType,
    authority: space.authority,
    skey: space.skey,
    action,
    collection:
      action === "read" || action === "read_self" ? undefined : collection,
    manage
  }) as unknown as SpacePermissionMatch;

/** Whether a blob scope among `held` takes uploads of `accept`, a type or a pattern of them: one naming it, or a pattern holding it. */
const takes = (held: readonly string[], accept: string): boolean =>
  held.some((scope) =>
    (blobPermission(scope)?.accept ?? []).some((pattern) => {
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
  readonly #rpcs: readonly RpcPermission[];
  readonly #identities: readonly IdentityPermission[];
  readonly #accounts: readonly AccountPermission[];

  constructor(scopes: readonly string[], group: string) {
    this.#identities = scopes.flatMap(
      (scope) => identityPermission(scope) ?? []
    );
    this.#accounts = scopes.flatMap((scope) => accountPermission(scope) ?? []);
    this.#blobs = scopes.filter((scope) => blobPermission(scope) !== null);
    this.#rpcs = scopes.flatMap((scope) => rpcPermission(scope) ?? []);
    this.#spaces = scopes.flatMap((scope) => spaceScope(scope, group) ?? []);
    this.#repos = scopes.flatMap((scope) => repoPermission(scope) ?? []);
  }

  /** May they `action` (`read`, `read_self`, `create`, `update`, `delete`) in `space`, on a `collection` record for a write? A scope that manages spaces writes nothing in them. */
  space(
    space: SpaceAt,
    collection: string | undefined,
    action: string
  ): boolean {
    const asked = target(space, action, collection, undefined);
    const reads = action === "read" || action === "read_self";

    return this.#spaces.some(
      (scope) => (reads || scope.manage === undefined) && scope.matches(asked)
    );
  }

  /** May they call `lxm`, one of this host's own methods? An `rpc:` scope naming it, for this host (`ours`) or any audience, as the reference reads one. */
  calls(lxm: string, ours: (aud: string) => boolean): boolean {
    return this.#rpcs.some(
      (rpc) =>
        rpc.lxm.some((one) => one === lxm) && (rpc.aud === "*" || ours(rpc.aud))
    );
  }

  /** May they call `lxm` at the service `aud`, as a PDS asks of a scope before it gives service auth for it: an `rpc:` scope naming it, or every method, for that audience or any. */
  rpc(aud: string, lxm: string): boolean {
    return this.#rpcs.some((rpc) => rpc.matches({ aud, lxm }));
  }

  /** May they change the account's identity, its `attr` (`handle`, or `*`, all of it: its keys, services and PLC operations), as `identity:` grants it? */
  identity(attr: IdentityAttribute): boolean {
    return this.#identities.some((held) => held.matches({ attr }));
  }

  /** May they `action` (`read`, `manage`) the account's `attr` (`status`, `repo`, `email`), as `account:` grants it? */
  account(attr: AccountAttribute, action: "read" | "manage"): boolean {
    return this.#accounts.some((held) => held.matches({ attr, action }));
  }

  /** May they `op` (`create`, `update`, `delete`) `space` itself? */
  manages(space: SpaceAt, op: string): boolean {
    const asked = target(space, undefined, undefined, op);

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
  repoPermission(scope)?.toString() ??
  rpcPermission(scope)?.toString() ??
  blobPermission(scope)?.toString() ??
  scope;

/**
 * Whether the scopes `held` grant all that `scope` does, for `group`: the same scope, or one as wide or wider, so one managing a space is held only by one managing that space, not another of its type. A permission set is made into its scopes first, on both sides. A scope of a kind not read here is held only as written. A scope that manages spaces reads and writes nothing here, and one that names records too is none: it is made into two first ({@link separated}).
 */
export const covers = (
  held: readonly string[],
  scope: string,
  group: string
): boolean => {
  const space = spaceScope(scope, group);

  if (space?.manage !== undefined && space.collection !== undefined) {
    return false;
  }

  const want = written(scope, group);

  if (held.some((one) => written(one, group) === want)) {
    return true;
  }

  const holding = held.filter(
    (one) => spacePermission(one)?.manage === undefined
  );
  const permissions = new Permissions(holding, group);
  const repo = repoPermission(scope);

  if (repo !== null) {
    return repo.collection.every((collection) =>
      repo.action.every((action) => permissions.repo(collection, action))
    );
  }

  const rpc = rpcPermission(scope);

  if (rpc !== null) {
    return rpc.lxm.every((lxm) =>
      held.some((one) => {
        const theirs = rpcPermission(one);

        return (
          theirs !== null &&
          theirs.lxm.some((mine) => mine === lxm || mine === "*") &&
          (theirs.aud === "*" || theirs.aud === rpc.aud)
        );
      })
    );
  }

  const blob = blobPermission(scope);

  if (blob !== null) {
    return blob.accept.every((accept) => takes(holding, accept));
  }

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
      held.some(
        (one) =>
          spaceScope(one, group)?.matches(
            target(at, undefined, undefined, op)
          ) === true
      )
    );
  }

  const collections = space.collection ?? ["*"];

  return space.action.every((action) =>
    collections.every((collection) => permissions.space(at, collection, action))
  );
};

/** Whether `grant`, a part of a space scope, names `value`. */
const names = (grant: string, value: string): boolean =>
  grant === "*" || grant === value;

/** `scope` as it counts in `space` alone, naming it: none for a scope of no kind of space, or of another. */
const within = (scope: string, space: SpaceAt): string | undefined => {
  const parsed = spaceScope(scope, space.authority);

  return parsed === undefined ||
    !names(parsed.spaceType, space.spaceType) ||
    !names(parsed.authority, space.authority) ||
    !names(parsed.skey, space.skey)
    ? undefined
    : new SpacePermission(
        // oxlint-disable typescript/no-unsafe-type-assertion -- a space's parts are as its URI has them
        space.authority as SpacePermission["authority"],
        space.spaceType as SpacePermission["spaceType"],
        space.skey,
        // oxlint-enable typescript/no-unsafe-type-assertion
        parsed.collection,
        parsed.action,
        parsed.manage
      ).toString();
};

/** Whether the scopes `held` grant all that `scope`, a permission of a grant in the policy of `space`, does there: both count in that space alone, so one that names more than it is held by what reaches it, and one that names another space, which would grant nothing, is held by nobody. */
export const coversIn = (
  held: readonly string[],
  scope: string,
  space: SpaceAt
): boolean => {
  const want = within(scope, space);

  return (
    want !== undefined &&
    covers(
      held.flatMap((one) => within(one, space) ?? []),
      want,
      space.authority
    )
  );
};

/** `scope` as the scopes it is held to: two for a space scope that names records and manages the space too, the records and then the managing, each decided alone, and any other as it is. */
export const separated = (scope: string): string[] => {
  const space = spacePermission(scope);

  if (space?.manage === undefined || space.collection === undefined) {
    return [scope];
  }

  const { authority, spaceType, skey, collection, action, manage } = space;

  return [
    new SpacePermission(
      authority,
      spaceType,
      skey,
      collection,
      action,
      undefined
    ),
    new SpacePermission(authority, spaceType, skey, undefined, action, manage)
  ].map(String);
};

/** `grant`, a role's record or a role's grant in a space's policy, with each of its permissions as {@link separated} has it: as it is kept. */
export const separatedGrant = <T>(grant: T): T => {
  const permissions: unknown =
    typeof grant === "object" && grant !== null
      ? Reflect.get(grant, "permissions")
      : undefined;

  return Array.isArray(permissions)
    ? {
        ...grant,
        permissions: permissions.flatMap((scope: unknown) =>
          typeof scope === "string" ? separated(scope) : [scope]
        )
      }
    : grant;
};
