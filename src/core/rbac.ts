/**
 * What a group's records let each of its people do, as pure functions over those records, as the reference group host has them (`rbac.rs`): a space's policy (`org.atgrp.policy`) says who reads it, who writes in it in their own name, and what each role may do there as the group; each role record grants its role permissions across the group; and each action the host's methods ask about is answered by one permission. Roles compose by union: no deny, no precedence, no hierarchy.
 *
 * The records' lists are of objects (`{role}`), but for a role's `permissions` and `canAssign`, and a membership's `roles`, which are strings alone, as the proposal has them.
 */
import type { SpacePermission } from "@atproto/oauth-scopes";
import {
  NS,
  Permissions,
  WRITES,
  concrete,
  repoPermission,
  rpcPermission,
  scopesOf,
  setOf,
  spacePermission,
  type SpaceAt
} from "./scopes";

export { NS };

/** A label, as a record the group writes beside its subject. */
export const LABEL = "com.atproto.label.record";

/** The policy a group's spaces are kept under, as its `$type`. */
export const POLICY = `${NS}.policy`;

/** Every role, as a role's `canAssign` names them: those made later too. */
export const EVERY_ROLE = "*";

/** The permission set whose holders configure the group. */
const ADMIN_SET = `include:${NS}.authManageAdmin`;

/** The actions the host's methods ask about. */
export const ACTIONS = [
  "mod.read",
  "mod.resolve",
  "label",
  "invite",
  "admit",
  "eject",
  "role.assign",
  "space.create",
  "space.configure",
  "space.delete",
  "group.configure"
] as const;

export type Action = (typeof ACTIONS)[number];

/** The writes of each collection someone may make, by collection (`*` for every one). */
export type Writes = Map<string, Set<string>>;

/** The space `uri` names, `at:space/<authority>/<type>/<skey>`, or `undefined`. */
export const spaceAt = (uri: string): SpaceAt | undefined => {
  const [authority, spaceType, skey, ...rest] = uri
    .replace(/^at:space\//u, "")
    .split("/");

  return !uri.startsWith("at:space/") ||
    authority === undefined ||
    spaceType === undefined ||
    skey === undefined ||
    rest.length > 0
    ? undefined
    : { authority, spaceType, skey };
};

/** The URI of `authority`'s space of `type` at `skey`. */
export const spaceUri = (
  authority: string,
  type: string,
  skey: string
): string => `at:space/${authority}/${type}/${skey}`;

/** A group's meta space: its about record and config, for whoever it lets read them. */
export const metaSpace = (group: string): string =>
  spaceUri(group, `${NS}.meta`, "self");

/** A group's members space: its roles, memberships, rules and labeler, for its members. */
export const membersSpace = (group: string): string =>
  spaceUri(group, `${NS}.members`, "self");

const strings = (value: unknown): string[] =>
  Array.isArray(value)
    ? value.filter((item): item is string => typeof item === "string")
    : [];

const field = (value: unknown, key: string): unknown =>
  typeof value === "object" && value !== null
    ? (Reflect.get(value, key) as unknown)
    : undefined;

/** The roles a membership record gives, each by its ID: `["member", "admin"]`. */
export const rolesOf = (membership: unknown): string[] =>
  strings(field(membership, "roles"));

/** A role's grant in a space's policy: whether its holders read the space and write in it in their own name, and the permissions they hold there acting as the group, which count only in that space. */
export interface PolicyGrant {
  readonly role: string;
  readonly read: boolean;
  readonly write: boolean;
  readonly permissions: readonly string[];
}

/** May `writes` hold a write of `action` to `collection`, by naming it or every collection? */
export const mayWrite = (
  writes: Writes,
  collection: string,
  action: string
): boolean =>
  ["*", collection].some((named) => writes.get(named)?.has(action) === true);

const add = (writes: Writes, collection: string, action: string): void => {
  const actions = writes.get(collection) ?? new Set<string>();

  actions.add(action);
  writes.set(collection, actions);
};

/** A space's policy, as read, for the space it is the policy of: a grant counts in no other. */
export class Policy {
  readonly space: SpaceAt;
  /** Whether anyone reads it, member or not, signed in or not. */
  readonly publicRead: boolean;
  /** Whether it is left out of the group's index. */
  readonly unlisted: boolean;
  readonly grants: readonly PolicyGrant[];

  constructor(policy: unknown, space: SpaceAt) {
    const grants = field(policy, "grants");

    this.space = space;
    this.publicRead = field(policy, "publicRead") === true;
    this.unlisted = field(policy, "unlisted") === true;
    this.grants = (Array.isArray(grants) ? grants : []).map(
      (grant: unknown) => ({
        role:
          typeof field(grant, "role") === "string"
            ? String(field(grant, "role"))
            : "",
        read: field(grant, "read") === true,
        write: field(grant, "write") === true,
        permissions: strings(field(grant, "permissions"))
      })
    );
  }

  #theirs(roles: readonly string[]): PolicyGrant[] {
    return this.grants.filter((grant) => roles.includes(grant.role));
  }

  /** The permissions a holder of `roles` is granted here, by union. */
  permissions(roles: readonly string[]): string[] {
    return this.#theirs(roles).flatMap((grant) => grant.permissions);
  }

  /** Whether `roles` are granted `read` here. */
  reads(roles: readonly string[]): boolean {
    return this.#theirs(roles).some((grant) => grant.read);
  }

  /** Whether `roles` are granted `write` here: their own records in the space are in its writer set. */
  writesOwn(roles: readonly string[]): boolean {
    return this.#theirs(roles).some((grant) => grant.write);
  }

  /** May a holder of `roles` read the space? Anyone, if it is public; else those whose roles grant `read`. */
  canRead(roles: readonly string[]): boolean {
    return this.publicRead || this.reads(roles);
  }

  /** Whether a holder of `roles` may `op` (`update`, `delete`) the space itself, by a permission its grant here holds. */
  manages(roles: readonly string[], op: string): boolean {
    return new Permissions(
      this.permissions(roles),
      this.space.authority
    ).manages(this.space, op);
  }

  /** What a holder of `roles` may write here as the group, by collection (`*` for every one): the writes of each collection their permissions here name. */
  writes(roles: readonly string[]): Writes {
    const out: Writes = new Map();

    for (const scope of this.permissions(roles)) {
      const held = new Permissions([scope], this.space.authority);

      const parsed = spacePermission(scope);

      // One that manages the space writes nothing in it.
      for (const collection of parsed?.manage === undefined
        ? (parsed?.collection ?? [])
        : []) {
        for (const action of WRITES) {
          if (held.space(this.space, collection, action)) {
            add(out, collection, action);
          }
        }
      }
    }

    return out;
  }
}

/** The permission to call one of the host's own methods, through any service. */
const rpcScope = (method: string): string => `rpc:${NS}.${method}?aud=*`;

/** The permission to write memberships in the group's members space, as `write` does. */
const membershipScope = (write: string): string =>
  `space:${NS}.members?skey=self&collection=${NS}.membership&action=${write}`;

/**
 * The permission that grants each action. Of the group's permission sets, `authManageMembers` gives `invite`, `admit`, `role.assign` and `eject`, as its membership and invite permissions do; `authModerate` gives `eject`, `mod.read` and `mod.resolve` (its labels are the meta and members spaces' alone, so it gives no `label`, which is labels in every space); `authManageBasic` none; and `authManageAdmin` everything the others do, and `group.configure`.
 */
export const scopeOf = (action: string): string | undefined => {
  switch (action) {
    case "group.configure": {
      return ADMIN_SET;
    }
    case "space.create": {
      return "space:*?manage=create";
    }
    case "space.delete": {
      return "space:*?manage=delete";
    }
    case "space.configure": {
      return "space:*?manage=update";
    }
    case "admit": {
      return membershipScope("create");
    }
    case "role.assign": {
      return membershipScope("update");
    }
    case "eject": {
      return membershipScope("delete");
    }
    case "invite": {
      return `space:${NS}.inbox?authority=*&skey=self&collection=${NS}.invite&action=read_self&action=create&action=update&action=delete`;
    }
    case "mod.read": {
      return rpcScope("mod.querySubjects");
    }
    case "mod.resolve": {
      return rpcScope("mod.updateSubject");
    }
    case "label": {
      return `space:*?collection=${LABEL}`;
    }
    default: {
      return undefined;
    }
  }
};

/** The actions a host method's `rpc:` permission grants, by method. */
const BY_METHOD: ReadonlyArray<readonly [method: string, action: Action]> = [
  ["mod.querySubjects", "mod.read"],
  ["mod.querySubjectHistory", "mod.read"],
  ["mod.updateSubject", "mod.resolve"]
];

/** What a space scope lets its holder do of memberships, in the members space or every space: `admit` for making one, `role.assign` for changing one, `eject` for deleting one. */
const membershipActions = (scope: SpacePermission, out: Set<Action>): void => {
  const members =
    scope.spaceType === "*" || scope.spaceType === `${NS}.members`;
  const named =
    scope.collection === undefined ||
    scope.collection.some(
      (collection) => collection === "*" || collection === `${NS}.membership`
    );

  if (!members || !named) {
    return;
  }

  for (const [write, action] of [
    ["create", "admit"],
    ["update", "role.assign"],
    ["delete", "eject"]
  ] as const) {
    if (scope.action.some((held) => held === write)) {
      out.add(action);
    }
  }
};

/** What a space scope lets its holder do: write memberships, invites in people's inboxes, labels in every space, and make, change and end any space of `group`'s. One that manages spaces does nothing else. */
const spaceActions = (
  scope: SpacePermission,
  group: string,
  out: Set<Action>
): void => {
  if (scope.manage !== undefined) {
    if (
      scope.spaceType === "*" &&
      scope.skey === "*" &&
      ["*", "self", group].includes(scope.authority)
    ) {
      const manage: readonly string[] = scope.manage;

      for (const [op, action] of [
        ["create", "space.create"],
        ["update", "space.configure"],
        ["delete", "space.delete"]
      ] as const) {
        if (manage.includes(op)) {
          out.add(action);
        }
      }
    }

    return;
  }

  membershipActions(scope, out);

  const collections: readonly string[] = scope.collection ?? [];

  if (scope.spaceType === `${NS}.inbox`) {
    if (collections.includes(`${NS}.invite`)) {
      out.add("invite");
    }
  } else if (
    scope.spaceType === "*" &&
    (collections.length === 0 ||
      collections.some(
        (collection) => collection === "*" || collection === LABEL
      ))
  ) {
    out.add("label");
  }
};

/** The actions `actions` holds, in the order the reference lists them (by name). */
const sorted = (actions: Set<Action>): Action[] => [...actions].toSorted();

/**
 * What these permissions let their holder do in `group`: each of the group's permission sets as the permissions its lexicon lists, and `authManageAdmin` `group.configure` beside. A permission that is none of the host's grants nothing. By name, each once.
 */
export const actionsOf = (
  scopes: readonly string[],
  group: string
): Action[] => {
  const out = new Set<Action>();

  for (const scope of scopes) {
    const set = setOf(scope);

    if (set !== undefined) {
      for (const action of actionsOf(scopesOf(set), group)) {
        out.add(action);
      }

      if (scope === ADMIN_SET) {
        out.add("group.configure");
      }

      continue;
    }

    const rpc = rpcPermission(scope);

    if (rpc !== null) {
      for (const [method, action] of BY_METHOD) {
        if (rpc.lxm.some((lxm) => lxm === `${NS}.${method}`)) {
          out.add(action);
        }
      }

      continue;
    }

    const space = spacePermission(scope);

    if (space !== null) {
      spaceActions(space, group, out);
    }
  }

  return sorted(out);
};

/** A role's group-wide grant, as its record has it: its permissions, and the roles its holders may assign. */
export interface Grant {
  readonly role: string;
  readonly permissions: readonly string[];
  readonly canAssign: readonly string[];
}

/** The grant of the role `role` keys, by its record. */
export const grantOf = (role: string, record: unknown): Grant => ({
  role,
  permissions: strings(field(record, "permissions")),
  canAssign: strings(field(record, "canAssign"))
});

/** The grants of a group's role records, each with its key. */
export const grants = (
  roles: ReadonlyArray<readonly [key: string, record: unknown]>
): Grant[] => roles.map(([key, record]) => grantOf(key, record));

/** Whether `canAssign`, a union of roles' lists, covers `role`: by naming it, or every role. */
export const assigns = (
  canAssign: ReadonlySet<string>,
  role: string
): boolean => canAssign.has(EVERY_ROLE) || canAssign.has(role);

/** The permissions holders of `roles` hold across the group, as the roles list them. */
const theirs = (
  granted: readonly Grant[],
  roles: readonly string[]
): string[] =>
  granted
    .filter((grant) => roles.includes(grant.role))
    .flatMap((grant) => grant.permissions);

/** Every action a holder of `roles` has in `group`, by union. */
export const actionsFor = (
  granted: readonly Grant[],
  roles: readonly string[],
  group: string
): Action[] => actionsOf(theirs(granted, roles), group);

/** The writes to the group's public repo a holder of `roles` may make as it, by collection (`*` for every one), as their own records' `repo:` permissions name them. A space's policy grants none: its grants count in that space alone. */
export const repoWritesFor = (
  granted: readonly Grant[],
  roles: readonly string[]
): Writes => {
  const out: Writes = new Map();

  for (const scope of theirs(granted, roles)) {
    const repo = repoPermission(scope);

    for (const collection of repo?.collection ?? []) {
      for (const action of repo?.action ?? []) {
        add(out, collection, action);
      }
    }
  }

  return out;
};

/** The public-repo collections a holder of `roles` may write as the group. */
export const repoCollectionsFor = (
  granted: readonly Grant[],
  roles: readonly string[]
): string[] => [...repoWritesFor(granted, roles).keys()].toSorted();

/** Whether a holder of `roles` may call `lxm`, one of the host's own methods, by an `rpc:` permission their roles grant across the group, for this host (`ours`) or any audience: as the spec has each role record grant "`rpc:` permissions for the group methods". */
export const callsFor = (
  granted: readonly Grant[],
  roles: readonly string[],
  group: string,
  lxm: string,
  ours: (aud: string) => boolean
): boolean =>
  new Permissions(concrete(theirs(granted, roles), group), group).calls(
    lxm,
    ours
  );

/**
 * The writes of `collection` a holder of `roles` may make as `group` in `space` by their roles' permissions across the group, each of the group's permission sets as the permissions it lists. A space's policy may grant more there.
 */
export const writesIn = (
  granted: readonly Grant[],
  roles: readonly string[],
  group: string,
  space: SpaceAt,
  collection: string
): Set<string> => {
  const held = new Permissions(concrete(theirs(granted, roles), group), group);

  return new Set(
    WRITES.filter((write) => held.space(space, collection, write))
  );
};

/** Whether a holder of `roles` may `op` (`create`, `update`, `delete`) `space` itself by their roles' permissions across the group, each of the group's permission sets as the permissions it lists: `authManageAdmin` updates the meta and members spaces. A space's policy may grant more there. */
export const managesIn = (
  granted: readonly Grant[],
  roles: readonly string[],
  group: string,
  space: SpaceAt,
  op: string
): boolean =>
  new Permissions(concrete(theirs(granted, roles), group), group).manages(
    space,
    op
  );

/** The writes of labels a holder of `roles` may make as `group` in `space` by their roles' permissions across the group. */
export const labelWrites = (
  granted: readonly Grant[],
  roles: readonly string[],
  group: string,
  space: SpaceAt
): Set<string> => writesIn(granted, roles, group, space, LABEL);

/** The label writes of {@link labelWrites}, and those `policy`, the space's, grants `roles` there. */
export const labelWritesIn = (
  granted: readonly Grant[],
  roles: readonly string[],
  policy: Policy
): Set<string> => {
  const out = labelWrites(granted, roles, policy.space.authority, policy.space);
  const byPolicy = policy.writes(roles);

  for (const collection of ["*", LABEL]) {
    for (const action of byPolicy.get(collection) ?? []) {
      out.add(action);
    }
  }

  return out;
};

/** The writes of each of `collections` a holder of `roles` may make as `group` in the space at `uri` by their roles' permissions, leaving out those they may not write at all. */
const ownWrites = (
  granted: readonly Grant[],
  roles: readonly string[],
  group: string,
  uri: string,
  collections: readonly string[]
): Writes => {
  const space = spaceAt(uri);
  const out: Writes = new Map();

  if (space === undefined) {
    return out;
  }

  for (const name of collections) {
    const collection = `${NS}.${name}`;
    const writes = writesIn(granted, roles, group, space, collection);

    if (writes.size > 0) {
      out.set(collection, writes);
    }
  }

  return out;
};

/** What a holder of `roles` may write of the group's own records in its meta space, `about` and `config`, by their roles' permissions across the group (`authManageBasic` the first, `authManageAdmin` both), beyond what the space's policy grants. */
export const metaWrites = (
  granted: readonly Grant[],
  roles: readonly string[],
  group: string
): Writes =>
  ownWrites(granted, roles, group, metaSpace(group), ["about", "config"]);

/** What a holder of `roles` may write of the group's own records in its members space but memberships, `rule`, `labeler` and `role`, by their roles' permissions across the group (`authManageBasic` the first, `authManageAdmin` all three), beyond what the space's policy grants. */
export const membersRecordsWrites = (
  granted: readonly Grant[],
  roles: readonly string[],
  group: string
): Writes =>
  ownWrites(granted, roles, group, membersSpace(group), [
    "rule",
    "labeler",
    "role"
  ]);
