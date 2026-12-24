/**
 * The members space's records written as the group: its roles, each with what it may do across the group, and who holds which (memberships). The host makes each write only as it keeps the group whole, as the reference group host has it (`member_writes.rs`):
 *
 * - A role is keyed by its ID, as a label value is written: lowercase letters and `-`, 3 to 64 of them. It goes only once nobody holds it.
 * - In a role a writer changes the grant (its `permissions` and `canAssign`) only of a role they may assign, one the batch makes among them; adds no permission their own roles do not hold, a permission set as the permissions it lists; and lets the role assign only roles they may assign. `*` in `canAssign` is every role, those made later too, and only one who may assign every role may give it.
 * - Writing a membership for someone waiting to join admits them, for a writer holding `admit`, with roles in the writer's `canAssign` union across all their roles. Writing one for a member changes their roles, for a writer holding `role.assign`, each one added or taken away in that union. A membership may hold any roles, `member` among them or not.
 * - Deleting a membership puts the member out, for a writer holding `eject` whose union covers each of their roles.
 * - Whatever is written, someone is left holding a role that configures the group, if anyone did.
 *
 * Each write of a batch is asked of the records as the writes before it left them, and the writer's roles as they were before any. These are pure: what the writes mean (a request decided, a writer pruned, someone put out) is the group's object's to do once they are allowed.
 */
import { isDid } from "@atcute/lexicons/syntax";
import {
  EVERY_ROLE,
  NS,
  actionsFor,
  actionsOf,
  assigns,
  grantOf,
  membersRecordsWrites,
  rolesOf,
  type Grant,
  type Writes
} from "./rbac";
import {
  blobPermission,
  covers,
  expanded,
  repoPermission,
  spacePermission,
  typedBlobs,
  WRITES
} from "./scopes";
import { invalid, XrpcError } from "./xrpc-error";

/** A write as the group, as the rules read it: `put`s already made a create or an update by what is there. */
export type MemberWrite =
  | {
      readonly action: "create" | "update";
      readonly collection: string;
      readonly rkey: string;
      readonly value: unknown;
    }
  | {
      readonly action: "delete";
      readonly collection: string;
      readonly rkey: string;
    };

const bad = (error: string, message: string): XrpcError =>
  new XrpcError(400, error, message);

/** A list of names as the reference writes one in a refusal (Rust's `{:?}`): `["a", "b"]`. */
const list = (names: readonly string[]): string =>
  `[${names.map((name) => JSON.stringify(name)).join(", ")}]`;

/** A DID as a record key: a record key holds no `%`, so a did:web's encoded port is written plain. */
export const didRkey = (did: string): string => did.replace("%3A", ":");

/** The DID a record key made by {@link didRkey} is of: a did:web whose host is followed by a port, all digits, has it encoded again. */
export const rkeyDid = (rkey: string): string => {
  const rest = rkey.startsWith("did:web:") ? rkey.slice(8) : undefined;
  const colon = rest?.indexOf(":") ?? -1;

  if (rest === undefined || colon < 0) {
    return rkey;
  }

  const after = rest.slice(colon + 1);
  const end = after.includes(":") ? after.indexOf(":") : after.length;
  const port = after.slice(0, end);

  return port === "" || !/^\d+$/u.test(port)
    ? rkey
    : `did:web:${rest.slice(0, colon)}%3A${port}${after.slice(end)}`;
};

const ROLE_ID_AT_LEAST = 3;
const ROLE_ID_AT_MOST = 64;

/** Refuses a role ID that is not as the proposal has them: label value syntax (lowercase letters and `-`), 3 to 64 characters. */
const roleId = (rkey: string): void => {
  if (
    !/^[a-z-]*$/u.test(rkey) ||
    rkey.length < ROLE_ID_AT_LEAST ||
    rkey.length > ROLE_ID_AT_MOST
  ) {
    throw invalid(
      `a role ID is ${String(ROLE_ID_AT_LEAST)} to ${String(ROLE_ID_AT_MOST)} lowercase letters and -, not ${rkey}`
    );
  }
};

/** Which of the members space's collections a write is of, if one of these. */
const kind = (write: MemberWrite): "role" | "membership" | undefined =>
  write.collection === `${NS}.role`
    ? "role"
    : write.collection === `${NS}.membership`
      ? "membership"
      : undefined;

/**
 * What a holder of `roles` may write in `group`'s members space as the group, by collection: its rules, labeler and roles as their permissions across the group write them; memberships as they may admit (create), give roles (update) and put out (delete).
 */
export const membersWrites = (
  granted: readonly Grant[],
  roles: readonly string[],
  group: string
): Writes => {
  const actions: readonly string[] = actionsFor(granted, roles, group);
  const out = membersRecordsWrites(granted, roles, group);
  const memberships = new Set(
    (
      [
        ["admit", "create"],
        ["role.assign", "update"],
        ["eject", "delete"]
      ] as const
    )
      .filter(([action]) => actions.includes(action))
      .map(([, write]) => write)
  );

  if (memberships.size > 0) {
    out.set(`${NS}.membership`, memberships);
  }

  return out;
};

/** The roles holders of `roles` may give or take: the union of `canAssign` across all their roles, as the spec has it, `*` among them for every role. Whether they may make the write at all is asked apart, of their permissions. (The reference takes the union only across the roles whose own permissions grant the write.) */
export const canAssign = (
  granted: readonly Grant[],
  roles: readonly string[]
): Set<string> =>
  new Set(
    granted
      .filter((grant) => roles.includes(grant.role))
      .flatMap((grant) => grant.canAssign)
  );

/** The permissions holders of `roles` hold across the group, each permission set as the permissions it lists. */
export const held = (
  granted: readonly Grant[],
  roles: readonly string[]
): string[] =>
  granted
    .filter((grant) => roles.includes(grant.role))
    .flatMap((grant) => grant.permissions.flatMap(expanded));

/** Whether `scope` writes records, in the group's public repo or in a space. */
const writesRecords = (scope: string): boolean => {
  const space = spacePermission(scope);

  return (
    repoPermission(scope) !== null ||
    (space !== null &&
      space.manage === undefined &&
      space.collection !== undefined &&
      space.action.some((action) => WRITES.some((write) => write === action)))
  );
};

/** The files holders of `roles` may upload for the group's records, as `blob:` scopes: any, for roles whose own records write a collection, in its public repo or in a space; else the types they name. */
export const uploads = (
  granted: readonly Grant[],
  roles: readonly string[]
): string[] => {
  const scopes = held(granted, roles);

  return scopes.some(writesRecords)
    ? ["blob:*/*"]
    : scopes.flatMap((scope) => {
        const blob = blobPermission(scope);

        return blob === null ? [] : typedBlobs(blob);
      });
};

/** The members space, as the writes of a batch leave it: each role by its key, and its grant; each membership by its key, its member's DID, and their roles. */
export interface Book {
  readonly roles: ReadonlyMap<string, Grant>;
  readonly members: ReadonlyMap<string, readonly string[]>;
}

/** A group's members space as its records have it: its role records and its membership records, each with its key. */
export const bookOf = (
  roles: ReadonlyArray<readonly [key: string, record: unknown]>,
  memberships: ReadonlyArray<readonly [key: string, record: unknown]>
): Book => ({
  roles: new Map(roles.map(([key, record]) => [key, grantOf(key, record)])),
  members: new Map(memberships.map(([key, record]) => [key, rolesOf(record)]))
});

/** Whether anyone holds a role that configures the group. */
const run = (book: Book, group: string): boolean =>
  [...book.members.values()].some((roles) =>
    roles.some((role) => {
      const grant = book.roles.get(role);

      return (
        grant !== undefined &&
        actionsOf(grant.permissions, group).includes("group.configure")
      );
    })
  );

/** Refuses `roles` unless each is defined. */
const defined = (book: Book, roles: Iterable<string>): void => {
  const undefinedRoles = [...roles].filter((role) => !book.roles.has(role));

  if (undefinedRoles.length > 0) {
    throw invalid(`no such roles: ${list(undefinedRoles)}`);
  }
};

/** Who writes, as the group: their roles and what the group grants them, as they were before the writes. */
interface Writer {
  readonly group: string;
  readonly roles: readonly string[];
  readonly granted: readonly Grant[];
}

/** Refuses a membership whose key is not its member's DID: their DID, and their roles. Any roles, `member` among them or not: the spec has hosts make a `member` role, but lets a group change or delete it. */
const membership = (
  rkey: string,
  value: unknown
): { did: string; roles: string[] } => {
  const did = rkeyDid(rkey);

  if (!isDid(did) || didRkey(did) !== rkey) {
    throw invalid("a membership is kept at its member's DID");
  }

  const roles = rolesOf(value);

  return { did, roles };
};

/** Refuses `changed` unless the writer's `canAssign` union covers each. */
const mayGive = (writer: Writer, changed: Iterable<string>): void => {
  const mine = canAssign(writer.granted, writer.roles);
  const blocked = [...changed].filter((role) => !assigns(mine, role));

  if (blocked.length > 0) {
    throw bad("NotAssignable", `not yours to give or take: ${list(blocked)}`);
  }
};

const same = (a: readonly string[], b: readonly string[]): boolean =>
  a.length === b.length && a.every((item, index) => item === b[index]);

/**
 * Refuses a write of the role `key`, its grant `was` before and `now` after (none for none, as one made or deleted), that changes the grant of a role the writer may not assign (making one is changing its grant: the spec exempts no role, though the reference exempts one the batch makes), adds a permission their roles do not hold, or lets the role assign one they may not. The roles it lets the role assign anew.
 */
const role = (
  writer: Writer,
  key: string,
  was: Grant | undefined,
  now: Grant | undefined
): string[] => {
  const none = grantOf(key, null);
  const before = was ?? none;
  const after = now ?? none;

  if (
    same(before.permissions, after.permissions) &&
    same(before.canAssign, after.canAssign)
  ) {
    return [];
  }

  const union = canAssign(writer.granted, writer.roles);

  if (!assigns(union, key)) {
    throw bad("NotAssignable", `not yours to change: ${key}'s grant`);
  }

  const holding = [
    ...held(writer.granted, writer.roles),
    ...uploads(writer.granted, writer.roles)
  ];

  for (const scope of after.permissions.filter(
    (permission) => !before.permissions.includes(permission)
  )) {
    if (!expanded(scope).every((one) => covers(holding, one, writer.group))) {
      throw bad("ScopeNotHeld", `your roles do not hold ${scope}, to give it`);
    }
  }

  const listed = after.canAssign.filter(
    (assigned) => !before.canAssign.includes(assigned)
  );
  // Every role only from one who may give every role.
  const blocked = listed.find((assigned) =>
    assigned === EVERY_ROLE ? !union.has(EVERY_ROLE) : !assigns(union, assigned)
  );

  if (blocked !== undefined) {
    throw bad("NotAssignable", `not yours to give: ${blocked}`);
  }

  return listed.filter((assigned) => assigned !== EVERY_ROLE);
};

/**
 * Refuses `writes` in `group`'s members space, by a member holding `roles` under `granted`, that the records' rules do not allow, against `before`, the members space as it is. `asked` says whether a DID is waiting to join: a membership admits only one who is. Writes of other collections pass: whether the writer may write them at all is asked before.
 */
export const membersRules = ({
  group,
  roles,
  granted,
  before,
  writes,
  asked
}: {
  readonly group: string;
  readonly roles: readonly string[];
  readonly granted: readonly Grant[];
  readonly before: Book;
  readonly writes: readonly MemberWrite[];
  readonly asked: (did: string) => boolean;
}): void => {
  const book = {
    roles: new Map(before.roles),
    members: new Map(before.members)
  };
  const named: string[] = [];
  const writer: Writer = { group, roles, granted };

  for (const write of writes) {
    const which = kind(write);

    if (which === "role") {
      if (write.action === "delete") {
        const was = book.roles.get(write.rkey);

        book.roles.delete(write.rkey);
        role(writer, write.rkey, was, undefined);
        continue;
      }

      roleId(write.rkey);

      const now = grantOf(write.rkey, write.value);

      named.push(...role(writer, write.rkey, book.roles.get(write.rkey), now));
      book.roles.set(write.rkey, now);
      continue;
    }

    if (which !== "membership") {
      continue;
    }

    if (write.action === "delete") {
      const theirs = book.members.get(write.rkey) ?? [];

      book.members.delete(write.rkey);
      mayGive(writer, theirs);
      continue;
    }

    const { did, roles: given } = membership(write.rkey, write.value);

    if (write.action === "create") {
      if (!asked(did)) {
        throw bad(
          "JoinRequestNotFound",
          `${did} has not asked to join: a membership admits one who has`
        );
      }

      defined(book, given);
      mayGive(writer, given);
      book.members.set(write.rkey, given);
      continue;
    }

    defined(book, given);

    const current = book.members.get(write.rkey) ?? [];

    mayGive(writer, [
      ...given.filter((one) => !current.includes(one)),
      ...current.filter((one) => !given.includes(one))
    ]);
    book.members.set(write.rkey, given);
  }

  // A role goes only once nobody holds it.
  for (const gone of [...before.roles.keys()].filter(
    (key) => !book.roles.has(key)
  )) {
    if ([...book.members.values()].some((holding) => holding.includes(gone))) {
      throw bad("RoleInUse", `${gone} stays while someone holds it`);
    }
  }

  // A role is let assign only roles defined.
  defined(book, named);

  if (run(before, group) && !run(book, group)) {
    throw bad(
      "LastConfigurer",
      "That would leave the group with no admin. Make someone else an admin first."
    );
  }
};

/** Refuses `who` leaving `group` if nobody else could configure the group: the last who could may not leave, as nobody could run it again. */
export const keepsAConfigurer = (
  book: Book,
  who: string,
  group: string
): void => {
  const configuring = new Set(
    [...book.roles.values()]
      .filter((grant) =>
        actionsOf(grant.permissions, group).includes("group.configure")
      )
      .map((grant) => grant.role)
  );
  const others = [...book.members].some(
    ([key, roles]) =>
      key !== didRkey(who) && roles.some((one) => configuring.has(one))
  );

  if (!others) {
    throw bad(
      "LastConfigurer",
      "You're the group's only admin. Make someone else an admin first."
    );
  }
};
