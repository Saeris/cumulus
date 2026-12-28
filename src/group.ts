/**
 * A group as its own Durable Object keeps it: an account with two spaces of its own, `meta` (its about record and config, for whoever it lets read them) and `members` (its roles, its memberships, rules and labeler, for its members), every record in them written by the group, and who may read or write each space its policy, against the reader's roles. As the reference group host has it (`group.rs`, `group_join.rs`, `group_members.rs`, `group_api.rs`, `token_writes.rs`, `authority_api.rs`).
 *
 * Everything here runs in the group's object, one call at a time, so what it reads is what it then writes. A write and everything it means (a request decided, the writer set pruned, the host's index of members told) are kept in one transaction.
 */
import { isTid } from "@atcute/lexicons/syntax";
import * as TID from "@atcute/tid";
import { SpacePermission } from "@atproto/oauth-scopes";
import * as valicon from "@saeris/valicon";
import * as v from "valibot";
import type { Activity } from "./activity";
import type { BlobRow } from "./blobs";
import { inviteEntry, memberEntry } from "./events";
import { checkRecord, describes } from "./lexicons";
import {
  bookOf,
  didRkey,
  keepsAConfigurer,
  membersRules,
  membersWrites,
  rkeyDid,
  canAssign,
  held as heldBy,
  uploads
} from "./core/member-writes";
import {
  ACTIONS,
  LABEL,
  NS,
  POLICY,
  Policy,
  actionsFor,
  assigns,
  callsFor,
  spaceUri,
  actionsOf,
  grants,
  labelWrites,
  labelWritesIn,
  managesIn,
  mayWrite,
  membersSpace,
  metaSpace,
  metaWrites,
  repoCollectionsFor,
  repoWritesFor,
  rolesOf,
  scopeOf,
  spaceAt,
  type Action,
  type Grant,
  type Writes
} from "./core/rbac";
import type { Erasures } from "./erasures";
import type { PublicWrites } from "./public-writes";
import type { Found, Indexed, IndexHead } from "./space-index";
import type { Committed, Repo } from "./repo/engine";
import { recordJson, type Write } from "./repo/records";
import type { JsonValue } from "./core/json";
import {
  fileScopes,
  manageScope,
  publishedOf,
  repoScopes,
  spaceScopes
} from "./core/group-tokens";
import { ASKS, narrow, type Holding, type Room } from "./core/narrow";
import {
  covers,
  coversIn,
  expanded,
  Permissions,
  separated,
  separatedGrant,
  type OtherSets,
  type SpaceAt
} from "./core/scopes";
import {
  asJson,
  keptAs,
  MANAGED,
  MEMBER,
  MEMBER_RECORD,
  normalized,
  PERSONAL,
  publishesMembers,
  publishesPolicy,
  type SpacePolicy
} from "./core/space-policy";
import {
  holdsAnything,
  type JoinRequest,
  type Made,
  type SpaceCommit,
  type SpaceMember,
  type Spaces
} from "./spaces";
import { inviteUri, inviteView, type Invite, type Invites } from "./invites";
import { INVITE, inboxOf, invitingScope, isInbox } from "./core/invites";
import {
  eventView,
  subjectView,
  type Moderation,
  type ModEvent
} from "./moderation";
import { accountOf, isTag, subjectOf, type Subject } from "./core/moderation";
import { inactive } from "./xrpc";
import { invalid, XrpcError } from "./core/xrpc-error";

/** The kinds of image a group's avatar may be, and the most it may be, as its about record's lexicon has it. */
const PROFILE_IMAGES: readonly string[] = [
  "image/png",
  "image/jpeg",
  "image/webp"
];
const AVATAR_AT_MOST = 2_000_000;

/** The record a space's policy is published as, in the group's repo there. */
export const PUBLISHED = "com.atproto.space.policy";

/** The report reasons the labeler every group starts with takes: each of those the proposal names. */
export const REASONS = [
  "org.atgrp.mod.defs#reasonSpam",
  "org.atgrp.mod.defs#reasonViolation",
  "org.atgrp.mod.defs#reasonMisleading",
  "org.atgrp.mod.defs#reasonNsfw",
  "org.atgrp.mod.defs#reasonRude",
  "org.atgrp.mod.defs#reasonOther"
];

/** What the group's founders may do, the admin role every group starts with, which the spec has grant every permission: administering it, labelling, making, changing and ending spaces, writing any record as it, in its repo and in its spaces (so that they may give any permission a space's policy may hold), giving any role, and moving it to another host by the standard account migration flow, which asks `identity:*` (its PLC operation) and `account:status?action=manage` (switching it off and on). */
export const ADMIN_PERMISSIONS = [
  `include:${NS}.authManageAdmin`,
  `space:*?collection=${LABEL}`,
  "space:*?manage=update",
  "space:*?manage=create&manage=delete",
  "space:*?collection=*",
  "repo:*",
  "identity:*",
  "account:status?action=manage"
];

const collection = (name: string): string => `${NS}.${name}`;

/** A DID, as atproto's string format has it. */
const DID = v.pipe(v.string(), valicon.did());

/** The most of a space's records a page of the index holds, in bytes, but for the one that crosses it: a page crosses from the group's object to the Worker in one call, which carries 32 MiB, and a hundred records of 1 MiB each are more. */
const PAGE_BYTES = 8 * 1024 * 1024;

/** What `org.atgrp.internal.listSpaceRecords` asks of the index, its lexicon's checks passed: `before`, the last page's place in it. */
export interface IndexAsked {
  readonly collection?: string | undefined;
  readonly field?: string | undefined;
  readonly equals?: string | undefined;
  readonly uri?: string | undefined;
  readonly before?: number | undefined;
  readonly limit: number;
}

/** A record of the index, as `org.atgrp.internal.listSpaceRecords` lists it. */
export interface IndexedView {
  readonly uri: string;
  readonly cid: string;
  readonly repo: string;
  readonly value: unknown;
  readonly createdAt: string;
}

export interface IndexedPage {
  readonly records: IndexedView[];
  readonly cursor?: string;
}

/** A new group, as its founder asked for it, checked. */
export interface NewGroup {
  readonly founder: string;
  /** Who runs it beside the founder. */
  readonly stewards: readonly string[];
  readonly displayName: string;
  readonly description?: string | undefined;
  readonly joinPolicy: "open" | "approval" | "invite";
  /** Whether anyone may read its meta space, beside its members. */
  readonly metaPublicRead: boolean;
}

/** A new group's policy for its meta space, readable by anyone if `open`: its members read it. Its admins write its records by their role's permissions across the group. */
export const metaPolicy = (open: boolean): Record<string, JsonValue> => ({
  $type: POLICY,
  grants: [
    { role: "member", read: true },
    { role: "admin", read: true }
  ],
  ...(open && { publicRead: true })
});

/** A new group's policy for its members space: its members read it, and write there, so that their confirmations sync. */
export const membersPolicy = (): Record<string, JsonValue> => ({
  $type: POLICY,
  grants: [{ role: "member", read: true, write: true }]
});

/** What the labeler every group starts with says: the labels the host acts on, and reports about accounts and records, of every reason. */
const labeler = (): Record<string, JsonValue> => ({
  $type: collection("labeler"),
  policies: { labelValues: ["!hide", "!takedown"] },
  reasonTypes: REASONS,
  subjectTypes: ["account", "record"]
});

const create = (name: string, rkey: string, value: unknown): Write => ({
  action: "create",
  collection: name,
  rkey,
  value
});

const bad = (error: string, message: string): XrpcError =>
  new XrpcError(400, error, message);

const forbidden = (message: string): XrpcError =>
  new XrpcError(403, "Forbidden", message);

/** A token's scope lacks what a write asks: `scope`, the narrowest that would hold it. */
const scopeMissing = (scope: string): XrpcError =>
  new XrpcError(
    403,
    "ScopeMissing",
    `the token's scope does not hold ${scope}`
  );

/** The member who approved a token may no longer write `name` as the group. */
const noLonger = (name: string): XrpcError =>
  forbidden(
    `the member who signed this app in may no longer write ${name} as the group`
  );

/** What a token lets its holder do, and who approved it: what a write with it is asked of besides the member's current roles. */
export interface TokenWrite {
  /** The token's scope, as granted. */
  readonly scope: string;
  /** The client the grant was given to, which the group's activity log names. */
  readonly clientId: string;
  /** Deletes of what isn't there change nothing, as `deleteRecord` and `putRecord` make them. */
  readonly ensure?: boolean | undefined;
  /** A commit that starts the repo's op log over, as clearing it does (`clearRecords`). */
  readonly fresh?: boolean | undefined;
}

export const groupNotFound = (): XrpcError =>
  bad("GroupNotFound", "no such group here");

const noRequest = (): XrpcError =>
  bad("JoinRequestNotFound", "no request from them is waiting");

/** A request as the lexicons' `joinRequest` has it. */
export interface JoinRequestView {
  readonly member: string;
  readonly createdAt: string;
  readonly message?: string;
}

const requestView = (request: JoinRequest): JoinRequestView => ({
  member: request.did,
  createdAt: new Date(request.createdAt).toISOString(),
  ...(request.message !== undefined && { message: request.message })
});

/** A record in a space, as a strong reference names it. */
export interface RecordRef {
  readonly uri: string;
  readonly cid: string;
}

/** What `requestJoin` answers. */
export type Joined =
  | { readonly status: "admitted"; readonly membership: RecordRef }
  | { readonly status: "pending"; readonly request: JoinRequestView };

const objects = (
  key: string,
  items: Iterable<string>
): Array<Record<string, string>> =>
  [...items].map((item) => Object.fromEntries([[key, item]]));

const field = (value: unknown, key: string): unknown =>
  typeof value === "object" && value !== null
    ? (Reflect.get(value, key) as unknown)
    : undefined;

/** The text at `path`, a name or a dotted path, in a record, as the reference compares one with a query's `equals`: a string as it is, anything else as JSON; none where it leads nowhere, into a list among it. */
const textAt = (value: JsonValue, path: string): string | undefined => {
  let at: unknown = value;

  for (const key of path.split(".")) {
    if (
      typeof at !== "object" ||
      at === null ||
      Array.isArray(at) ||
      !Object.hasOwn(at, key)
    ) {
      return undefined;
    }

    at = field(at, key);
  }

  return typeof at === "string" ? at : JSON.stringify(at);
};

const said = (text: unknown): boolean =>
  typeof text === "string" && text.trim() !== "";

/** A rule's place among the group's rules, as it says it: last, if it says none. */
const ruleOrder = (rule: unknown): number => {
  const kept = field(rule, "order");

  return typeof kept === "number" ? kept : Number.MAX_SAFE_INTEGER;
};

/** When a rule was written, as it says it. */
const ruleAt = (rule: unknown): string => {
  const kept = field(rule, "createdAt");

  return typeof kept === "string" ? kept : "";
};

/** Strings in the order of their code units, as the reference sorts them. */
const byCode = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

/** A group in full, as the viewer may see it, but for the people its requests name, which the Worker names from their DID documents. */
export interface GroupView {
  readonly group: Record<string, unknown>;
  readonly roles?: unknown[];
  readonly bindings?: unknown[];
  readonly spaces?: unknown[];
  readonly joinRequests?: JoinRequestView[];
}

/**
 * Refuses a write of the group's own records in its meta or members space that the host should not keep: its about record (with a name, a website on the web, and no picture but one of its own uploads, which no route makes yet), config (with a join policy the host knows) and labeler, each kept at `self` and never deleted; a rule with a title, at a TID, so that a label citing it keeps its URI however it changes.
 */
const face = (
  write: Made,
  uploaded: (cid: string) => BlobRow | undefined
): void => {
  const name = write.collection.slice(NS.length + 1);
  const value = write.action === "delete" ? undefined : write.value;

  if (["about", "config", "labeler"].includes(name)) {
    if (write.rkey !== "self") {
      throw invalid(`${write.collection} is kept at self`);
    }

    if (value === undefined) {
      throw invalid(`the group keeps its ${write.collection}`);
    }

    if (name === "about") {
      if (!said(field(value, "displayName"))) {
        throw invalid("displayName is required");
      }

      const website = field(value, "website");

      if (
        website !== undefined &&
        !(
          typeof website === "string" &&
          (website.startsWith("https://") || website.startsWith("http://"))
        )
      ) {
        throw invalid("website is an http or https address");
      }

      const avatar = field(value, "avatar");

      if (avatar !== undefined) {
        const cid = field(field(avatar, "ref"), "$link");
        const kept = typeof cid === "string" ? uploaded(cid) : undefined;

        if (
          kept === undefined ||
          !PROFILE_IMAGES.includes(kept.mimeType) ||
          kept.size > AVATAR_AT_MOST ||
          field(avatar, "mimeType") !== kept.mimeType ||
          field(avatar, "size") !== kept.size
        ) {
          throw invalid(
            "avatar is a PNG, JPEG or WebP image of at most 2000000 bytes, as the group's uploadBlob answered it"
          );
        }
      }
    }

    if (name === "config") {
      const policy = field(value, "joinPolicy");

      if (
        policy !== undefined &&
        policy !== "open" &&
        policy !== "approval" &&
        policy !== "invite"
      ) {
        throw invalid(
          `joinPolicy is open, approval or invite, not ${typeof policy === "string" ? policy : JSON.stringify(policy)}`
        );
      }
    }

    return;
  }

  if (name === "rule" && value !== undefined) {
    if (!isTid(write.rkey)) {
      throw invalid("a rule is kept at a TID");
    }

    if (!said(field(value, "title"))) {
      throw invalid("title is required");
    }
  }
};

/** The permissions a role's editor offers that holders of `roles` hold enough of to give: each action's, then the group's permission sets but `authManageAdmin`, which is `group.configure`'s. */
const grantable = (
  granted: readonly Grant[],
  roles: readonly string[],
  group: string
): unknown[] => {
  const holding = heldBy(granted, roles);
  const offered = [
    ...ACTIONS.flatMap((action) => scopeOf(action) ?? []),
    ...["authManageBasic", "authManageMembers", "authModerate"].map(
      (set) => `include:${NS}.${set}`
    )
  ];

  return offered
    .filter((scope) =>
      expanded(scope).every((one) => covers(holding, one, group))
    )
    .map((scope) => ({ scope }));
};

/** The base of a group's view: who it is, and its two spaces. */
const base = (group: string, handle: string): Record<string, unknown> => ({
  did: group,
  handle,
  address: handle,
  meta: metaSpace(group),
  members: membersSpace(group)
});

/**
 * Refuses a label the group would write in `space` other than beside its subject, as the spec has it: at a TID, about a record in that same space (by any author), or about an account, whose labels are published in the members space alone. So exactly those who read what it labels read the label, and nothing in another space, or outside the group's spaces, is labelled from here.
 */
const beside = (group: string, space: string, write: Made): void => {
  if (!isTid(write.rkey)) {
    throw invalid("a label is kept at a TID");
  }

  if (write.action === "delete") {
    return;
  }

  const uri = field(write.value, "uri");
  const subject = typeof uri === "string" ? subjectOf(group, uri) : undefined;

  if (subject?.kind === "account" && space !== membersSpace(group)) {
    throw invalid("a label on an account is written in the members space");
  }

  if (subject?.kind === "record" && subject.space !== space) {
    throw invalid("a label on a record is written in the record's own space");
  }

  if (subject === undefined) {
    throw invalid(
      "a label's uri is an account's DID, or a record's in the space it is written in"
    );
  }
};

/**
 * Refuses a write the host would not keep, of the group's own meta or members space: in the meta space, of the group's own collections, its about record and config (and whatever the space's policy lets a role write of other apps' collections); in the members space, its rules, labeler, roles and memberships; never a space's published policy, nor the group's index of its spaces, which change only through the host's own methods. A label, in any of its spaces, only beside what it labels.
 */
const guard = (
  group: string,
  space: string,
  writes: readonly Made[],
  uploaded: (cid: string) => BlobRow | undefined
): void => {
  const meta = space === metaSpace(group);
  const allowed = meta
    ? ["about", "config"].map(collection)
    : space === membersSpace(group)
      ? ["rule", "labeler", "role", "membership"].map(collection)
      : undefined;

  for (const write of writes) {
    // Apps may publish modality-specific info about the group in its meta space, as the spec has it (where the reference refuses any collection there but its own): a collection outside the group's own namespace, as its policy lets a role write it.
    if (
      meta &&
      !write.collection.startsWith(`${NS}.`) &&
      write.collection !== LABEL &&
      write.collection !== PUBLISHED
    ) {
      continue;
    }

    if (write.collection === LABEL) {
      beside(group, space, write);
      continue;
    }

    if (
      (allowed !== undefined && !allowed.includes(write.collection)) ||
      write.collection === PUBLISHED ||
      write.collection === collection("space")
    ) {
      throw forbidden(
        `${write.collection} changes through the host's methods, not as a record`
      );
    }

    if (allowed !== undefined) {
      face(write, uploaded);
    }
  }
};

const notAuthorized = (message: string): XrpcError =>
  new XrpcError(403, "NotAuthorized", message);

/** The grant `role` has in `policy`, as compared: none at all when it has none. */
const grantIn = (
  policy: Policy,
  role: string
): { read: boolean; write: boolean; permissions: readonly string[] } => {
  const grant = policy.grants.find((one) => one.role === role);

  return {
    read: grant?.read ?? false,
    write: grant?.write ?? false,
    permissions: grant?.permissions ?? []
  };
};

/**
 * Refuses permissions `after`, a role's in the policy of `space`, that a writer holding `mine` adds to those it had `before` without holding them there: a policy's permissions count in its space alone, so what they hold is asked there alone.
 */
const holdsAdded = (
  mine: readonly string[],
  space: SpaceAt,
  before: readonly string[],
  after: readonly string[]
): void => {
  const unheld = after.find(
    (scope) => !before.includes(scope) && !coversIn(mine, scope, space)
  );

  if (unheld !== undefined) {
    throw notAuthorized(`your roles do not hold ${unheld}, to give it`);
  }
};

/**
 * Refuses a policy `next`, in place of `now`, by a holder of `roles` under `granted`, that changes the grant of a role they may not assign, adds a permission they do not hold, or grants reading or writing the space (to a role, or reading to anyone) that they do not have there: as the spec has it, nobody grants more than they hold. A policy of atproto's grants roles nothing of its own, so what its view says they hold there (`Group.policy`) is neither given nor taken by a change to or from one: `was` and `is` say which of the two is the host's own.
 */
const escalates = (
  roles: readonly string[],
  granted: readonly Grant[],
  now: Policy,
  next: Policy,
  { was, is }: { readonly was: boolean; readonly is: boolean }
): void => {
  const union = canAssign(granted, roles);
  const mine = [...heldBy(granted, roles), ...now.permissions(roles)];

  if (next.publicRead && !now.publicRead && !now.canRead(roles)) {
    throw notAuthorized("you do not read this space, to let anyone");
  }

  const named = new Set(
    [...now.grants, ...next.grants].map((grant) => grant.role)
  );

  for (const role of named) {
    const before = {
      ...grantIn(now, role),
      ...(!was && { permissions: [] })
    };
    const after = { ...grantIn(next, role), ...(!is && { permissions: [] }) };

    if (JSON.stringify(before) === JSON.stringify(after)) {
      continue;
    }

    if (!assigns(union, role)) {
      throw notAuthorized(`not yours to change: ${role}'s grant`);
    }

    if (after.read && !before.read && !now.canRead(roles)) {
      throw notAuthorized("you do not read this space, to let others");
    }

    if (after.write && !before.write && !now.writesOwn(roles)) {
      throw notAuthorized("you do not write in this space, to let others");
    }

    holdsAdded(mine, next.space, before.permissions, after.permissions);
  }
};

/** The space at `uri`, as atproto's `assertSpaceAuthority` asks of it before anything else: a `scope` that may `op` it (`ScopeMissing`), then the group as its authority (`NotAuthorized`, a 400). */
const authorityOf = (
  group: string,
  uri: string,
  scope: string,
  op: "update" | "delete"
): SpaceAt => {
  const at = spaceAt(uri);

  if (at === undefined) {
    throw bad("SpaceNotFound", "the group has no such space");
  }

  if (!new Permissions(scope.split(" "), group).manages(at, op)) {
    throw scopeMissing(`space:${at.spaceType}?manage=${op}`);
  }

  if (at.authority !== group) {
    throw new XrpcError(
      400,
      "NotAuthorized",
      "the group is not this space's authority"
    );
  }

  return at;
};

/** `uri` as a subject of `group`'s, or `InvalidSubject`. */
const subjectIn = (group: string, uri: string): Subject => {
  const found = subjectOf(group, uri);

  if (found === undefined) {
    throw bad(
      "InvalidSubject",
      "not an account, nor a record in one of this group's spaces"
    );
  }

  return found;
};

/** Whether `subject`, of `group`'s, is `me`'s: my account, or a record I wrote in one of its spaces. */
const owns = (group: string, me: string, subject: string): boolean => {
  const found = subjectOf(group, subject);

  return found !== undefined && accountOf(found) === me;
};

/** A group as the approval page shows it: `getAuthorization`'s `group`. */
export interface Offered {
  readonly did: string;
  readonly handle: string;
  readonly roles: Array<{ role: string }>;
  readonly granted: Array<{ scope: string }>;
  readonly withheld: Array<{ scope: string }>;
  readonly displayName?: string;
}

export class Group {
  readonly #repo: Repo;
  readonly #spaces: Spaces;
  readonly #transaction: <T>(run: () => T) => T;
  readonly #putOut: (member: string) => void;
  readonly #invites: Invites;
  readonly #owe: (commit: SpaceCommit) => void;
  readonly #moderation: Moderation;
  readonly #activity: Activity;
  readonly #publicWrites: PublicWrites;
  readonly #erasures: Erasures;

  /** `putOut` ends what someone put out holds of the group beyond its records (their tokens, their credentials), in the transaction that takes their membership. `invites` is the host's own list of the invites the group sent; `owe` owes the authority of a space elsewhere (an invitee's inbox) word of a commit to the group's repo there, in the transaction that keeps it. `moderation` is the group's moderation queue, and `activity` its log of what grants did as it, each row kept in the transaction of what it records. `publicWrites` counts the writes its spaces take by `publicWrite` alone, which this host limits, and `erasures` whom it is still to forget the last of. */
  constructor(
    repo: Repo,
    spaces: Spaces,
    transaction: <T>(run: () => T) => T,
    putOut: (member: string) => void,
    invites: Invites,
    owe: (commit: SpaceCommit) => void,
    moderation: Moderation,
    activity: Activity,
    publicWrites: PublicWrites,
    erasures: Erasures
  ) {
    this.#repo = repo;
    this.#spaces = spaces;
    this.#transaction = transaction;
    this.#putOut = putOut;
    this.#invites = invites;
    this.#owe = owe;
    this.#moderation = moderation;
    this.#activity = activity;
    this.#publicWrites = publicWrites;
    this.#erasures = erasures;
  }

  /** Logs each of `made`, written with a grant `member` let in (`token`; nothing without one), in `space` (none for the public repo), in the reference's words. */
  #wrote(
    member: string,
    token: TokenWrite | undefined,
    space: string | undefined,
    made: ReadonlyArray<{ action: string; collection: string; rkey: string }>
  ): void {
    if (token === undefined) {
      return;
    }

    const now = Date.now();
    const at = space === undefined ? "" : ` in ${space}`;

    for (const write of made) {
      const done =
        write.action === "create"
          ? "created"
          : write.action === "delete"
            ? "deleted"
            : "updated";

      this.#activity.log(
        member,
        token.clientId,
        `${done} ${write.collection}/${write.rkey}${at}`,
        now
      );
    }
  }

  /** The group's DID and handle: a group here, made whole, or `GroupNotFound`. */
  #group(): { did: string; handle: string; status: string } {
    const account = this.#repo.account();

    if (
      account === undefined ||
      this.#spaces.policy(membersSpace(account.did)) === undefined
    ) {
      throw groupNotFound();
    }

    return account;
  }

  /** The group's DID, refused as `RepoTakendown` while it is taken down and `RepoDeactivated` while it is switched off. */
  #active(): string {
    const { did, status } = this.#group();

    if (status !== "active") {
      throw inactive(did, status);
    }

    return did;
  }

  /** Refuses anyone unless this is a group here. */
  ensure(): void {
    this.#group();
  }

  /** The group's own record in `space`, as JSON. */
  record(space: string, name: string, rkey: string): JsonValue | undefined {
    const found = this.#spaces.record(space, name, rkey);

    return found === undefined ? undefined : recordJson(found.bytes);
  }

  /** Every record of `name` in the group's repo in `space`, with its key, in key order. */
  records(space: string, name: string): Array<[string, JsonValue]> {
    return this.#spaces
      .records(space, name)
      .map(({ rkey, bytes }) => [rkey, recordJson(bytes)]);
  }

  /** The roles `did` holds in the group: none for one not a member. */
  roles(group: string, did: string): string[] {
    return rolesOf(
      this.record(membersSpace(group), collection("membership"), didRkey(did))
    );
  }

  /** The group-wide grant of each of the group's roles, by its record. */
  grants(group: string): Grant[] {
    return grants(this.records(membersSpace(group), collection("role")));
  }

  /** The policy of the space at `uri`, if it is one here, as the group's roles hold it (`#view`). */
  policy(uri: string): Policy | undefined {
    const kept = this.spacePolicy(uri);
    const at = spaceAt(uri);

    return kept === undefined || at === undefined
      ? undefined
      : this.#view(kept, at);
  }

  /** The policy of the space at `uri`, if it is one here, as kept, by its kind. */
  spacePolicy(uri: string): SpacePolicy | undefined {
    const stored = this.#spaces.policy(uri);

    return stored === undefined ? undefined : keptAs(stored);
  }

  /**
   * `kept`, the policy of the space `at`, as the group's roles hold it, as the reference's `policy_view` has it: this host's own as it grants them; one of atproto's, which grants roles nothing of its own and is in no index, as each role's group-wide space permissions reach there, reading it if they reach that far and writing there in their own name never (its own rule says who does).
   */
  #view(kept: SpacePolicy, at: SpaceAt): Policy {
    switch (kept.kind) {
      case "group": {
        return new Policy(kept.policy, at);
      }
      case "personal":
      case "member": {
        const granted = this.grants(at.authority);

        return new Policy(
          {
            publicRead: kept.kind === "member" && kept.publicRead,
            unlisted: true,
            grants: granted.map(({ role }) => {
              const permissions = heldBy(granted, [role]);

              return {
                role,
                read: new Permissions(permissions, at.authority).space(
                  at,
                  undefined,
                  "read"
                ),
                write: false,
                permissions
              };
            })
          },
          at
        );
      }
      default: {
        throw new Error("a space's policy of no kind this host keeps");
      }
    }
  }

  // ── The group as its spaces' authority and repo host ───────────────

  /** Whether `did` may read the space at `uri` in their own name, as its policy has it: the group always; under this host's own, anyone if it is public, else those it lets by their roles; under a personalspace, nobody else; under a memberspace, anyone if it is public, else those its member list lets read. */
  reads(uri: string, did: string): boolean {
    const account = this.#repo.account();

    if (account === undefined) {
      return false;
    }

    if (did === account.did) {
      return true;
    }

    const kept = this.spacePolicy(uri);

    switch (kept?.kind) {
      case undefined:
      case "personal": {
        return false;
      }
      case "group": {
        return this.#reads(uri, this.roles(account.did, did));
      }
      case "member": {
        return kept.publicRead || this.#spaces.member(uri, did)?.read === true;
      }
      default: {
        throw new Error("a space's policy of no kind this host keeps");
      }
    }
  }

  /** Whether `member` reads the space at `uri` through the group, a session as the group or a group token: as their roles hold its policy (`policy`), so under atproto's policies as far as their roles' group-wide space permissions reach. */
  memberReads(uri: string, member: string): boolean {
    const account = this.#repo.account();

    return (
      account !== undefined && this.#reads(uri, this.roles(account.did, member))
    );
  }

  /** The `!takedown` labels of the group's written in `space`, or on an account in its members space, which reaches every space, not past their `exp`. */
  #inForce(group: string, space: string): JsonValue[] {
    const members = membersSpace(group);
    const now = Date.now();

    return [space, ...(space === members ? [] : [members])]
      .flatMap((at) => this.records(at, LABEL))
      .map(([, label]) => label)
      .filter((label) => {
        const exp = field(label, "exp");

        return (
          field(label, "val") === "!takedown" &&
          !(typeof exp === "string" && Date.parse(exp) <= now)
        );
      });
  }

  /** Whether the group has taken `did` down in `space`, so holds them out of its writer set, as the reference's `takedown.rs` has it (from v0.16.0): an app reads a space from its writers' own hosts, and may not read the members space, where the label is. Never the group itself, whose repo holds the labels; nor anyone in the members space, where who reads it reads the label, and a member's confirmation says they are one. */
  #keptOut(group: string, space: string): (did: string) => boolean {
    if (space === membersSpace(group)) {
      return () => false;
    }

    const down = new Set(
      this.#inForce(group, space).map((label) => field(label, "uri"))
    );

    return (did) => did !== group && down.has(did);
  }

  /** Brings who is held out of the writer sets of `spaces` to the labels in force: each account taken down there held out, and each no longer let back in, their syncers told. Run in the transaction that changes the labels. */
  #hold(group: string, spaces: readonly string[]): void {
    for (const space of spaces) {
      const out = this.#keptOut(group, space);

      for (const { did } of this.#spaces.writers(space)) {
        this.#spaces.holdWriter(space, did, out(did));
      }
    }
  }

  /** Brings who is held out of every space's writer set to the labels in force now, as `#hold` does: what lapsed, what came with a group arriving, and what a host from before it held anyone out left. One whose group is off waits until it is on again. */
  holdTakenDown(): void {
    const account = this.#repo.account();

    if (account?.status === "active") {
      this.#transaction(() => {
        this.#hold(account.did, this.#spaces.uris());
      });
    }
  }

  /** Whether a `!takedown` of the group's in force (not past its `exp`) takes a record of `did`'s in `space`, at `path` and the version `cid`, out there, as the reference's `takedown.rs` has it: a label beside it on that record (on that version, if the label names one), or one on the account in its members space, which reaches every space. The labels are read once, for however many records are asked. */
  #takedowns(
    group: string,
    space: string
  ): (did: string, path: string, cid: string | undefined) => boolean {
    const labels = this.#inForce(group, space);

    return (did, path, cid) =>
      labels.some((label) => {
        const uri = field(label, "uri");
        const version = field(label, "cid");

        return (
          uri === did ||
          (uri === `${space}/${did}/${path}` &&
            (version === undefined || version === cid))
        );
      });
  }

  /** Whether a `!takedown` of the group's takes its own record at `path` in `space`, as it is now, out there, as `#takedowns` has it. */
  takenDown(space: string, path: string): boolean {
    const account = this.#repo.account();

    if (account === undefined) {
      return false;
    }

    const [name = "", rkey = ""] = path.split("/");

    return this.#takedowns(account.did, space)(
      account.did,
      path,
      this.#spaces.record(space, name, rkey)?.cid
    );
  }

  // ── The host's index of the group's spaces ─────────────────────────

  /** Brings the index of `space` to the group's own repo there, read from its tables, and forgets the repo of whoever the space lets write there no more; the repos elsewhere it is behind, each with where the index is in it, to be read from their hosts (`indexRepo`). Of the writers `only` names, if it is given. */
  unindexed(
    space: string,
    only?: ReadonlySet<string>
  ): Array<{ readonly did: string; readonly from: IndexHead | undefined }> {
    const account = this.#repo.account();
    const kept = this.spacePolicy(space);

    if (account === undefined || kept === undefined) {
      return [];
    }

    const group = account.did;
    const { index } = this.#spaces;

    return this.#spaces.writers(space).flatMap(({ did, data, removed }) => {
      if (removed || only?.has(did) === false) {
        return [];
      }

      if (did !== group && !this.#takesWrites(group, space, kept, did)) {
        index.forget(space, did);

        return [];
      }

      if (index.holds(space, did, data)) {
        return [];
      }

      const own = did === group ? this.#spaces.whole(space) : undefined;

      if (own === undefined) {
        return [{ did, from: index.head(space, did) }];
      }

      this.#transaction(() => {
        index.keep(space, did, own, Date.now());
      });

      return [];
    });
  }

  /** Keeps in the index what a read of `did`'s repo in `space`, on from `from`, found: nothing, if while it was read they were taken out of the writer set, or the index came to be elsewhere in their repo. */
  indexRepo(
    space: string,
    did: string,
    from: IndexHead | undefined,
    found: Found
  ): void {
    const { index } = this.#spaces;

    if (
      this.#spaces.writer(space, did)?.removed === false &&
      index.head(space, did)?.rev === from?.rev
    ) {
      this.#transaction(() => {
        index.keep(space, did, found, Date.now());
      });
    }
  }

  /** Refuses `me`, as `org.atgrp.internal.listSpaceRecords` does, unless `space` is one of the group's (`NotFound`), the group active, and its policy lets them read it now (`NotAuthorized`), as their roles hold it. */
  mayList(space: string, me: string): void {
    const account = this.#repo.account();

    if (account?.status !== "active") {
      throw bad("NotFound", "unknown group");
    }

    if (
      spaceAt(space)?.authority !== account.did ||
      this.#spaces.policy(space) === undefined
    ) {
      throw bad("NotFound", "not one of this group's spaces");
    }

    if (!this.memberReads(space, me)) {
      throw new XrpcError(401, "NotAuthorized", "not readable by you");
    }
  }

  /**
   * The records the index holds of `space`, for `me`, who may read it (`mayList`), as `org.atgrp.internal.listSpaceRecords` has them: of one collection or every one, newest first, a page at a time; only those whose `field` equals `equals`, if it says; or the one at `uri`. None the group has taken down (`#takedowns`). A page ends early once it is as much as crosses to the Worker at once.
   */
  listIndexed(me: string, space: string, asked: IndexAsked): IndexedPage {
    this.mayList(space, me);

    const { index } = this.#spaces;
    const down = this.#takedowns(this.#active(), space);
    const hidden = ({ did, collection: name, rkey, cid }: Indexed): boolean =>
      down(did, `${name}/${rkey}`, cid);
    const view = (record: Indexed): IndexedView & { value: JsonValue } => ({
      uri: `${space}/${record.did}/${record.collection}/${record.rkey}`,
      cid: record.cid,
      repo: record.did,
      value: recordJson(record.bytes),
      createdAt: new Date(record.indexedAt).toISOString()
    });

    if (asked.uri !== undefined) {
      const [did, name, rkey, ...rest] = asked.uri.startsWith(`${space}/`)
        ? asked.uri.slice(space.length + 1).split("/")
        : [];

      if (
        did === undefined ||
        name === undefined ||
        rkey === undefined ||
        rest.length > 0
      ) {
        throw bad("NotFound", "not a record in this space");
      }

      const one = index.record(space, did, name, rkey);

      return { records: one === undefined || hidden(one) ? [] : [view(one)] };
    }

    const records: IndexedView[] = [];
    let bytes = 0;

    for (const record of index.newest(space, asked.collection, asked.before)) {
      if (hidden(record)) {
        continue;
      }

      const shown = view(record);

      if (
        asked.field !== undefined &&
        textAt(shown.value, asked.field) !== (asked.equals ?? "")
      ) {
        continue;
      }

      records.push(shown);
      bytes += record.bytes.length;

      if (records.length === asked.limit || bytes >= PAGE_BYTES) {
        return { records, cursor: String(record.seq) };
      }
    }

    return { records };
  }

  /** Whether `member` may `op` (`update`, `delete`) the space at `uri`: by their roles across the group, or a grant in its policy. */
  mayManage(uri: string, member: string, op: "update" | "delete"): boolean {
    const account = this.#repo.account();
    const policy = this.policy(uri);

    if (account === undefined || policy === undefined) {
      return false;
    }

    const roles = this.roles(account.did, member);

    return (
      policy.manages(roles, op) ||
      managesIn(this.grants(account.did), roles, account.did, policy.space, op)
    );
  }

  /** The policy of the space at `uri`, as kept. */
  keptPolicy(uri: string): unknown {
    return this.#spaces.policy(uri);
  }

  /** The repos in `space`'s writer set now. */
  writersOf(space: string): string[] {
    return this.#spaces
      .writers(space)
      .filter((writer) => !writer.removed)
      .map((writer) => writer.did);
  }

  head(space: string): SpaceCommit | undefined {
    return this.#spaces.head(space);
  }

  spaceRev(space: string): string | undefined {
    return this.#spaces.spaceRev(space);
  }

  rawRecord(
    space: string,
    name: string,
    rkey: string
  ): { cid: string; bytes: Uint8Array<ArrayBuffer> } | undefined {
    return this.#spaces.record(space, name, rkey);
  }

  listSpaceRecords(
    ...asked: Parameters<Spaces["listRecords"]>
  ): ReturnType<Spaces["listRecords"]> {
    return this.#spaces.listRecords(...asked);
  }

  /**
   * Clears the group's own repo in `space` as `member`, with a token, as atproto's `com.atproto.space.clearRecords` clears an account's and the reference host the group's (from v0.13.0): each record deleted as a delete through `applyWrites` would be, as far as the token's scope reaches and the member's roles let them now, all or none, so in the meta and members spaces, which hold the group itself, what its roles may not delete is refused; in its own spaces, the records the host keeps from a space's configuration (its published policy and members) and its index stay. One commit, which starts the repo's op log over. In someone's inbox, its invite there taken back, one write at a time as an inbox takes them. What was deleted.
   */
  async clear(
    member: string,
    space: string,
    token: TokenWrite
  ): Promise<readonly Made[]> {
    const group = this.#active();
    const at = spaceAt(space);
    const own = at?.authority === group;
    const kept = [
      "com.atproto.space.policy",
      "com.atproto.memberspace.member",
      collection("space")
    ];
    const deletes = this.#spaces
      .allRecords(space)
      .filter((record) => !own || !kept.includes(record.collection))
      .map(({ collection: name, rkey }): Write => ({
        action: "delete",
        collection: name,
        rkey
      }));

    if (at !== undefined && !own && isInbox(at)) {
      const made: Made[] = [];

      for (const write of deletes) {
        // oxlint-disable-next-line eslint/no-await-in-loop -- an inbox takes one invite write at a time
        made.push(...(await this.writeAs(member, space, [write], token)));
      }

      return made;
    }

    return deletes.length === 0
      ? []
      : this.writeAs(member, space, deletes, { ...token, fresh: true });
  }

  allSpaceRecords(space: string): ReturnType<Spaces["allRecords"]> {
    return this.#spaces.allRecords(space);
  }

  spaceOps(...asked: Parameters<Spaces["ops"]>): ReturnType<Spaces["ops"]> {
    return this.#spaces.ops(...asked);
  }

  writerLog(
    ...asked: Parameters<Spaces["writerLog"]>
  ): ReturnType<Spaces["writerLog"]> {
    return this.#spaces.writerLog(...asked);
  }

  /** Whether a holder of `roles` reads the space at `uri`, as its policy has it. */
  #reads(uri: string, roles: readonly string[]): boolean {
    return this.policy(uri)?.canRead(roles) ?? false;
  }

  /** Whether `did`'s roles carry `action`. */
  #may(group: string, did: string, action: Action): boolean {
    return actionsFor(
      this.grants(group),
      this.roles(group, did),
      group
    ).includes(action);
  }

  /** Whether `did` may call `lxm`, one of the spec's methods a group session calls: by the action it asks of them, or by an `rpc:` permission for it that their roles grant, for this host (`ours`) or any audience. */
  #mayCall(
    group: string,
    did: string,
    lxm: string,
    ours: (aud: string) => boolean
  ): boolean {
    const action = ASKS.get(lxm);

    return (
      (action !== undefined && this.#may(group, did, action)) ||
      callsFor(this.grants(group), this.roles(group, did), group, lxm, ours)
    );
  }

  /**
   * Makes `writes` to the group's repo in `space` as one revision: `allow` asked of them as made (puts resolved), then, in one transaction, the records kept, the group's own digest kept in the space's writer set (its authority keeps it at once), the host's index of members told of each membership made or deleted, the invite to whoever a membership is written for spent, and `meaning` done. Whether a revision was made: a put of what is there makes none.
   *
   * An invite is spent by the membership it leads to, however that membership is written (`requestJoin` redeeming it, or a member approving a request by writing it), and by any membership written or deleted for its invitee after: so none outlives their first membership, and none admits them again once they are put out. It goes from the host's list, which redeems it, in the membership's own transaction; its record goes from their inbox after (`#takeBack`).
   *
   * In a space `elsewhere`, someone else's (an invitee's inbox), the space's authority is owed word of the commit instead, as the reference's `tell_authority` owes it: the write is made whether or not word of it lands.
   */
  async #write(
    group: string,
    space: string,
    writes: readonly Write[],
    {
      allow,
      meaning,
      elsewhere = false,
      fresh = false
    }: {
      allow?: (made: readonly Made[]) => void;
      meaning?: (made: readonly Made[]) => void;
      elsewhere?: boolean;
      fresh?: boolean;
    } = {}
  ): Promise<Made[]> {
    const prepared = await this.#spaces.prepare(space, writes, elsewhere);

    if (prepared.changes.length === 0) {
      return [];
    }

    allow?.(prepared.made);

    // Whoever writes, the host keeps a record of the group's own collections only as its lexicon describes it.
    for (const write of prepared.made) {
      if (write.action !== "delete") {
        checkRecord(write.collection, write.value);
      }
    }

    const spent: Invite[] = [];
    const made = this.#transaction(() => {
      const commit = this.#spaces.apply(prepared, fresh);

      if (elsewhere) {
        this.#owe(commit);
      } else {
        this.#spaces.recordWriter(
          space,
          group,
          commit.rev,
          commit.data,
          () => false
        );
      }

      if (space === membersSpace(group)) {
        const memberships = prepared.made.filter(
          (write) => write.collection === collection("membership")
        );

        this.#repo.queue(
          memberships
            .filter((write) => write.action !== "update")
            .map((write) =>
              memberEntry(rkeyDid(write.rkey), write.action === "create")
            )
        );

        for (const write of memberships) {
          const invite = this.#invites.to(rkeyDid(write.rkey));

          if (invite !== undefined) {
            this.#invites.forget(invite.invitee);
            this.#repo.queue([inviteEntry(invite.invitee, false)]);
            spent.push(invite);
          }
        }
      }

      meaning?.(prepared.made);

      return [...prepared.made];
    });

    for (const invite of spent) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each out of its invitee's inbox in turn
      await this.#takeBack(group, invite);
    }

    return made;
  }

  /**
   * Makes the group `asked` is, in this object's account, as the reference sets one up: its two spaces under their policies, what they hold from its first day (its about record and config; its admin and member roles, its labeler, and a membership for each of its stewards, its founder first), and each space's policy published there. Its two spaces.
   */
  async setUp(asked: NewGroup): Promise<{ meta: string; members: string }> {
    const account = this.#repo.account();

    if (account === undefined) {
      throw new Error("no account here to make a group of");
    }

    const { did } = account;
    const meta = metaSpace(did);
    const members = membersSpace(did);
    const stewards = [...new Set([asked.founder, ...asked.stewards])];
    const at = new Date().toISOString();
    const policies: Array<[string, Record<string, JsonValue>]> = [
      [meta, metaPolicy(asked.metaPublicRead)],
      [members, membersPolicy()]
    ];

    this.#transaction(() => {
      for (const [uri, policy] of policies) {
        this.#spaces.create(uri, policy);
      }
    });
    await this.#write(did, meta, [
      create(collection("about"), "self", {
        $type: collection("about"),
        displayName: asked.displayName,
        ...(asked.description !== undefined && {
          description: asked.description
        })
      }),
      create(collection("config"), "self", {
        $type: collection("config"),
        joinPolicy: asked.joinPolicy
      })
    ]);
    await this.#write(did, members, [
      create(collection("role"), "admin", {
        $type: collection("role"),
        displayName: "Admin",
        description: "Runs the group.",
        permissions: ADMIN_PERMISSIONS,
        canAssign: ["*"]
      }),
      create(collection("role"), "member", {
        $type: collection("role"),
        displayName: "Member",
        default: true
      }),
      create(collection("labeler"), "self", labeler()),
      ...stewards.map((steward) =>
        create(collection("membership"), didRkey(steward), {
          $type: collection("membership"),
          roles: ["admin", "member"],
          createdAt: at
        })
      )
    ]);

    // Each policy published; neither space is in the group's index.
    for (const [uri, policy] of policies) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each space's own revision, in turn
      await this.#write(did, uri, [
        create(PUBLISHED, "self", { $type: PUBLISHED, policy })
      ]);
    }

    return { meta, members };
  }

  /** Forgets the group whole: its account and repo, its spaces and what they hold, and the requests waiting, leaving an `#account` event saying it is deleted for the host to hand on. */
  forget(): void {
    this.#transaction(() => {
      this.#invites.forgetAll();
      this.#moderation.forget();
      this.#publicWrites.forget();
      this.#erasures.forgetAll();
      this.#spaces.forget();
      this.#repo.forget();
    });
  }

  /** Forgets a group that arrived from another host and was never switched on here: everything it brought, with nothing said to the network, which never heard of it here. */
  discard(): void {
    this.#transaction(() => {
      this.#invites.forgetAll();
      this.#moderation.forget();
      this.#publicWrites.forget();
      this.#erasures.forgetAll();
      this.#spaces.forget();
      this.#repo.discard();
    });
  }

  /** Whether any of `dids` is a member whose roles let them configure the group: one who could have founded it, as a founder is its first admin. */
  configuredByAny(dids: readonly string[]): boolean {
    const { did } = this.#group();

    return dids.some((member) => this.#may(did, member, "group.configure"));
  }

  /** Whether `member`'s roles configure the group, and whether they write every collection of its public repo as it: what the reference asks of one who sees its app passwords (all of them, or their own) or makes one. */
  appPasswordStanding(member: string): {
    configures: boolean;
    issues: boolean;
  } {
    const { did } = this.#group();

    return {
      configures: this.#may(did, member, "group.configure"),
      issues: repoCollectionsFor(
        this.grants(did),
        this.roles(did, member)
      ).includes("*")
    };
  }

  /**
   * What a group arriving from another host keeps beside its records, made again from them as it is switched on here, in the transaction that does it: the host's index of its members, from its memberships; and its own list of its invites waiting, with the host's index of them, from its invites in invitees' inboxes, each lapsing when its record says, who sent it unknown here (the old host's to know). Who asked to join, the moderation queue and the sessions acting as it were the old host's, and stay there.
   */
  settleArrival(): void {
    const { did } = this.#group();

    for (const [rkey] of this.records(
      membersSpace(did),
      collection("membership")
    )) {
      this.#repo.queue([memberEntry(rkeyDid(rkey), true)]);
    }

    for (const inbox of this.#spaces.elsewhere()) {
      const invitee = spaceAt(inbox)?.authority ?? "";

      for (const [rkey, value] of this.records(inbox, INVITE)) {
        const message = field(value, "message");
        const created = field(value, "createdAt");
        const lapses = field(value, "expiresAt");

        this.#invites.keep({
          invitee,
          rkey,
          by: "",
          message: typeof message === "string" ? message : undefined,
          createdAt: typeof created === "string" ? Date.parse(created) : 0,
          expiresAt: typeof lapses === "string" ? Date.parse(lapses) : undefined
        });
        this.#repo.queue([inviteEntry(invitee, true)]);
      }
    }
  }

  // ── Writing as the group ───────────────────────────────────────────

  /** Takes `member` out of the writer set of each of the group's spaces they may write in no more; with `all`, of each one. */
  #pruneWriter(group: string, member: string, all: boolean): void {
    for (const uri of this.#spaces.uris()) {
      const kept = this.spacePolicy(uri);

      // Under atproto's policies the writer set changes only as they say, never with the group's roles.
      if (
        all ||
        kept === undefined ||
        (kept.kind === "group" && !this.#takesWrites(group, uri, kept, member))
      ) {
        this.#spaces.removeWriter(uri, member);
      }
    }
  }

  /** Whether `did`, not the group, may be in the writer set of the group's space at `uri` under `kept`: under this host's own policy, by their roles; under a personalspace, never; under a memberspace, as its member list says, so one it lists without `write` is kept out even under `publicWrite`, and anyone it doesn't list under `publicWrite`. */
  #takesWrites(
    group: string,
    uri: string,
    kept: SpacePolicy,
    did: string
  ): boolean {
    switch (kept.kind) {
      case "group": {
        return this.policy(uri)?.writesOwn(this.roles(group, did)) === true;
      }
      case "personal": {
        return false;
      }
      case "member": {
        return this.#spaces.member(uri, did)?.write ?? kept.publicWrite;
      }
      default: {
        throw new Error("a space's policy of no kind this host keeps");
      }
    }
  }

  /**
   * Makes `writes` in the group's `space` as the group, as `member` may: each as far as their roles reach, as the reference's token writes are asked once the token's own scope allows them (that part is the next slice's); then the host's rules for what it keeps. In the members space, what a write means is done too: a membership made or changed decides the member's request and prunes the writer set to their roles; one deleted puts them out of every space's writer set and out of the index of members. Each label written or deleted, and each member put out by someone else, goes in the moderation history as the member's act.
   *
   * With a token, each write is kept in the group's activity log, in the transaction that makes it. Not yet: ending a member's credentials, app passwords and apps when they are put out, each of which comes with what it belongs to.
   */
  async writeAs(
    member: string,
    space: string,
    writes: readonly Write[],
    token?: TokenWrite
  ): Promise<readonly Made[]> {
    const group = this.#active();
    const policy = this.policy(space);
    const at = spaceAt(space);

    // Someone's inbox, where the group writes its invite to them.
    if (at !== undefined && at.authority !== group && isInbox(at)) {
      return this.#writeInvite(group, member, at, writes, token);
    }

    // Another account's space, where the group writes its own repo, as any account writes its own there.
    if (at !== undefined && at.authority !== group) {
      return this.#writeElsewhere(group, member, space, at, writes, token);
    }

    if (policy === undefined || at === undefined) {
      throw bad("SpaceNotFound", "the group has no such space");
    }

    const members = space === membersSpace(group);
    const permissions =
      token === undefined
        ? undefined
        : new Permissions(token.scope.split(" "), group);
    // A delete of what isn't there, with `ensure`, is no write at all.
    const asked =
      token?.ensure === true
        ? writes.filter(
            (write) =>
              write.action !== "delete" ||
              this.#spaces.record(space, write.collection, write.rkey) !==
                undefined
          )
        : writes;

    if (asked.length === 0) {
      return [];
    }

    // A role's permission that names records and manages the space too is kept as two.
    const kept = members
      ? asked.map((write) =>
          write.collection === collection("role") && write.action !== "delete"
            ? { ...write, value: separatedGrant(write.value) }
            : write
        )
      : asked;

    // The labels a write deletes, as they were: what the history says was taken back.
    const going = new Map<string, JsonValue>();

    return this.#write(group, space, kept, {
      fresh: token?.fresh === true,
      allow: (made) => {
        for (const write of made) {
          const label =
            write.collection === LABEL && write.action === "delete"
              ? this.record(space, LABEL, write.rkey)
              : undefined;

          if (label !== undefined) {
            going.set(write.rkey, label);
          }
        }

        // What the token's scope holds first, as the reference asks it; then what the member's roles hold now.
        for (const write of permissions === undefined ? [] : made) {
          if (!permissions?.space(at, write.collection, write.action)) {
            throw scopeMissing(
              `space:${at.spaceType}?collection=${write.collection}&action=${write.action}`
            );
          }
        }

        const roles = this.roles(group, member);
        const granted = this.grants(group);
        const writable: Writes = policy.writes(roles);

        // The meta space's own records, as its policy and the group's roles grant them.
        if (space === metaSpace(group)) {
          for (const [name, actions] of metaWrites(granted, roles, group)) {
            writable.set(
              name,
              new Set([...(writable.get(name) ?? []), ...actions])
            );
          }
        }

        const labels = labelWrites(granted, roles, group, at);
        const ours = members ? membersWrites(granted, roles, group) : writable;

        for (const write of made) {
          const still =
            write.collection === LABEL
              ? labels.has(write.action) ||
                mayWrite(writable, LABEL, write.action)
              : mayWrite(ours, write.collection, write.action);

          if (!still) {
            throw token === undefined
              ? forbidden(
                  `${member} may not write ${write.collection} as the group`
                )
              : noLonger(write.collection);
          }
        }

        guard(group, space, made, (cid) => this.#spaces.uploaded(cid));

        for (const write of made) {
          if (write.action !== "delete") {
            checkRecord(write.collection, write.value);
          }
        }

        if (members) {
          membersRules({
            group,
            roles,
            granted,
            before: bookOf(
              this.records(space, collection("role")),
              this.records(space, collection("membership"))
            ),
            writes: made,
            asked: (did) => this.#spaces.asked(did) !== undefined
          });
        }
      },
      meaning: (made) => {
        const now = Date.now();

        this.#wrote(member, token, space, made);

        // Each label written or taken back, and each ejection, kept in the moderation history as the member's act.
        for (const write of made.filter((one) => one.collection === LABEL)) {
          const label =
            write.action === "delete" ? going.get(write.rkey) : write.value;
          const text = (key: string): string | undefined => {
            const value = field(label, key);

            return typeof value === "string" ? value : undefined;
          };

          if (label !== undefined) {
            const exp = text("exp");

            this.#moderation.moderate(text("uri") ?? "", {
              kind: write.action === "delete" ? "negate" : "label",
              actor: member,
              cid: text("cid"),
              val: text("val"),
              uri: `${space}/${group}/${LABEL}/${write.rkey}`,
              exp:
                write.action === "delete" || exp === undefined
                  ? undefined
                  : Date.parse(exp),
              createdAt: now
            });
          }
        }

        // An account taken down, or put back, in the members space is in every space.
        if (made.some((one) => one.collection === LABEL)) {
          this.#hold(group, members ? this.#spaces.uris() : [space]);
        }

        if (!members) {
          return;
        }

        for (const write of made.filter(
          (one) => one.collection === collection("membership")
        )) {
          const did = rkeyDid(write.rkey);

          if (write.action === "delete") {
            // Put out by someone else: one leaving of their own accord is no ejection.
            if (did !== member) {
              this.#moderation.moderate(did, {
                kind: "eject",
                actor: member,
                createdAt: now
              });
            }

            this.#putOut(did);
            this.#pruneWriter(group, did, true);
          } else {
            this.#spaces.decide(did);
            // Roles taken away may take writing in a space with them.
            this.#pruneWriter(group, did, false);
          }
        }
      }
    });
  }

  // ── Acting as the group with a token ───────────────────────────────

  /** What `member`, holding `roles`, may do to the space at `at` itself, under `policy`, or, if it is not yet made, make it: by their roles across the group, or the policy's grants. */
  #manageOps(
    group: string,
    roles: readonly string[],
    at: SpaceAt,
    policy: Policy | undefined
  ): string[] {
    const ops = policy === undefined ? ["create"] : ["update", "delete"];

    return ops.filter(
      (op) =>
        policy?.manages(roles, op) === true ||
        managesIn(this.grants(group), roles, group, at, op)
    );
  }

  /**
   * What a group token for `space` (one of the group's, made or not) carries for `member`, as the reference's `group_scope` has it: its scope, of what their roles may write there as the group (by the space's policy, and in the meta and members spaces the group's own records there by their roles across the group, labels besides) and do to the space itself; the collections they write there; and those they may publish in the group's repo, which their roles' own records let them write there too. `Forbidden` if that is nothing.
   */
  groupScope(
    member: string,
    space: string
  ): { scope: string; collections: string[]; repoCollections: string[] } {
    const group = this.#active();
    const at = spaceAt(space);

    // Someone's inbox: the invites a member who may invite writes there as the group, and nothing else, as the reference's `inbox_auth` has it.
    if (at !== undefined && at.authority !== group && isInbox(at)) {
      if (!this.#may(group, member, "invite")) {
        throw forbidden("no role of yours may invite");
      }

      return {
        scope: invitingScope(at),
        collections: [INVITE],
        repoCollections: []
      };
    }

    if (at === undefined || at.authority !== group) {
      throw invalid("not one of this group's spaces");
    }

    const roles = this.roles(group, member);
    const granted = this.grants(group);
    const policy = this.policy(space);
    const writes: Writes = policy?.writes(roles) ?? new Map();
    const own: Writes =
      space === membersSpace(group)
        ? membersWrites(granted, roles, group)
        : space === metaSpace(group)
          ? metaWrites(granted, roles, group)
          : new Map();

    // Labels, as far as what the space grants does not hold them.
    if (policy !== undefined) {
      const labels = labelWrites(granted, roles, group, at);

      if (![...labels].every((write) => mayWrite(writes, LABEL, write))) {
        own.set(LABEL, new Set([...(own.get(LABEL) ?? []), ...labels]));
      }
    }

    const manage = this.#manageOps(group, roles, at, policy);

    if (writes.size === 0 && own.size === 0 && manage.length === 0) {
      throw forbidden("no role of yours may act as the group in this space");
    }

    const published = publishedOf(writes, repoWritesFor(granted, roles));

    return {
      scope: [
        "atproto",
        ...spaceScopes(at, writes),
        ...repoScopes(published),
        ...spaceScopes(at, own),
        ...(writes.size > 0 || own.size > 0
          ? fileScopes(writes, uploads(granted, roles), group)
          : []),
        ...(manage.length > 0 ? [manageScope(at, manage)] : [])
      ].join(" "),
      collections: [
        ...[...writes.keys()].toSorted(),
        ...[...own.keys()].toSorted()
      ],
      repoCollections: [...published.keys()]
    };
  }

  /**
   * What `member` holds in the group now, as narrowing an app's scope at approval reads it (`src/core/narrow.ts`, the reference's `rooms`): the actions their roles carry, the spec's methods their roles' own `rpc:` permissions let them call, what their roles' own records let them write in the public repo and upload, the permissions their roles grant across the group, and each of the group's spaces with what they may read and write there as the group (by its policy, the group's own records of the meta and members spaces by their roles across the group, and labels) and do to it. `forHost` says whether an audience is this host's.
   */
  holding(member: string, forHost: (aud: string) => boolean): Holding {
    const group = this.#active();
    const roles = this.roles(group, member);
    const granted = this.grants(group);
    const actions = new Set(actionsFor(granted, roles, group));
    const rooms = this.#spaces.uris().flatMap((uri): Room[] => {
      const policy = this.policy(uri);

      if (policy === undefined) {
        return [];
      }

      const writable = policy.writes(roles);
      const add = (more: Writes): void => {
        for (const [name, writes] of more) {
          writable.set(
            name,
            new Set([...(writable.get(name) ?? []), ...writes])
          );
        }
      };

      if (uri === metaSpace(group)) {
        add(metaWrites(granted, roles, group));
      }

      if (uri === membersSpace(group)) {
        add(membersWrites(granted, roles, group));
      }

      const labels = labelWrites(granted, roles, group, policy.space);

      if (![...labels].every((write) => mayWrite(writable, LABEL, write))) {
        add(new Map([[LABEL, labels]]));
      }

      const across = (op: string): boolean =>
        managesIn(granted, roles, group, policy.space, op);

      return [
        {
          kind: policy.space.spaceType,
          skey: policy.space.skey,
          readable: policy.canRead(roles),
          writable,
          manages: new Set([
            ...(across("create") ? ["create"] : []),
            ...["update", "delete"].filter(
              (op) => policy.manages(roles, op) || across(op)
            )
          ])
        }
      ];
    });

    return {
      group,
      actions,
      calls: new Set(
        [...ASKS.keys()].filter((lxm) =>
          callsFor(granted, roles, group, lxm, forHost)
        )
      ),
      repo: repoWritesFor(granted, roles),
      rooms,
      permissions: heldBy(granted, roles),
      uploads: uploads(granted, roles),
      forHost
    };
  }

  /**
   * The group as the approval page shows it to `member`, for an app asking `requested` (other apps' sets read as `sets` holds them): its DID and handle, the roles they hold, what the app would get of what it asked and what it would not, and the name its about record gives, if they may read it. They get nothing without a role.
   */
  offered(
    member: string,
    requested: readonly string[],
    sets: OtherSets,
    forHost: (aud: string) => boolean
  ): Offered {
    const { did, handle } = this.#group();
    const roles = this.roles(did, member);
    const granted =
      roles.length === 0
        ? []
        : narrow(this.holding(member, forHost), requested, sets);
    const name = this.#reads(metaSpace(did), roles)
      ? field(
          this.record(metaSpace(did), collection("about"), "self"),
          "displayName"
        )
      : undefined;

    return {
      did,
      handle,
      roles: roles.map((role) => ({ role })),
      granted: granted.map((scope) => ({ scope })),
      withheld: requested
        .flatMap(separated)
        .filter((scope) => !granted.includes(scope))
        .map((scope) => ({ scope })),
      ...(typeof name === "string" && { displayName: name })
    };
  }

  /** Whether `member`'s roles let them upload a file of type `mimeType` for the group's records, as their own records have it (`uploads`). */
  mayUpload(member: string, mimeType: string): boolean {
    const group = this.#active();

    return new Permissions(
      uploads(this.grants(group), this.roles(group, member)),
      group
    ).blob(mimeType);
  }

  /**
   * Makes `writes` to the group's public repo as one commit, with a token `member` approved, as the reference's token writes do: each as far as the token's scope reaches (`repo:`), and as the member's roles' own `repo:` permissions now let them make it: a space's policy grants nothing beyond its space. The group's declaration is kept at `self`, and only while anyone may read its meta space.
   */
  async writePublic(
    member: string,
    writes: readonly Write[],
    token: TokenWrite,
    swaps: {
      swapCommit?: string | undefined;
      swapRecord?: string | null | undefined;
    }
  ): Promise<Committed> {
    const group = this.#active();
    const permissions = new Permissions(token.scope.split(" "), group);

    return this.#repo.write(writes, {
      ...swaps,
      ensure: token.ensure,
      meaning: (made) => {
        this.#wrote(member, token, undefined, made);
      },
      allow: (made) => {
        const repo = repoWritesFor(
          this.grants(group),
          this.roles(group, member)
        );

        for (const write of made) {
          if (!permissions.repo(write.collection, write.action)) {
            throw scopeMissing(
              `repo:${write.collection}?action=${write.action}`
            );
          }

          if (!mayWrite(repo, write.collection, write.action)) {
            throw noLonger(write.collection);
          }

          this.#declaration(group, write);
        }
      }
    });
  }

  /** Refuses the group's declaration but at `self`, or while not everyone may read its meta space. */
  #declaration(group: string, write: Made): void {
    if (write.collection !== collection("declaration")) {
      return;
    }

    if (write.rkey !== "self") {
      throw invalid(`${write.collection} is kept at self`);
    }

    if (
      write.action !== "delete" &&
      this.policy(metaSpace(group))?.publicRead !== true
    ) {
      throw invalid(
        "a group is declared only while anyone may read its meta space"
      );
    }
  }

  // ── Making, changing and ending spaces ─────────────────────────────

  /** The key of `uri`'s entry in the group's index, if it has one. */
  #entryOf(group: string, uri: string): string | undefined {
    return this.records(membersSpace(group), collection("space")).find(
      ([, entry]) => field(entry, "space") === uri
    )?.[0];
  }

  /**
   * Publishes `policy`, the policy of the group's space at `uri`, as the group's `com.atproto.space.policy/self` there, unless it is so already, or takes it back if it is not to be published (`publishesPolicy`), `alongside` in the same revision; and lists the space in the group's index, or takes it out, as the policy says: but for the meta and members spaces, which are never listed, and those under atproto's policies, which are in no index, as the reference has them. The index is written by the host alone.
   */
  async #publish(
    group: string,
    uri: string,
    policy: SpacePolicy,
    alongside: readonly Write[] = []
  ): Promise<void> {
    const published = this.#spaces.record(uri, PUBLISHED, "self") !== undefined;

    await this.#write(group, uri, [
      ...(publishesPolicy(policy)
        ? [
            {
              action: "put",
              collection: PUBLISHED,
              rkey: "self",
              value: { $type: PUBLISHED, policy: asJson(policy) }
            } as const
          ]
        : published
          ? [{ action: "delete", collection: PUBLISHED, rkey: "self" } as const]
          : []),
      ...alongside
    ]);

    if (uri === metaSpace(group) || uri === membersSpace(group)) {
      return;
    }

    const entry = this.#entryOf(group, uri);
    const unlisted =
      policy.kind !== "group" || field(policy.policy, "unlisted") === true;

    if (unlisted && entry !== undefined) {
      await this.#write(group, membersSpace(group), [
        { action: "delete", collection: collection("space"), rkey: entry }
      ]);
    }

    if (!unlisted && entry === undefined) {
      await this.#write(group, membersSpace(group), [
        {
          action: "create",
          collection: collection("space"),
          rkey: TID.now(),
          value: {
            $type: collection("space"),
            space: uri,
            createdAt: new Date().toISOString()
          }
        }
      ]);
    }
  }

  /** `policy`, as kept: one of atproto's as `normalized` keeps it (`UnsupportedPolicy` for one this host keeps no space under); or this host's own, as its lexicon describes it, one grant a role, each of a role the group has, and each permission a space permission, one that names records and manages the space too as two (`separated`). */
  #checkedPolicy(group: string, given: unknown): SpacePolicy {
    if (field(given, "$type") !== POLICY) {
      return normalized(given);
    }

    checkRecord(POLICY, given);

    // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- its lexicon has checked it is a record
    const kept = given as Record<string, JsonValue>;
    const policy = {
      ...kept,
      ...(Array.isArray(kept["grants"]) && {
        grants: kept["grants"].map(separatedGrant)
      })
    };

    const roles = new Set(
      this.records(membersSpace(group), collection("role")).map(([key]) => key)
    );
    const seen = new Set<string>();
    const asked = field(policy, "grants");

    for (const grant of Array.isArray(asked) ? asked : []) {
      const role = String(field(grant, "role"));

      if (seen.has(role)) {
        throw invalid(`${role} has more than one grant`);
      }

      seen.add(role);

      if (!roles.has(role)) {
        throw invalid(`the group has no role ${role}`);
      }

      const permissions = field(grant, "permissions");

      for (const scope of Array.isArray(permissions) ? permissions : []) {
        if (SpacePermission.fromString(String(scope)) === null) {
          throw invalid(`${String(scope)} is no space permission`);
        }
      }
    }

    return { kind: "group", policy };
  }

  /**
   * Makes a space of `spaceType` at `skey` (a new TID unless named) under `policy`, this host's own or one of atproto's (`#checkedPolicy`), as `member` with a token whose `scope` holds `manage=create` there and roles that make that space, granting in it no permission they do not hold there, nor any to a role they may not assign: kept, its policy published in it as it says, and listed in the group's index unless it is unlisted or under one of atproto's. Made whole or not at all. Its URI.
   */
  async createSpace(
    member: string,
    token: TokenWrite,
    asked: { spaceType: string; skey?: string | undefined; policy: unknown }
  ): Promise<string> {
    const group = this.#active();
    const { scope } = token;

    if (
      asked.spaceType === `${NS}.meta` ||
      asked.spaceType === `${NS}.members`
    ) {
      throw invalid("the meta and members spaces come with the group");
    }

    const uri = spaceUri(group, asked.spaceType, asked.skey ?? TID.now());
    const at = spaceAt(uri);

    if (at === undefined) {
      throw invalid(`not a space: ${uri}`);
    }

    if (!new Permissions(scope.split(" "), group).manages(at, "create")) {
      throw scopeMissing(`space:${at.spaceType}?manage=create`);
    }

    const roles = this.roles(group, member);
    const granted = this.grants(group);

    if (!managesIn(granted, roles, group, at, "create")) {
      throw new XrpcError(
        403,
        "NotAuthorized",
        "no role of yours may make spaces"
      );
    }

    const policy = this.#checkedPolicy(group, asked.policy);

    if (policy.kind === "group") {
      const union = canAssign(granted, roles);
      const mine = heldBy(granted, roles);

      for (const { role, permissions } of this.#view(policy, at).grants) {
        if (permissions.length > 0 && !assigns(union, role)) {
          throw notAuthorized(`not yours to grant: ${role}`);
        }

        holdsAdded(mine, at, [], permissions);
      }
    }

    const logged = this.#transaction(() => {
      this.#spaces.create(uri, asJson(policy));

      return this.#activity.log(
        member,
        token.clientId,
        `created space ${uri}`,
        Date.now()
      );
    });

    try {
      await this.#publish(group, uri, policy);
    } catch (cause) {
      this.#end(uri, () => {
        this.#activity.unlog(logged);
      });
      throw cause;
    }

    return uri;
  }

  /** The group's space at `uri` and its policy, or `SpaceNotFound`. */
  #own(group: string, uri: string): { at: SpaceAt; policy: Policy } {
    const at = spaceAt(uri);
    const policy = this.policy(uri);

    if (at?.authority !== group || policy === undefined) {
      throw bad("SpaceNotFound", "the group has no such space");
    }

    return { at, policy };
  }

  /**
   * Puts the group's space at `uri` under `policy`, this host's own or one of atproto's, as `member` with a token whose `scope` holds `manage=update` there and roles that may change it, granting no more than they hold: published, listed or unlisted as it says, the group declared while anyone may read its meta space, and, under this host's own, whoever may write there no more out of its writer set. Put under another kind of policy, it leaves its member list behind, as atproto's PDS has it; its members are published or taken back as it says. The meta and members spaces stay under this host's own. Asked in atproto's order: the scope and the space's authority, the policy, whether the space is here, and then the member's roles, the host's own.
   */
  async updateSpace(
    member: string,
    token: TokenWrite,
    uri: string,
    asked: unknown
  ): Promise<void> {
    const group = this.#active();
    const at = authorityOf(group, uri, token.scope, "update");
    const policy = this.#checkedPolicy(group, asked);
    const { policy: now } = this.#own(group, uri);

    if (!this.mayManage(uri, member, "update")) {
      throw new XrpcError(
        403,
        "NotAuthorized",
        "no role of yours may change this space"
      );
    }

    // The group's own two spaces hold the group itself, under the host's own policy alone.
    if (
      (uri === metaSpace(group) || uri === membersSpace(group)) &&
      policy.kind !== "group"
    ) {
      throw bad(
        "UnsupportedPolicy",
        `the meta and members spaces are kept under ${POLICY} alone`
      );
    }

    const next = this.#view(policy, at);
    const kept = next.grants.find((grant) => grant.role === "member");

    // Every member holds `member`, which reads the members space and writes there in its own name; nobody else reads it.
    if (
      uri === membersSpace(group) &&
      !(kept?.read === true && kept.write && !next.publicRead)
    ) {
      throw bad(
        "MembersSpaceFixed",
        "member reads and writes in the members space, and nobody else reads it"
      );
    }

    const before = this.spacePolicy(uri);

    escalates(this.roles(group, member), this.grants(group), now, next, {
      was: before?.kind === "group",
      is: policy.kind === "group"
    });

    const changed = before?.kind !== policy.kind;
    const publish = publishesMembers(policy) && !changed;
    const members =
      before !== undefined && publishesMembers(before) !== publish
        ? this.#memberWrites(
            uri,
            this.#spaces.members(uri, "", Number.MAX_SAFE_INTEGER),
            publish
          )
        : [];

    this.#transaction(() => {
      this.#spaces.setPolicy(uri, asJson(policy));

      if (changed) {
        this.#spaces.removeMembers(uri);
      }

      // Opened to anyone, closed to those its policy names, or changed otherwise, as the reference says it.
      this.#activity.log(
        member,
        token.clientId,
        `${!now.publicRead && next.publicRead ? "opened" : now.publicRead && !next.publicRead ? "closed" : "updated"} space ${uri}`,
        Date.now()
      );
    });
    await this.#publish(group, uri, policy, members);

    // The group is declared while anyone may read its face.
    if (uri === metaSpace(group)) {
      const declared =
        this.#repo.getRecord(collection("declaration"), "self") !== undefined;

      if (next.publicRead !== declared) {
        await this.#repo.write([
          next.publicRead
            ? {
                action: "create",
                collection: collection("declaration"),
                rkey: "self",
                value: { $type: collection("declaration") }
              }
            : {
                action: "delete",
                collection: collection("declaration"),
                rkey: "self"
              }
        ]);
      }
    }

    // Under atproto's policies the writer set changes only as they say, never with the group's roles.
    if (policy.kind !== "group") {
      return;
    }

    this.#transaction(() => {
      for (const writer of this.#spaces.writers(uri)) {
        if (
          !writer.removed &&
          writer.did !== group &&
          !next.writesOwn(this.roles(group, writer.did))
        ) {
          this.#spaces.removeWriter(uri, writer.did);
        }
      }
    });
  }

  /** The writes publishing each of `members` of the memberspace at `uri` as the group's `com.atproto.memberspace.member` there, at their DID, or, `publish` false, taking back each of them published. */
  #memberWrites(
    uri: string,
    members: readonly SpaceMember[],
    publish: boolean
  ): Write[] {
    return members.flatMap(({ did, read, write }): Write[] => {
      const rkey = didRkey(did);

      if (publish) {
        return [
          {
            action: "put",
            collection: MEMBER_RECORD,
            rkey,
            value: { $type: MEMBER_RECORD, read, write }
          }
        ];
      }

      return this.#spaces.record(uri, MEMBER_RECORD, rkey) === undefined
        ? []
        : [{ action: "delete", collection: MEMBER_RECORD, rkey }];
    });
  }

  // ── A memberspace's member list, and a space's writer set ─────────

  /** The group's memberspace at `uri` as kept, as `member` with a token whose `scope` holds `manage=update` there would change its member list, for roles that may change the space, as `updateSpace` asks: in atproto's order, the scope (`ScopeMissing`), the space's authority (`NotAuthorized`), whether it is here (`SpaceNotFound`), then the member's roles (`NotAuthorized`), and `PolicyMismatch` for a space under another policy, as the reference's `changing_members` has it. */
  #changingMembers(
    group: string,
    member: string,
    scope: string,
    uri: string
  ): Extract<SpacePolicy, { kind: "member" }> {
    authorityOf(group, uri, scope, "update");
    this.#own(group, uri);

    if (!this.mayManage(uri, member, "update")) {
      throw notAuthorized("no role of yours may change this space");
    }

    const kept = this.spacePolicy(uri);

    if (kept?.kind !== "member") {
      throw bad("PolicyMismatch", "the space is no memberspace");
    }

    return kept;
  }

  /** Puts each of `members` on the member list of the group's memberspace at `uri`, or replaces what it lets them do, the last of a DID given twice counting, as `com.atproto.memberspace.putMembers` asks, as `member` with a token: one let write no more leaves the writer set at once, and anyone else's place in it is left as it is. Published as the policy says. */
  async putMembers(
    member: string,
    token: TokenWrite,
    uri: string,
    members: readonly SpaceMember[]
  ): Promise<void> {
    const group = this.#active();
    const kept = this.#changingMembers(group, member, token.scope, uri);
    const put = [...new Map(members.map((one) => [one.did, one])).values()];

    this.#transaction(() => {
      for (const { did, read, write } of put) {
        this.#spaces.putMember(uri, did, read, write);

        if (!write) {
          this.#spaces.removeWriter(uri, did);
        }
      }

      this.#activity.log(
        member,
        token.clientId,
        `put members of space ${uri}`,
        Date.now()
      );
    });

    if (publishesMembers(kept)) {
      await this.#write(group, uri, this.#memberWrites(uri, put, true));
    }
  }

  /** Takes each of `dids` the member list of the group's memberspace at `uri` names off it and out of the writer set, as `com.atproto.memberspace.removeMembers` asks, as `member` with a token: any it doesn't name is left as it is. Each published taken back. */
  async removeMembers(
    member: string,
    token: TokenWrite,
    uri: string,
    dids: readonly string[]
  ): Promise<void> {
    const group = this.#active();

    this.#changingMembers(group, member, token.scope, uri);

    const gone = this.#transaction(() => {
      const out: SpaceMember[] = [];

      for (const did of new Set(dids)) {
        const was = this.#spaces.member(uri, did);

        if (was !== undefined) {
          this.#spaces.removeMember(uri, did);
          this.#spaces.removeWriter(uri, did);
          out.push(was);
        }
      }

      this.#activity.log(
        member,
        token.clientId,
        `removed members of space ${uri}`,
        Date.now()
      );

      return out;
    });

    await this.#write(group, uri, this.#memberWrites(uri, gone, false));
  }

  /** A page of the member list of the group's memberspace at `uri`, those after `cursor` (a DID), in DID order, as `com.atproto.memberspace.listMembers` lists it, to a session `member` signed in, its scope `scope`, that reads the space, for a member who reads it or may change it, as `getSpace` asks; the cursor is the last member's DID on any page with one, as the reference has it. */
  listMembers(
    member: string,
    scope: string,
    uri: string,
    cursor: string,
    limit: number
  ): { members: SpaceMember[]; cursor?: string } {
    const group = this.#active();
    const at = spaceAt(uri);

    if (at === undefined) {
      throw bad("SpaceNotFound", "the group has no such space");
    }

    if (
      !new Permissions(scope.split(" "), group).space(
        at,
        undefined,
        "read_self"
      )
    ) {
      throw scopeMissing(`space:${at.spaceType}?action=read_self`);
    }

    if (at.authority !== group) {
      throw new XrpcError(
        400,
        "NotAuthorized",
        "the group is not this space's authority"
      );
    }

    this.#own(group, uri);

    if (
      !this.memberReads(uri, member) &&
      !this.mayManage(uri, member, "update")
    ) {
      throw notAuthorized("you do not read this space");
    }

    if (this.spacePolicy(uri)?.kind !== "member") {
      throw bad("PolicyMismatch", "the space is no memberspace");
    }

    if (cursor !== "" && !v.is(DID, cursor)) {
      throw bad("InvalidCursor", "the cursor is a member's DID");
    }

    const members = this.#spaces.members(uri, cursor, limit);
    const last = members.at(-1);

    return { members, ...(last !== undefined && { cursor: last.did }) };
  }

  /** Takes `repo` out of the writer set of the group's space at `uri`, as `com.atproto.space.removeWriter` asks, as `member` with a token whose `scope` holds `manage=update` there and roles that may change the space, asked as `updateSpace` asks them: its syncers told. One not in the set changes nothing; one in it is in it again by its next write the policy lets in. */
  removeWriter(
    member: string,
    token: TokenWrite,
    uri: string,
    repo: string
  ): void {
    const group = this.#active();

    authorityOf(group, uri, token.scope, "update");
    this.#own(group, uri);

    if (!this.mayManage(uri, member, "update")) {
      throw notAuthorized("no role of yours may change this space");
    }

    this.#transaction(() => {
      if (this.#spaces.removeWriter(uri, repo)) {
        this.#activity.log(
          member,
          token.clientId,
          `removed writer ${repo} from space ${uri}`,
          Date.now()
        );
      }
    });
  }

  /** Ends the group's space at `uri`: its state and the group's repo in it, and `also` in the same transaction. */
  #end(uri: string, also?: () => void): void {
    this.#transaction(() => {
      this.#spaces.delete(uri);
      also?.();
    });
  }

  /**
   * Ends the group's space at `uri`, as `member` with a token whose `scope` holds `manage=delete` there and roles that may: out of the index, and its state and the group's repo in it gone. The meta and members spaces are never ended. What members wrote there is theirs, at their own PDSes. A space `deleted` already, and not made again, is ended already: answered as a PDS answers it, once the scope and the space's authority are asked, with nothing done and the member's roles unasked, as its policy is gone. Whether it ended the space.
   */
  async deleteSpace(
    member: string,
    token: TokenWrite,
    uri: string,
    deleted: boolean
  ): Promise<boolean> {
    const group = this.#active();

    authorityOf(group, uri, token.scope, "delete");

    if (deleted && this.policy(uri) === undefined) {
      return false;
    }

    this.#own(group, uri);

    if (uri === metaSpace(group) || uri === membersSpace(group)) {
      throw new XrpcError(
        403,
        "NotAuthorized",
        "the meta and members spaces come and go with the group"
      );
    }

    if (!this.mayManage(uri, member, "delete")) {
      throw new XrpcError(
        403,
        "NotAuthorized",
        "no role of yours may end this space"
      );
    }

    const entry = this.#entryOf(group, uri);

    if (entry !== undefined) {
      await this.#write(group, membersSpace(group), [
        { action: "delete", collection: collection("space"), rkey: entry }
      ]);
    }

    this.#end(uri, () => {
      this.#activity.log(
        member,
        token.clientId,
        `deleted space ${uri}`,
        Date.now()
      );
    });

    return true;
  }

  // ── Moving to another host ─────────────────────────────────────────

  /** Refuses `member` unless the permissions their roles grant across the group, now, do what `holds` asks: as each call of the standard migration flow asks again of the member whose approval its session acts on. */
  #grantsNow(
    member: string,
    holds: (held: Permissions) => boolean,
    what: string
  ): void {
    const { did } = this.#group();
    const held = new Permissions(
      heldBy(this.grants(did), this.roles(did, member)),
      did
    );

    if (!holds(held)) {
      throw forbidden(`no role of yours grants ${what}`);
    }
  }

  /** Refuses `member` unless their roles grant `identity:*` now: what a PDS asks of a session before it signs the account's PLC operation. */
  mayChangeIdentity(member: string): void {
    this.#grantsNow(member, (held) => held.identity("*"), "identity:*");
  }

  /** Refuses `member` unless their roles grant `account:status?action=manage` now: what a PDS asks of a session before it switches the account off or on. */
  mayManageStatus(member: string): void {
    this.#grantsNow(
      member,
      (held) => held.account("status", "manage"),
      "account:status?action=manage"
    );
  }

  /** Refuses `member` unless their roles let an app call `lxm` at `aud` as the group, as narrowing gives another service's method: by roles writing all of the group's repo, or a permission for that method there. */
  mayCallElsewhere(member: string, aud: string, lxm: string): void {
    const { did } = this.#group();

    this.#grantsNow(
      member,
      (held) =>
        held.rpc(aud, lxm) ||
        repoCollectionsFor(this.grants(did), this.roles(did, member)).includes(
          "*"
        ),
      `rpc:${lxm}?aud=${aud}`
    );
  }

  /** Whether a session `member` signed in, holding `held`, reads the group's own repo in `uri`: one of the group's spaces, which their roles read or may change, as `getSpace` asks; or a space elsewhere it has a repo in, an invitee's inbox for roles that may invite, and any other for roles that may act as the group anywhere, as writing there asks. Each as far as the session's scope reads it. */
  #readsOwn(
    group: string,
    member: string,
    held: Permissions,
    uri: string
  ): boolean {
    const at = spaceAt(uri);

    if (at === undefined || !held.space(at, undefined, "read_self")) {
      return false;
    }

    return at.authority === group
      ? this.memberReads(uri, member) || this.mayManage(uri, member, "update")
      : isInbox(at)
        ? this.#may(group, member, "invite")
        : this.#anywhere(group, member);
  }

  /** Whether `member`'s roles let them act as the group anywhere, as an account on a PDS acts: write every collection of its repo (`repo:*`), as the reference's `may_issue` has it, which gates its app passwords, service auth for other services, and writing its own repo in other accounts' spaces. */
  #anywhere(group: string, member: string): boolean {
    return repoCollectionsFor(
      this.grants(group),
      this.roles(group, member)
    ).includes("*");
  }

  /** Whether `member`'s roles let them act as the group anywhere (`#anywhere`). */
  actsAnywhere(member: string): boolean {
    return this.#anywhere(this.#group().did, member);
  }

  /** Refuses a session `member` signed in, its scope `scope`, a read of the group's own repo in `uri` it may not make (`#readsOwn`): `RepoNotFound` where the group has no repo, as a PDS answers. */
  readsOwn(member: string, scope: string, uri: string): void {
    const group = this.#active();
    const at = spaceAt(uri);
    const has =
      at !== undefined &&
      (at.authority === group
        ? this.policy(uri) !== undefined
        : this.#spaces.head(uri) !== undefined);

    if (!has) {
      throw bad("RepoNotFound", `the group has no repo in ${uri}`);
    }

    if (
      !this.#readsOwn(
        group,
        member,
        new Permissions(scope.split(" "), group),
        uri
      )
    ) {
      throw notAuthorized("this session does not read the group's repo there");
    }
  }

  /**
   * The spaces the group has a repo in, as `com.atproto.space.listSpaces` lists an account's, for a session `member` signed in, its scope `scope`: those of its own and those elsewhere it writes in (an invitee's inbox) the session reads (`#readsOwn`), of `spaceDid` and `spaceType` if named, after `cursor`, in URI order. Each with its repo's revision and digest there, and, of its own, the space's revision.
   */
  spacesOf(
    member: string,
    scope: string,
    asked: {
      readonly spaceDid?: string | undefined;
      readonly spaceType?: string | undefined;
      readonly cursor: string;
      readonly limit: number;
    }
  ): Array<{
    space: string;
    repoRev?: string;
    data?: Uint8Array;
    spaceRev?: string;
  }> {
    const group = this.#active();
    const held = new Permissions(scope.split(" "), group);
    const out: ReturnType<Group["spacesOf"]> = [];

    for (const uri of [
      ...this.#spaces.uris(),
      ...this.#spaces.elsewhere()
    ].toSorted()) {
      const at = spaceAt(uri);

      if (
        at === undefined ||
        uri <= asked.cursor ||
        (asked.spaceDid !== undefined && at.authority !== asked.spaceDid) ||
        (asked.spaceType !== undefined && at.spaceType !== asked.spaceType) ||
        !this.#readsOwn(group, member, held, uri)
      ) {
        continue;
      }

      const head = this.#spaces.head(uri);
      const spaceRev =
        at.authority === group ? this.#spaces.spaceRev(uri) : undefined;

      out.push({
        space: uri,
        ...(head !== undefined && { repoRev: head.rev, data: head.data }),
        ...(spaceRev !== undefined && { spaceRev })
      });

      if (out.length === asked.limit) {
        break;
      }
    }

    return out;
  }

  /**
   * What the group keeps of its space at `uri` as its authority, beside its own repo there, for a session `member` signed in, its scope `scope`, that reads it (`#readsOwn`): the space's policy, a memberspace's members, and its writer set, each repo at the revisions it is at. What `com.atproto.space.exportSpaceMeta` carries to another host. The requests waiting to join and the moderation queue are private to this host, and stay.
   */
  spaceMeta(
    member: string,
    scope: string,
    uri: string
  ): {
    policy: unknown;
    members: SpaceMember[];
    writers: Array<{
      did: string;
      repoRev: string;
      data: Uint8Array;
      spaceRev: string;
    }>;
  } {
    const group = this.#active();

    // As atproto's `assertSpaceAuthority` refuses it: a 400.
    if (spaceAt(uri)?.authority !== group) {
      throw new XrpcError(
        400,
        "NotAuthorized",
        "the group is not this space's authority"
      );
    }

    if (this.policy(uri) === undefined) {
      throw bad("SpaceNotFound", "the group has no such space");
    }

    this.readsOwn(member, scope, uri);

    return {
      policy: this.keptPolicy(uri),
      members:
        this.spacePolicy(uri)?.kind === "member"
          ? this.#spaces.members(uri, "", Number.MAX_SAFE_INTEGER)
          : [],
      writers: this.#spaces
        .writers(uri)
        .filter((writer) => !writer.removed && !writer.held)
        .map(({ did, repoRev, data, spaceRev }) => ({
          did,
          repoRev,
          data,
          spaceRev
        }))
    };
  }

  /**
   * Keeps a space of a group arriving from another host, as that host exported it (`com.atproto.space.exportSpaceMeta`), as a PDS's `importSpaceMeta` takes one: the space made here under its policy, an `org.atgrp.policy` or one of atproto's this host keeps (`src/core/space-policy.ts`, `UnsupportedPolicy` for any other), a memberspace with its members, and its writer set as it was there. A policy or member its lexicon doesn't describe, or state its policy keeps none of, is `InvalidSpaceMeta`, as atproto's PDS refuses it, rather than dropped, which would quietly change who may do what there. A space of the group's own, made here once.
   */
  importSpaceMeta(archive: {
    readonly space: string;
    readonly policy: unknown;
    readonly policyState: ReadonlyArray<{
      readonly key: string;
      readonly value: unknown;
    }>;
    readonly writers: ReadonlyArray<{
      did: string;
      repoRev: string;
      data: Uint8Array;
      spaceRev: string;
    }>;
  }): void {
    const account = this.#repo.account();

    if (account === undefined) {
      throw bad("RepoNotFound", "no such repo here");
    }

    // As atproto's `assertSpaceAuthority` refuses it: a 400.
    if (spaceAt(archive.space)?.authority !== account.did) {
      throw new XrpcError(
        400,
        "NotAuthorized",
        "the group is not this space's authority"
      );
    }

    const kind = field(archive.policy, "$type");

    if (kind === POLICY) {
      checkRecord(POLICY, archive.policy);

      // An org.atgrp.policy keeps everything in the group's records: state beside them is none this host knows how to keep.
      if (archive.policyState.length > 0) {
        throw bad(
          "UnsupportedPolicy",
          `${POLICY} keeps no state beside the group's records`
        );
      }
    } else if (
      typeof kind === "string" &&
      [PERSONAL, MEMBER, MANAGED].includes(kind) &&
      !describes(kind, archive.policy)
    ) {
      throw bad("InvalidSpaceMeta", `the policy is no ${kind}`);
    }

    const policy =
      kind === POLICY ? keptAs(archive.policy) : normalized(archive.policy);
    const members = archive.policyState.map(({ key, value }): SpaceMember => {
      const [named, rkey = ""] = key.split("/");
      const did = rkeyDid(rkey);

      if (
        policy.kind !== "member" ||
        named !== MEMBER_RECORD ||
        !v.is(DID, did)
      ) {
        throw bad("InvalidSpaceMeta", `unrecognized policy state: ${key}`);
      }

      if (!describes(MEMBER_RECORD, value)) {
        throw bad("InvalidSpaceMeta", `no member at ${key}`);
      }

      return {
        did,
        read: field(value, "read") === true,
        write: field(value, "write") === true
      };
    });

    this.#transaction(() => {
      this.#spaces.create(archive.space, asJson(policy));

      for (const { did, read, write } of members) {
        this.#spaces.putMember(archive.space, did, read, write);
      }

      this.#spaces.importWriters(archive.space, archive.writers);
    });
  }

  /**
   * Keeps the repo of a group arriving from another host in one of its spaces, as that host exported it (`com.atproto.space.getRepo`), as a PDS's `com.atproto.space.importRepo` takes one: its records and their CIDs, at the revision they had there, in a space of its own, made here first (`importSpaceMeta`), or one elsewhere it writes in, an invitee's inbox or another account's space. Its commit.
   */
  importSpaceRepo(
    commit: {
      readonly repo: string;
      readonly space: string;
      readonly rev: string;
    },
    records: Parameters<Spaces["importRepo"]>[2]
  ): SpaceCommit {
    const account = this.#repo.account();
    const at = spaceAt(commit.space);

    if (account === undefined) {
      throw bad("RepoNotFound", "no such repo here");
    }

    if (commit.repo !== account.did) {
      throw bad("RepoMismatch", `the repo is not ${account.did}'s`);
    }

    if (
      at === undefined ||
      (at.authority === account.did &&
        this.#spaces.policy(commit.space) === undefined)
    ) {
      throw bad(
        "SpaceNotFound",
        "the group has no such space here: its state comes first"
      );
    }

    return this.#transaction(() =>
      this.#spaces.importRepo(commit.space, commit.rev, records)
    );
  }

  // ── Joining and leaving ────────────────────────────────────────────

  /** `did`'s membership, as a strong reference names it, if they are a member. */
  #membershipRef(group: string, did: string): RecordRef | undefined {
    const space = membersSpace(group);
    const name = collection("membership");
    const kept = this.#spaces.record(space, name, didRkey(did));

    return kept === undefined
      ? undefined
      : { uri: `${space}/${group}/${name}/${didRkey(did)}`, cid: kept.cid };
  }

  /** `did` admitted with the group's default roles (`member`, as the reference has it, where none is marked), a request they made before waiting no more: their membership. */
  async #admit(group: string, did: string): Promise<RecordRef> {
    const marked = this.records(membersSpace(group), collection("role"))
      .filter(([, role]) => field(role, "default") === true)
      .map(([key]) => key);
    const roles = marked.length === 0 ? ["member"] : marked;

    await this.#write(
      group,
      membersSpace(group),
      [
        {
          action: "put",
          collection: collection("membership"),
          rkey: didRkey(did),
          value: {
            $type: collection("membership"),
            roles,
            createdAt: new Date().toISOString()
          }
        }
      ],
      {
        meaning: () => {
          this.#spaces.decide(did);
        }
      }
    );

    const membership = this.#membershipRef(group, did);

    if (membership === undefined) {
      throw new Error(`${did}'s membership, just written, is not there`);
    }

    return membership;
  }

  /**
   * Asks to join, as `me`: admitted at once to a group open to all, queued for one that approves its members, refused without an invite for one that invites them. An invite waiting for them admits them whatever the policy, named or not, and is taken back once they are in; one named that isn't the group's invite to them, waiting, is refused (`InvalidInvite`). A member is answered with their membership; one whose request waits, in a group that is not open, with that request.
   */
  async requestJoin(
    me: string,
    {
      message,
      invite
    }: { message?: string | undefined; invite?: string | undefined }
  ): Promise<Joined> {
    const group = this.#active();
    const membership = this.#membershipRef(group, me);

    if (membership !== undefined) {
      return { status: "admitted", membership };
    }

    const waiting = await this.#waitingInvite(group, me);

    if (
      invite !== undefined &&
      (waiting === undefined || inviteUri(group, waiting) !== invite)
    ) {
      throw bad(
        "InvalidInvite",
        "that invite is not one from this group to you, waiting"
      );
    }

    // An invite is approval given before: redeemed whatever the policy, and spent by the membership it leads to (`#write`).
    if (waiting !== undefined) {
      return { status: "admitted", membership: await this.#admit(group, me) };
    }

    const policy = field(
      this.record(metaSpace(group), collection("config"), "self"),
      "joinPolicy"
    );

    if (policy === "open") {
      return { status: "admitted", membership: await this.#admit(group, me) };
    }

    const asked = this.#spaces.asked(me);

    if (asked !== undefined) {
      return { status: "pending", request: requestView(asked) };
    }

    if (policy === "invite") {
      throw bad("JoinClosed", "this group joins by invite");
    }

    this.#spaces.ask(me, message, Date.now());

    const made = this.#spaces.asked(me);

    if (made === undefined) {
      throw new Error(`${me}'s request, just kept, is not there`);
    }

    return { status: "pending", request: requestView(made) };
  }

  /** `me`'s own request to join, while it waits. */
  getJoinRequest(me: string): { request?: JoinRequestView } {
    this.#group();

    const asked = this.#spaces.asked(me);

    return asked === undefined ? {} : { request: requestView(asked) };
  }

  /** Withdraws `me`'s own request to join. */
  cancelJoinRequest(me: string): void {
    this.#group();

    if (!this.#spaces.decide(me)) {
      throw noRequest();
    }
  }

  /** The requests waiting to join, newest first, those before the cursor `before`, for `by` holding `admit` or their roles' `rpc:` permission for the method, for this host (`ours`). */
  listJoinRequests(
    by: string,
    before: number | undefined,
    limit: number,
    ours: (aud: string) => boolean
  ): { requests: JoinRequestView[]; cursor?: string } {
    const { did: group } = this.#group();

    if (!this.#mayCall(group, by, `${NS}.listJoinRequests`, ours)) {
      throw forbidden("missing admit");
    }

    const waiting = this.#spaces.asking(before, limit);
    const last = waiting.at(-1);

    return {
      requests: waiting.map(requestView),
      ...(last !== undefined &&
        waiting.length === limit && { cursor: String(last.seq) })
    };
  }

  /** Turns down `member`, who asked, for `by` holding `admit` or their roles' `rpc:` permission for the method, for this host (`ours`). They may ask again. */
  denyJoinRequest(
    by: string,
    member: string,
    ours: (aud: string) => boolean
  ): void {
    const { did: group } = this.#group();

    if (!this.#mayCall(group, by, `${NS}.denyJoinRequest`, ours)) {
      throw forbidden("missing admit");
    }

    if (!this.#spaces.decide(member)) {
      throw noRequest();
    }
  }

  /** Refuses to forget `did` while the group's own records name them: a label of its on them or on a record of theirs, their place in a memberspace's member list, or a record of its in a space of theirs other than its invite to them. Those are what the group says of them, there for its members or for them to read: the group takes each back as it was written, and is never made to take a ban back unasked. */
  #saysNothingOf(group: string, did: string): void {
    const named = this.#spaces.uris().some(
      (space) =>
        this.#spaces.member(space, did) !== undefined ||
        this.records(space, LABEL).some(([, label]) => {
          const uri = field(label, "uri");

          return typeof uri === "string" && owns(group, did, uri);
        })
    );
    const written = this.#spaces
      .elsewhere()
      .some(
        (space) =>
          spaceAt(space)?.authority === did &&
          this.#spaces
            .allRecords(space)
            .some(
              (record) =>
                record.collection !== INVITE ||
                record.rkey !== this.#invites.to(did)?.rkey
            )
      );

    if (named || written) {
      throw bad(
        "StillNamed",
        "the group's own records name them: delete its labels on them, their place in its spaces' member lists and what it wrote in their spaces first"
      );
    }
  }

  /**
   * Forgets `did`, for `by` holding `mod.resolve` or their roles' `rpc:` permission for the method, for this host (`ours`): a member put out as `by` may put them out, a request turned down and an invite taken back, then all the host keeps of them to itself dropped, the moderation history among it, which the spec has a host keep and a person may ask to be out of. The log keeps that someone was forgotten and by whom, not who. Someone nothing is kept of is forgotten already.
   *
   * What other hosts read of it stays three days more (`src/erasures.ts`), then goes by the alarm (`dropForgotten`).
   */
  async forgetMember(
    by: string,
    did: string,
    ours: (aud: string) => boolean
  ): Promise<void> {
    const group = this.#active();
    const lxm = "test.cumulus.forgetMember";

    if (!this.#mayCall(group, by, lxm, ours)) {
      throw forbidden(`missing ${ASKS.get(lxm) ?? lxm}`);
    }

    if (did === group) {
      throw invalid("a group does not forget itself");
    }

    this.#saysNothingOf(group, did);

    if (this.#membershipRef(group, did) !== undefined) {
      await this.writeAs(by, membersSpace(group), [
        {
          action: "delete",
          collection: collection("membership"),
          rkey: didRkey(did)
        }
      ]);
    }

    const invite = this.#invites.to(did);

    if (invite !== undefined) {
      await this.#takeBack(group, invite);
    }

    this.#transaction(() => {
      const now = Date.now();

      this.#putOut(did);
      this.#spaces.decide(did);
      this.#pruneWriter(group, did, true);
      this.#moderation.forgetPerson(group, did);
      this.#activity.forgetPerson(did);
      this.#invites.forgetPerson(did);

      if (by !== did) {
        this.#activity.log(by, undefined, "forgot someone", now);
      }

      const rev = this.#spaces.leftOf(did);

      if (rev !== undefined) {
        this.#erasures.owe(did, rev, now);
      }
    });
  }

  /** Drops the last of whoever was forgotten three days before `now`, `also` with each: what other hosts could read of them till then, and the writes counted of them. A group switched off, or taken down, forgets them all the same. */
  dropForgotten(now: number, also: (did: string) => void): void {
    for (const { did, rev } of this.#erasures.due(now)) {
      this.#transaction(() => {
        this.#spaces.drop(did, rev);
        this.#publicWrites.forgetPerson(did);
        this.#erasures.done(did);
        also(did);
      });
    }
  }

  /** `me` leaves the group: not the last member able to configure it, as nobody could run it again. Their membership goes, and their place among its spaces' writers. Ending what else they hold of it (credentials, apps signed in as it, app passwords) comes with each of those. */
  async leave(me: string): Promise<void> {
    const { did: group } = this.#group();
    const space = membersSpace(group);

    if (this.#membershipRef(group, me) === undefined) {
      throw bad("NotAMember", "you are not a member");
    }

    keepsAConfigurer(
      bookOf(
        this.records(space, collection("role")),
        this.records(space, collection("membership"))
      ),
      me,
      group
    );
    await this.#write(
      group,
      space,
      [
        {
          action: "delete",
          collection: collection("membership"),
          rkey: didRkey(me)
        }
      ],
      {
        meaning: () => {
          this.#putOut(me);
          this.#pruneWriter(group, me, true);
        }
      }
    );
  }

  // ── Invites ────────────────────────────────────────────────────────

  /** Takes `invite` back: its record out of the group's repo in the invitee's inbox (their PDS owed word of it), and out of the host's list and its index of invites; `also` in the same transaction. */
  async #takeBack(
    group: string,
    invite: Invite,
    also?: () => void
  ): Promise<void> {
    const inbox = inboxOf(invite.invitee);
    const forget = (): void => {
      this.#invites.forget(invite.invitee);
      this.#repo.queue([inviteEntry(invite.invitee, false)]);
      also?.();
    };

    if (this.#spaces.record(inbox, INVITE, invite.rkey) === undefined) {
      this.#transaction(forget);

      return;
    }

    await this.#write(
      group,
      inbox,
      [{ action: "delete", collection: INVITE, rkey: invite.rkey }],
      { elsewhere: true, meaning: forget }
    );
  }

  /** The group's invite to `did`, if one waits and has not lapsed. One lapsed is taken back. */
  async #waitingInvite(
    group: string,
    did: string
  ): Promise<Invite | undefined> {
    const invite = this.#invites.to(did);

    if (invite?.expiresAt !== undefined && invite.expiresAt <= Date.now()) {
      await this.#takeBack(group, invite);

      return undefined;
    }

    return invite;
  }

  /**
   * Makes `writes` in the group's own repo in `space`, another account's space (not a person's inbox, where it writes invites alone), as `member`, as the reference has it from v0.14.0: each as far as the token's scope reaches, for a member whose roles let them act as the group anywhere now (`#anywhere`), within the host's rules for what it keeps. The space's authority is owed word of it, as an invitee's PDS is of an invite: whether it takes the write is its own to say.
   */
  async #writeElsewhere(
    group: string,
    member: string,
    space: string,
    at: SpaceAt,
    writes: readonly Write[],
    token: TokenWrite | undefined
  ): Promise<readonly Made[]> {
    const permissions =
      token === undefined
        ? undefined
        : new Permissions(token.scope.split(" "), group);

    return this.#write(group, space, writes, {
      elsewhere: true,
      fresh: token?.fresh === true,
      allow: (made) => {
        for (const write of made) {
          if (
            !(permissions?.space(at, write.collection, write.action) ?? true)
          ) {
            throw scopeMissing(
              `space:${at.spaceType}?collection=${write.collection}&action=${write.action}`
            );
          }

          if (!this.#anywhere(group, member)) {
            throw token === undefined
              ? forbidden(
                  `${member} may not write ${write.collection} as the group`
                )
              : noLonger(write.collection);
          }
        }

        guard(group, space, made, (cid) => this.#spaces.uploaded(cid));
      },
      meaning: (made) => {
        this.#wrote(member, token, space, made);
      }
    });
  }

  /**
   * Writes an invite in the group's repo in someone's inbox, or deletes one, as `member`, as the reference's `write_invite` has it: one write at a time, of an `org.atgrp.invite` at a TID, as far as the token's scope reaches and for a member whose roles hold `invite` now. The invitee's PDS, the inbox's authority, is owed word of it.
   *
   * A group has one invite to each person at a time. Written while one waits, it is that one answered, unless it is written at that one's key, which replaces it. An invite is for someone not yet a member, and lapses, if it does, at a time still to come. Deleted, it is taken back, which revokes it. The host's own list of invites, which redeems them, keeps in step.
   */
  async #writeInvite(
    group: string,
    member: string,
    at: SpaceAt,
    writes: readonly Write[],
    token: TokenWrite | undefined
  ): Promise<readonly Made[]> {
    const [write, ...more] = writes;

    if (write === undefined || more.length > 0) {
      throw invalid("an inbox takes one invite write at a time");
    }

    if (write.collection !== INVITE || at.skey !== "self") {
      throw invalid(`an inbox, at self, holds ${INVITE} records, and no other`);
    }

    const inbox = spaceUri(at.authority, at.spaceType, at.skey);
    const asked =
      write.action === "put"
        ? this.#spaces.record(inbox, INVITE, write.rkey) === undefined
          ? "create"
          : "update"
        : write.action;

    if (
      token !== undefined &&
      !new Permissions(token.scope.split(" "), group).space(at, INVITE, asked)
    ) {
      throw scopeMissing(
        `space:${at.spaceType}?collection=${INVITE}&action=${asked}`
      );
    }

    if (!this.#may(group, member, "invite")) {
      throw token === undefined
        ? forbidden(`${member} may not invite anyone`)
        : noLonger(INVITE);
    }

    const invitee = at.authority;
    const waiting = await this.#waitingInvite(group, invitee);

    if (write.action === "delete") {
      if (waiting?.rkey !== write.rkey) {
        throw bad("InviteNotFound", "no invite to them waits");
      }

      await this.#takeBack(group, waiting, () => {
        this.#wrote(member, token, inbox, [write]);
      });

      return [write];
    }

    checkRecord(INVITE, write.value);

    if (!isTid(write.rkey)) {
      throw invalid("an invite is kept at a TID");
    }

    if (this.#membershipRef(group, invitee) !== undefined) {
      throw invalid("they are a member already");
    }

    const lapses = field(write.value, "expiresAt");
    const expiresAt =
      typeof lapses === "string" ? Date.parse(lapses) : undefined;

    // One that has lapsed already could admit nobody.
    if (expiresAt !== undefined && expiresAt <= Date.now()) {
      throw invalid("expiresAt is a time to come");
    }

    if (waiting !== undefined && waiting.rkey !== write.rkey) {
      const kept = this.#spaces.record(inbox, INVITE, waiting.rkey);

      return [
        {
          action: "create",
          collection: INVITE,
          rkey: waiting.rkey,
          value: kept === undefined ? {} : recordJson(kept.bytes)
        }
      ];
    }

    const message = field(write.value, "message");
    const made: Made = {
      action: waiting === undefined ? "create" : "update",
      collection: INVITE,
      rkey: write.rkey,
      value: write.value
    };

    await this.#write(group, inbox, [made], {
      elsewhere: true,
      meaning: () => {
        this.#wrote(member, token, inbox, [made]);
        this.#invites.keep({
          invitee,
          rkey: write.rkey,
          by: member,
          message: typeof message === "string" ? message : undefined,
          createdAt: Date.now(),
          expiresAt
        });
        this.#repo.queue([inviteEntry(invitee, true)]);
      }
    });

    return [made];
  }

  /** Takes back the invites lapsed by `now`, a round at a time, saying how many. One whose group is switched off waits until it is on again. */
  async sweepInvites(now: number): Promise<number> {
    const account = this.#repo.account();

    if (account?.status !== "active") {
      return 0;
    }

    let swept = 0;

    for (
      let lapsed = this.#invites.lapsed(now, 50);
      lapsed.length > 0;
      lapsed = this.#invites.lapsed(now, 50)
    ) {
      for (const invite of lapsed) {
        // oxlint-disable-next-line eslint/no-await-in-loop -- each taken back as a revision of its own, in turn
        await this.#takeBack(account.did, invite);
        swept += 1;
      }
    }

    return swept;
  }

  /** When the next invite lapses, the next label that holds someone out of a writer set, or the wait for someone forgotten (`forgetMember`), if one does: the alarm takes the first back, lets in who the second held (`holdTakenDown`), and drops the last of the third (`dropForgotten`), then. */
  nextLapse(): number | undefined {
    const account = this.#repo.account();
    const labels =
      account?.status === "active" && this.#spaces.holding()
        ? this.#spaces
            .uris()
            .flatMap((space) => this.#inForce(account.did, space))
            .map((label) => field(label, "exp"))
            .filter((exp) => typeof exp === "string")
            .map((exp) => Date.parse(exp))
            .filter((exp) => !Number.isNaN(exp))
        : [];
    const lapses = [
      this.#invites.nextLapse() ?? Infinity,
      this.#erasures.nextDue() ?? Infinity,
      ...labels
    ];
    const next = Math.min(...lapses);

    return next === Infinity ? undefined : next;
  }

  /** The group's invites waiting, newest first, those before the cursor `before`, for `by` holding `invite` or their roles' `rpc:` permission for the method, for this host (`ours`). */
  listInvites(
    by: string,
    before: number | undefined,
    limit: number,
    ours: (aud: string) => boolean
  ): { invites: Array<Record<string, unknown>>; cursor?: string } {
    const { did: group } = this.#group();
    const lxm = `${NS}.internal.listInvites`;

    if (
      !this.#may(group, by, "invite") &&
      !callsFor(this.grants(group), this.roles(group, by), group, lxm, ours)
    ) {
      throw forbidden("missing invite");
    }

    const waiting = this.#invites.waiting(before, Date.now(), limit);
    const last = waiting.at(-1);

    return {
      invites: waiting.map((invite) => inviteView(group, invite)),
      ...(last !== undefined &&
        waiting.length === limit && { cursor: String(last.seq) })
    };
  }

  /** The group's invite to `me`, waiting and not lapsed, as `getActorInvites` shows it: the group by its name and picture, whatever its meta space's policy, as it chose to invite them. */
  actorInvite(me: string): Record<string, unknown> | undefined {
    const { did: group, handle, status } = this.#group();
    const invite = this.#invites.to(me);

    if (
      status !== "active" ||
      invite === undefined ||
      (invite.expiresAt !== undefined && invite.expiresAt <= Date.now())
    ) {
      return undefined;
    }

    const about = this.record(metaSpace(group), collection("about"), "self");
    const name = field(about, "displayName");
    const avatar = field(field(field(about, "avatar"), "ref"), "$link");

    return {
      group: {
        did: group,
        handle,
        address: handle,
        ...(typeof name === "string" && { displayName: name }),
        ...(typeof avatar === "string" && { avatar })
      },
      createdAt: new Date(invite.createdAt).toISOString(),
      ...(invite.message !== undefined && { message: invite.message })
    };
  }

  /** `me` turns down the group's invite: it goes from the host's list and their inbox. The group may invite them again. */
  async declineInvite(me: string): Promise<void> {
    const group = this.#active();
    const invite = this.#invites.to(me);

    if (invite === undefined) {
      throw bad("InviteNotFound", "no invite to you waits");
    }

    await this.#takeBack(group, invite);
  }

  // ── The writer set ─────────────────────────────────────────────────

  /**
   * A repo host says `repo` was written in the group's `space`, at `rev`, its digest `data`: kept in the space's writer set if the space's policy lets the repo write there (`#takesWrites`) and this host's limits on a space anyone may write in let it (`src/public-writes.ts`), unless it knows a later revision. A revision more than five minutes ahead of this clock is refused.
   */
  notifyRepoUpdate(
    space: string,
    repo: string,
    rev: string,
    data: Uint8Array
  ): void {
    const account = this.#repo.account();
    const kept = this.spacePolicy(space);

    if (account === undefined) {
      throw bad("SpaceNotFound", "space not found");
    }

    // A revision too far ahead before whether the space was made, as the reference PDS asks.
    if (TID.parse(rev).timestamp / 1000 > Date.now() + 5 * 60 * 1000) {
      throw bad("FutureRev", "repoRev is in the future");
    }

    if (kept === undefined) {
      throw bad("SpaceNotFound", "space not found");
    }

    // Nothing writes in the spaces of a group switched off; the group itself always may.
    const may =
      account.status === "active" &&
      (repo === account.did ||
        this.#takesWrites(account.did, space, kept, repo));

    if (!may) {
      throw forbidden("the repo may not write in this space");
    }

    this.#transaction(() => {
      // A write its `publicWrite` alone lets in, the member list naming nobody it is of, within this host's own limits on such a space (`src/public-writes.ts`).
      if (
        repo !== account.did &&
        kept.kind === "member" &&
        kept.publicWrite &&
        this.#spaces.member(space, repo) === undefined
      ) {
        this.#publicWrites.admit(
          repo,
          this.#spaces
            .writers(space)
            .filter((writer) => writer.did !== account.did),
          Date.now()
        );
      }

      this.#spaces.recordWriter(space, repo, rev, data, () =>
        this.#keptOut(account.did, space)(repo)
      );
    });
  }

  // ── Moderation ─────────────────────────────────────────────────────

  /** Keeps `event` on `subject` in the queue, in one transaction. */
  #moderate(subject: string, event: ModEvent): number {
    return this.#transaction(() => this.#moderation.moderate(subject, event));
  }

  /** Refuses `by` unless they may call `lxm`, one of the queue's methods: by the action it asks (`mod.read`, `mod.resolve`) or their roles' `rpc:` permission for it. */
  #moderator(
    group: string,
    by: string,
    lxm: string,
    ours: (aud: string) => boolean
  ): void {
    if (!this.#mayCall(group, by, lxm, ours)) {
      throw forbidden(`missing ${ASKS.get(lxm) ?? lxm}`);
    }
  }

  /**
   * A report from `me` into the queue, as `org.atgrp.mod.submitReport` has it: of an account in the group or a record in one of its spaces, by someone who may read the space it is in (a record's own; an account's, the members space, where its labels go), for a reason, of a kind and a collection the group's labeler takes. It opens the subject, or reopens it. Its event.
   */
  report(
    me: string,
    asked: {
      readonly subject: string;
      readonly cid?: string | undefined;
      readonly reasonType: string;
      readonly reason?: string | undefined;
      readonly rule?: string | undefined;
    }
  ): { eventId: string; createdAt: string } {
    const { did: group } = this.#group();
    const members = membersSpace(group);
    const subject = subjectIn(group, asked.subject);

    // A rule is cited by its URI: one of the group's, in its members space.
    if (
      asked.rule !== undefined &&
      !asked.rule.startsWith(`${members}/${group}/${collection("rule")}/`)
    ) {
      throw invalid("rule is one of the group's rules, in its members space");
    }

    const accepts = this.record(members, collection("labeler"), "self");
    const takes = (key: string, value: string): boolean => {
      const listed = field(accepts, key);

      return !Array.isArray(listed) || listed.includes(value);
    };

    if (!takes("reasonTypes", asked.reasonType)) {
      throw invalid(`the group takes no reports of ${asked.reasonType}`);
    }

    if (
      !takes("subjectTypes", subject.kind) ||
      (subject.kind === "record" &&
        !takes("subjectCollections", subject.collection))
    ) {
      throw bad("InvalidSubject", "the group takes no reports of this kind");
    }

    if (
      subject.kind === "account" &&
      this.roles(group, subject.did).length === 0
    ) {
      throw bad("InvalidSubject", "not a member of this group");
    }

    const space = subject.kind === "record" ? subject.space : members;

    if (this.policy(space) === undefined) {
      throw bad("InvalidSubject", "not in a space of this group's");
    }

    if (!this.reads(space, me)) {
      throw bad("InvalidSubject", "not in a space you can read");
    }

    const now = Date.now();
    const seq = this.#moderate(asked.subject, {
      kind: "report",
      actor: me,
      cid: subject.kind === "record" ? asked.cid : undefined,
      reasonType: asked.reasonType,
      reason: asked.reason,
      rule: asked.rule,
      createdAt: now
    });

    return { eventId: String(seq), createdAt: new Date(now).toISOString() };
  }

  /**
   * An appeal from `me`, as `org.atgrp.mod.submitAppeal` has it: of a label on their account or a record of theirs that still applies (neither deleted since nor past its `exp`), or of their ejection; whether or not they are still a member, and whatever they may read. It reopens the subject. Its event.
   */
  appeal(
    me: string,
    asked: { readonly subject: string; readonly note?: string | undefined }
  ): { eventId: string; createdAt: string } {
    const { did: group } = this.#group();

    if (!owns(group, me, asked.subject)) {
      throw bad("InvalidSubject", "not your account, nor a record of yours");
    }

    const now = Date.now();

    // A label past its `exp` no longer applies, as atproto's label lexicon has it: there is nothing left to appeal.
    if (!this.#moderation.appealable(asked.subject, now)) {
      throw bad(
        "NotAppealable",
        "the group has neither ejected it nor labelled it with a label that still applies"
      );
    }

    const seq = this.#moderate(asked.subject, {
      kind: "appeal",
      actor: me,
      note: asked.note,
      createdAt: now
    });

    return { eventId: String(seq), createdAt: new Date(now).toISOString() };
  }

  /**
   * What the group did to `me`'s account and records, or to the one of them asked, as `org.atgrp.mod.querySelfHistory` has it: no report, tag or note, nor who did it. Theirs to read though they have left the group.
   */
  selfHistory(
    me: string,
    asked: {
      readonly subject: string | undefined;
      readonly newest: boolean;
      readonly after: number | undefined;
      readonly limit: number;
    }
  ): { events: unknown[]; cursor?: string } {
    const { did: group } = this.#group();

    if (asked.subject !== undefined && !owns(group, me, asked.subject)) {
      throw bad("InvalidSubject", "not your account, nor a record of yours");
    }

    const events = this.#moderation.ownEvents(
      asked.subject === undefined
        ? this.#moderation.subjectsOf(group, me)
        : [asked.subject],
      asked
    );
    const last = events.at(-1);

    return {
      events: events.map((event) => eventView(event, false)),
      ...(last !== undefined &&
        events.length === asked.limit && { cursor: String(last.seq) })
    };
  }

  /** The queue, as `org.atgrp.mod.querySubjects` has it, for `by`, who may read it. */
  querySubjects(
    by: string,
    asked: Parameters<Moderation["subjects"]>[0],
    ours: (aud: string) => boolean
  ): { subjects: Array<Record<string, unknown>>; cursor?: string } {
    const { did: group } = this.#group();

    this.#moderator(group, by, `${NS}.mod.querySubjects`, ours);

    const subjects = this.#moderation.subjects(asked);
    const last = subjects.at(-1);

    return {
      subjects: subjects.map(subjectView),
      ...(last !== undefined &&
        subjects.length === asked.limit && {
          cursor: `${String(asked.sort === "updated" ? last.updatedAt : last.createdAt)}:${last.subject}`
        })
    };
  }

  /** What happened to `subject`, as `org.atgrp.mod.querySubjectHistory` has it, for `by`, who may read the queue: with who did each thing, and any note. */
  subjectHistory(
    by: string,
    subject: string,
    asked: Parameters<Moderation["events"]>[1],
    ours: (aud: string) => boolean
  ): { events: Array<Record<string, unknown>>; cursor?: string } {
    const { did: group } = this.#group();

    this.#moderator(group, by, `${NS}.mod.querySubjectHistory`, ours);
    subjectIn(group, subject);

    const events = this.#moderation.events(subject, asked);
    const last = events.at(-1);

    return {
      events: events.map((event) => eventView(event, true)),
      ...(last !== undefined &&
        events.length === asked.limit && { cursor: String(last.seq) })
    };
  }

  /**
   * Changes a subject in the queue, as `org.atgrp.mod.updateSubject` has it, for `by`, who may resolve: its status (reopening or resolving it) or a note beside it, a status event, the status unchanged unless asked; and its tags, in label value syntax, a tag event. The subject as it is then.
   */
  updateSubject(
    by: string,
    asked: {
      readonly subject: string;
      readonly cid?: string | undefined;
      readonly status?: "open" | "resolved" | undefined;
      readonly note?: string | undefined;
      readonly addTags: readonly string[];
      readonly removeTags: readonly string[];
    },
    ours: (aud: string) => boolean
  ): Record<string, unknown> {
    const { did: group } = this.#group();

    this.#moderator(group, by, `${NS}.mod.updateSubject`, ours);

    const subject = subjectIn(group, asked.subject);

    for (const [key, tags] of [
      ["addTags", asked.addTags],
      ["removeTags", asked.removeTags]
    ] as const) {
      const wrong = tags.find((tag) => !isTag(tag));

      if (wrong !== undefined) {
        throw invalid(`${key}: ${wrong} is not lowercase letters and hyphens`);
      }
    }

    const found = this.#moderation.subject(asked.subject);

    if (found === undefined) {
      throw bad("SubjectNotFound", "the subject has never been reported");
    }

    const at = {
      actor: by,
      cid: subject.kind === "record" ? asked.cid : undefined,
      createdAt: Date.now()
    };

    this.#transaction(() => {
      if (asked.status !== undefined || asked.note !== undefined) {
        this.#moderation.moderate(asked.subject, {
          ...at,
          kind: "status",
          status: asked.status ?? found.status,
          note: asked.note
        });
      }

      if (asked.addTags.length > 0 || asked.removeTags.length > 0) {
        this.#moderation.moderate(asked.subject, {
          ...at,
          kind: "tag",
          add: asked.addTags,
          remove: asked.removeTags
        });
      }
    });

    return subjectView(this.#moderation.subject(asked.subject) ?? found);
  }

  // ── Reading the group ──────────────────────────────────────────────

  /** The group's rules, in the order they are presented: by `order`, then as written, then by key. */
  #rules(group: string): unknown[] {
    return this.records(membersSpace(group), collection("rule"))
      .toSorted(
        ([ak, a], [bk, b]) =>
          ruleOrder(a) - ruleOrder(b) ||
          byCode(ruleAt(a), ruleAt(b)) ||
          byCode(ak, bk)
      )
      .map(([rkey, rule]) => ({
        rkey,
        title: field(rule, "title"),
        ...(field(rule, "text") !== undefined && { text: field(rule, "text") }),
        ...(field(rule, "createdAt") !== undefined && {
          createdAt: field(rule, "createdAt")
        })
      }));
  }

  /** Whether `did` has written their own confirmation in the members space: their repo there holds anything, as its host last told. */
  #accepted(group: string, did: string): boolean {
    const writer = this.#spaces.writer(membersSpace(group), did);

    return (
      writer !== undefined && !writer.removed && holdsAnything(writer.data)
    );
  }

  /** Who has confirmed their membership, as `#accepted` reads it of each: those in the members space's writer set whose repo there holds anything. */
  #confirmed(group: string): Set<string> {
    return new Set(
      this.#spaces
        .writers(membersSpace(group))
        .filter((writer) => !writer.removed && holdsAnything(writer.data))
        .map(({ did }) => did)
    );
  }

  /** How many are in the group's roster: its members who have confirmed, as the spec's record table has a confirmation gate whether its member appears in the roster. */
  #rosterCount(group: string): number {
    const confirmed = this.#confirmed(group);

    return this.#spaces
      .records(membersSpace(group), collection("membership"))
      .filter(({ rkey }) => confirmed.has(rkeyDid(rkey))).length;
  }

  /**
   * The group in full, as `viewer` may see it: what its meta space holds for whoever may read it, its rules and labels for whoever may read its members space, the viewer's own standing, and for whoever reads its members space how many are in it, its roles and spaces, and the requests waiting for one who may admit them. Of one not active, none of whose spaces is read, only that it is taken down, or switched off, or both, as the reference has it.
   */
  view(viewer: string): GroupView {
    const { did: group, handle, status } = this.#group();

    if (status !== "active") {
      return {
        group: {
          ...base(group, handle),
          ...(this.#repo.takedownRef() !== undefined && { takenDown: true }),
          ...(this.#repo.deactivatedAt() !== undefined && {
            deactivated: true
          }),
          viewer: { member: false, roles: [], actions: [] }
        }
      };
    }

    const meta = metaSpace(group);
    const members = membersSpace(group);
    const roles = this.roles(group, viewer);
    const readsMeta = this.#reads(meta, roles);
    const readsMembers = this.#reads(members, roles);
    const granted = this.grants(group);
    const actions = actionsFor(granted, roles, group);
    const view = base(group, handle);

    if (readsMeta) {
      const about = this.record(meta, collection("about"), "self");

      for (const key of ["displayName", "description", "website"]) {
        if (field(about, key) !== undefined) {
          view[key] = field(about, key);
        }
      }

      const avatar = field(field(field(about, "avatar"), "ref"), "$link");

      if (typeof avatar === "string") {
        view["avatar"] = avatar;
      }

      const policy = field(
        this.record(meta, collection("config"), "self"),
        "joinPolicy"
      );

      if (policy !== undefined) {
        view["joinPolicy"] = policy;
      }
    }

    if (readsMembers) {
      view["rules"] = this.#rules(group);

      const labels = field(
        field(this.record(members, collection("labeler"), "self"), "policies"),
        "labelValueDefinitions"
      );

      view["labels"] = Array.isArray(labels) ? labels : [];
    }

    const member = roles.length > 0;
    const standing: Record<string, unknown> = {
      member,
      roles: objects("role", roles),
      actions
    };

    if (member) {
      standing["accepted"] = this.#accepted(group, viewer);
      standing["grantable"] = grantable(granted, roles, group);
      standing["labelSpaces"] = this.#spaces
        .uris()
        .filter((uri) => {
          const policy = this.policy(uri);

          return (
            policy !== undefined &&
            labelWritesIn(granted, roles, policy).has("create")
          );
        })
        .map((space) => ({ space }));
    }

    const asked = this.#spaces.asked(viewer);

    if (asked !== undefined && !member) {
      standing["request"] = requestView(asked);
    }

    view["viewer"] = standing;

    if (!readsMembers) {
      return { group: view };
    }

    view["memberCount"] = this.#rosterCount(group);

    return {
      group: view,
      roles: this.records(members, collection("role")).map(([key, role]) => ({
        key,
        ...Object.fromEntries(
          [
            ["displayName", "name"],
            ["description", "description"],
            ["bot", "bot"],
            ["default", "default"]
          ].flatMap(([from = "", to = ""]) =>
            field(role, from) === undefined ? [] : [[to, field(role, from)]]
          )
        )
      })),
      bindings: granted.map((grant) => {
        const one = [grant.role];

        return {
          role: grant.role,
          actions: actionsFor(granted, one, group),
          canAssign: objects("role", grant.canAssign),
          repoCollections: objects(
            "collection",
            repoCollectionsFor(granted, one)
          ),
          permissions: grant.permissions.map((scope) => ({
            scope,
            actions: actionsOf([scope], group)
          }))
        };
      }),
      // The meta and members spaces, then the index's in its order, then the group's others: an unlisted one only for whoever reads it.
      spaces: [
        meta,
        members,
        ...this.records(members, collection("space")).map(([, entry]) =>
          String(field(entry, "space"))
        ),
        ...this.#spaces.uris()
      ]
        .filter((uri, index, all) => all.indexOf(uri) === index)
        .filter(
          (uri) =>
            this.policy(uri)?.unlisted !== true || this.#reads(uri, roles)
        )
        .flatMap((uri) => {
          const at = spaceAt(uri);
          const kept = this.spacePolicy(uri);

          // Its policy only if it is the host's own, which the view's lexicon describes, as the reference shows it.
          return at === undefined || kept === undefined
            ? []
            : [
                {
                  uri,
                  spaceType: at.spaceType,
                  ...(this.#reads(uri, roles) &&
                    kept.kind === "group" && { policy: kept.policy })
                }
              ];
        }),
      ...(actions.includes("admit") && {
        joinRequests: this.#spaces.asking(undefined, 100).map(requestView)
      })
    };
  }

  /** A group as a list of someone's shows it, to `viewer`, a member: its name and picture as they may read them, and how many are in it. */
  basic(viewer: string): Record<string, unknown> {
    const { did: group, handle } = this.#group();
    const view: Record<string, unknown> = {
      did: group,
      handle,
      address: handle
    };
    const meta = metaSpace(group);

    if (this.#reads(meta, this.roles(group, viewer))) {
      const about = this.record(meta, collection("about"), "self");
      const name = field(about, "displayName");
      const avatar = field(field(field(about, "avatar"), "ref"), "$link");

      if (name !== undefined) {
        view["displayName"] = name;
      }

      if (typeof avatar === "string") {
        view["avatar"] = avatar;
      }
    }

    view["memberCount"] = this.#rosterCount(group);

    return view;
  }

  /**
   * The group's roster after `after` (a membership's key), each member's DID, roles and whether they have confirmed, in key order, for `viewer`, who must read its members space, while the group is active: those who have confirmed, as the spec's record table has a confirmation gate whether its member appears in the roster; and to a viewer whose roles may change or end memberships (`role.assign`, `eject`), those who haven't too, so they can act on them.
   */
  members(
    viewer: string,
    after: string
  ): Array<{ did: string; roles: string[]; accepted: boolean }> {
    const group = this.#active();
    const space = membersSpace(group);
    const roles = this.roles(group, viewer);

    if (!this.#reads(space, roles)) {
      throw forbidden("only those who may read its members space see them");
    }

    const actions = actionsFor(this.grants(group), roles, group);
    const manages =
      actions.includes("role.assign") || actions.includes("eject");
    const confirmed = this.#confirmed(group);

    return this.records(space, collection("membership"))
      .filter(([rkey]) => rkey > after)
      .map(([rkey, membership]) => ({
        did: rkeyDid(rkey),
        roles: rolesOf(membership),
        accepted: confirmed.has(rkeyDid(rkey))
      }))
      .filter(({ accepted }) => accepted || manages);
  }
}
