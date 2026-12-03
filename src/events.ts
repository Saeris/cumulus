/**
 * The firehose's events and frames, as `com.atproto.sync.subscribeRepos` carries them: a header (`op` 1 and the event's `t`) then its body, both DRISL; a refusal, a header of `op` -1 and an error body.
 *
 * A group's object hands the host one more kind of entry through the same outbox, which is not an event and goes on no firehose: `member`, someone holding a membership of the group or no longer, which the host keeps in its index of who is in which group. It is handed over as the events are, so the index loses none and holds none twice.
 *
 * The event shapes and framing are adapted from Cirrus's `packages/pds/src/repo/sequencer.ts` and `firehose.ts` (https://github.com/ascorbic/cirrus, MIT, © Matt Kane). Changed here: a group's Durable Object makes an event's body, without its `seq`, and the host's sequences it, so the body is kept as bytes and given its `seq` as it is framed, as the reference group host frames it.
 */
import { fromUint8Array } from "@atcute/car";
import {
  decode,
  encode,
  fromBytes,
  isBytes,
  isCidLink,
  type Bytes,
  type CidLink
} from "@atcute/cbor";
import { concat } from "@atcute/uint8array";

/** The kinds of event this host sends, and `member`, an entry of its index of members, which it doesn't. */
export type Kind =
  | "#identity"
  | "#account"
  | "#commit"
  | "#sync"
  | "member"
  | "invite";

/** An op of a `#commit`: what changed at `path`. */
export interface RepoOp {
  readonly action: "create" | "update" | "delete";
  readonly path: string;
  readonly cid: CidLink | null;
  readonly prev?: CidLink;
}

export interface IdentityBody {
  readonly did: string;
  readonly handle?: string;
  readonly time: string;
}

export interface AccountBody {
  readonly did: string;
  readonly active: boolean;
  readonly status?: string;
  readonly time: string;
}

export interface CommitBody {
  readonly repo: string;
  readonly commit: CidLink;
  readonly rev: string;
  readonly since: string | null;
  /** A CAR of the commit and every block a reader needs to check it against the repo before it. */
  readonly blocks: Bytes;
  readonly ops: readonly RepoOp[];
  readonly blobs: readonly CidLink[];
  /** The MST root before the commit; none for a repo's first. */
  readonly prevData?: CidLink;
  readonly rebase: false;
  readonly tooBig: false;
  readonly time: string;
}

/** `kind` as one of the kinds this host sends. */
export const kindOf = (kind: string): Kind => {
  if (
    kind !== "#identity" &&
    kind !== "#account" &&
    kind !== "#commit" &&
    kind !== "#sync" &&
    kind !== "member" &&
    kind !== "invite"
  ) {
    throw new TypeError(`no event is ${kind}`);
  }

  return kind;
};

/** An event made, not yet sequenced: its kind, and its body without `seq`, as DRISL. */
export interface Unsequenced {
  readonly kind: Kind;
  readonly body: Uint8Array<ArrayBuffer>;
}

export const identityEvent = (
  did: string,
  handle: string,
  time: string
): Unsequenced => ({
  kind: "#identity",
  body: encode({ did, handle, time } satisfies IdentityBody)
});

/** An account's status: active with none, or not, saying why (`takendown`, `deactivated`, `deleted`). */
export const accountEvent = (
  did: string,
  time: string,
  status?: "takendown" | "deactivated" | "deleted"
): Unsequenced => ({
  kind: "#account",
  body: encode(
    (status === undefined
      ? { did, active: true, time }
      : { did, active: false, status, time }) satisfies AccountBody
  )
});

/** Someone holding a membership of the group, or no longer: an entry of the host's index of members. */
export interface MemberBody {
  readonly member: string;
  readonly held: boolean;
}

export const memberEntry = (member: string, held: boolean): Unsequenced => ({
  kind: "member",
  body: encode({ member, held } satisfies MemberBody)
});

/** Someone the group has invited, whose invite waits, or no longer: an entry of the host's index of invites, which `getActorInvites` reads. */
export interface InviteBody {
  readonly invitee: string;
  readonly held: boolean;
}

export const inviteEntry = (invitee: string, held: boolean): Unsequenced => ({
  kind: "invite",
  body: encode({ invitee, held } satisfies InviteBody)
});

/** A body's fields, as a map of what it holds. */
const fields = (body: Uint8Array): Map<string, unknown> => {
  const decoded: unknown = decode(body);

  return new Map<string, unknown>(
    typeof decoded === "object" && decoded !== null
      ? Object.entries(decoded)
      : []
  );
};

/** What a `member` entry says. */
export const memberOf = (body: Uint8Array): MemberBody => {
  const read = fields(body);
  const member = read.get("member");
  const held = read.get("held");

  if (typeof member !== "string" || typeof held !== "boolean") {
    throw new TypeError("a member entry names its member and whether held");
  }

  return { member, held };
};

/** What an `invite` entry says. */
export const inviteOf = (body: Uint8Array): InviteBody => {
  const read = fields(body);
  const invitee = read.get("invitee");
  const held = read.get("held");

  if (typeof invitee !== "string" || typeof held !== "boolean") {
    throw new TypeError("an invite entry names its invitee and whether held");
  }

  return { invitee, held };
};

/** The status an `#account` event moves its account to: `active`, or the status it names. */
export const accountStatus = (body: Uint8Array): string => {
  const read = fields(body);
  const status = read.get("status");

  return read.get("active") === true
    ? "active"
    : typeof status === "string"
      ? status
      : "deactivated";
};

export const commitEvent = (body: CommitBody): Unsequenced => ({
  kind: "#commit",
  body: encode(body)
});

export interface SyncBody {
  readonly did: string;
  readonly rev: string;
  /** A CAR of the repo's commit alone, rooted at it: where a reader starts the repo over from. */
  readonly blocks: Bytes;
  readonly time: string;
}

/** A repo's state declared whole, as a PDS declares an account's arriving from another host when it switches it on: its commit, at its revision, for readers to take as the repo's from here on. */
export const syncEvent = (body: SyncBody): Unsequenced => ({
  kind: "#sync",
  body: encode(body)
});

/** An event's frame: its header, then its body with its `seq`. */
export const frame = (
  kind: string,
  seq: number,
  body: Uint8Array
): Uint8Array<ArrayBuffer> => {
  const decoded: unknown = decode(body);

  if (typeof decoded !== "object" || decoded === null) {
    throw new TypeError("an event's body is a map");
  }

  return concat([encode({ op: 1, t: kind }), encode({ ...decoded, seq })]);
};

/** The head a `#commit`'s body moves its repo to, or a `#sync`'s, whose commit is its CAR's root. */
export const commitHead = (body: Uint8Array): { cid: string; rev: string } => {
  const read = fields(body);
  const blocks = read.get("blocks");
  const commit =
    read.get("commit") ??
    (isBytes(blocks) ? fromUint8Array(fromBytes(blocks)).roots[0] : undefined);
  const rev = read.get("rev");

  if (!isCidLink(commit) || typeof rev !== "string") {
    throw new TypeError("a #commit or #sync names its commit and rev");
  }

  return { cid: commit.$link, rev };
};

/** A refusal's frame. */
export const errorFrame = (
  error: string,
  message: string
): Uint8Array<ArrayBuffer> =>
  concat([encode({ op: -1 }), encode({ error, message })]);
