/**
 * The firehose's events and frames, as `com.atproto.sync.subscribeRepos` carries them: a header (`op` 1 and the event's `t`) then its body, both DRISL; a refusal, a header of `op` -1 and an error body.
 *
 * The event shapes and framing are adapted from Cirrus's `packages/pds/src/repo/sequencer.ts` and `firehose.ts` (https://github.com/ascorbic/cirrus, MIT, © Matt Kane). Changed here: a group's Durable Object makes an event's body, without its `seq`, and the host's sequences it, so the body is kept as bytes and given its `seq` as it is framed, as the reference group host frames it.
 */
import {
  decode,
  encode,
  isCidLink,
  type Bytes,
  type CidLink
} from "@atcute/cbor";
import { concat } from "@atcute/uint8array";

/** The kinds of event this host sends. */
export type Kind = "#identity" | "#account" | "#commit";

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
  if (kind !== "#identity" && kind !== "#account" && kind !== "#commit") {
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

export const accountEvent = (did: string, time: string): Unsequenced => ({
  kind: "#account",
  body: encode({ did, active: true, time } satisfies AccountBody)
});

export const commitEvent = (body: CommitBody): Unsequenced => ({
  kind: "#commit",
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

/** The head a `#commit`'s body moves its repo to. */
export const commitHead = (body: Uint8Array): { cid: string; rev: string } => {
  const decoded: unknown = decode(body);
  const fields = new Map<string, unknown>(
    typeof decoded === "object" && decoded !== null
      ? Object.entries(decoded)
      : []
  );
  const commit = fields.get("commit");
  const rev = fields.get("rev");

  if (!isCidLink(commit) || typeof rev !== "string") {
    throw new TypeError("a #commit names its commit and rev");
  }

  return { cid: commit.$link, rev };
};

/** A refusal's frame. */
export const errorFrame = (
  error: string,
  message: string
): Uint8Array<ArrayBuffer> =>
  concat([encode({ op: -1 }), encode({ error, message })]);
