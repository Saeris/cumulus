/**
 * The spaces a group hosts as their authority, and its own repo in each (and in a space elsewhere it writes in: an invitee's inbox), in its Durable Object's SQLite, as the reference group host keeps them (`space.rs`, `authority.rs`, `store.rs`): each space's policy, of a kind `src/core/space-policy.ts` names, and a memberspace's member list; the group's records there, with the op log of each revision and the repo's digest, an unsigned LtHash set hash of its records (`@atcute/space`) rather than a signed tree; the writer set, each repo written in the space by its digest as its host last told it; and the requests waiting to join.
 *
 * Who may write here, and what a write means, are the group's object's to ask before it writes: this keeps what it is told to.
 */
import { toBase64 } from "@atcute/multibase";
import { EMPTY_SPACE_REPO_HASH, LtHash } from "@atcute/space/lthash";
import { MAX_RECORD_SIZE } from "@atcute/space/repo";
import type { BlobRow } from "./blobs";
import { didRkey } from "./core/member-writes";
import { POLICY, spaceAt } from "./core/rbac";
import { nextRev, type BlobKeeper } from "./repo/engine";
import { checkPath, encodeRecord, type Made, type Write } from "./repo/records";
import { MEMBER, PERSONAL } from "./core/space-policy";
import { SpaceIndex, type Found } from "./space-index";
import { blob, integer, text } from "./sql";
import { invalid, XrpcError } from "./core/xrpc-error";

/** The table of spaces, as `name`: each one's policy, as JSON, of one of the kinds `src/core/space-policy.ts` keeps, by its `$type`. */
const spaceTable = (name: string): string => `
  CREATE TABLE IF NOT EXISTS ${name} (
    uri TEXT PRIMARY KEY,
    policy TEXT NOT NULL CHECK (json_extract(policy, '$."$type"') IN ('${POLICY}', '${PERSONAL}', '${MEMBER}')),
    created_at TEXT NOT NULL
  );
`;

/** The table of spaces as it was kept before its policies' kinds were checked, when every one was this host's own: made again as `spaceTable` has it. */
const SPACE_KINDS = `
  DROP TABLE IF EXISTS space_kinds;
  ${spaceTable("space_kinds")}
  INSERT INTO space_kinds (uri, policy, created_at) SELECT uri, policy, created_at FROM space;
  DROP TABLE space;
  ALTER TABLE space_kinds RENAME TO space;
`;

/**
 * The table of writer sets, as `name`. A repo written in a space is in one of four states there:
 *
 * - `listed`: in the set, as `listWriters` and the space's syncers have it.
 * - `held`: written there still, and read by the index for the group's moderators, but its account taken down by the group (`Group.#hold`), so given as taken out.
 * - `unheard`: held from its first write there, so named to nobody: it has no revision of the space's (`''`), and is in no list of its changes.
 * - `removed`: taken out of the set, until it writes there again.
 */
const writerTable = (name: string): string => `
  CREATE TABLE IF NOT EXISTS ${name} (
    space TEXT NOT NULL,
    did TEXT NOT NULL,
    repo_rev TEXT NOT NULL,
    data BLOB NOT NULL,
    space_rev TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('listed', 'held', 'unheard', 'removed')),
    PRIMARY KEY (space, did),
    CHECK ((space_rev = '') = (state = 'unheard'))
  );
`;

const WRITER_INDEX =
  "CREATE INDEX IF NOT EXISTS space_writer_rev ON space_writer (space, space_rev);";

/** The table of writer sets as it was kept before any writer was held out of one, each in it or removed: made again as `writerTable` has it. */
const WRITER_STATES = `
  DROP TABLE IF EXISTS writer_states;
  ${writerTable("writer_states")}
  INSERT INTO writer_states (space, did, repo_rev, data, space_rev, state) SELECT space, did, repo_rev, data, space_rev, CASE removed WHEN 0 THEN 'listed' ELSE 'removed' END FROM space_writer;
  DROP TABLE space_writer;
  ALTER TABLE writer_states RENAME TO space_writer;
  ${WRITER_INDEX}
`;

export const SCHEMA = `
  ${spaceTable("space")}
  CREATE TABLE IF NOT EXISTS space_member (
    space TEXT NOT NULL,
    did TEXT NOT NULL,
    reads INTEGER NOT NULL CHECK (reads IN (0, 1)),
    writes INTEGER NOT NULL CHECK (writes IN (0, 1)),
    PRIMARY KEY (space, did)
  );
  CREATE TABLE IF NOT EXISTS space_repo (
    space TEXT PRIMARY KEY,
    rev TEXT NOT NULL,
    state BLOB NOT NULL
  );
  CREATE TABLE IF NOT EXISTS space_record (
    space TEXT NOT NULL,
    collection TEXT NOT NULL,
    rkey TEXT NOT NULL,
    cid TEXT NOT NULL,
    value BLOB NOT NULL,
    rev TEXT NOT NULL,
    PRIMARY KEY (space, collection, rkey)
  );
  CREATE TABLE IF NOT EXISTS space_op (
    space TEXT NOT NULL,
    rev TEXT NOT NULL,
    idx INTEGER NOT NULL,
    collection TEXT NOT NULL,
    rkey TEXT NOT NULL,
    cid TEXT,
    prev TEXT,
    PRIMARY KEY (space, rev, idx)
  );
  ${writerTable("space_writer")}
  ${WRITER_INDEX}
  CREATE TABLE IF NOT EXISTS space_dropped (
    space TEXT PRIMARY KEY,
    space_rev TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS join_request (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    did TEXT NOT NULL UNIQUE,
    message TEXT,
    created_at INTEGER NOT NULL
  );
`;

/** The digest of an empty repo: the commit of a writer that holds nothing. */
export const EMPTY_DIGEST: Uint8Array = EMPTY_SPACE_REPO_HASH;

/** A record of the group's in a space, as kept. */
export interface SpaceRecord {
  readonly rkey: string;
  readonly cid: string;
  readonly bytes: Uint8Array<ArrayBuffer>;
}

export type { Made } from "./repo/records";

/** A change to the group's repo in a space, checked and encoded: what each path holds after it, `undefined` for nothing. */
export interface Prepared {
  readonly space: string;
  /** The writes as they will be made: `put`s resolved, a `put` of what is there left out. */
  readonly made: readonly Made[];
  readonly changes: ReadonlyArray<{
    readonly collection: string;
    readonly rkey: string;
    readonly cid: string | undefined;
    readonly bytes: Uint8Array<ArrayBuffer> | undefined;
  }>;
}

/** The group's repo in a space at a revision: the digest of its records, its commit's `data`. */
export interface SpaceCommit {
  readonly space: string;
  readonly rev: string;
  readonly data: Uint8Array;
}

/** A repo in a space's writer set, as its host last told of it. */
export interface Writer {
  readonly did: string;
  readonly repoRev: string;
  readonly data: Uint8Array;
  readonly spaceRev: string;
  /** Taken out of the set, until it writes again. */
  readonly removed: boolean;
  /** Held out of the set, its account taken down by the group: still written there, but given as taken out. */
  readonly held: boolean;
}

/** A change to a space's writer set, as `listWriters` lists it and a syncer is told it: a repo written at `repoRev` (its digest `data`), or taken out, at the space's revision `spaceRev`, after `prevSpaceRev`. */
export type WriterUpdate =
  | {
      readonly $type: "com.atproto.space.defs#repoWrite";
      readonly repo: string;
      readonly repoRev: string;
      readonly data: { readonly $bytes: string };
      readonly spaceRev: string;
      readonly prevSpaceRev?: string;
    }
  | {
      readonly $type: "com.atproto.space.defs#repoRemoved";
      readonly repo: string;
      readonly spaceRev: string;
      readonly prevSpaceRev?: string;
    };

/** Hears of a change to a space's writer set: `did`'s place in it, `update` as its syncers are to be told it, or `undefined` for a write of one held out of it, which they are not. */
export type WriterChange = (
  space: string,
  did: string,
  update: WriterUpdate | undefined
) => void;

/** A writer, as `listWriters` lists it. */
export const writerUpdate = (
  writer: Writer,
  prev: string | undefined
): WriterUpdate =>
  writer.removed || writer.held
    ? {
        $type: "com.atproto.space.defs#repoRemoved",
        repo: writer.did,
        spaceRev: writer.spaceRev,
        ...(prev !== undefined && { prevSpaceRev: prev })
      }
    : {
        $type: "com.atproto.space.defs#repoWrite",
        repo: writer.did,
        repoRev: writer.repoRev,
        data: { $bytes: toBase64(writer.data) },
        spaceRev: writer.spaceRev,
        ...(prev !== undefined && { prevSpaceRev: prev })
      };

/** An op of the group's repo in a space, as `listRepoOps` lists it. */
export interface SpaceOp {
  readonly rev: string;
  readonly idx: number;
  readonly collection: string;
  readonly rkey: string;
  readonly cid: string | null;
  readonly prev: string | null;
  /** The record it put, while the record there is still that one. */
  readonly bytes?: Uint8Array<ArrayBuffer>;
}

/** A member of a memberspace's list, and what it lets them do there. */
export interface SpaceMember {
  readonly did: string;
  readonly read: boolean;
  readonly write: boolean;
}

/** A request to join, waiting. */
export interface JoinRequest {
  readonly seq: number;
  readonly did: string;
  readonly message?: string;
  /** In milliseconds since the epoch. */
  readonly createdAt: number;
}

/** A record's element of its repo's set hash: its path and its CID. */
const element = (collection: string, rkey: string, cid: string): string =>
  `${collection}/${rkey}/${cid}`;

const bytesEqual = (a: Uint8Array, b: Uint8Array): boolean =>
  a.length === b.length && a.every((byte, index) => byte === b[index]);

/** Whether `data`, a writer's digest, says their repo holds something. */
export const holdsAnything = (data: Uint8Array): boolean =>
  !bytesEqual(data, EMPTY_DIGEST);

const writerOf = (row: Record<string, SqlStorageValue>): Writer => ({
  did: text(row["did"]),
  repoRev: text(row["repo_rev"]),
  data: blob(row["data"]),
  spaceRev: text(row["space_rev"]),
  removed: text(row["state"]) === "removed",
  held: ["held", "unheard"].includes(text(row["state"]))
});

const memberOf = (row: Record<string, SqlStorageValue>): SpaceMember => ({
  did: text(row["did"]),
  read: integer(row["reads"]) === 1,
  write: integer(row["writes"]) === 1
});

const joinRequest = (row: Record<string, SqlStorageValue>): JoinRequest => {
  const message = row["message"];

  return {
    seq: integer(row["seq"]),
    did: text(row["did"]),
    ...(typeof message === "string" && { message }),
    createdAt: integer(row["created_at"])
  };
};

export class Spaces {
  readonly #sql: SqlStorage;
  readonly #blobs: BlobKeeper;
  readonly #changed: WriterChange;
  /** What each repo in a space's writer set holds there, as last read: a repo's goes with its place in the set, a space's with the space. */
  readonly index: SpaceIndex;
  /** Whether the writer sets here were just made again from before any writer was held out of one, so those the group has taken down are yet to be. */
  readonly broughtUp: boolean;

  /** `changed` hears of each change to a space's writer set, in the transaction that makes it, as `listWriters` lists it. */
  constructor(sql: SqlStorage, blobs: BlobKeeper, changed: WriterChange) {
    this.#sql = sql;
    this.#blobs = blobs;
    this.#changed = changed;
    this.index = new SpaceIndex(sql);
    sql.exec(SCHEMA);

    const [space] = sql
      .exec(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'space'"
      )
      .toArray();

    if (!text(space?.["sql"]).includes("json_extract")) {
      sql.exec(SPACE_KINDS);
    }

    const [writer] = sql
      .exec(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'space_writer'"
      )
      .toArray();

    this.broughtUp = !text(writer?.["sql"]).includes("unheard");

    if (this.broughtUp) {
      sql.exec(WRITER_STATES);
    }
  }

  /** The blob `cid`, uploaded here, whether or not a record references it yet. */
  uploaded(cid: string): BlobRow | undefined {
    return this.#blobs.uploaded(cid);
  }

  /** Makes the space at `uri` under `policy`: refused if it is one already. */
  create(uri: string, policy: unknown): void {
    if (this.policy(uri) !== undefined) {
      throw new XrpcError(400, "SpaceAlreadyExists", `${uri} exists`);
    }

    this.#sql.exec(
      "INSERT INTO space (uri, policy, created_at) VALUES (?, ?, ?)",
      uri,
      JSON.stringify(policy),
      new Date().toISOString()
    );
  }

  /** Puts the space at `uri` under `policy`. */
  setPolicy(uri: string, policy: unknown): void {
    this.#sql.exec(
      "UPDATE space SET policy = ? WHERE uri = ?",
      JSON.stringify(policy),
      uri
    );
  }

  /** Ends the space at `uri`: its policy and member list, the group's repo there with its ops, its writer set, what the index holds of it, and what its records held of blobs. */
  delete(uri: string): void {
    for (const table of [
      "space_member",
      "space_repo",
      "space_record",
      "space_op",
      "space_writer",
      "space_dropped"
    ]) {
      this.#sql.exec(`DELETE FROM ${table} WHERE space = ?`, uri);
    }

    this.#sql.exec("DELETE FROM space WHERE uri = ?", uri);
    this.index.forget(uri);
    this.#blobs.forgetSpace(uri);
  }

  /** The policy of the space at `uri`, as kept, if it is one here. */
  policy(uri: string): unknown {
    const [row] = this.#sql
      .exec("SELECT policy FROM space WHERE uri = ?", uri)
      .toArray();

    return row === undefined
      ? undefined
      : (JSON.parse(text(row["policy"])) as unknown);
  }

  /** What the member list of the memberspace at `space` lets `did` do there, if it names them. */
  member(space: string, did: string): SpaceMember | undefined {
    const [row] = this.#sql
      .exec(
        "SELECT did, reads, writes FROM space_member WHERE space = ? AND did = ?",
        space,
        did
      )
      .toArray();

    return row === undefined ? undefined : memberOf(row);
  }

  /** A page of the member list of the memberspace at `space`, in DID order, those after `after`. */
  members(space: string, after: string, limit: number): SpaceMember[] {
    return this.#sql
      .exec(
        "SELECT did, reads, writes FROM space_member WHERE space = ? AND did > ? ORDER BY did LIMIT ?",
        space,
        after,
        limit
      )
      .toArray()
      .map(memberOf);
  }

  /** Puts `did` on the member list of the memberspace at `space`, or replaces what it let them do. */
  putMember(space: string, did: string, read: boolean, write: boolean): void {
    this.#sql.exec(
      "INSERT OR REPLACE INTO space_member (space, did, reads, writes) VALUES (?, ?, ?, ?)",
      space,
      did,
      read ? 1 : 0,
      write ? 1 : 0
    );
  }

  /** Takes `did` off the member list of the memberspace at `space`: whether they were on it. */
  removeMember(space: string, did: string): boolean {
    return (
      this.#sql.exec(
        "DELETE FROM space_member WHERE space = ? AND did = ?",
        space,
        did
      ).rowsWritten > 0
    );
  }

  /** Forgets the member list of the space at `space`, as a space put under another kind of policy does. */
  removeMembers(space: string): void {
    this.#sql.exec("DELETE FROM space_member WHERE space = ?", space);
  }

  /** Every space here, by URI. */
  uris(): string[] {
    return this.#sql
      .exec("SELECT uri FROM space ORDER BY uri")
      .toArray()
      .map((row) => text(row["uri"]));
  }

  /** The group's record at `collection/rkey` in `space`. */
  record(
    space: string,
    collection: string,
    rkey: string
  ): { cid: string; bytes: Uint8Array<ArrayBuffer> } | undefined {
    const [row] = this.#sql
      .exec(
        "SELECT cid, value FROM space_record WHERE space = ? AND collection = ? AND rkey = ?",
        space,
        collection,
        rkey
      )
      .toArray();

    return row === undefined
      ? undefined
      : { cid: text(row["cid"]), bytes: blob(row["value"]) };
  }

  /** Every record of `collection` the group has in `space`, in key order. */
  records(space: string, collection: string): SpaceRecord[] {
    return this.#sql
      .exec(
        "SELECT rkey, cid, value FROM space_record WHERE space = ? AND collection = ? ORDER BY rkey",
        space,
        collection
      )
      .toArray()
      .map((row) => ({
        rkey: text(row["rkey"]),
        cid: text(row["cid"]),
        bytes: blob(row["value"])
      }));
  }

  /** The group's repo in `space` as it stands: its revision and the digest of its records. */
  head(space: string): SpaceCommit | undefined {
    const [row] = this.#sql
      .exec("SELECT rev, state FROM space_repo WHERE space = ?", space)
      .toArray();

    return row === undefined
      ? undefined
      : {
          space,
          rev: text(row["rev"]),
          data: new LtHash(blob(row["state"])).digestSync()
        };
  }

  /**
   * `writes` to the group's repo in `space`, checked against what is there as the writes before each leave it, and encoded: a `put` made a create or an update, or left out if it puts what is there. A create needs its path free (`RecordAlreadyExists`), an update or a delete a record there (`RecordNotFound`), as the spaces' lexicons name them, and a record its collection's `$type`, only the data model's values and at most 1 MiB of DRISL, as atproto's PDS keeps one; a record may reference no blob, as no route uploads one yet.
   *
   * The space is one of the group's own unless `elsewhere`: a space someone else is the authority of (an invitee's inbox), where the group keeps only its own repo, and whose policy is not the group's to know.
   */
  async prepare(
    space: string,
    writes: readonly Write[],
    elsewhere = false
  ): Promise<Prepared> {
    if (!elsewhere && this.policy(space) === undefined) {
      throw new XrpcError(400, "SpaceNotFound", "space not found");
    }

    const at = new Map<string, string | undefined>();
    const cidAt = (collection: string, rkey: string): string | undefined => {
      const path = `${collection}/${rkey}`;

      return at.has(path)
        ? at.get(path)
        : this.record(space, collection, rkey)?.cid;
    };
    const made: Made[] = [];
    const changes: Array<Prepared["changes"][number]> = [];

    for (const write of writes) {
      const path = checkPath(write.collection, write.rkey);
      const prev = cidAt(write.collection, write.rkey);

      if (write.action === "create" && prev !== undefined) {
        throw new XrpcError(
          400,
          "RecordAlreadyExists",
          `there is a record already at ${path}`
        );
      }

      if (
        (write.action === "update" || write.action === "delete") &&
        prev === undefined
      ) {
        throw new XrpcError(
          400,
          "RecordNotFound",
          `there is no record at ${path}`
        );
      }

      if (write.action === "delete") {
        at.set(path, undefined);
        made.push(write);
        changes.push({
          collection: write.collection,
          rkey: write.rkey,
          cid: undefined,
          bytes: undefined
        });
        continue;
      }

      this.#blobs.check(spaceAt(space)?.authority ?? "", write.value);

      // oxlint-disable-next-line eslint/no-await-in-loop -- each record is hashed in turn, in the batch's order
      const encoded = await encodeRecord(write.collection, write.value);

      if (encoded.bytes.length > MAX_RECORD_SIZE) {
        throw invalid(
          `Record too large: ${String(encoded.bytes.length)} bytes, max ${String(MAX_RECORD_SIZE)}`
        );
      }

      if (write.action === "put" && prev === encoded.cid) {
        continue;
      }

      at.set(path, encoded.cid);
      made.push({
        action: prev === undefined ? "create" : "update",
        collection: write.collection,
        rkey: write.rkey,
        value: write.value
      });
      changes.push({
        collection: write.collection,
        rkey: write.rkey,
        cid: encoded.cid,
        bytes: encoded.bytes
      });
    }

    return { space, made, changes };
  }

  /**
   * Keeps `prepared` as one revision of the group's repo in its space: its records, its ops, and its set hash and revision moved. Its commit. A `fresh` one starts the repo's op log over, keeping no op from before it nor its own, as clearing a repo does (atproto's `clearRecords`): a syncer asking for ops from before it reads the repo whole. Run in the transaction that keeps whatever the writes mean beside them.
   */
  apply({ space, made, changes }: Prepared, fresh = false): SpaceCommit {
    const [row] = this.#sql
      .exec("SELECT rev, state FROM space_repo WHERE space = ?", space)
      .toArray();
    const hash = new LtHash(row === undefined ? undefined : blob(row["state"]));
    const rev = nextRev(row === undefined ? undefined : text(row["rev"]));

    if (fresh) {
      this.#sql.exec("DELETE FROM space_op WHERE space = ?", space);
    }

    changes.forEach(({ collection, rkey, cid, bytes }, index) => {
      const prev = this.record(space, collection, rkey)?.cid;

      if (prev !== undefined) {
        hash.remove(element(collection, rkey, prev));
      }

      if (cid === undefined || bytes === undefined) {
        this.#sql.exec(
          "DELETE FROM space_record WHERE space = ? AND collection = ? AND rkey = ?",
          space,
          collection,
          rkey
        );
      } else {
        hash.add(element(collection, rkey, cid));
        this.#sql.exec(
          "INSERT OR REPLACE INTO space_record (space, collection, rkey, cid, value, rev) VALUES (?, ?, ?, ?, ?, ?)",
          space,
          collection,
          rkey,
          cid,
          bytes,
          rev
        );
      }

      if (fresh) {
        return;
      }

      this.#sql.exec(
        "INSERT INTO space_op (space, rev, idx, collection, rkey, cid, prev) VALUES (?, ?, ?, ?, ?, ?, ?)",
        space,
        rev,
        index,
        collection,
        rkey,
        cid ?? null,
        prev ?? null
      );
    });

    this.#blobs.referenced(
      space,
      made.map((write) => [
        `${write.collection}/${write.rkey}`,
        write.action === "delete" ? undefined : write.value
      ])
    );
    this.#sql.exec(
      "INSERT OR REPLACE INTO space_repo (space, rev, state) VALUES (?, ?, ?)",
      space,
      rev,
      hash.state()
    );

    return { space, rev, data: hash.digestSync() };
  }

  /** The revision the last change to `space`'s writer set was made at, if any was: one whose writer was dropped since (`drop`) among them, so it never goes back. */
  spaceRev(space: string): string | undefined {
    const [row] = this.#sql
      .exec(
        "SELECT MAX(space_rev) AS rev FROM (SELECT space_rev FROM space_writer WHERE space = ? UNION ALL SELECT space_rev FROM space_dropped WHERE space = ?)",
        space,
        space
      )
      .toArray();
    const last = row?.["rev"];

    return typeof last === "string" && last !== "" ? last : undefined;
  }

  /** The revision after the last a change to `space`'s writer set was made at. */
  #nextSpaceRev(space: string): string {
    return nextRev(this.spaceRev(space));
  }

  /** Tells of the change to `did`'s place in `space`'s writer set just made, after `prev`. */
  #tell(space: string, did: string, prev: string | undefined): void {
    const writer = this.writer(space, did);

    if (writer !== undefined) {
      this.#changed(space, did, writerUpdate(writer, prev));
    }
  }

  /** The repo `did` written in `space` at `repoRev`, its digest `data`: kept in the writer set unless it knows a later revision, or held out of it if it is, or is a new one and `down`. Whether it was kept. */
  recordWriter(
    space: string,
    did: string,
    repoRev: string,
    data: Uint8Array,
    down: () => boolean
  ): boolean {
    const kept = this.writer(space, did);

    if (kept !== undefined && !kept.removed && kept.repoRev >= repoRev) {
      return false;
    }

    if (kept?.removed === false ? kept.held : down()) {
      // Its syncers know it as taken out already, or not at all: so it stays, and nothing is told.
      const spaceRev = kept?.spaceRev ?? "";

      this.#sql.exec(
        "INSERT OR REPLACE INTO space_writer (space, did, repo_rev, data, space_rev, state) VALUES (?, ?, ?, ?, ?, ?)",
        space,
        did,
        repoRev,
        data,
        spaceRev,
        spaceRev === "" ? "unheard" : "held"
      );
      this.#changed(space, did, undefined);

      return true;
    }

    const prev = this.spaceRev(space);

    this.#sql.exec(
      "INSERT OR REPLACE INTO space_writer (space, did, repo_rev, data, space_rev, state) VALUES (?, ?, ?, ?, ?, 'listed')",
      space,
      did,
      repoRev,
      data,
      this.#nextSpaceRev(space)
    );
    this.#tell(space, did, prev);

    return true;
  }

  /** Holds `did`, in `space`'s writer set, out of it if `down`, or lets it back in if not, told as taken out or as it last wrote: nothing, if it is so already or is not in the set. */
  holdWriter(space: string, did: string, down: boolean): void {
    const kept = this.writer(space, did);

    if (kept === undefined || kept.removed || kept.held === down) {
      return;
    }

    const prev = this.spaceRev(space);

    this.#sql.exec(
      "UPDATE space_writer SET state = ?, space_rev = ? WHERE space = ? AND did = ?",
      down ? "held" : "listed",
      this.#nextSpaceRev(space),
      space,
      did
    );
    this.#tell(space, did, prev);
  }

  /** Whether any writer of any space here is held out of its writer set. */
  holding(): boolean {
    return (
      this.#sql
        .exec(
          "SELECT 1 FROM space_writer WHERE state IN ('held', 'unheard') LIMIT 1"
        )
        .toArray().length > 0
    );
  }

  /** Takes `did` out of `space`'s writer set, kept as removed at a revision of its own, until it writes again; one held out of it, which its syncers know as taken out or not at all, at none. Whether it was there. */
  removeWriter(space: string, did: string): boolean {
    const known = this.writer(space, did);

    if (known === undefined || known.removed) {
      return false;
    }

    this.index.forget(space, did);

    if (known.spaceRev === "") {
      this.#sql.exec(
        "DELETE FROM space_writer WHERE space = ? AND did = ?",
        space,
        did
      );

      return true;
    }

    const prev = this.spaceRev(space);

    this.#sql.exec(
      "UPDATE space_writer SET state = 'removed', space_rev = ? WHERE space = ? AND did = ?",
      known.held ? known.spaceRev : this.#nextSpaceRev(space),
      space,
      did
    );

    if (!known.held) {
      this.#tell(space, did, prev);
    }

    return true;
  }

  writer(space: string, did: string): Writer | undefined {
    const [row] = this.#sql
      .exec(
        "SELECT did, repo_rev, data, space_rev, state FROM space_writer WHERE space = ? AND did = ?",
        space,
        did
      )
      .toArray();

    return row === undefined ? undefined : writerOf(row);
  }

  /** A page of `space`'s writer set, removals and those held out among it, in the order of its changes, those after `cursor` (a space revision, or none): one `unheard` has none, so is in no page. */
  writerLog(space: string, cursor: string, limit: number): Writer[] {
    return this.#sql
      .exec(
        "SELECT did, repo_rev, data, space_rev, state FROM space_writer WHERE space = ? AND space_rev > ? ORDER BY space_rev LIMIT ?",
        space,
        cursor,
        limit
      )
      .toArray()
      .map(writerOf);
  }

  /** The ops of the group's repo in `space` after `after` (a revision and an index in it), a page at a time, each with the record it put while it is still the one there. */
  ops(
    space: string,
    after: { rev: string; idx: number },
    limit: number
  ): SpaceOp[] {
    return this.#sql
      .exec(
        "SELECT o.rev, o.idx, o.collection, o.rkey, o.cid, o.prev, r.value FROM space_op o LEFT JOIN space_record r ON r.space = o.space AND r.collection = o.collection AND r.rkey = o.rkey AND r.cid = o.cid WHERE o.space = ? AND (o.rev > ? OR (o.rev = ? AND o.idx > ?)) ORDER BY o.rev, o.idx LIMIT ?",
        space,
        after.rev,
        after.rev,
        after.idx,
        limit
      )
      .toArray()
      .map((row) => {
        const cid = row["cid"];
        const prev = row["prev"];
        const value = row["value"];

        return {
          rev: text(row["rev"]),
          idx: integer(row["idx"]),
          collection: text(row["collection"]),
          rkey: text(row["rkey"]),
          cid: typeof cid === "string" ? cid : null,
          prev: typeof prev === "string" ? prev : null,
          ...(value instanceof ArrayBuffer && { bytes: blob(value) })
        };
      });
  }

  /** Every record the group has in `space`, of every collection, in path order. */
  allRecords(space: string): Array<{
    collection: string;
    rkey: string;
    cid: string;
    bytes: Uint8Array<ArrayBuffer>;
  }> {
    return this.#sql
      .exec(
        "SELECT collection, rkey, cid, value FROM space_record WHERE space = ?",
        space
      )
      .toArray()
      .map((row) => ({
        collection: text(row["collection"]),
        rkey: text(row["rkey"]),
        cid: text(row["cid"]),
        bytes: blob(row["value"])
      }))
      .toSorted((a, b) => {
        const left = `${a.collection}/${a.rkey}`;
        const right = `${b.collection}/${b.rkey}`;

        return left < right ? -1 : left > right ? 1 : 0;
      });
  }

  /** The group's repo in `space`, whole, as the index keeps a repo it read. */
  whole(space: string): Found | undefined {
    const [row] = this.#sql
      .exec("SELECT rev, state FROM space_repo WHERE space = ?", space)
      .toArray();

    return row === undefined
      ? undefined
      : {
          head: { rev: text(row["rev"]), state: blob(row["state"]) },
          whole: true,
          changes: this.allRecords(space).map(
            ({ collection, rkey, cid, bytes }) => ({
              collection,
              rkey,
              put: { cid, bytes }
            })
          )
        };
  }

  /** A page of the group's records in `space`, of `collection` if one is named, in key order, those after `cursor` (a path). */
  listRecords(
    space: string,
    collection: string | undefined,
    cursor: string,
    limit: number
  ): Array<{
    collection: string;
    rkey: string;
    cid: string;
    bytes: Uint8Array<ArrayBuffer>;
  }> {
    return this.#sql
      .exec(
        "SELECT collection, rkey, cid, value FROM space_record WHERE space = ? AND (? IS NULL OR collection = ?) AND collection || '/' || rkey > ? ORDER BY collection || '/' || rkey LIMIT ?",
        space,
        collection ?? null,
        collection ?? null,
        cursor,
        limit
      )
      .toArray()
      .map((row) => ({
        collection: text(row["collection"]),
        rkey: text(row["rkey"]),
        cid: text(row["cid"]),
        bytes: blob(row["value"])
      }));
  }

  /** `space`'s writer set, removals among it, in the order of its changes. */
  writers(space: string): Writer[] {
    return this.#sql
      .exec(
        "SELECT did, repo_rev, data, space_rev, state FROM space_writer WHERE space = ? ORDER BY space_rev",
        space
      )
      .toArray()
      .map(writerOf);
  }

  /** The spaces elsewhere the group has a repo in (an invitee's inbox), by URI: those it writes in but is not the authority of. */
  elsewhere(): string[] {
    return this.#sql
      .exec(
        "SELECT space FROM space_repo WHERE space NOT IN (SELECT uri FROM space) ORDER BY space"
      )
      .toArray()
      .map((row) => text(row["space"]));
  }

  /** Keeps `writers`, a space's writer set as another host exported it, each at the revisions it had there, so the space's syncers read on without waiting for a write: the space made here just now, with none of its own. */
  importWriters(
    space: string,
    writers: ReadonlyArray<{
      did: string;
      repoRev: string;
      data: Uint8Array;
      spaceRev: string;
    }>
  ): void {
    for (const { did, repoRev, data, spaceRev } of writers) {
      this.#sql.exec(
        "INSERT INTO space_writer (space, did, repo_rev, data, space_rev, state) VALUES (?, ?, ?, ?, ?, 'listed')",
        space,
        did,
        repoRev,
        data,
        spaceRev
      );
    }
  }

  /**
   * Keeps `records`, the group's repo in `space` as another host exported it, at the revision `rev` it had there: its records and their CIDs, its set hash, and the blobs they reference, to be uploaded. No op is kept, as an import keeps none: a syncer asking for ops from before it reads the repo whole. Only into a space where the group has no repo yet. Its commit.
   */
  importRepo(
    space: string,
    rev: string,
    records: ReadonlyArray<{
      collection: string;
      rkey: string;
      cid: string;
      bytes: Uint8Array<ArrayBuffer>;
      value: unknown;
    }>
  ): SpaceCommit {
    if (this.head(space) !== undefined) {
      throw invalid(`the group's repo in ${space} is here already`);
    }

    const hash = new LtHash();

    for (const { collection, rkey, cid, bytes } of records) {
      hash.add(element(collection, rkey, cid));
      this.#sql.exec(
        "INSERT INTO space_record (space, collection, rkey, cid, value, rev) VALUES (?, ?, ?, ?, ?, ?)",
        space,
        collection,
        rkey,
        cid,
        bytes,
        rev
      );
    }

    this.#blobs.referenced(
      space,
      records.map(({ collection, rkey, value }) => [
        `${collection}/${rkey}`,
        value
      ])
    );
    this.#sql.exec(
      "INSERT INTO space_repo (space, rev, state) VALUES (?, ?, ?)",
      space,
      rev,
      hash.state()
    );

    return { space, rev, data: hash.digestSync() };
  }

  /** The spaces of `did`'s own the group has a repo in with nothing left in it (their inbox, once an invite to them is taken back). */
  #emptied(did: string): string[] {
    return this.elsewhere().filter(
      (space) =>
        spaceAt(space)?.authority === did && this.allRecords(space).length === 0
    );
  }

  /** The latest revision of what is left here of `did`, neither a member nor a writer now: the ops on the records kept at their DID (their membership, their place in a published member list), their place in a writer set they were taken out of, and the group's empty repos in spaces of theirs. None, if nothing is. */
  leftOf(did: string): string | undefined {
    const revs = [
      ...this.#sql
        .exec(
          "SELECT rev FROM space_op WHERE rkey IN (?, ?) UNION ALL SELECT space_rev AS rev FROM space_writer WHERE did = ? AND state = 'removed'",
          did,
          didRkey(did),
          did
        )
        .toArray()
        .map((row) => text(row["rev"])),
      ...this.#emptied(did).map((space) => this.head(space)?.rev ?? "")
    ];

    return revs.toSorted().at(-1);
  }

  /**
   * Drops what is left here of `did` (`leftOf`) up to the revision `rev`, as atproto lets a host drop it once it has been there to read for three days. The ops go from between those that stay, whose revisions don't change: a syncer that never read them comes to the repo's digest without them, and one that read the first of them and not the last finds its own differs and reads the repo whole, as from a log cut short. The writer set keeps the revision it was at, without whose it was.
   */
  drop(did: string, rev: string): void {
    this.#sql.exec(
      "DELETE FROM space_op WHERE rkey IN (?, ?) AND rev <= ?",
      did,
      didRkey(did),
      rev
    );
    this.#sql.exec(
      "INSERT OR REPLACE INTO space_dropped (space, space_rev) SELECT w.space, MAX(w.space_rev, COALESCE(d.space_rev, '')) FROM space_writer w LEFT JOIN space_dropped d ON d.space = w.space WHERE w.did = ? AND w.state = 'removed' AND w.space_rev <= ?",
      did,
      rev
    );
    this.#sql.exec(
      "DELETE FROM space_writer WHERE did = ? AND state = 'removed' AND space_rev <= ?",
      did,
      rev
    );

    for (const space of this.#emptied(did)) {
      if ((this.head(space)?.rev ?? "") <= rev) {
        this.#sql.exec("DELETE FROM space_op WHERE space = ?", space);
        this.#sql.exec("DELETE FROM space_repo WHERE space = ?", space);
      }
    }
  }

  /** Forgets every space here, what the group wrote in each, their writer sets, and the requests waiting: the group is gone. */
  forget(): void {
    for (const table of [
      "space",
      "space_member",
      "space_repo",
      "space_record",
      "space_op",
      "space_writer",
      "space_dropped",
      "join_request"
    ]) {
      this.#sql.exec(`DELETE FROM ${table}`);
    }

    this.index.forgetAll();
  }

  /** `did`'s request to join, waiting, if they made one. */
  asked(did: string): JoinRequest | undefined {
    const [row] = this.#sql
      .exec(
        "SELECT seq, did, message, created_at FROM join_request WHERE did = ?",
        did
      )
      .toArray();

    return row === undefined ? undefined : joinRequest(row);
  }

  /** Keeps `did`'s request to join, saying `message`. */
  ask(did: string, message: string | undefined, at: number): void {
    this.#sql.exec(
      "INSERT INTO join_request (did, message, created_at) VALUES (?, ?, ?)",
      did,
      message ?? null,
      at
    );
  }

  /** Forgets `did`'s request, decided: whether one was waiting. */
  decide(did: string): boolean {
    return (
      this.#sql.exec("DELETE FROM join_request WHERE did = ?", did)
        .rowsWritten > 0
    );
  }

  /** The requests waiting, newest first, those before `before` (a `seq`). */
  asking(before: number | undefined, limit: number): JoinRequest[] {
    return this.#sql
      .exec(
        "SELECT seq, did, message, created_at FROM join_request WHERE seq < ? ORDER BY seq DESC LIMIT ?",
        before ?? Number.MAX_SAFE_INTEGER,
        limit
      )
      .toArray()
      .map(joinRequest);
  }
}
