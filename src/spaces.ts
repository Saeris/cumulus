/**
 * The spaces a group hosts as their authority, and its own repo in each, in its Durable Object's SQLite, as the reference group host keeps them (`space.rs`, `authority.rs`, `store.rs`): each space's policy; the group's records there, with the op log of each revision and the repo's digest, an unsigned LtHash set hash of its records (`@atproto/space`) rather than a signed tree; the writer set, each repo written in the space by its digest as its host last told it; and the requests waiting to join.
 *
 * Who may write here, and what a write means, are the group's object's to ask before it writes: this keeps what it is told to.
 */
import { LtHash } from "@atproto/space";
import type { BlobRow } from "./blobs";
import { spaceAt } from "./rbac";
import { nextRev, type BlobKeeper } from "./repo/engine";
import { checkPath, encodeRecord, type Made, type Write } from "./repo/records";
import { blob, integer, text } from "./sql";
import { invalid, XrpcError } from "./xrpc";

export const SCHEMA = `
  CREATE TABLE IF NOT EXISTS space (
    uri TEXT PRIMARY KEY,
    policy TEXT NOT NULL,
    created_at TEXT NOT NULL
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
  CREATE TABLE IF NOT EXISTS space_writer (
    space TEXT NOT NULL,
    did TEXT NOT NULL,
    repo_rev TEXT NOT NULL,
    data BLOB NOT NULL,
    space_rev TEXT NOT NULL,
    removed INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (space, did)
  );
  CREATE INDEX IF NOT EXISTS space_writer_rev ON space_writer (space, space_rev);
  CREATE TABLE IF NOT EXISTS join_request (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    did TEXT NOT NULL UNIQUE,
    message TEXT,
    created_at INTEGER NOT NULL
  );
`;

/** The digest of an empty repo: the commit of a writer that holds nothing. */
export const EMPTY_DIGEST: Uint8Array = new LtHash().digest();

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
  readonly removed: boolean;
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
  removed: integer(row["removed"]) === 1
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

  constructor(sql: SqlStorage, blobs: BlobKeeper) {
    this.#sql = sql;
    this.#blobs = blobs;
    sql.exec(SCHEMA);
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

  /** The policy of the space at `uri`, as kept, if it is one here. */
  policy(uri: string): unknown {
    const [row] = this.#sql
      .exec("SELECT policy FROM space WHERE uri = ?", uri)
      .toArray();

    return row === undefined
      ? undefined
      : (JSON.parse(text(row["policy"])) as unknown);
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
          data: new LtHash(blob(row["state"])).digest()
        };
  }

  /**
   * `writes` to the group's repo in `space`, checked against what is there as the writes before each leave it, and encoded: a `put` made a create or an update, or left out if it puts what is there. A create needs its path free, an update or a delete a record there, and a record its collection's `$type` and only the data model's values; a record may reference no blob, as no route uploads one yet.
   */
  async prepare(space: string, writes: readonly Write[]): Promise<Prepared> {
    if (this.policy(space) === undefined) {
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
        throw invalid(`there is a record already at ${path}`);
      }

      if (
        (write.action === "update" || write.action === "delete") &&
        prev === undefined
      ) {
        throw invalid(`there is no record at ${path}`);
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
   * Keeps `prepared` as one revision of the group's repo in its space: its records, its ops, and its set hash and revision moved. Its commit. Run in the transaction that keeps whatever the writes mean beside them.
   */
  apply({ space, made, changes }: Prepared): SpaceCommit {
    const [row] = this.#sql
      .exec("SELECT rev, state FROM space_repo WHERE space = ?", space)
      .toArray();
    const hash = new LtHash(row === undefined ? undefined : blob(row["state"]));
    const rev = nextRev(row === undefined ? undefined : text(row["rev"]));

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

    return { space, rev, data: hash.digest() };
  }

  /** The revision after the last a change to `space`'s writer set was made at. */
  #nextSpaceRev(space: string): string {
    const [row] = this.#sql
      .exec(
        "SELECT MAX(space_rev) AS rev FROM space_writer WHERE space = ?",
        space
      )
      .toArray();
    const last = row?.["rev"];

    return nextRev(typeof last === "string" ? last : undefined);
  }

  /** The repo `did` written in `space` at `repoRev`, its digest `data`: kept in the writer set unless it knows a later revision. Whether it was kept. */
  recordWriter(
    space: string,
    did: string,
    repoRev: string,
    data: Uint8Array
  ): boolean {
    const known = this.writer(space, did);

    if (known !== undefined && !known.removed && known.repoRev >= repoRev) {
      return false;
    }

    this.#sql.exec(
      "INSERT OR REPLACE INTO space_writer (space, did, repo_rev, data, space_rev, removed) VALUES (?, ?, ?, ?, ?, 0)",
      space,
      did,
      repoRev,
      data,
      this.#nextSpaceRev(space)
    );

    return true;
  }

  /** Takes `did` out of `space`'s writer set, kept as removed at a revision of its own, until it writes again. Whether it was there. */
  removeWriter(space: string, did: string): boolean {
    const known = this.writer(space, did);

    if (known === undefined || known.removed) {
      return false;
    }

    this.#sql.exec(
      "UPDATE space_writer SET removed = 1, space_rev = ? WHERE space = ? AND did = ?",
      this.#nextSpaceRev(space),
      space,
      did
    );

    return true;
  }

  writer(space: string, did: string): Writer | undefined {
    const [row] = this.#sql
      .exec(
        "SELECT did, repo_rev, data, space_rev, removed FROM space_writer WHERE space = ? AND did = ?",
        space,
        did
      )
      .toArray();

    return row === undefined ? undefined : writerOf(row);
  }

  /** `space`'s writer set, removals among it, in the order of its changes. */
  writers(space: string): Writer[] {
    return this.#sql
      .exec(
        "SELECT did, repo_rev, data, space_rev, removed FROM space_writer WHERE space = ? ORDER BY space_rev",
        space
      )
      .toArray()
      .map(writerOf);
  }

  /** Forgets every space here, what the group wrote in each, their writer sets, and the requests waiting: the group is gone. */
  forget(): void {
    for (const table of [
      "space",
      "space_repo",
      "space_record",
      "space_op",
      "space_writer",
      "join_request"
    ]) {
      this.#sql.exec(`DELETE FROM ${table}`);
    }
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
