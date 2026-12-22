/**
 * The host's index of its groups' spaces, in the group's object's SQLite, as the reference group host keeps one (`store.rs`): a copy of what each repo in a space's writer set holds there, wherever the repo is, so the host can answer for the whole space (`src/space-records.ts`) to whoever its policy lets read. It holds copies, and never decides who sees them.
 */
import { LtHash } from "@atcute/space/lthash";
import { blob, integer, text } from "./sql";

const SCHEMA = `
  CREATE TABLE IF NOT EXISTS index_repo (
    space TEXT NOT NULL,
    did TEXT NOT NULL,
    rev TEXT NOT NULL,
    state BLOB NOT NULL,
    PRIMARY KEY (space, did)
  );
  CREATE TABLE IF NOT EXISTS index_record (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    space TEXT NOT NULL,
    did TEXT NOT NULL,
    collection TEXT NOT NULL,
    rkey TEXT NOT NULL,
    cid TEXT NOT NULL,
    value BLOB NOT NULL,
    indexed_at INTEGER NOT NULL,
    UNIQUE (space, did, collection, rkey)
  );
  CREATE INDEX IF NOT EXISTS index_record_newest ON index_record (space, seq);
`;

/** Where the index is in a repo: its revision, and its set hash's state there, to read on from. */
export interface IndexHead {
  readonly rev: string;
  readonly state: Uint8Array;
}

/** A record as the index holds it: its place in the order they came, and when it came, in milliseconds since the epoch. */
export interface Indexed {
  readonly seq: number;
  readonly did: string;
  readonly collection: string;
  readonly rkey: string;
  readonly cid: string;
  readonly bytes: Uint8Array;
  readonly indexedAt: number;
}

/** What a read of a repo found: what each path it names holds now, `undefined` for nothing; every path the repo has, if it was read `whole`. */
export interface Found {
  readonly head: IndexHead;
  readonly whole: boolean;
  readonly changes: ReadonlyArray<{
    readonly collection: string;
    readonly rkey: string;
    readonly put:
      | { readonly cid: string; readonly bytes: Uint8Array }
      | undefined;
  }>;
}

const indexed = (row: Record<string, SqlStorageValue>): Indexed => ({
  seq: integer(row["seq"]),
  did: text(row["did"]),
  collection: text(row["collection"]),
  rkey: text(row["rkey"]),
  cid: text(row["cid"]),
  bytes: blob(row["value"]),
  indexedAt: integer(row["indexed_at"])
});

export class SpaceIndex {
  readonly #sql: SqlStorage;

  constructor(sql: SqlStorage) {
    this.#sql = sql;
    sql.exec(SCHEMA);
  }

  /** Where the index is in `did`'s repo in `space`, if it has read it. */
  head(space: string, did: string): IndexHead | undefined {
    const [row] = this.#sql
      .exec(
        "SELECT rev, state FROM index_repo WHERE space = ? AND did = ?",
        space,
        did
      )
      .toArray();

    return row === undefined
      ? undefined
      : { rev: text(row["rev"]), state: blob(row["state"]) };
  }

  /** Whether the index holds `did`'s repo in `space` as its digest `data` has it. */
  holds(space: string, did: string, data: Uint8Array): boolean {
    const head = this.head(space, did);

    return (
      head !== undefined && LtHash.fromState(head.state).matchesDigest(data)
    );
  }

  /** Keeps what a read of `did`'s repo in `space` found, at `now`. A record found as it was keeps its place and when it came: newest first is by when each came, not when it was last read. */
  keep(space: string, did: string, found: Found, now: number): void {
    const held = new Map(
      this.#sql
        .exec(
          "SELECT collection, rkey, cid FROM index_record WHERE space = ? AND did = ?",
          space,
          did
        )
        .toArray()
        .map((row) => [
          `${text(row["collection"])}/${text(row["rkey"])}`,
          text(row["cid"])
        ])
    );
    const drop = (path: string): void => {
      const [collection = "", rkey = ""] = path.split("/");

      this.#sql.exec(
        "DELETE FROM index_record WHERE space = ? AND did = ? AND collection = ? AND rkey = ?",
        space,
        did,
        collection,
        rkey
      );
    };

    for (const { collection, rkey, put } of found.changes) {
      const path = `${collection}/${rkey}`;
      const was = held.get(path);

      held.delete(path);

      if (was !== undefined && was === put?.cid) {
        continue;
      }

      drop(path);

      if (put !== undefined) {
        this.#sql.exec(
          "INSERT INTO index_record (space, did, collection, rkey, cid, value, indexed_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
          space,
          did,
          collection,
          rkey,
          put.cid,
          put.bytes,
          now
        );
      }
    }

    // What the repo, read whole, has no more.
    if (found.whole) {
      for (const path of held.keys()) {
        drop(path);
      }
    }

    this.#sql.exec(
      "INSERT OR REPLACE INTO index_repo (space, did, rev, state) VALUES (?, ?, ?, ?)",
      space,
      did,
      found.head.rev,
      found.head.state
    );
  }

  /** Forgets what the index holds of `space`, or of `did`'s repo there alone. */
  forget(space: string, did?: string): void {
    for (const table of ["index_repo", "index_record"]) {
      this.#sql.exec(
        `DELETE FROM ${table} WHERE space = ? AND (? IS NULL OR did = ?)`,
        space,
        did ?? null,
        did ?? null
      );
    }
  }

  /** Forgets every space: the group is gone. */
  forgetAll(): void {
    this.#sql.exec("DELETE FROM index_repo");
    this.#sql.exec("DELETE FROM index_record");
  }

  /** `did`'s record at `collection/rkey` in `space`. */
  record(
    space: string,
    did: string,
    collection: string,
    rkey: string
  ): Indexed | undefined {
    const [row] = this.#sql
      .exec(
        "SELECT * FROM index_record WHERE space = ? AND did = ? AND collection = ? AND rkey = ?",
        space,
        did,
        collection,
        rkey
      )
      .toArray();

    return row === undefined ? undefined : indexed(row);
  }

  /** The records in `space`, of `collection` if one is named, newest first, those before `before` (a `seq`), read as they are taken. */
  *newest(
    space: string,
    collection: string | undefined,
    before: number | undefined
  ): Generator<Indexed> {
    for (const row of this.#sql.exec(
      "SELECT * FROM index_record WHERE space = ? AND (? IS NULL OR collection = ?) AND seq < ? ORDER BY seq DESC",
      space,
      collection ?? null,
      collection ?? null,
      before ?? Number.MAX_SAFE_INTEGER
    )) {
      yield indexed(row);
    }
  }
}
