/**
 * A group's blobs, as the reference group host keeps them (`blobs.rs`): each file in R2 (`BLOBS`) under `<did>/<cid>` from the moment it is uploaded, and in the group's object a row saying what it is and whether a record references it yet. An upload is temporary until a write's record references it, which makes it permanent; a write that drops the last reference deletes it; an upload no record took within a day is swept by the object's alarm. Only a blob a record references is served.
 *
 * Which records reference which blob is kept per space (`''` for the public repo), so a blob in a space is never served as a public one.
 */
import { blobRefs } from "./repo/records";
import { integer, text } from "./sql";
import { invalid } from "./core/xrpc-error";

export const BLOBS_SCHEMA = `
  CREATE TABLE IF NOT EXISTS blob (
    cid TEXT PRIMARY KEY,
    mime_type TEXT NOT NULL,
    size INTEGER NOT NULL,
    temporary INTEGER NOT NULL,
    created_at INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS blob_temporary ON blob (temporary, created_at);
  CREATE TABLE IF NOT EXISTS record_blob (
    space TEXT NOT NULL,
    path TEXT NOT NULL,
    cid TEXT NOT NULL,
    PRIMARY KEY (space, path, cid)
  );
  CREATE INDEX IF NOT EXISTS record_blob_cid ON record_blob (cid);
  CREATE TABLE IF NOT EXISTS blob_gone (
    cid TEXT PRIMARY KEY
  );
`;

/** How long an upload waits for a record to reference it. */
export const TEMPORARY_FOR_MS = 24 * 60 * 60 * 1000;

/** The most a blob may be, as `describeServer` says. */
export const BLOB_UPLOAD_LIMIT = 50 * 1024 * 1024;

/** The public repo, as `record_blob` names it. */
export const PUBLIC = "";

/** Where a group's blob is kept in R2. */
export const blobKey = (did: string, cid: string): string => `${did}/${cid}`;

/** The type a file kept as `mimeType` is served as: itself, or as no more than bytes where it is no media type, as one another server named `png` or left unnamed, which a browser would refuse or guess at. */
export const servedAs = (mimeType: string): string =>
  /^[^\s/]+\/[^\s/]/u.test(mimeType) ? mimeType : "application/octet-stream";

/** A blob as kept. */
export interface BlobRow {
  readonly cid: string;
  readonly mimeType: string;
  readonly size: number;
}

export class Blobs {
  readonly #sql: SqlStorage;

  constructor(sql: SqlStorage) {
    this.#sql = sql;
    sql.exec(BLOBS_SCHEMA);
  }

  /** Keeps an upload, temporary unless a record references it already: one imported with a group arriving from another host, whose files come after its records. Its file is owed no deletion, if it was. */
  upload(cid: string, mimeType: string, size: number, now: number): void {
    this.wanted(cid);
    this.#sql.exec(
      "INSERT OR IGNORE INTO blob (cid, mime_type, size, temporary, created_at) VALUES (?, ?, ?, NOT EXISTS (SELECT 1 FROM record_blob WHERE cid = ?), ?)",
      cid,
      mimeType,
      size,
      cid,
      now
    );
  }

  /** The blobs records reference, in any of the group's repos, and how many of them are here: as `checkAccountStatus` counts them. */
  counts(): { expected: number; imported: number } {
    const row = this.#sql
      .exec(
        "SELECT COUNT(DISTINCT r.cid) AS expected, COUNT(DISTINCT b.cid) AS imported FROM record_blob r LEFT JOIN blob b ON b.cid = r.cid"
      )
      .one();

    return {
      expected: integer(row["expected"]),
      imported: integer(row["imported"])
    };
  }

  /** The blobs records reference that were never uploaded here, by CID, those after `cursor`, each with a record referencing it (its space, `''` for the public repo, and path): what a group arriving from another host has still to bring. */
  missing(
    cursor: string,
    limit: number
  ): Array<{ cid: string; space: string; path: string }> {
    return this.#sql
      .exec(
        // SQLite takes a bare column from the row MIN() picks: the space and path of one record.
        "SELECT r.cid, MIN(r.space || ' ' || r.path) AS first, r.space, r.path FROM record_blob r WHERE r.cid > ? AND NOT EXISTS (SELECT 1 FROM blob b WHERE b.cid = r.cid) GROUP BY r.cid ORDER BY r.cid LIMIT ?",
        cursor,
        limit
      )
      .toArray()
      .map((row) => ({
        cid: text(row["cid"]),
        space: text(row["space"]),
        path: text(row["path"])
      }));
  }

  /** The blob `cid`, uploaded here, whether or not a record references it yet. */
  uploaded(cid: string): BlobRow | undefined {
    const [row] = this.#sql
      .exec("SELECT cid, mime_type, size FROM blob WHERE cid = ?", cid)
      .toArray();

    return row === undefined
      ? undefined
      : {
          cid: text(row["cid"]),
          mimeType: text(row["mime_type"]),
          size: integer(row["size"])
        };
  }

  /** Refuses a record whose blobs were not uploaded here. */
  check(did: string, value: unknown): void {
    for (const cid of blobRefs(value)) {
      if (
        this.#sql.exec("SELECT 1 FROM blob WHERE cid = ?", cid).toArray()
          .length === 0
      ) {
        throw invalid(`blob ${cid} was not uploaded to ${did}`);
      }
    }
  }

  /**
   * Keeps what each changed path of `space` references now (`undefined` for a record deleted), the blobs it references made permanent, and those no record references any more deleted, their files owed deletion (`gone`). Run in the transaction that keeps the records.
   */
  referenced(
    space: string,
    changed: Iterable<readonly [path: string, value: unknown]>
  ): void {
    const touched = new Set<string>();

    for (const [path, value] of changed) {
      for (const row of this.#sql.exec(
        "DELETE FROM record_blob WHERE space = ? AND path = ? RETURNING cid",
        space,
        path
      )) {
        touched.add(text(row["cid"]));
      }

      for (const cid of value === undefined ? [] : blobRefs(value)) {
        this.#sql.exec(
          "INSERT OR IGNORE INTO record_blob (space, path, cid) VALUES (?, ?, ?)",
          space,
          path,
          cid
        );
        this.#sql.exec("UPDATE blob SET temporary = 0 WHERE cid = ?", cid);
        touched.delete(cid);
      }
    }

    for (const cid of touched) {
      if (
        this.#sql.exec("SELECT 1 FROM record_blob WHERE cid = ?", cid).toArray()
          .length === 0
      ) {
        this.#drop(cid);
      }
    }
  }

  /** Deletes the blob `cid`, its file owed deletion. */
  #drop(cid: string): void {
    this.#sql.exec("DELETE FROM blob WHERE cid = ?", cid);
    this.#sql.exec("INSERT OR IGNORE INTO blob_gone (cid) VALUES (?)", cid);
  }

  /** The blobs whose files are owed deletion. */
  gone(limit: number): string[] {
    return this.#sql
      .exec("SELECT cid FROM blob_gone LIMIT ?", limit)
      .toArray()
      .map((row) => text(row["cid"]));
  }

  /** Forgets that the files of `cids` were owed deletion: they are deleted. */
  deleted(cids: readonly string[]): void {
    for (const cid of cids) {
      this.#sql.exec("DELETE FROM blob_gone WHERE cid = ?", cid);
    }
  }

  /** The file of `cid` is owed deletion no more, if it was: its bytes are uploaded again. */
  wanted(cid: string): void {
    this.#sql.exec("DELETE FROM blob_gone WHERE cid = ?", cid);
  }

  /** Forgets every record of `space` holding a blob, the space gone: the blobs no record holds any more, deleted. */
  forgetSpace(space: string): void {
    const paths = this.#sql
      .exec("SELECT DISTINCT path FROM record_blob WHERE space = ?", space)
      .toArray()
      .map((row): [string, undefined] => [text(row["path"]), undefined]);

    this.referenced(space, paths);
  }

  /** The blob `cid`, if a record in `space` references it. */
  held(space: string, cid: string): BlobRow | undefined {
    const [row] = this.#sql
      .exec(
        "SELECT b.cid, b.mime_type, b.size FROM blob b JOIN record_blob r ON r.cid = b.cid WHERE r.space = ? AND b.cid = ? AND b.temporary = 0 LIMIT 1",
        space,
        cid
      )
      .toArray();

    return row === undefined
      ? undefined
      : {
          cid: text(row["cid"]),
          mimeType: text(row["mime_type"]),
          size: integer(row["size"])
        };
  }

  /** The records referencing the blob `cid`, uploaded here, each by its space (`''` for the public repo) and path: none for a blob no record has taken yet. */
  holders(cid: string): Array<{ space: string; path: string }> {
    return this.#sql
      .exec(
        "SELECT r.space, r.path FROM record_blob r JOIN blob b ON b.cid = r.cid WHERE r.cid = ? AND b.temporary = 0",
        cid
      )
      .toArray()
      .map((row) => ({ space: text(row["space"]), path: text(row["path"]) }));
  }

  /** The blobs records in `space` reference, by CID, those after `cursor`. */
  list(space: string, cursor: string, limit: number): string[] {
    return this.#sql
      .exec(
        "SELECT DISTINCT cid FROM record_blob WHERE space = ? AND cid > ? ORDER BY cid LIMIT ?",
        space,
        cursor,
        limit
      )
      .toArray()
      .map((row) => text(row["cid"]));
  }

  /** Deletes the uploads no record took before `before`, their files owed deletion. */
  sweep(before: number): void {
    for (const row of this.#sql
      .exec(
        "SELECT cid FROM blob WHERE temporary = 1 AND created_at < ?",
        before
      )
      .toArray()) {
      this.#drop(text(row["cid"]));
    }
  }

  /** When the oldest upload no record took lapses, if there is one. */
  nextSweep(): number | undefined {
    const [row] = this.#sql
      .exec("SELECT MIN(created_at) AS at FROM blob WHERE temporary = 1")
      .toArray();
    const at = row?.["at"];

    return typeof at === "number" ? at + TEMPORARY_FOR_MS : undefined;
  }

  /** Every blob, the group gone, their files owed deletion. */
  forget(): void {
    this.#sql.exec("DELETE FROM record_blob");
    this.#sql.exec(
      "INSERT OR IGNORE INTO blob_gone (cid) SELECT cid FROM blob"
    );
    this.#sql.exec("DELETE FROM blob");
  }
}
