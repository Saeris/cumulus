/**
 * What a group's object keeps of its recovery keys (`src/recovery.ts`): who added which and when, as the reference host notes it (`recovery_key`), and when each change of them was made, for a week. Which keys the group has is the PLC directory's to say, read from there every time: a note decides nothing, and is shown only beside a key the directory lists.
 */
import { integer, text } from "./sql";
import { XrpcError } from "./core/xrpc-error";

const SCHEMA = `
  CREATE TABLE IF NOT EXISTS recovery_key (
    key TEXT PRIMARY KEY,
    added_by TEXT NOT NULL,
    added_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS recovery_change (at INTEGER NOT NULL);
`;

/** The most recovery keys a group has, as at the reference: with the host's, the five rotation keys the did:plc spec allows. */
export const RECOVERY_KEYS_AT_MOST = 4;

const HOUR_MS = 60 * 60 * 1000;
const WEEK_MS = 7 * 24 * HOUR_MS;

/** How many times a group's recovery keys may be changed in an hour, a day and a week, a limit of this host's own: each is one of the operations the PLC directory takes of a DID in each (10, 30 and 100), and with those `signPlcOperation` may sign beside them (3, 10 and 30) they leave the host some to change its own keys and the group's with, whatever is asked of it. Five in an hour is every key a group can have, and one put right. */
const CHANGES_AT_MOST: ReadonlyArray<
  readonly [ms: number, most: number, per: string]
> = [
  [HOUR_MS, 5, "hour"],
  [24 * HOUR_MS, 10, "day"],
  [WEEK_MS, 30, "week"]
];

/** Who added a key, and when (milliseconds since the epoch). */
export interface Note {
  readonly by: string;
  readonly at: number;
}

export class RecoveryKeys {
  readonly #sql: SqlStorage;

  constructor(sql: SqlStorage) {
    this.#sql = sql;
    sql.exec(SCHEMA);
  }

  /** Who added each key, and when, by the key. */
  notes(): Map<string, Note> {
    return new Map(
      this.#sql
        .exec("SELECT key, added_by, added_at FROM recovery_key")
        .toArray()
        .map((row) => [
          text(row["key"]),
          { by: text(row["added_by"]), at: integer(row["added_at"]) }
        ])
    );
  }

  /** Notes that `note.by` added `key`, or, with no note, that it was taken off. */
  note(key: string, note: Note | undefined): void {
    if (note === undefined) {
      this.#sql.exec("DELETE FROM recovery_key WHERE key = ?", key);
    } else {
      this.#sql.exec(
        "INSERT OR REPLACE INTO recovery_key (key, added_by, added_at) VALUES (?, ?, ?)",
        key,
        note.by,
        note.at
      );
    }
  }

  /** Forgets that `member` added the keys they did, which the group's DID document lists still. */
  forgetPerson(member: string): void {
    this.#sql.exec("DELETE FROM recovery_key WHERE added_by = ?", member);
  }

  /** Refuses another change at `now`, as `RateLimitExceeded`, once as many were made as `CHANGES_AT_MOST` allows, saying when to ask again. */
  mayChange(now: number): void {
    for (const [ms, most, per] of CHANGES_AT_MOST) {
      const [row] = this.#sql
        .exec(
          "SELECT COUNT(*) AS n, MIN(at) AS first FROM recovery_change WHERE at > ?",
          now - ms
        )
        .toArray();

      if (integer(row?.["n"]) >= most) {
        throw new XrpcError(
          429,
          "RateLimitExceeded",
          `the group's recovery keys were changed ${String(most)} times in the last ${per}: change them again after ${new Date(integer(row?.["first"]) + ms).toISOString()}`
        );
      }
    }
  }

  /** Counts a change made at `now`, one the directory took or may have taken. */
  changed(now: number): void {
    this.#sql.exec("DELETE FROM recovery_change WHERE at <= ?", now - WEEK_MS);
    this.#sql.exec("INSERT INTO recovery_change (at) VALUES (?)", now);
  }

  /** Forgets it all: the group is gone, or never arrived. */
  forget(): void {
    this.#sql.exec("DELETE FROM recovery_key");
    this.#sql.exec("DELETE FROM recovery_change");
  }
}
