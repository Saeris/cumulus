/**
 * Whom the group was asked to forget (`test.cumulus.forgetMember`) and what of them it can't drop yet, in its own object. What the host keeps to itself goes as it is asked. What other hosts read the group's changes from waits {@link KEPT_FOR_MS}: an app that missed the word of it learns that they are a member no more from the op that deleted their membership, and that their repo is in a space no more from its place in the writer set, kept as removed. Three days is how long atproto keeps a removed repo for ("Removed repos may be garbage collected after 72 hrs", `com.atproto.space.listWriters`) and how long this host tries to tell a syncer. One who comes back later than that is told by the methods themselves to read the whole again: the digest of what they hold is not the repo's.
 *
 * A row names who is to be forgotten, so it goes with the last of what it is for, and there is none for someone the group kept nothing of. The host's private state: it does not move with the group.
 */
import { SYNCER_DELIVER_FOR_MS } from "./credentials";
import { integer, text } from "./sql";

const ERASURES_SCHEMA = `
  CREATE TABLE IF NOT EXISTS erasure (
    did TEXT PRIMARY KEY,
    rev TEXT NOT NULL,
    due_at INTEGER NOT NULL
  );
`;

/** How long what other hosts read of someone forgotten is kept, in milliseconds. */
export const KEPT_FOR_MS = SYNCER_DELIVER_FOR_MS;

/** Someone to be forgotten whole: all of them up to the revision `rev`, so nothing of a membership they have since. */
export interface Erasure {
  readonly did: string;
  readonly rev: string;
}

export class Erasures {
  readonly #sql: SqlStorage;

  constructor(sql: SqlStorage) {
    this.#sql = sql;
    sql.exec(ERASURES_SCHEMA);
  }

  /** Owes `did` forgetting, of what is left of them up to `rev`, `KEPT_FOR_MS` from `now`: in place of one owed before, whose time starts over with what was added to it. */
  owe(did: string, rev: string, now: number): void {
    this.#sql.exec(
      "INSERT OR REPLACE INTO erasure (did, rev, due_at) VALUES (?, ?, ?)",
      did,
      rev,
      now + KEPT_FOR_MS
    );
  }

  /** Those due at `now`. */
  due(now: number): Erasure[] {
    return this.#sql
      .exec("SELECT did, rev FROM erasure WHERE due_at <= ?", now)
      .toArray()
      .map((row) => ({ did: text(row["did"]), rev: text(row["rev"]) }));
  }

  /** When the next falls due, if any is owed. */
  nextDue(): number | undefined {
    const [row] = this.#sql
      .exec("SELECT MIN(due_at) AS at FROM erasure")
      .toArray();
    const at = row?.["at"];

    return at === null || at === undefined ? undefined : integer(at);
  }

  /** `did` is forgotten, or was asked to be again with nothing left. */
  done(did: string): void {
    this.#sql.exec("DELETE FROM erasure WHERE did = ?", did);
  }

  /** Forgets whom to forget: the group is gone. */
  forgetAll(): void {
    this.#sql.exec("DELETE FROM erasure");
  }
}
