/**
 * This host's own limits on writing in a group's space that anyone may write in, which Bluesky's reference host has no counterpart of: a space under `com.atproto.memberspace.policy` with `publicWrite`, where a write is taken of an account its member list doesn't name (a group's inbox, say). Every reader reads every writer's repo at its own host, so the space keeps at most `WRITERS_AT_MOST` writers holding something there, and no account writes in the group's such spaces faster than `WRITES_AT_MOST`. Neither touches a write its member list lets in, the group's own, or any space under another policy. Kept from the group inboxes experiment this host had before atproto's own policies superseded it.
 */
import { holdsAnything, type Writer } from "./spaces";
import { integer } from "./sql";
import { XrpcError } from "./core/xrpc-error";

export const PUBLIC_WRITES_SCHEMA = `
  DROP TABLE IF EXISTS experimental_inbox;
  DROP TABLE IF EXISTS experimental_inbox_write;
  CREATE TABLE IF NOT EXISTS public_write (
    did TEXT NOT NULL,
    at INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS public_write_did ON public_write (did, at);
`;

const HOUR_MS = 60 * 60 * 1000;
const DAY_MS = 24 * HOUR_MS;

/** The most writers a space anyone may write in keeps at once, the group not counted: a reader reads every writer's repo at its own host, so this is the most one reading of it costs. A writer taken out, or whose repo there is empty again, holds no place, and one its member list lets in is never refused one. */
export const WRITERS_AT_MOST = 100;

/** How many writes of one account the group's spaces take by their `publicWrite` alone, together, in an hour and in a day: plenty for one organisation's requests of another, and a fiftieth of what atproto's PDS takes of one issuer's service auth in each (1,500 and 10,000). */
export const WRITES_AT_MOST: ReadonlyArray<
  readonly [ms: number, most: number, per: string]
> = [
  [HOUR_MS, 30, "hour"],
  [DAY_MS, 200, "day"]
];

/** When each write the group's spaces took of an account by their `publicWrite` alone was taken, for a day. */
export class PublicWrites {
  readonly #sql: SqlStorage;

  constructor(sql: SqlStorage) {
    this.#sql = sql;
    sql.exec(PUBLIC_WRITES_SCHEMA);
  }

  /**
   * Takes a write of `did`'s, at `now`, in a space whose `publicWrite` alone lets them write there, `writers` its writer set but the group: refused (`Forbidden`) where it holds `WRITERS_AT_MOST` writers already and they are not one, and `RateLimitExceeded` past `WRITES_AT_MOST`. Counted towards that.
   */
  admit(did: string, writers: readonly Writer[], now: number): void {
    const holding = writers.filter(
      (writer) => !writer.removed && holdsAnything(writer.data)
    );

    if (
      holding.length >= WRITERS_AT_MOST &&
      !holding.some((writer) => writer.did === did)
    ) {
      throw new XrpcError(
        403,
        "Forbidden",
        `the space holds as many writers as it keeps: ${String(WRITERS_AT_MOST)}`
      );
    }

    this.#sql.exec("DELETE FROM public_write WHERE at <= ?", now - DAY_MS);

    for (const [ms, most, per] of WRITES_AT_MOST) {
      const [row] = this.#sql
        .exec(
          "SELECT COUNT(*) AS n, MIN(at) AS first FROM public_write WHERE did = ? AND at > ?",
          did,
          now - ms
        )
        .toArray();

      if (integer(row?.["n"]) >= most) {
        throw new XrpcError(
          429,
          "RateLimitExceeded",
          `the group's spaces took ${String(most)} writes of this repo in the last ${per}: write again after ${new Date(integer(row?.["first"]) + ms).toISOString()}`
        );
      }
    }

    this.#sql.exec(
      "INSERT INTO public_write (did, at) VALUES (?, ?)",
      did,
      now
    );
  }

  /** Forgets the writes counted of `did`. */
  forgetPerson(did: string): void {
    this.#sql.exec("DELETE FROM public_write WHERE did = ?", did);
  }

  /** Forgets every write counted: the group is gone. */
  forget(): void {
    this.#sql.exec("DELETE FROM public_write");
  }
}
