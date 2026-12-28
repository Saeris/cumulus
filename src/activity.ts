/**
 * What was done as a group with the grants that act as it, as the reference host logs it (`group_activity`, `oauth_resource.rs`'s `record`), in the group's own object: who let the app in, the app's client id, what it did in the reference's own words, and when. A row a grant given (`signed in <client>`), a group token taken (`took a token for <space>`), each record written (`created <collection>/<rkey> in <space>`, no space for the public repo), each change to a space (`created`, `updated`, `opened`, `closed` or `deleted space <uri>`) and a grant revoked (`revoked <member>'s grant to <client>`), and besides what a member did to the group's recovery keys themselves (`added a recovery key`, `removed a recovery key`), and that someone was forgotten (`forgot someone`, not whom: `forgetPerson` drops every row that names them), each kept in the transaction of what it records. `org.atgrp.internal.listGroupTokens` reads it back (`src/core/group-tokens.ts`).
 *
 * The reference keeps every row; a Durable Object's storage should not grow without end, so only the latest 1,000 are kept, the oldest dropped as each is added. It is the host's private state: it does not move with the group.
 */
import { didRkey } from "./core/member-writes";
import { integer, text } from "./sql";

const ACTIVITY_SCHEMA = `
  CREATE TABLE IF NOT EXISTS activity (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    member TEXT NOT NULL,
    client_id TEXT,
    action TEXT NOT NULL,
    at INTEGER NOT NULL
  );
`;

/** How many rows a group's log keeps: the latest. */
export const ACTIVITY_KEPT = 1000;

/** Whether `said`, an action here or word owed to another host, names `did`, and not one that only begins as it does (`did:web:a.example` in `did:web:a.example.com`): a membership is kept at its member's DID, as `didRkey` writes it. */
export const names = (said: string, did: string): boolean =>
  [did, didRkey(did)].some((name) =>
    said
      .split(name)
      .slice(1)
      .some((after) => !/^[\w.:%-]/u.test(after))
  );

/** One thing done as the group: who let the app in, the app, what, and when (milliseconds since the epoch). */
export interface Act {
  readonly member: string;
  readonly clientId?: string;
  readonly action: string;
  readonly at: number;
}

export class Activity {
  readonly #sql: SqlStorage;

  constructor(sql: SqlStorage) {
    this.#sql = sql;
    sql.exec(ACTIVITY_SCHEMA);
  }

  /** Keeps `action`, done by the app `clientId` that `member` let in, or with none by `member` themselves, at `at`, and drops what falls past the latest `ACTIVITY_KEPT`. Its place in the log. */
  log(
    member: string,
    clientId: string | undefined,
    action: string,
    at: number
  ): number {
    const [row] = this.#sql
      .exec(
        "INSERT INTO activity (member, client_id, action, at) VALUES (?, ?, ?, ?) RETURNING seq",
        member,
        clientId ?? null,
        action,
        at
      )
      .toArray();
    const seq = integer(row?.["seq"]);

    this.#sql.exec("DELETE FROM activity WHERE seq <= ?", seq - ACTIVITY_KEPT);

    return seq;
  }

  /** Takes back the row at `seq`: what it records was undone in the same transaction. */
  unlog(seq: number): void {
    this.#sql.exec("DELETE FROM activity WHERE seq = ?", seq);
  }

  /** The latest `limit` rows, the newest first. */
  latest(limit: number): Act[] {
    return this.#sql
      .exec(
        "SELECT member, client_id, action, at FROM activity ORDER BY seq DESC LIMIT ?",
        limit
      )
      .toArray()
      .map((row) => {
        const clientId = row["client_id"];

        return {
          member: text(row["member"]),
          ...(typeof clientId === "string" && { clientId }),
          action: text(row["action"]),
          at: integer(row["at"])
        };
      });
  }

  /** Forgets every row that names `did`: what the apps they let in did, what they did themselves, and what was done to their membership or in a space of theirs. */
  forgetPerson(did: string): void {
    for (const row of this.#sql
      .exec("SELECT seq, member, action FROM activity")
      .toArray()) {
      if (text(row["member"]) === did || names(text(row["action"]), did)) {
        this.unlog(integer(row["seq"]));
      }
    }
  }

  /** Forgets every row: the group is gone, or never arrived. */
  forget(): void {
    this.#sql.exec("DELETE FROM activity");
  }
}
