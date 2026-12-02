/**
 * What the host keeps in its own Durable Object for signing in, beside its registry: what is not yet any one group's.
 *
 * - Each request an app pushed (`/oauth/par`), until a member approves or declines it or it lapses, five minutes on. No group is named until a member picks one, so it can't live in a group's object; once approved, its code lives in that group's (`src/grants.ts`). The proof and client assertion it was pushed with are spent here, in the same call that keeps it.
 * - Each sign-in to the console under way, by its `state`, until the browser comes back from the person's own PDS: so any instance of the Worker answers the callback, as the reference keeps one in its database (`console_login.rs`).
 * - When each person last signed out of the console: a session cookie signed before then names no one. Cookies themselves are kept nowhere.
 * - Other apps' permission sets, as resolved or found missing, for a few minutes: in Durable Object storage, since the Cache API always misses on celld.
 */
import { integer, text } from "./sql";
import type { ClientAuth } from "./grants";

export const REQUESTS_SCHEMA = `
  CREATE TABLE IF NOT EXISTS oauth_request (
    id TEXT PRIMARY KEY,
    client_id TEXT NOT NULL,
    client_auth TEXT NOT NULL,
    parameters TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS console_request (
    state TEXT PRIMARY KEY,
    pending TEXT NOT NULL,
    started INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS console_logout (
    did TEXT PRIMARY KEY,
    at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS lexicon (
    nsid TEXT PRIMARY KEY,
    doc TEXT,
    fetched_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS host_spent (
    kind TEXT NOT NULL,
    key TEXT NOT NULL,
    until INTEGER NOT NULL,
    PRIMARY KEY (kind, key)
  );
`;

/** What an app pushed, as the host took it: where its answer goes, what it asked for, and what binds the rest of the flow to it. */
export interface Parameters {
  readonly redirect_uri: string;
  readonly scope: string;
  readonly code_challenge: string;
  readonly response_mode: "query" | "fragment";
  readonly dpop_jkt: string;
  readonly state?: string;
  readonly login_hint?: string;
  /** `create`, for an app starting a group (the spec's "Creating a group"). */
  readonly prompt?: string;
}

/** A pushed authorization request, waiting on a member. */
export interface Pushed {
  readonly id: string;
  readonly clientId: string;
  readonly clientAuth: ClientAuth;
  readonly parameters: Parameters;
  readonly createdAt: number;
  readonly expiresAt: number;
}

/** What may be used once, to be spent until it would lapse anyway. */
export interface Spend {
  readonly kind: string;
  readonly key: string;
  readonly until: number;
}

const pushedOf = (row: Record<string, SqlStorageValue>): Pushed => ({
  id: text(row["id"]),
  clientId: text(row["client_id"]),
  // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- JSON this object wrote
  clientAuth: JSON.parse(text(row["client_auth"])) as ClientAuth,
  // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- JSON this object wrote
  parameters: JSON.parse(text(row["parameters"])) as Parameters,
  createdAt: integer(row["created_at"]),
  expiresAt: integer(row["expires_at"])
});

export class Requests {
  readonly #sql: SqlStorage;

  constructor(sql: SqlStorage) {
    this.#sql = sql;
    sql.exec(REQUESTS_SCHEMA);
  }

  /** Spends each of `spends`: whether all were fresh. What lapsed is forgotten as it goes. */
  spend(spends: readonly Spend[], now: number): boolean {
    this.#sql.exec("DELETE FROM host_spent WHERE until <= ?", now);

    return spends.every(
      ({ kind, key, until }) =>
        this.#sql.exec(
          "INSERT OR IGNORE INTO host_spent (kind, key, until) VALUES (?, ?, ?)",
          kind,
          key,
          until
        ).rowsWritten > 0
    );
  }

  /** Keeps a pushed request; those lapsed by `now` are forgotten. */
  push(pushed: Pushed, now: number): void {
    this.#sql.exec("DELETE FROM oauth_request WHERE expires_at <= ?", now);
    this.#sql.exec(
      "INSERT INTO oauth_request (id, client_id, client_auth, parameters, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)",
      pushed.id,
      pushed.clientId,
      JSON.stringify(pushed.clientAuth),
      JSON.stringify(pushed.parameters),
      pushed.createdAt,
      pushed.expiresAt
    );
  }

  /** The request `id`, while it waits on a member. */
  pending(id: string, now: number): Pushed | undefined {
    const [row] = this.#sql
      .exec(
        "SELECT * FROM oauth_request WHERE id = ? AND expires_at > ?",
        id,
        now
      )
      .toArray();

    return row === undefined ? undefined : pushedOf(row);
  }

  /** Takes the request `id` out of waiting, as it is approved or declined: whether it was still waiting. */
  take(id: string, now: number): boolean {
    return (
      this.#sql.exec(
        "DELETE FROM oauth_request WHERE id = ? AND expires_at > ?",
        id,
        now
      ).rowsWritten > 0
    );
  }

  /** Keeps a console sign-in waiting for the browser by its state; those started before `lapsed` are forgotten. */
  putLogin(
    state: string,
    pending: string,
    started: number,
    lapsed: number
  ): void {
    this.#sql.exec("DELETE FROM console_request WHERE started < ?", lapsed);
    this.#sql.exec(
      "INSERT INTO console_request (state, pending, started) VALUES (?, ?, ?)",
      state,
      pending,
      started
    );
  }

  /** The console sign-in `state` names, forgotten as it is read. */
  takeLogin(state: string): { pending: string; started: number } | undefined {
    const [row] = this.#sql
      .exec(
        "DELETE FROM console_request WHERE state = ? RETURNING pending, started",
        state
      )
      .toArray();

    return row === undefined
      ? undefined
      : { pending: text(row["pending"]), started: integer(row["started"]) };
  }

  /** Notes that `did` signed out of the console at `at`. */
  signOut(did: string, at: number): void {
    this.#sql.exec(
      "INSERT INTO console_logout (did, at) VALUES (?, ?) ON CONFLICT (did) DO UPDATE SET at = excluded.at",
      did,
      at
    );
  }

  /** When `did` last signed out of the console. */
  signedOut(did: string): number | undefined {
    const [row] = this.#sql
      .exec("SELECT at FROM console_logout WHERE did = ?", did)
      .toArray();

    return row === undefined ? undefined : integer(row["at"]);
  }

  /** The lexicon `nsid` as last resolved since `since`: its JSON, or `null` where it was found missing; `undefined` where it isn't kept. */
  lexicon(nsid: string, since: number): string | null | undefined {
    const [row] = this.#sql
      .exec(
        "SELECT doc FROM lexicon WHERE nsid = ? AND fetched_at > ?",
        nsid,
        since
      )
      .toArray();

    if (row === undefined) {
      return undefined;
    }

    const doc = row["doc"];

    return doc === null ? null : text(doc);
  }

  /** Keeps the lexicon `nsid` as resolved `now`: its JSON, or `null` for one not found. */
  keepLexicon(nsid: string, doc: string | null, now: number): void {
    this.#sql.exec(
      "INSERT INTO lexicon (nsid, doc, fetched_at) VALUES (?, ?, ?) ON CONFLICT (nsid) DO UPDATE SET doc = excluded.doc, fetched_at = excluded.fetched_at",
      nsid,
      doc,
      now
    );
  }
}
