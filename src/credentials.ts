/**
 * What a group keeps as the authority of its spaces, beside the spaces themselves (`spaces.ts`), as the reference group host keeps it (`authority.rs`, `store.rs`): the credentials it issued to each user (so a member put out has theirs revoked) and those revoked, until they would have lapsed anyway; the delegation tokens it signed for a grant (`getDelegationToken`), and the credentials those bought, which end with the grant or with its member's reading; the syncers registered to hear of a space's changes, while their credential lasts; and the word it owes others, kept until it is delivered or given up: `notifySpaceUpdate` to a syncer, `notifyCredentialsRevoked` to a writer's PDS, and, as a writer itself in a space elsewhere (an invitee's inbox), `notifyRepoUpdate` to that space's authority.
 */
import { integer, text } from "./sql";

export const CREDENTIALS_SCHEMA = `
  CREATE TABLE IF NOT EXISTS credential_issued (
    space TEXT NOT NULL,
    user TEXT NOT NULL,
    jti TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    PRIMARY KEY (space, jti)
  );
  CREATE INDEX IF NOT EXISTS credential_issued_user ON credential_issued (user);
  CREATE TABLE IF NOT EXISTS credential_revoked (
    space TEXT NOT NULL,
    jti TEXT NOT NULL,
    until INTEGER NOT NULL,
    PRIMARY KEY (space, jti)
  );
  CREATE TABLE IF NOT EXISTS delegation (
    jti TEXT PRIMARY KEY,
    grant_id TEXT NOT NULL,
    expires_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS credential_bought (
    space TEXT NOT NULL,
    jti TEXT NOT NULL,
    grant_id TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    PRIMARY KEY (space, jti)
  );
  CREATE TABLE IF NOT EXISTS registration (
    space TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    token TEXT NOT NULL,
    until INTEGER NOT NULL,
    grant_id TEXT,
    lapse_told INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (space, endpoint, token)
  );
  CREATE TABLE IF NOT EXISTS notice (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    space TEXT NOT NULL,
    target TEXT NOT NULL,
    token TEXT NOT NULL,
    body TEXT NOT NULL,
    retries INTEGER NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    next_at INTEGER NOT NULL,
    deliver_by INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS space_deleted (
    uri TEXT PRIMARY KEY
  );
`;

/** How far apart two clocks may be: a revocation outlasts its credential by twice this, in milliseconds. */
const SKEW_MS = 5000;

/** The waits before each retry of word owed to a syncer, the last repeated, and how long it is tried, in milliseconds: as the reference has them. */
export const SYNCER_RETRIES_MS = [
  60_000,
  10 * 60_000,
  60 * 60_000,
  6 * 60 * 60_000,
  12 * 60 * 60_000
];
export const SYNCER_DELIVER_FOR_MS = 72 * 60 * 60_000;

/** The most syncers registered for a space at once, lapsed ones not counted, as the reference group host has it: each is told of every change, so no reader may have the host call endpoints without bound. */
export const REGISTRATIONS_AT_MOST = 64;

/** Word of the group's own write owed to a space's authority elsewhere is tried for a day, the wait before each retry from ten seconds, doubling, up to an hour: as the reference's `DELIVER_FOR` and `retry_delay` have it. */
export const REPO_UPDATE_DELIVER_FOR_MS = 24 * 60 * 60_000;
const FIRST_RETRY_MS = 10_000;
const LAST_RETRY_MS = 60 * 60_000;

/** The wait before retry number `attempts` (from 1) of word of a write owed to a space's authority. */
export const repoUpdateRetryMs = (attempts: number): number =>
  Math.min(
    FIRST_RETRY_MS * 2 ** Math.min(Math.max(attempts - 1, 0), 20),
    LAST_RETRY_MS
  );

/** A syncer registered for a space: its endpoint and the token it is told with. */
export interface Registration {
  readonly endpoint: string;
  readonly token: string;
}

/** Word owed to someone: `notifySpaceUpdate` to a syncer's endpoint, `notifyCredentialsRevoked` to a writer, by its DID, or `notifyRepoUpdate` to the authority of a space elsewhere the group wrote in, by its DID. */
export interface Notice {
  readonly id: number;
  readonly kind:
    | "notifySpaceUpdate"
    | "notifyCredentialsRevoked"
    | "notifyRepoUpdate";
  readonly space: string;
  /** The endpoint, the writer's DID, or the space's authority's. */
  readonly target: string;
  /** The syncer's token; empty for a writer. */
  readonly token: string;
  readonly body: unknown;
  /** Whether it is tried again when it may land later: word of a change is sent once. */
  readonly retries: boolean;
  readonly attempts: number;
  readonly deliverBy: number;
}

const KINDS: ReadonlyArray<Notice["kind"]> = [
  "notifySpaceUpdate",
  "notifyCredentialsRevoked",
  "notifyRepoUpdate"
];

const noticeOf = (row: Record<string, SqlStorageValue>): Notice => ({
  id: integer(row["id"]),
  kind: KINDS.find((kind) => kind === text(row["kind"])) ?? "notifySpaceUpdate",
  space: text(row["space"]),
  target: text(row["target"]),
  token: text(row["token"]),
  body: JSON.parse(text(row["body"])) as unknown,
  retries: integer(row["retries"]) === 1,
  attempts: integer(row["attempts"]),
  deliverBy: integer(row["deliver_by"])
});

export class Credentials {
  readonly #sql: SqlStorage;

  constructor(sql: SqlStorage) {
    this.#sql = sql;
    sql.exec(CREDENTIALS_SCHEMA);
  }

  /** Keeps a credential issued to `user` (none for one anyone may have), and the grant whose delegation bought it, if one did. */
  issued(
    space: string,
    jti: string,
    expiresAt: number,
    user: string | undefined,
    grant: string | undefined
  ): void {
    if (user !== undefined) {
      this.#sql.exec(
        "INSERT OR REPLACE INTO credential_issued (space, user, jti, expires_at) VALUES (?, ?, ?, ?)",
        space,
        user,
        jti,
        expiresAt
      );
    }

    if (grant !== undefined) {
      this.#sql.exec(
        "INSERT OR REPLACE INTO credential_bought (space, jti, grant_id, expires_at) VALUES (?, ?, ?, ?)",
        space,
        jti,
        grant,
        expiresAt
      );
    }
  }

  /** Revokes the credentials `jtis` to `space`, until the latest of them would have lapsed. */
  revoke(space: string, jtis: readonly string[], until: number): void {
    for (const jti of jtis) {
      this.#sql.exec(
        "INSERT OR REPLACE INTO credential_revoked (space, jti, until) VALUES (?, ?, ?)",
        space,
        jti,
        until + 2 * SKEW_MS
      );
    }
  }

  /** Whether the credential `jti` to `space` is revoked. */
  revoked(space: string, jti: string, now: number): boolean {
    this.#sql.exec("DELETE FROM credential_revoked WHERE until <= ?", now);

    return (
      this.#sql
        .exec(
          "SELECT 1 FROM credential_revoked WHERE space = ? AND jti = ?",
          space,
          jti
        )
        .toArray().length > 0
    );
  }

  /** The unlapsed credentials issued to `user`, each its space, jti and lapse, forgotten as they are answered. */
  takeIssuedTo(
    user: string,
    now: number
  ): Array<{ space: string; jti: string; expiresAt: number }> {
    return this.#sql
      .exec(
        "DELETE FROM credential_issued WHERE user = ? RETURNING space, jti, expires_at",
        user
      )
      .toArray()
      .map((row) => ({
        space: text(row["space"]),
        jti: text(row["jti"]),
        expiresAt: integer(row["expires_at"])
      }))
      .filter(({ expiresAt }) => expiresAt > now);
  }

  /** Keeps a delegation token the group signed for a grant. */
  delegated(jti: string, grant: string, expiresAt: number): void {
    this.#sql.exec(
      "INSERT OR REPLACE INTO delegation (jti, grant_id, expires_at) VALUES (?, ?, ?)",
      jti,
      grant,
      expiresAt
    );
  }

  /** The grant a delegation token the group signed was for, if it was for one. */
  delegationGrant(jti: string): string | undefined {
    const [row] = this.#sql
      .exec("SELECT grant_id FROM delegation WHERE jti = ?", jti)
      .toArray();

    return row === undefined ? undefined : text(row["grant_id"]);
  }

  /** The unlapsed credentials grants bought, each its space, jti, lapse and grant. */
  bought(
    now: number
  ): Array<{ space: string; jti: string; expiresAt: number; grant: string }> {
    this.#sql.exec("DELETE FROM credential_bought WHERE expires_at <= ?", now);

    return this.#sql
      .exec("SELECT space, jti, expires_at, grant_id FROM credential_bought")
      .toArray()
      .map((row) => ({
        space: text(row["space"]),
        jti: text(row["jti"]),
        expiresAt: integer(row["expires_at"]),
        grant: text(row["grant_id"])
      }));
  }

  forgetBought(space: string, jti: string): void {
    this.#sql.exec(
      "DELETE FROM credential_bought WHERE space = ? AND jti = ?",
      space,
      jti
    );
  }

  /** Until when `to` is registered for `space`, lapsed or not (it confirmed it asked to be, then); none if it never was. */
  registeredUntil(space: string, to: Registration): number | undefined {
    const [row] = this.#sql
      .exec(
        "SELECT until FROM registration WHERE space = ? AND endpoint = ? AND token = ?",
        space,
        to.endpoint,
        to.token
      )
      .toArray();

    return row === undefined ? undefined : integer(row["until"]);
  }

  /** How many registrations for `space` have not lapsed by `now`. */
  registrations(space: string, now: number): number {
    const [row] = this.#sql
      .exec(
        "SELECT COUNT(*) AS n FROM registration WHERE space = ? AND until > ?",
        space,
        now
      )
      .toArray();

    return integer(row?.["n"]);
  }

  /** Registers `to` for `space` until `until`, renewed with each credential, bound to the grant that bought it, if one did. */
  register(
    space: string,
    to: Registration,
    until: number,
    grant: string | undefined
  ): void {
    this.#sql.exec(
      "INSERT OR REPLACE INTO registration (space, endpoint, token, until, grant_id, lapse_told) VALUES (?, ?, ?, ?, ?, 0)",
      space,
      to.endpoint,
      to.token,
      until,
      grant ?? null
    );
  }

  unregister(space: string, to: Registration): void {
    this.#sql.exec(
      "DELETE FROM registration WHERE space = ? AND endpoint = ? AND token = ?",
      space,
      to.endpoint,
      to.token
    );
  }

  /** The registrations a grant bought, each its space. */
  boundTo(): Array<{ space: string; to: Registration; grant: string }> {
    return this.#sql
      .exec(
        "SELECT space, endpoint, token, grant_id FROM registration WHERE grant_id IS NOT NULL"
      )
      .toArray()
      .map((row) => ({
        space: text(row["space"]),
        to: { endpoint: text(row["endpoint"]), token: text(row["token"]) },
        grant: text(row["grant_id"])
      }));
  }

  /**
   * Owes each syncer registered for `space` word of `update`, a change to its writer set at `spaceRev`: once, to those whose registration lasts; and to those whose registration lapsed since the last change, word of that in its place, tried again until it lands.
   */
  changed(space: string, update: unknown, spaceRev: string, now: number): void {
    for (const row of this.#sql
      .exec(
        "SELECT endpoint, token, until, lapse_told FROM registration WHERE space = ?",
        space
      )
      .toArray()) {
      const to = { endpoint: text(row["endpoint"]), token: text(row["token"]) };

      if (integer(row["until"]) > now) {
        this.owe(
          "notifySpaceUpdate",
          space,
          to.endpoint,
          to.token,
          update,
          false,
          now
        );
      } else if (integer(row["lapse_told"]) === 0) {
        this.#sql.exec(
          "UPDATE registration SET lapse_told = 1 WHERE space = ? AND endpoint = ? AND token = ?",
          space,
          to.endpoint,
          to.token
        );
        this.owe(
          "notifySpaceUpdate",
          space,
          to.endpoint,
          to.token,
          {
            $type: "com.atproto.space.notifySpaceUpdate#registrationExpired",
            spaceRev
          },
          true,
          now
        );
      }
    }
  }

  /** The space is gone: every syncer registered for it, lapsed or not, is owed word of it, and registered no more. */
  deleted(space: string, now: number): void {
    for (const row of this.#sql
      .exec(
        "DELETE FROM registration WHERE space = ? RETURNING endpoint, token",
        space
      )
      .toArray()) {
      this.owe(
        "notifySpaceUpdate",
        space,
        text(row["endpoint"]),
        text(row["token"]),
        { $type: "com.atproto.space.notifySpaceUpdate#spaceDeleted" },
        true,
        now
      );
    }

    this.#sql.exec(
      "INSERT OR IGNORE INTO space_deleted (uri) VALUES (?)",
      space
    );
  }

  /** Whether `space` was deleted, and not made again since. */
  wasDeleted(space: string): boolean {
    return (
      this.#sql
        .exec("SELECT 1 FROM space_deleted WHERE uri = ?", space)
        .toArray().length > 0
    );
  }

  /** `space` is made (again): it is no deleted space. */
  made(space: string): void {
    this.#sql.exec("DELETE FROM space_deleted WHERE uri = ?", space);
  }

  /** Owes `target` word of `body`, tried now and, with `retries`, again until it lands or three days have passed (a day, for word of the group's own write in a space elsewhere, which word of a later write of the same repo in the same space replaces). */
  owe(
    kind: Notice["kind"],
    space: string,
    target: string,
    token: string,
    body: unknown,
    retries: boolean,
    now: number
  ): void {
    const repoUpdate = kind === "notifyRepoUpdate";

    if (repoUpdate) {
      this.#sql.exec(
        "DELETE FROM notice WHERE kind = ? AND space = ? AND target = ?",
        kind,
        space,
        target
      );
    }

    this.#sql.exec(
      "INSERT INTO notice (kind, space, target, token, body, retries, next_at, deliver_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
      kind,
      space,
      target,
      token,
      JSON.stringify(body),
      retries ? 1 : 0,
      now,
      now + (repoUpdate ? REPO_UPDATE_DELIVER_FOR_MS : SYNCER_DELIVER_FOR_MS)
    );
  }

  /** The word owed now, oldest first. */
  due(now: number, limit: number): Notice[] {
    return this.#sql
      .exec(
        "SELECT * FROM notice WHERE next_at <= ? ORDER BY id LIMIT ?",
        now,
        limit
      )
      .toArray()
      .map(noticeOf);
  }

  /** The notice is delivered, or given up. */
  done(id: number): void {
    this.#sql.exec("DELETE FROM notice WHERE id = ?", id);
  }

  /** Tries the notice again after its next wait. */
  later(notice: Notice, now: number): void {
    const wait =
      notice.kind === "notifyRepoUpdate"
        ? repoUpdateRetryMs(notice.attempts + 1)
        : SYNCER_RETRIES_MS[
            Math.min(notice.attempts, SYNCER_RETRIES_MS.length - 1)
          ];

    this.#sql.exec(
      "UPDATE notice SET attempts = attempts + 1, next_at = ? WHERE id = ?",
      now + (wait ?? 60_000),
      notice.id
    );
  }

  /** When the next word owed falls due, if any is. */
  nextDue(): number | undefined {
    const [row] = this.#sql
      .exec("SELECT MIN(next_at) AS at FROM notice")
      .toArray();
    const at = row?.["at"];

    return typeof at === "number" ? at : undefined;
  }

  /** Forgets everything here: the group is gone. */
  forget(): void {
    for (const table of [
      "credential_issued",
      "credential_revoked",
      "delegation",
      "credential_bought",
      "registration",
      "notice"
    ]) {
      this.#sql.exec(`DELETE FROM ${table}`);
    }
  }
}
