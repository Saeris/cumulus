/**
 * What acts as a group, kept in its own Durable Object: each grant (a token a member took with `getGroupAuth`, and the OAuth grants of the next slice), the member who approved it, its scope and the DPoP key it is bound to, its access token by hash alone; and what may be used only once (a DPoP proof's `jti`, a delegation token's), spent until it would lapse anyway. As the reference host keeps them (`oauth_store.rs`), but per group rather than in one database.
 *
 * A token leads to its group without a host-wide lookup: it names the group in a prefix (`tokenFor`), and the group's object holds its hash. A DPoP proof is spent in the group it is about, the one its token is of, or, for `getGroupAuth`, the one its request names: every proof here is about one group.
 */
import { fromBase16, fromBase64Url, toBase64Url } from "@atcute/multibase";
import { decodeUtf8From, encodeUtf8 } from "@atcute/uint8array";
import { hmac, random } from "./dpop";
import { integer, text } from "./sql";

export const GRANTS_SCHEMA = `
  CREATE TABLE IF NOT EXISTS grant_token (
    id TEXT PRIMARY KEY,
    member TEXT NOT NULL,
    client_id TEXT NOT NULL,
    source TEXT NOT NULL,
    scope TEXT NOT NULL,
    dpop_jkt TEXT NOT NULL,
    access_hash TEXT NOT NULL UNIQUE,
    access_expires INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    used_at INTEGER
  );
  CREATE INDEX IF NOT EXISTS grant_token_member ON grant_token (member);
  CREATE TABLE IF NOT EXISTS spent (
    kind TEXT NOT NULL,
    key TEXT NOT NULL,
    until INTEGER NOT NULL,
    PRIMARY KEY (kind, key)
  );
`;

/** How long a group token lasts, unrefreshed. */
export const GROUP_TOKEN_MS = 15 * 60_000;

/** The client a group token is issued to: the host itself, for the member. */
export const GROUP_AUTH_CLIENT = "getGroupAuth";

/** How often a grant's last use is kept, at most. */
const TOUCH_EVERY_MS = 60_000;

/** A grant that acts as the group: whose, for what, and bound to which key. */
export interface Grant {
  readonly id: string;
  readonly member: string;
  readonly clientId: string;
  readonly source: string;
  readonly scope: string;
  readonly dpopJkt: string;
  /** In milliseconds since the epoch. */
  readonly accessExpires: number;
}

/** What vouches that this host made a token's prefix: an HMAC of the group's DID, under a key of its own derived from the rotation key (as hex). */
const routeMac = async (rotationKey: string, group: string): Promise<string> =>
  toBase64Url(
    (
      await hmac(
        await hmac(fromBase16(rotationKey), "cumulus token route key"),
        group
      )
    ).slice(0, 16)
  );

/** A new access token for `group`: its DID and the host's MAC of it, where to find it, then 32 random bytes, each as base64url. Opaque to whoever holds it, but for where it leads. */
export const tokenFor = async (
  rotationKey: string,
  group: string
): Promise<string> =>
  `${toBase64Url(encodeUtf8(group))}.${await routeMac(rotationKey, group)}.${random(32)}`;

/** The group a token is of, if this host made its prefix: where to look it up, nothing more. A prefix it didn't make wakes no group's object. */
export const groupOfToken = async (
  rotationKey: string,
  token: string
): Promise<string | undefined> => {
  const [prefix = "", mac = "", rest, ...more] = token.split(".");

  if (rest === undefined || more.length > 0) {
    return undefined;
  }

  try {
    const did = decodeUtf8From(fromBase64Url(prefix));

    return did.startsWith("did:") && mac === (await routeMac(rotationKey, did))
      ? did
      : undefined;
  } catch {
    return undefined;
  }
};

const grantOf = (row: Record<string, SqlStorageValue>): Grant => ({
  id: text(row["id"]),
  member: text(row["member"]),
  clientId: text(row["client_id"]),
  source: text(row["source"]),
  scope: text(row["scope"]),
  dpopJkt: text(row["dpop_jkt"]),
  accessExpires: integer(row["access_expires"])
});

export class Grants {
  readonly #sql: SqlStorage;

  constructor(sql: SqlStorage) {
    this.#sql = sql;
    sql.exec(GRANTS_SCHEMA);
  }

  /** Spends `key` of `kind` until `until`: whether it was fresh. What lapsed is forgotten as it goes. */
  spend(kind: string, key: string, until: number, now: number): boolean {
    this.#sql.exec("DELETE FROM spent WHERE until <= ?", now);

    return (
      this.#sql.exec(
        "INSERT OR IGNORE INTO spent (kind, key, until) VALUES (?, ?, ?)",
        kind,
        key,
        until
      ).rowsWritten > 0
    );
  }

  /** Keeps a grant, its access token by `accessHash`. */
  issue(
    grant: Grant & { readonly expiresAt: number },
    accessHash: string,
    now: number
  ): void {
    this.#sql.exec(
      "INSERT INTO grant_token (id, member, client_id, source, scope, dpop_jkt, access_hash, access_expires, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
      grant.id,
      grant.member,
      grant.clientId,
      grant.source,
      grant.scope,
      grant.dpopJkt,
      accessHash,
      grant.accessExpires,
      grant.expiresAt,
      now
    );
  }

  /** The grant whose current access token hashes to `accessHash`. */
  byAccess(accessHash: string, now: number): Grant | undefined {
    const [row] = this.#sql
      .exec(
        "SELECT * FROM grant_token WHERE access_hash = ? AND access_expires > ? AND expires_at > ?",
        accessHash,
        now,
        now
      )
      .toArray();

    return row === undefined ? undefined : grantOf(row);
  }

  /** The grant `id`, while it lasts. */
  byId(id: string, now: number): Grant | undefined {
    const [row] = this.#sql
      .exec(
        "SELECT * FROM grant_token WHERE id = ? AND expires_at > ?",
        id,
        now
      )
      .toArray();

    return row === undefined ? undefined : grantOf(row);
  }

  /** Keeps when the grant was last used, at most once a minute. */
  touch(id: string, now: number): void {
    this.#sql.exec(
      "UPDATE grant_token SET used_at = ? WHERE id = ? AND (used_at IS NULL OR used_at < ?)",
      now,
      id,
      now - TOUCH_EVERY_MS
    );
  }

  /** Ends the grant whose access token hashes to `accessHash`: whether there was one. */
  revokeToken(accessHash: string): boolean {
    return (
      this.#sql.exec(
        "DELETE FROM grant_token WHERE access_hash = ?",
        accessHash
      ).rowsWritten > 0
    );
  }

  /** Ends every grant `member` approved. */
  revokeMember(member: string): void {
    this.#sql.exec("DELETE FROM grant_token WHERE member = ?", member);
  }

  /** Forgets every grant and everything spent: the group is gone. */
  forget(): void {
    this.#sql.exec("DELETE FROM grant_token");
    this.#sql.exec("DELETE FROM spent");
  }
}
