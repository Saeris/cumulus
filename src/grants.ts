/**
 * What acts as a group, kept in its own Durable Object: each grant (a token a member took with `getGroupAuth`, or an app's OAuth grant), the member who approved it, the client and how it authenticated, its scope and the DPoP key it is bound to, its access and refresh tokens by hash alone; the codes a member's approval left for an app to exchange, by hash, until they lapse a minute later; and what may be used only once (a DPoP proof's `jti`, a client assertion's, a delegation token's), spent until it would lapse anyway. As the reference host keeps them (`oauth_store.rs`), but per group rather than in one database.
 *
 * A token, a refresh token and a code each lead to their group without a host-wide lookup: each names the group in a prefix (`tokenFor`), and the group's object holds its hash. A DPoP proof is spent in the group it is about, the one its token or code is of, or, for `getGroupAuth`, the one its request names. A request pushed before anyone picked a group is the host's to keep (`src/requests.ts`).
 */
import { fromBase16, fromBase64Url, toBase64Url } from "@atcute/multibase";
import { decodeUtf8From, encodeUtf8 } from "@atcute/uint8array";
import { names } from "./activity";
import type { Config } from "./config";
import { hmac, random } from "./dpop";
import { integer, text } from "./sql";

export const GRANTS_SCHEMA = `
  CREATE TABLE IF NOT EXISTS grant_token (
    id TEXT PRIMARY KEY,
    member TEXT NOT NULL,
    client_id TEXT NOT NULL,
    client_auth TEXT NOT NULL,
    source TEXT NOT NULL,
    scope TEXT NOT NULL,
    dpop_jkt TEXT NOT NULL,
    access_hash TEXT NOT NULL UNIQUE,
    access_expires INTEGER NOT NULL,
    refresh_hash TEXT UNIQUE,
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    used_at INTEGER
  );
  CREATE INDEX IF NOT EXISTS grant_token_member ON grant_token (member);
  CREATE TABLE IF NOT EXISTS oauth_code (
    code_hash TEXT PRIMARY KEY,
    client_id TEXT NOT NULL,
    client_auth TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    code_challenge TEXT NOT NULL,
    dpop_jkt TEXT NOT NULL,
    member TEXT NOT NULL,
    scope TEXT NOT NULL,
    expires_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS spent (
    kind TEXT NOT NULL,
    key TEXT NOT NULL,
    until INTEGER NOT NULL,
    PRIMARY KEY (kind, key)
  );
  CREATE INDEX IF NOT EXISTS spent_until ON spent (until);
`;

/** How long a group token lasts, unrefreshed. */
export const GROUP_TOKEN_MS = 15 * 60_000;

/** The client a group token is issued to: the host itself, for the member. */
export const GROUP_AUTH_CLIENT = "getGroupAuth";

/** How often a grant's last use is kept, at most. */
const TOUCH_EVERY_MS = 60_000;

/** How a client authenticated: as itself alone (`none`), or by a client assertion signed with the key whose thumbprint is `jkt`. A later request must authenticate as the first did. */
export interface ClientAuth {
  readonly method: "none" | "private_key_jwt";
  readonly jkt?: string;
}

/** Whether a later request authenticates as the first did: the same method, and for a confidential client, the same key. */
export const sameAuth = (first: ClientAuth, now: ClientAuth): boolean =>
  first.method === now.method && first.jkt === now.jkt;

/** How `getGroupAuth`'s tokens are issued: to the host itself, for the member. */
const BY_THE_HOST: ClientAuth = { method: "none" };

/** A grant that acts as the group: whose, for what, and bound to which key. */
export interface Grant {
  readonly id: string;
  readonly member: string;
  readonly clientId: string;
  readonly clientAuth: ClientAuth;
  readonly source: string;
  readonly scope: string;
  readonly dpopJkt: string;
  /** In milliseconds since the epoch. */
  readonly accessExpires: number;
}

/** A grant as it is kept: until when it may be refreshed, or used at all if it can't be. */
export type Kept = Grant & { readonly expiresAt: number };

/** A grant as `org.atgrp.internal.listGroupTokens` shows it: when it was given, last used (at most a minute out) and lapses unrefreshed, each in milliseconds since the epoch. */
export type Listed = Kept & {
  readonly createdAt: number;
  readonly usedAt?: number;
};

/** What a member's approval left for an app: the request it answered, the member, and what the app may do. A code is good once. */
export interface Code {
  readonly clientId: string;
  readonly clientAuth: ClientAuth;
  readonly redirectUri: string;
  readonly codeChallenge: string;
  readonly dpopJkt: string;
  readonly member: string;
  readonly scope: string;
  readonly expiresAt: number;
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

/** The group a token is of, if this host made its prefix, under its rotation key or the one before while that is being changed, so apps and arrivals keep the tokens they have: where to look it up, nothing more. A prefix it didn't make wakes no group's object. */
export const groupOfToken = async (
  {
    rotationKey,
    previousRotationKey
  }: Pick<Config, "rotationKey" | "previousRotationKey">,
  token: string
): Promise<string | undefined> => {
  const [prefix = "", mac = "", rest, ...more] = token.split(".");

  if (rest === undefined || more.length > 0) {
    return undefined;
  }

  try {
    const did = decodeUtf8From(fromBase64Url(prefix));

    if (!did.startsWith("did:")) {
      return undefined;
    }

    return mac === (await routeMac(rotationKey, did)) ||
      (previousRotationKey !== undefined &&
        mac === (await routeMac(previousRotationKey, did)))
      ? did
      : undefined;
  } catch {
    return undefined;
  }
};

/** A client's authentication, as kept. */
const authOf = (value: SqlStorageValue | undefined): ClientAuth => {
  // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- JSON this object wrote
  const kept = JSON.parse(text(value)) as ClientAuth;

  return kept.jkt === undefined
    ? { method: kept.method }
    : { method: kept.method, jkt: kept.jkt };
};

const grantOf = (row: Record<string, SqlStorageValue>): Kept => ({
  id: text(row["id"]),
  member: text(row["member"]),
  clientId: text(row["client_id"]),
  clientAuth: authOf(row["client_auth"]),
  source: text(row["source"]),
  scope: text(row["scope"]),
  dpopJkt: text(row["dpop_jkt"]),
  accessExpires: integer(row["access_expires"]),
  expiresAt: integer(row["expires_at"])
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

  /** Keeps a grant, its access token by `accessHash`, and its refresh token by `refreshHash` if it has one. A grant `getGroupAuth` gives names the host as its client. */
  issue(
    grant: Omit<Kept, "clientAuth"> & { readonly clientAuth?: ClientAuth },
    hashes: { readonly access: string; readonly refresh?: string },
    now: number
  ): void {
    this.#sql.exec(
      "INSERT INTO grant_token (id, member, client_id, client_auth, source, scope, dpop_jkt, access_hash, access_expires, refresh_hash, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
      grant.id,
      grant.member,
      grant.clientId,
      JSON.stringify(grant.clientAuth ?? BY_THE_HOST),
      grant.source,
      grant.scope,
      grant.dpopJkt,
      hashes.access,
      grant.accessExpires,
      hashes.refresh ?? null,
      grant.expiresAt,
      now
    );
  }

  /** The grant whose refresh token hashes to `refreshHash`, while it lasts. */
  byRefresh(refreshHash: string, now: number): Kept | undefined {
    const [row] = this.#sql
      .exec(
        "SELECT * FROM grant_token WHERE refresh_hash = ? AND expires_at > ?",
        refreshHash,
        now
      )
      .toArray();

    return row === undefined ? undefined : grantOf(row);
  }

  /** Gives the grant whose refresh token hashes to `old` new tokens, lasting as long as each says: the old ones stop working. Whether it was there to refresh, unrefreshed and unrevoked. */
  rotate(
    old: string,
    next: {
      readonly access: string;
      readonly accessExpires: number;
      readonly refresh: string;
      readonly expiresAt: number;
    },
    now: number
  ): boolean {
    return (
      this.#sql.exec(
        "UPDATE grant_token SET access_hash = ?, access_expires = ?, refresh_hash = ?, expires_at = ? WHERE refresh_hash = ? AND expires_at > ?",
        next.access,
        next.accessExpires,
        next.refresh,
        next.expiresAt,
        old,
        now
      ).rowsWritten > 0
    );
  }

  /** Keeps what a member's approval left for an app, by its code's hash. Codes lapsed by `now` are forgotten. */
  keepCode(codeHash: string, code: Code, now: number): void {
    this.#sql.exec("DELETE FROM oauth_code WHERE expires_at <= ?", now);
    this.#sql.exec(
      "INSERT INTO oauth_code (code_hash, client_id, client_auth, redirect_uri, code_challenge, dpop_jkt, member, scope, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
      codeHash,
      code.clientId,
      JSON.stringify(code.clientAuth),
      code.redirectUri,
      code.codeChallenge,
      code.dpopJkt,
      code.member,
      code.scope,
      code.expiresAt
    );
  }

  /** What the code hashing to `codeHash` was left for, forgotten as it is read: a code is good once. Lapsed or not; the caller says. */
  redeemCode(codeHash: string): Code | undefined {
    const [row] = this.#sql
      .exec("DELETE FROM oauth_code WHERE code_hash = ? RETURNING *", codeHash)
      .toArray();

    return row === undefined
      ? undefined
      : {
          clientId: text(row["client_id"]),
          clientAuth: authOf(row["client_auth"]),
          redirectUri: text(row["redirect_uri"]),
          codeChallenge: text(row["code_challenge"]),
          dpopJkt: text(row["dpop_jkt"]),
          member: text(row["member"]),
          scope: text(row["scope"]),
          expiresAt: integer(row["expires_at"])
        };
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

  /** Every grant lasting past `now`, the newest first, as the reference lists a group's. */
  lasting(now: number): Listed[] {
    return this.#sql
      .exec(
        "SELECT * FROM grant_token WHERE expires_at > ? ORDER BY created_at DESC, id",
        now
      )
      .toArray()
      .map((row) => {
        const usedAt = row["used_at"];

        return {
          ...grantOf(row),
          createdAt: integer(row["created_at"]),
          ...(typeof usedAt === "number" && { usedAt })
        };
      });
  }

  /** Ends the grant `id`. */
  revoke(id: string): void {
    this.#sql.exec("DELETE FROM grant_token WHERE id = ?", id);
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

  /** Ends the grant either of whose tokens hashes to `hash`, as RFC 7009 lets a client revoke either: whether there was one. */
  revokeToken(hash: string): boolean {
    return (
      this.#sql.exec(
        "DELETE FROM grant_token WHERE access_hash = ? OR refresh_hash = ?",
        hash,
        hash
      ).rowsWritten > 0
    );
  }

  /** Ends every grant `member` approved, and every code their approval left. */
  revokeMember(member: string): void {
    this.#sql.exec("DELETE FROM grant_token WHERE member = ?", member);
    this.#sql.exec("DELETE FROM oauth_code WHERE member = ?", member);
  }

  /** Ends every grant, and forgets every code, whose scope names `did`: a token for their inbox, lapsed or not, kept as what the group wrote there with. */
  forgetPerson(did: string): void {
    for (const table of ["grant_token", "oauth_code"]) {
      this.#sql.exec(
        `DELETE FROM ${table} WHERE rowid IN (SELECT value FROM json_each(?))`,
        JSON.stringify(
          this.#sql
            .exec(`SELECT rowid AS at, scope FROM ${table}`)
            .toArray()
            .filter((row) =>
              [did, encodeURIComponent(did)].some((name) =>
                names(text(row["scope"]), name)
              )
            )
            .map((row) => integer(row["at"]))
        )
      );
    }
  }

  /** Ends every grant, and every code an approval left: the group is taken down. What was spent stays spent. */
  revokeAll(): void {
    this.#sql.exec("DELETE FROM grant_token");
    this.#sql.exec("DELETE FROM oauth_code");
  }

  /** Forgets every grant and everything spent: the group is gone. */
  forget(): void {
    this.#sql.exec("DELETE FROM grant_token");
    this.#sql.exec("DELETE FROM oauth_code");
    this.#sql.exec("DELETE FROM spent");
  }
}
