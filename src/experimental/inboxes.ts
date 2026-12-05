/**
 * An experiment of this host's own, off unless `EXPERIMENTAL_GROUP_INBOXES` is `true`, and no part of the Atmosphere Groups spec (`spec/experimental.ts` says what it shows and what it departs from): a group that keeps inboxes of its own, as a person keeps their `org.atgrp.inbox`, which accounts outside it write in; and a group that writes in other accounts' inboxes of any type, as far as its member's roles grant it across the group, with a group token (`writingScopes`) or an app's session (`src/narrow.ts`), and reads back what it wrote there (`readBack`).
 *
 * An inbox is one of the group's own spaces, under its `org.atgrp.policy` as it is, which still says who reads it. What makes it an inbox is this host's own state, kept in the group's object beside it, never published, and not carried to another host when the group moves, as no private host state is. It takes the writes of accounts that are not members as its settings say: from anyone, or only the accounts it names; never from one it blocks, however often they write; from no more writers than `WRITERS_AT_MOST` at once, and from none faster than `WRITES_AT_MOST`. The collections it takes are said for readers and for advertising alone: nobody holds a writer to them, as nobody holds a writer to a space type's collections. Its settings are changed by XRPC methods of a test namespace of its own (`test.cumulus.inbox.*`, their lexicons in `src/experimental/lexicons/`), by a session as the group that may change the space itself; and the inboxes a group advertises are listed to anyone.
 */
import { SpacePermission } from "@atproto/oauth-scopes";
import type { Config, Env } from "../config";
import { groupObject } from "../groups";
import { isInbox } from "../invites";
import { checkInput } from "../lexicons";
import { bySession } from "../migration";
import { spaceAt } from "../rbac";
import { acting } from "../resource";
import { WRITES, type SpaceAt } from "../scopes";
import type { SpaceReadAnswer } from "../space-reads";
import { holdsAnything, type Writer } from "../spaces";
import { integer, text } from "../sql";
import { answered, XrpcError } from "../xrpc";

export const INBOXES_SCHEMA = `
  CREATE TABLE IF NOT EXISTS experimental_inbox (
    space TEXT PRIMARY KEY,
    settings TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS experimental_inbox_write (
    did TEXT NOT NULL,
    at INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS experimental_inbox_write_did ON experimental_inbox_write (did, at);
`;

const HOUR_MS = 60 * 60 * 1000;
const DAY_MS = 24 * HOUR_MS;

/** The most writers an inbox keeps at once, members writing there by its policy among them: a reader reads every writer's repo at its own host, so this is the most one reading of it costs. A writer taken out, or whose repo there is empty again, holds no place. */
export const WRITERS_AT_MOST = 100;

/** How many writes of one account outside the group the group's inboxes take, together, in an hour and in a day: plenty for one organisation's requests of another, and a fiftieth of what the reference PDS takes of one issuer's service auth in each (1,500 and 10,000). */
export const WRITES_AT_MOST: ReadonlyArray<
  readonly [ms: number, most: number, per: string]
> = [
  [HOUR_MS, 30, "hour"],
  [DAY_MS, 200, "day"]
];

/** An inbox's settings, as kept. */
export interface InboxSettings {
  /** The collections it takes, said for readers and for advertising. */
  collections: string[];
  /** Who may write there, by DID: anyone, if it names nobody. */
  writers?: string[] | undefined;
  /** Who may never write there, by DID. */
  blocked: string[];
  /** Whether anyone may find it listed. */
  advertised: boolean;
}

/** What `putInbox` takes, as its lexicon has it: the space, and the inbox's settings. */
interface PutInput {
  readonly space: string;
  readonly collections: string[];
  readonly writers?: string[];
  readonly blocked?: string[];
  readonly advertised?: boolean;
}

const forbidden = (message: string): XrpcError =>
  new XrpcError(403, "Forbidden", message);

/**
 * What a new group's admin role holds beside `ADMIN_PERMISSIONS`: writing as the group in any account's space, as far as that space's authority takes the write, and reading back what it wrote there (`read_self`), as the spec's own permission for invites in people's inboxes pairs them. Nobody may grant a permission they don't hold, as the spec has it, and the spec's own admin role holds no write in another account's space but its invites, so without this no role could ever be given one. A group made with the experiment off has no role holding it.
 */
export const WRITING_ELSEWHERE =
  "space:*?authority=*&collection=*&action=read_self&action=create&action=update&action=delete";

/** The scopes `held`, the permissions a member's roles grant across `group`, let them write with as the group in `at`, another account's space: each permission whose type, authority and key reach it (as a role's `space:<type>?authority=*&collection=…&action=create` does), made to that space alone, writing and nothing else. */
export const writingScopes = (
  held: readonly string[],
  group: string,
  at: SpaceAt
): string[] =>
  held.flatMap((scope) => {
    const permission = SpacePermission.fromString(scope);
    const writes = (permission?.action ?? []).filter((action) =>
      (WRITES as readonly string[]).includes(action)
    );
    const authority =
      permission?.authority === "self" ? group : permission?.authority;

    if (
      permission?.collection === undefined ||
      writes.length === 0 ||
      ![at.spaceType, "*"].includes(permission.spaceType) ||
      ![at.authority, "*"].includes(authority ?? "") ||
      ![at.skey, "*"].includes(permission.skey)
    ) {
      return [];
    }

    return [
      `space:${at.spaceType}?${[
        `authority=${at.authority}`,
        `skey=${at.skey}`,
        ...permission.collection.map(
          (collection) => `collection=${collection}`
        ),
        ...writes.map((action) => `action=${action}`)
      ].join("&")}`
    ];
  });

/** The inboxes a group keeps: each of its spaces that is one, with its settings, and when each write of an account outside the group was taken, for a day. */
export class Inboxes {
  readonly #sql: SqlStorage;

  constructor(sql: SqlStorage) {
    this.#sql = sql;
    sql.exec(INBOXES_SCHEMA);
  }

  /** The settings the space at `space` is an inbox on, if it is one. */
  settings(space: string): InboxSettings | undefined {
    const [row] = this.#sql
      .exec("SELECT settings FROM experimental_inbox WHERE space = ?", space)
      .toArray();

    if (row === undefined) {
      return undefined;
    }

    // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- kept as the routes checked it
    return JSON.parse(text(row["settings"])) as InboxSettings;
  }

  /** Makes the space at `space` an inbox on `settings`, or no inbox with none. */
  set(space: string, settings: InboxSettings | undefined): void {
    if (settings === undefined) {
      this.#sql.exec("DELETE FROM experimental_inbox WHERE space = ?", space);

      return;
    }

    this.#sql.exec(
      "INSERT OR REPLACE INTO experimental_inbox (space, settings) VALUES (?, ?)",
      space,
      JSON.stringify(settings)
    );
  }

  /** The inboxes advertised, by space, with the collections each takes, in URI order. */
  advertised(): Array<{ space: string; collections: string[] }> {
    return this.#sql
      .exec("SELECT space FROM experimental_inbox ORDER BY space")
      .toArray()
      .flatMap((row) => {
        const space = text(row["space"]);
        const settings = this.settings(space);

        return settings?.advertised === true
          ? [{ space, collections: settings.collections }]
          : [];
      });
  }

  /** Whether `did` may stay in the writer set of the inbox at `space` by its settings: not blocked, and among the writers it names, if it names any. Never where `space` is no inbox. */
  keeps(space: string, did: string): boolean {
    const settings = this.settings(space);

    return (
      settings !== undefined &&
      !settings.blocked.includes(did) &&
      (settings.writers?.includes(did) ?? true)
    );
  }

  /**
   * Takes a write of `did`'s, an account outside the group, in the inbox at `space`, at `now`, `writers` its writer set but the group: refused (`Forbidden`) where its settings keep them out, or where it holds `WRITERS_AT_MOST` writers already and they are not one; `RateLimitExceeded` past `WRITES_AT_MOST`. Counted towards that. `false` where `space` is no inbox.
   */
  admit(
    space: string,
    did: string,
    writers: readonly Writer[],
    now: number
  ): boolean {
    const settings = this.settings(space);

    if (settings === undefined) {
      return false;
    }

    if (settings.blocked.includes(did)) {
      throw forbidden("the inbox has blocked this repo");
    }

    if (settings.writers !== undefined && !settings.writers.includes(did)) {
      throw forbidden("the inbox takes writes only from the repos it names");
    }

    const holding = writers.filter(
      (writer) => !writer.removed && holdsAnything(writer.data)
    );

    if (
      holding.length >= WRITERS_AT_MOST &&
      !holding.some((writer) => writer.did === did)
    ) {
      throw forbidden(
        `the inbox holds as many writers as it keeps: ${String(WRITERS_AT_MOST)}`
      );
    }

    this.#sql.exec(
      "DELETE FROM experimental_inbox_write WHERE at <= ?",
      now - DAY_MS
    );

    for (const [ms, most, per] of WRITES_AT_MOST) {
      const [row] = this.#sql
        .exec(
          "SELECT COUNT(*) AS n, MIN(at) AS first FROM experimental_inbox_write WHERE did = ? AND at > ?",
          did,
          now - ms
        )
        .toArray();

      if (integer(row?.["n"]) >= most) {
        throw new XrpcError(
          429,
          "RateLimitExceeded",
          `the group's inboxes took ${String(most)} writes of this repo in the last ${per}: write again after ${new Date(integer(row?.["first"]) + ms).toISOString()}`
        );
      }
    }

    this.#sql.exec(
      "INSERT INTO experimental_inbox_write (did, at) VALUES (?, ?)",
      did,
      now
    );

    return true;
  }
}

/** The methods, in a test namespace: `cumulus.test` as a domain, under `.test`, which nobody can ever register (RFC 6761), so no one else's lexicon can be named so. */
export const PUT_INBOX = "test.cumulus.inbox.putInbox";
export const CLOSE_INBOX = "test.cumulus.inbox.closeInbox";
export const LIST_ADVERTISED = "test.cumulus.inbox.listAdvertised";

/** `test.cumulus.inbox.putInbox`: makes one of the group's spaces an inbox on the settings its input says, or changes them, for a session as the group whose scope may change the space and whose member's roles may now, as `com.atproto.space.updateSpace` asks: by the space's permission alone, as that is, and no `rpc:` one. */
export const putInbox = async (
  env: Env,
  config: Config,
  headers: Headers,
  body: unknown
): Promise<Record<string, never>> => {
  checkInput(PUT_INBOX, body);

  // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- its lexicon has checked it
  const asked = body as PutInput;
  const token = await acting(
    env,
    config,
    headers,
    "POST",
    `/xrpc/${PUT_INBOX}`
  );

  await answered(
    groupObject(env, token.group).setInbox(
      token.grant.member,
      { scope: token.grant.scope, clientId: token.grant.clientId },
      asked.space,
      {
        collections: asked.collections,
        writers: asked.writers,
        blocked: asked.blocked ?? [],
        advertised: asked.advertised ?? false
      }
    )
  );

  return {};
};

/** Whether a read of a repo in a space, `com.atproto.space.getRecord` or `listRecords` with `params`, is a session as the group reading back its own repo in another account's space of another type than a person's inbox (`readBack`), with the experiment on. Any other is a space credential's, as before. */
export const readingBack = (
  config: Config,
  headers: Headers,
  params: Record<string, unknown>
): boolean => {
  const at = spaceAt(String(params["space"]));

  return (
    config.groupInboxes &&
    bySession(headers) &&
    at !== undefined &&
    at.authority !== params["repo"] &&
    !isInbox(at)
  );
};

/** `com.atproto.space.getRecord` or `listRecords` (`nsid`) of the group's own repo in another account's space it writes in, to a session acting as it that may read it back (`Group.readsBack`), with no credential and no MAC, as a PDS answers its account's own reads there: the group reading what it wrote, at its own host, and no other repo. */
export const readBack = async (
  env: Env,
  config: Config,
  headers: Headers,
  nsid: string,
  params: Record<string, unknown>
): Promise<Response> => {
  const token = await acting(env, config, headers, "GET", `/xrpc/${nsid}`);
  const space = String(params["space"]);
  const named = (name: string): string | undefined =>
    typeof params[name] === "string" ? params[name] : undefined;

  if (params["repo"] !== token.group) {
    throw new XrpcError(
      400,
      "RepoNotFound",
      `no repo ${String(params["repo"])} in ${space} for this session`
    );
  }

  const got = await answered<SpaceReadAnswer>(
    groupObject(env, token.group).readBack(
      token.grant.member,
      token.grant.scope,
      nsid === "com.atproto.space.getRecord"
        ? {
            kind: "getRecord",
            space,
            collection: String(params["collection"]),
            rkey: String(params["rkey"])
          }
        : {
            kind: "listRecords",
            space,
            collection: named("collection"),
            cursor: named("cursor"),
            limit: typeof params["limit"] === "number" ? params["limit"] : 50,
            excludeValues: params["excludeValues"] === true
          }
    )
  );

  return Response.json(got.body);
};

/** `test.cumulus.inbox.closeInbox`: makes the space its input names no inbox, asked as `putInbox` asks. */
export const closeInbox = async (
  env: Env,
  config: Config,
  headers: Headers,
  body: unknown
): Promise<Record<string, never>> => {
  checkInput(CLOSE_INBOX, body);

  // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- its lexicon has checked it
  const { space } = body as { space: string };
  const token = await acting(
    env,
    config,
    headers,
    "POST",
    `/xrpc/${CLOSE_INBOX}`
  );

  await answered(
    groupObject(env, token.group).setInbox(
      token.grant.member,
      { scope: token.grant.scope, clientId: token.grant.clientId },
      space,
      undefined
    )
  );

  return {};
};
