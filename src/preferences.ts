/**
 * A group's preferences in Bluesky's apps (`app.bsky.actor.getPreferences` and `putPreferences`), kept here as an account's PDS keeps them and as the reference group host keeps them from v0.12.0 (`preferences.rs`): saved feeds, muted words, what to show. Without them, a Bluesky client signed in as a group can't load its feeds. An app signed in as the group reads them and replaces them whole, as far as its token's scope holds calling them at Bluesky's AppView and its member still acts as the group anywhere (`repo:*`), as a call to another service asks.
 *
 * As the reference PDS keeps them for a session without full access, which none acting as a group is: each names its `$type`, in `app.bsky`; a birth date (`personalDetailsPref`) is never set; and an age the PDS would work out from one (`declaredAgePref`) is never kept. A call `atproto-proxy` names another service for is sent on by the reference; this host sends nothing on, so it is not answered.
 */
import type { Config, Env } from "./config";
import { groupObject } from "./objects";
import { acting, type Acting } from "./resource";
import { text } from "./sql";
import { answered } from "./xrpc";
import { invalid, XrpcError } from "./core/xrpc-error";

const GET_PREFERENCES = "app.bsky.actor.getPreferences";
const PUT_PREFERENCES = "app.bsky.actor.putPreferences";

/** The AppView a call naming none is for. */
const BSKY_APPVIEW = "did:web:api.bsky.app#bsky_appview";

/** A birth date, which only a session with full access sets. */
const PERSONAL_DETAILS = "app.bsky.actor.defs#personalDetailsPref";

/** An age, which a PDS works out from a birth date. */
const DECLARED_AGE = "app.bsky.actor.defs#declaredAgePref";

export const PREFERENCES_SCHEMA = `
  CREATE TABLE IF NOT EXISTS preference (
    id INTEGER PRIMARY KEY,
    value TEXT NOT NULL
  );
`;

/** The group's preferences, in the order an app put them, as its object keeps them. */
export class Preferences {
  readonly #sql: SqlStorage;

  constructor(sql: SqlStorage) {
    this.#sql = sql;
    sql.exec(PREFERENCES_SCHEMA);
  }

  all(): unknown[] {
    return this.#sql
      .exec("SELECT value FROM preference ORDER BY id")
      .toArray()
      .map((row): unknown => JSON.parse(text(row["value"])));
  }

  /** Puts `preferences` in place of those kept. Run in a transaction. */
  put(preferences: readonly unknown[]): void {
    this.#sql.exec("DELETE FROM preference");

    for (const preference of preferences) {
      this.#sql.exec(
        "INSERT INTO preference (value) VALUES (?)",
        JSON.stringify(preference)
      );
    }
  }

  forget(): void {
    this.#sql.exec("DELETE FROM preference");
  }
}

/** The preferences a body lists, to keep: each named by its `$type` in `app.bsky`, none a session without full access may set, and an age, which is not kept, left out. */
export const kept = (body: unknown): unknown[] => {
  const listed: unknown =
    typeof body === "object" && body !== null
      ? Reflect.get(body, "preferences")
      : undefined;

  if (!Array.isArray(listed)) {
    throw invalid("preferences is required");
  }

  return listed.filter((preference: unknown) => {
    const name: unknown =
      typeof preference === "object" && preference !== null
        ? Reflect.get(preference, "$type")
        : undefined;

    if (typeof name !== "string") {
      throw invalid("Preference is missing a $type");
    }

    if (!name.startsWith("app.bsky.")) {
      throw invalid("Some preferences are not in the app.bsky namespace");
    }

    if (name === PERSONAL_DETAILS) {
      throw invalid(`Do not have authorization to set preferences: ${name}`);
    }

    return name !== DECLARED_AGE;
  });
};

/** The token a call of `lxm` acts with, once its scope may call it at the AppView it names (Bluesky's, unless `atproto-proxy` names another `#bsky_appview`). */
const preferring = async (
  env: Env,
  config: Config,
  headers: Headers,
  method: "GET" | "POST",
  lxm: string
): Promise<Acting> => {
  const aud = headers.get("atproto-proxy") ?? BSKY_APPVIEW;

  // Another service's preferences are its own to keep: the reference sends the call on, which this host doesn't.
  if (!aud.endsWith("#bsky_appview")) {
    throw new XrpcError(
      501,
      "MethodNotImplemented",
      `this host sends no call on to ${aud}`
    );
  }

  const token = await acting(env, config, headers, method, `/xrpc/${lxm}`);

  if (!token.permissions.rpc(aud, lxm)) {
    throw new XrpcError(
      403,
      "ScopeMissing",
      `the token's scope does not hold rpc:${lxm}?aud=${aud}`
    );
  }

  return token;
};

export const getPreferences = async (
  env: Env,
  config: Config,
  headers: Headers
): Promise<{ preferences: unknown[] }> => {
  const token = await preferring(env, config, headers, "GET", GET_PREFERENCES);

  return {
    preferences: await answered(
      groupObject(env, token.group).preferences(token.grant.member)
    )
  };
};

/** Replaces the group's preferences whole. It answers nothing, as atproto's PDS answers `putPreferences`, whose lexicon declares no output. */
export const putPreferences = async (
  env: Env,
  config: Config,
  headers: Headers,
  body: unknown
): Promise<void> => {
  const token = await preferring(env, config, headers, "POST", PUT_PREFERENCES);

  await answered(
    groupObject(env, token.group).putPreferences(token.grant.member, kept(body))
  );
};
