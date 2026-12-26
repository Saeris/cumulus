/**
 * A group's preferences in Bluesky's apps (`app.bsky.actor.getPreferences` and `putPreferences`), kept here as an account's PDS keeps them and as the reference group host keeps them from v0.12.0 (`preferences.rs`): saved feeds, muted words, what to show. Without them, a Bluesky client signed in as a group can't load its feeds. An app signed in as the group reads them and replaces them whole, as far as its token's scope holds calling them at Bluesky's AppView and its member still acts as the group anywhere (`repo:*`), as a call to another service asks.
 *
 * As the reference PDS keeps them for a session with full access, which one acting as the group anywhere is (from v0.16.0): each names its `$type`, in `app.bsky`; a birth date (`personalDetailsPref`) is kept, and read back with the age the PDS works out from it (`declaredAgePref`), which is never kept itself. A call `atproto-proxy` names another service for is sent on by the reference; this host sends nothing on, so it is not answered.
 */
import { isDatetime } from "@atcute/lexicons/syntax";
import type { Sent } from "./lexicons";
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

/** A birth date. */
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

const field = (value: unknown, key: string): unknown =>
  typeof value === "object" && value !== null
    ? Reflect.get(value, key)
    : undefined;

/** The preferences a body lists, to keep: each named by its `$type` in `app.bsky`, a birth date a datetime as its lexicon has it, and an age, which is not kept, left out. */
export const kept = (body: unknown): unknown[] => {
  const listed = field(body, "preferences");

  if (!Array.isArray(listed)) {
    throw invalid("preferences is required");
  }

  return listed.filter((preference: unknown) => {
    const name = field(preference, "$type");

    if (typeof name !== "string") {
      throw invalid("Preference is missing a $type");
    }

    if (!name.startsWith("app.bsky.")) {
      throw invalid("Some preferences are not in the app.bsky namespace");
    }

    const birth: unknown =
      name === PERSONAL_DETAILS ? field(preference, "birthDate") : undefined;

    if (birth !== undefined && !isDatetime(birth)) {
      throw invalid("birthDate is a datetime");
    }

    return name !== DECLARED_AGE;
  });
};

/** Whether someone born at `birth` is `years` old at `now`, by the calendar in UTC: one born on the 29th of February, from the 1st of March of a year without one. */
export const isOver = (birth: Date, years: number, now: Date): boolean =>
  Date.UTC(
    birth.getUTCFullYear() + years,
    birth.getUTCMonth(),
    birth.getUTCDate()
  ) <= now.getTime();

/** `preferences` as an app reads them: with the age worked out from the birth date among them, if there is one. */
const withAge = (preferences: readonly unknown[], now: Date): unknown[] => {
  const details = preferences.find(
    (preference): preference is { birthDate: string } =>
      field(preference, "$type") === PERSONAL_DETAILS &&
      typeof field(preference, "birthDate") === "string"
  );

  if (details === undefined) {
    return [...preferences];
  }

  const birth = new Date(details.birthDate);

  return [
    ...preferences,
    {
      $type: DECLARED_AGE,
      isOverAge13: isOver(birth, 13, now),
      isOverAge16: isOver(birth, 16, now),
      isOverAge18: isOver(birth, 18, now)
    }
  ];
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
    preferences: withAge(
      await answered(
        groupObject(env, token.group).preferences(token.grant.member)
      ),
      new Date()
    )
  };
};

/** Replaces the group's preferences whole. It answers nothing, as atproto's PDS answers `putPreferences`, whose lexicon declares no output. */
export const putPreferences = async (
  env: Env,
  config: Config,
  headers: Headers,
  sent: Sent
): Promise<void> => {
  const token = await preferring(env, config, headers, "POST", PUT_PREFERENCES);

  await answered(
    groupObject(env, token.group).putPreferences(
      token.grant.member,
      kept(sent())
    )
  );
};
