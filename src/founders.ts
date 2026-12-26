/**
 * Who this host starts groups for, as the reference group host has it from v0.10.0 (`founders.rs`): anyone, where `INVITE_REQUIRED` is off; otherwise its founders, and its operators (`HOST_ADMINS`) always. A founder is named by `GROUP_FOUNDERS`, this host's own setting from before the reference had founders, or admitted: by an invite code an operator made (`org.atgrp.internal.redeemInviteCode`), by an operator (`addFounder`), or by an app the host trusts vouching for them (`redeemAdmission`, `FOUNDER_ISSUERS`). A code admits as many people as its uses, each once; removing a founder leaves their groups as they are, and disabling a code the founders it admitted.
 *
 * What is admitted is kept in the host's object, its states written down in its schema: how each founder was admitted, one way and no other; and an invite code unused, used some of its times, used up, or disabled, never used more than its count nor while disabled. Codes don't lapse: the reference's have no lifetime, nor does its lexicon give one.
 */
import { fromBase64Url } from "@atcute/multibase";
import { decodeUtf8From } from "@atcute/uint8array";
import { operator } from "./admin";
import type { Config, Env } from "./config";
import { actorView } from "./did-resolver";
import { checked, type Sent } from "./lexicons";
import { signedIn, text as bodyField, type Asking } from "./membership";
import { hostObject } from "./objects";
import { parseJwt, serviceCaller } from "./service-auth";
import { integer, text } from "./sql";
import { invalid, XrpcError } from "./core/xrpc-error";

const INTERNAL = "org.atgrp.internal";

export const FOUNDERS_SCHEMA = `
  CREATE TABLE IF NOT EXISTS invite_code (
    id INTEGER PRIMARY KEY,
    code TEXT NOT NULL UNIQUE,
    use_count INTEGER NOT NULL CHECK (use_count BETWEEN 1 AND 10000),
    used INTEGER NOT NULL DEFAULT 0 CHECK (used BETWEEN 0 AND use_count),
    disabled INTEGER NOT NULL DEFAULT 0 CHECK (disabled IN (0, 1)),
    created_by TEXT NOT NULL,
    created_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS invite_code_use (
    code TEXT NOT NULL REFERENCES invite_code (code),
    used_by TEXT NOT NULL,
    used_at INTEGER NOT NULL,
    PRIMARY KEY (code, used_by)
  );
  CREATE TRIGGER IF NOT EXISTS invite_code_spent BEFORE INSERT ON invite_code_use
  WHEN (SELECT disabled FROM invite_code WHERE code = NEW.code) IS NOT 0
  BEGIN
    SELECT RAISE(ABORT, 'an invite code disabled, or none, is used by no one');
  END;
  CREATE TRIGGER IF NOT EXISTS invite_code_counted AFTER INSERT ON invite_code_use
  BEGIN
    UPDATE invite_code SET used = used + 1 WHERE code = NEW.code;
  END;
  CREATE TABLE IF NOT EXISTS founder (
    id INTEGER PRIMARY KEY,
    did TEXT NOT NULL UNIQUE,
    admitted_at INTEGER NOT NULL,
    how TEXT NOT NULL CHECK (how IN ('code', 'operator', 'app')),
    by TEXT,
    invite_code TEXT REFERENCES invite_code (code),
    CHECK ((how = 'code') = (invite_code IS NOT NULL)),
    CHECK ((how = 'code') = (by IS NULL))
  );
`;

/** How a founder was admitted: by an invite code, by an operator, or by an app's admission. */
export type Admitted =
  | { readonly how: "code"; readonly code: string }
  | { readonly how: "operator" | "app"; readonly by: string };

/** Someone admitted to start groups here. */
export interface Founder {
  /** Their place in the list, newest highest. */
  readonly id: number;
  readonly did: string;
  readonly admittedAt: number;
  readonly admitted: Admitted;
}

/** Where an invite code stands: unused, used some of its times, used up, or disabled, whatever its uses. */
export type InviteCodeState =
  | { readonly kind: "unused"; readonly of: number }
  | { readonly kind: "partlyUsed"; readonly used: number; readonly of: number }
  | { readonly kind: "usedUp"; readonly of: number }
  | { readonly kind: "disabled"; readonly used: number; readonly of: number };

/** An invite code, and who used it, first first, with when. */
export interface InviteCode {
  /** Its place in the list, newest highest. */
  readonly id: number;
  readonly code: string;
  readonly state: InviteCodeState;
  readonly createdBy: string;
  readonly createdAt: number;
  readonly uses: ReadonlyArray<{
    readonly usedBy: string;
    readonly usedAt: number;
  }>;
}

/** What came of redeeming a code: admitted, or refused as the code stands. */
export type Redeemed =
  | { readonly admitted: true }
  | {
      readonly admitted: false;
      readonly why: "none" | "usedBefore" | InviteCodeState["kind"];
    };

/** An invite code's state, from what its row keeps: a row that keeps no state above is refused loudly. */
const stateOf = (row: Record<string, SqlStorageValue>): InviteCodeState => {
  const used = integer(row["used"]);
  const of = integer(row["use_count"]);
  const disabled = integer(row["disabled"]);

  if (disabled === 1) {
    return { kind: "disabled", used, of };
  }

  if (disabled !== 0 || used < 0 || used > of) {
    throw new Error(
      `an invite code ${String(used)} of ${String(of)} used, disabled ${String(disabled)}`
    );
  }

  return used === 0
    ? { kind: "unused", of }
    : used === of
      ? { kind: "usedUp", of }
      : { kind: "partlyUsed", used, of };
};

const admittedOf = (row: Record<string, SqlStorageValue>): Admitted => {
  const how = text(row["how"]);

  if (how === "code") {
    return { how, code: text(row["invite_code"]) };
  }

  if (how === "operator" || how === "app") {
    return { how, by: text(row["by"]) };
  }

  throw new Error(`a founder admitted by ${how}`);
};

/** The founders and invite codes, as the host's object keeps them. */
export class Founders {
  readonly #storage: DurableObjectStorage;

  constructor(storage: DurableObjectStorage) {
    this.#storage = storage;
    storage.sql.exec(FOUNDERS_SCHEMA);
  }

  /** Whether `did` is a founder admitted. */
  isFounder(did: string): boolean {
    return (
      this.#storage.sql
        .exec("SELECT 1 FROM founder WHERE did = ?", did)
        .toArray().length > 0
    );
  }

  /** Every founder admitted, by DID. */
  dids(): string[] {
    return this.#storage.sql
      .exec("SELECT did FROM founder ORDER BY id")
      .toArray()
      .map((row) => text(row["did"]));
  }

  /** Makes `did` a founder, added by an operator or vouched for by an app; one already stays as they were admitted. */
  add(
    did: string,
    admitted: Extract<Admitted, { by: string }>,
    now: number
  ): void {
    this.#storage.sql.exec(
      "INSERT INTO founder (did, admitted_at, how, by) VALUES (?, ?, ?, ?) ON CONFLICT (did) DO NOTHING",
      did,
      now,
      admitted.how,
      admitted.by
    );
  }

  /** Makes `did` no founder: the codes they used stay used. */
  remove(did: string): void {
    this.#storage.sql.exec("DELETE FROM founder WHERE did = ?", did);
  }

  /** At most `limit` founders admitted before the one at `before`, newest first. */
  founders(before: number, limit: number): Founder[] {
    return this.#storage.sql
      .exec(
        "SELECT * FROM founder WHERE id < ? ORDER BY id DESC LIMIT ?",
        before,
        limit
      )
      .toArray()
      .map((row) => ({
        id: integer(row["id"]),
        did: text(row["did"]),
        admittedAt: integer(row["admitted_at"]),
        admitted: admittedOf(row)
      }));
  }

  /** Keeps a new code, made by the operator `by`, admitting `useCount` people. */
  createCode(code: string, useCount: number, by: string, now: number): void {
    this.#storage.sql.exec(
      "INSERT INTO invite_code (code, use_count, created_by, created_at) VALUES (?, ?, ?, ?)",
      code,
      useCount,
      by,
      now
    );
  }

  /** Stops `code` admitting anyone more: whether there is such a code. */
  disableCode(code: string): boolean {
    return (
      this.#storage.sql.exec(
        "UPDATE invite_code SET disabled = 1 WHERE code = ?",
        code
      ).rowsWritten > 0
    );
  }

  /** At most `limit` codes made before the one at `before`, newest first, each with its uses. */
  codes(before: number, limit: number): InviteCode[] {
    const { sql } = this.#storage;

    return sql
      .exec(
        "SELECT * FROM invite_code WHERE id < ? ORDER BY id DESC LIMIT ?",
        before,
        limit
      )
      .toArray()
      .map((row) => {
        const code = text(row["code"]);

        return {
          id: integer(row["id"]),
          code,
          state: stateOf(row),
          createdBy: text(row["created_by"]),
          createdAt: integer(row["created_at"]),
          uses: sql
            .exec(
              "SELECT used_by, used_at FROM invite_code_use WHERE code = ? ORDER BY used_at, rowid",
              code
            )
            .toArray()
            .map((use) => ({
              usedBy: text(use["used_by"]),
              usedAt: integer(use["used_at"])
            }))
        };
      });
  }

  /** Admits `did` by `code`, spending one of its uses, in one transaction: admitted once they are a founder, as one already is, spending nothing; refused, spending nothing, where there is no such code, it is disabled or used up, or `did` used it before. */
  redeem(code: string, did: string, now: number): Redeemed {
    return this.#storage.transactionSync((): Redeemed => {
      const { sql } = this.#storage;

      if (this.isFounder(did)) {
        return { admitted: true };
      }

      const [row] = sql
        .exec("SELECT * FROM invite_code WHERE code = ?", code)
        .toArray();

      if (row === undefined) {
        return { admitted: false, why: "none" };
      }

      const state = stateOf(row);

      if (state.kind !== "unused" && state.kind !== "partlyUsed") {
        return { admitted: false, why: state.kind };
      }

      if (
        sql
          .exec(
            "SELECT 1 FROM invite_code_use WHERE code = ? AND used_by = ?",
            code,
            did
          )
          .toArray().length > 0
      ) {
        return { admitted: false, why: "usedBefore" };
      }

      sql.exec(
        "INSERT INTO invite_code_use (code, used_by, used_at) VALUES (?, ?, ?)",
        code,
        did,
        now
      );
      sql.exec(
        "INSERT INTO founder (did, admitted_at, how, invite_code) VALUES (?, ?, 'code', ?)",
        did,
        now,
        code
      );

      return { admitted: true };
    });
  }
}

/** Who this host takes a group in for, moved here: anyone, or those of `founders` its roles let configure it. */
export type Founding =
  | { readonly kind: "anyone" }
  | { readonly kind: "founders"; readonly founders: readonly string[] };

/** Whether this host starts groups for `did` whatever is admitted: for anyone, as `INVITE_REQUIRED` is off, or `did` is one of its operators or named by `GROUP_FOUNDERS`. */
const foundsAnyway = (config: Config, did: string): boolean =>
  !config.inviteRequired ||
  config.hostAdmins.includes(did) ||
  config.groupFounders.includes(did);

/** Whether this host starts groups for `did`: anyway, or as a founder admitted. */
export const mayFound = async (
  env: Env,
  config: Config,
  did: string
): Promise<boolean> =>
  foundsAnyway(config, did) || hostObject(env).isFounder(did);

/** Who this host takes a group in for, moved here: anyone, while it asks no invite; else its founders, by setting, as its operators, or admitted. */
export const founding = async (env: Env, config: Config): Promise<Founding> =>
  config.inviteRequired
    ? {
        kind: "founders",
        founders: [
          ...config.groupFounders,
          ...config.hostAdmins,
          ...(await hostObject(env).founderDids())
        ]
      }
    : { kind: "anyone" };

/** Refuses `did` a group here unless this host starts groups for them, as the reference refuses one (`NotAllowed`). */
export const refuseUnlessFounder = async (
  env: Env,
  config: Config,
  did: string
): Promise<void> => {
  if (!(await mayFound(env, config, did))) {
    throw new XrpcError(
      403,
      "NotAllowed",
      "this host starts groups by invite: redeem an invite code first"
    );
  }
};

/** The field `key` of `body`, an input its lexicon has checked, which requires it. */
const field = (body: unknown, key: string): string =>
  String(bodyField(body, key));

/** A code as someone typed it: without the spaces around it, in lower case, as the host makes them. */
const typed = (body: unknown): string =>
  field(body, "code").trim().toLowerCase();

const invalidCode = (message: string): XrpcError =>
  new XrpcError(400, "InvalidInviteCode", message);

/** The alphabet of a code: base32's, in lower case. */
const ALPHABET = "abcdefghijklmnopqrstuvwxyz234567";

/** A new code for the host at `publicUrl`: its domain with dashes for dots, then two runs of five random letters and digits, 50 bits (`groups-example-com-k3j9x-a8q2m`), as the reference makes them. */
export const newCode = (publicUrl: string): string => {
  const domain = new URL(publicUrl).hostname.replaceAll(".", "-");
  const chars = [...crypto.getRandomValues(new Uint8Array(10))]
    .map((byte) => ALPHABET[byte % 32])
    .join("");

  return `${domain}-${chars.slice(0, 5)}-${chars.slice(5)}`;
};

/** Where a page of a list begins: after the cursor the last page gave, or at the newest. */
const before = (params: Record<string, unknown>): number => {
  const cursor = params["cursor"];

  if (cursor === undefined) {
    return Number.MAX_SAFE_INTEGER;
  }

  if (typeof cursor !== "string" || !/^\d+$/u.test(cursor)) {
    throw invalid("a cursor this host gave");
  }

  return Number(cursor);
};

/** `rows`, read one past a page of `limit`: the page, and the cursor to the next when there is one. */
const pageOf = <T extends { readonly id: number }>(
  rows: readonly T[],
  limit: number
): { page: T[]; cursor?: string } => {
  const page = rows.slice(0, limit);
  const last = page.at(-1);

  return rows.length > limit && last !== undefined
    ? { page, cursor: String(last.id) }
    : { page };
};

const limitOf = (params: Record<string, unknown>): number =>
  typeof params["limit"] === "number" ? params["limit"] : 50;

const iso = (ms: number): string => new Date(ms).toISOString();

/** Makes the caller a founder by an invite code, spending one of its uses: nothing is spent for a caller the host starts groups for already. */
export const redeemInviteCode = async (
  asking: Asking,
  sent: Sent
): Promise<Record<string, never>> => {
  const lxm = `${INTERNAL}.redeemInviteCode`;

  const me = await signedIn(asking, lxm);
  const body = checked(lxm, sent);

  if (foundsAnyway(asking.config, me)) {
    return {};
  }

  const redeemed = await hostObject(asking.env).redeemInviteCode(
    typed(body),
    me,
    Date.now()
  );

  if (!redeemed.admitted) {
    throw invalidCode(
      "no such invite code, or it is disabled or used up, or you used it before"
    );
  }

  return {};
};

/** The method an admission is for, as its `lxm` names it. */
const ADMISSION = `${INTERNAL}.redeemAdmission`;

const invalidAdmission = (why: string): XrpcError =>
  new XrpcError(
    400,
    "InvalidAdmission",
    `not an admission this host takes: ${why}`
  );

/**
 * Who vouched in `token`, an admission, and whom for: once it is from an app `FOUNDER_ISSUERS` names, signed with that app's key, for this host and `redeemAdmission`, unlapsed, and naming someone (`sub`), as the reference reads one. The issuer is judged before its key is read, so a token from anyone else costs no lookup.
 */
export const admission = async (
  config: Config,
  token: string
): Promise<{ issuer: string; sub: string }> => {
  let issuer: string;
  let sub: unknown;

  try {
    issuer = parseJwt(token).claims.iss;
    sub = JSON.parse(
      decodeUtf8From(fromBase64Url(token.split(".")[1] ?? ""))
    ).sub;
  } catch {
    throw invalidAdmission("not a JWT");
  }

  if (!config.founderIssuers.includes(issuer)) {
    throw invalidAdmission(`${issuer} admits no one here`);
  }

  try {
    await serviceCaller(`Bearer ${token}`, {
      lxm: ADMISSION,
      serviceDid: config.serviceDid,
      plcUrl: config.plcUrl
    });
  } catch (cause) {
    throw invalidAdmission(cause instanceof Error ? cause.message : "refused");
  }

  if (typeof sub !== "string") {
    throw invalidAdmission("it names no one");
  }

  return { issuer, sub };
};

/** Makes the caller a founder on an app's word: an admission it signed for them. Nothing changes for a caller the host starts groups for already; either way, it answers who vouched. */
export const redeemAdmission = async (
  asking: Asking,
  sent: Sent
): Promise<{ issuer: string }> => {
  const me = await signedIn(asking, ADMISSION);
  const body = checked(ADMISSION, sent);
  const { issuer, sub } = await admission(asking.config, field(body, "token"));

  if (sub !== me) {
    throw new XrpcError(
      400,
      "AdmissionForAnother",
      `this admission is for ${sub}, not ${me}`
    );
  }

  if (!(await mayFound(asking.env, asking.config, me))) {
    await hostObject(asking.env).addFounder(
      me,
      { how: "app", by: issuer },
      Date.now()
    );
  }

  return { issuer };
};

/** Makes an invite code admitting `useCount` people, for one of the host's operators. */
export const createInviteCode = async (
  asking: Asking,
  sent: Sent
): Promise<{ code: string }> => {
  const lxm = `${INTERNAL}.createInviteCode`;

  const me = await operator(asking, lxm);
  const body = checked(lxm, sent);
  const code = newCode(asking.config.publicUrl);
  // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- its lexicon has checked it
  const { useCount } = body as { useCount: number };

  await hostObject(asking.env).createInviteCode(code, useCount, me, Date.now());

  return { code };
};

/** Stops an invite code admitting anyone more, for one of the host's operators. */
export const disableInviteCode = async (
  asking: Asking,
  sent: Sent
): Promise<Record<string, never>> => {
  const lxm = `${INTERNAL}.disableInviteCode`;

  await operator(asking, lxm);
  const body = checked(lxm, sent);

  if (!(await hostObject(asking.env).disableInviteCode(typed(body)))) {
    throw invalidCode("no such invite code");
  }

  return {};
};

/** The invite codes made, newest first, with who used each, for one of the host's operators. */
export const listInviteCodes = async (
  asking: Asking,
  sent: Sent<Record<string, unknown>>
): Promise<Record<string, unknown>> => {
  await operator(asking, `${INTERNAL}.listInviteCodes`);
  const params = sent();

  const limit = limitOf(params);
  const { page, cursor } = pageOf(
    await hostObject(asking.env).inviteCodes(before(params), limit + 1),
    limit
  );

  return {
    codes: page.map(({ code, state, createdBy, createdAt, uses }) => ({
      code,
      useCount: state.of,
      disabled: state.kind === "disabled",
      createdBy,
      createdAt: iso(createdAt),
      uses: uses.map(({ usedBy, usedAt }) => ({
        usedBy,
        usedAt: iso(usedAt)
      }))
    })),
    ...(cursor !== undefined && { cursor })
  };
};

/** Makes someone a founder with no code, for one of the host's operators. */
export const addFounder = async (
  asking: Asking,
  sent: Sent
): Promise<Record<string, never>> => {
  const lxm = `${INTERNAL}.addFounder`;

  const me = await operator(asking, lxm);
  const body = checked(lxm, sent);

  await hostObject(asking.env).addFounder(
    field(body, "did"),
    { how: "operator", by: me },
    Date.now()
  );

  return {};
};

/** Stops starting groups for someone admitted, for one of the host's operators: their groups stay. One `GROUP_FOUNDERS` names, or an operator, stays a founder whatever this says. */
export const removeFounder = async (
  asking: Asking,
  sent: Sent
): Promise<Record<string, never>> => {
  const lxm = `${INTERNAL}.removeFounder`;

  await operator(asking, lxm);
  const body = checked(lxm, sent);
  await hostObject(asking.env).removeFounder(field(body, "did"));

  return {};
};

/** The founders admitted, newest first, and how, for one of the host's operators. Those `GROUP_FOUNDERS` names, and the operators, are founders without being admitted, and listed only once they are. */
export const listFounders = async (
  asking: Asking,
  sent: Sent<Record<string, unknown>>
): Promise<Record<string, unknown>> => {
  await operator(asking, `${INTERNAL}.listFounders`);
  const params = sent();

  const limit = limitOf(params);
  const { page, cursor } = pageOf(
    await hostObject(asking.env).founders(before(params), limit + 1),
    limit
  );

  return {
    founders: await Promise.all(
      page.map(async ({ did, admittedAt, admitted }) => ({
        ...(await actorView(asking.config.plcUrl, did)),
        admittedAt: iso(admittedAt),
        ...(admitted.how === "code"
          ? { inviteCode: admitted.code }
          : { admittedBy: admitted.by })
      }))
    ),
    ...(cursor !== undefined && { cursor })
  };
};
