/**
 * A group's moderation queue, which the host keeps privately in the group's own Durable Object, as the reference group host keeps it (`moderation.rs`): its subjects (an account's DID, or a record's URI in one of the group's spaces), each `open` or `resolved` with its moderators' tags, and what happened to each, in order: reports, appeals, a moderator's status changes, notes and tags, labels the group wrote or deleted, and ejections. It is not the group's to publish, and it does not move with the group.
 */
import { isDid, isNsid, isRecordKey } from "@atcute/lexicons/syntax";
import { spaceUri } from "./rbac";
import { integer, text } from "./sql";

/** The table of subjects in the queue, as `name`: each `open` or `resolved`, as `Queued["status"]` has it. */
const subjectTable = (name: string): string => `
  CREATE TABLE IF NOT EXISTS ${name} (
    subject TEXT PRIMARY KEY,
    status TEXT NOT NULL CHECK (status IN ('open', 'resolved')),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
  );
`;

/** The queue's subjects as they were kept before their status was checked: made again as `subjectTable` has it, a status neither (none was ever written) kept as `open`, as it was read, so a subject that may want a moderator's look is not hidden as resolved. */
const SUBJECT_STATUS = `
  DROP TABLE IF EXISTS mod_subject_status;
  ${subjectTable("mod_subject_status")}
  INSERT INTO mod_subject_status (subject, status, created_at, updated_at)
    SELECT subject, CASE status WHEN 'resolved' THEN 'resolved' ELSE 'open' END, created_at, updated_at FROM mod_subject;
  DROP TABLE mod_subject;
  ALTER TABLE mod_subject_status RENAME TO mod_subject;
`;

export const MODERATION_SCHEMA = `
  ${subjectTable("mod_subject")}
  CREATE TABLE IF NOT EXISTS mod_tag (
    subject TEXT NOT NULL,
    tag TEXT NOT NULL,
    PRIMARY KEY (subject, tag)
  );
  CREATE TABLE IF NOT EXISTS mod_event (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    subject TEXT NOT NULL,
    kind TEXT NOT NULL,
    actor TEXT,
    cid TEXT,
    reason_type TEXT,
    reason TEXT,
    rule TEXT,
    status TEXT,
    val TEXT,
    uri TEXT,
    note TEXT,
    added TEXT,
    removed TEXT,
    exp INTEGER,
    created_at INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS mod_event_subject ON mod_event (subject, seq);
`;

/** The `$type` of the moderation views and events. */
const DEFS = "org.atgrp.mod.defs";

/** What a subject is: an account, or a record in one of the group's spaces, by its author. */
export type Subject =
  | { readonly kind: "account"; readonly did: string }
  | {
      readonly kind: "record";
      readonly space: string;
      readonly author: string;
      readonly collection: string;
      readonly rkey: string;
    };

/**
 * `uri` as a subject of `group`'s: an account's DID, or a record's URI in one of the group's spaces, `at:space/<group>/<type>/<skey>/<author>/<collection>/<rkey>`, each part what it says. Anything else, a record in another authority's space or in a public repo among them, is none.
 */
export const subjectOf = (group: string, uri: string): Subject | undefined => {
  if (isDid(uri)) {
    return { kind: "account", did: uri };
  }

  if (!uri.startsWith("at:space/")) {
    return undefined;
  }

  const parts = uri.slice("at:space/".length).split("/");
  const [authority, type, skey, author, collection, rkey] = parts;

  if (
    parts.length !== 6 ||
    authority !== group ||
    type === undefined ||
    !isNsid(type) ||
    skey === undefined ||
    !isRecordKey(skey) ||
    author === undefined ||
    !isDid(author) ||
    collection === undefined ||
    !isNsid(collection) ||
    rkey === undefined ||
    !isRecordKey(rkey)
  ) {
    return undefined;
  }

  return {
    kind: "record",
    space: spaceUri(authority, type, skey),
    author,
    collection,
    rkey
  };
};

/** The account a subject is, or whose record it is. */
export const accountOf = (subject: Subject): string =>
  subject.kind === "account" ? subject.did : subject.author;

/** A subject in the queue, as kept. */
export interface Queued {
  readonly subject: string;
  readonly status: "open" | "resolved";
  readonly createdAt: number;
  readonly updatedAt: number;
  readonly reports: number;
  /** Its moderators' tags, in order. */
  readonly tags: readonly string[];
}

/** Something that happened to a subject: a `report`, an `appeal`, a `status` set (or a note), `tag`s added or taken away, a `label` written or taken back (`negate`), or an `eject`ion. */
export interface ModEvent {
  readonly kind:
    | "report"
    | "appeal"
    | "status"
    | "tag"
    | "label"
    | "negate"
    | "eject";
  /** Who did it: the reporter, the appellant, or the member who acted as the group. */
  readonly actor?: string | undefined;
  /** The version of a record subject it is about. */
  readonly cid?: string | undefined;
  readonly reasonType?: string | undefined;
  readonly reason?: string | undefined;
  /** The rule a report cites. */
  readonly rule?: string | undefined;
  /** The status a moderator set. */
  readonly status?: "open" | "resolved" | undefined;
  /** A label's value. */
  readonly val?: string | undefined;
  /** The label record written or deleted. */
  readonly uri?: string | undefined;
  /** When a label written stops applying (its `exp`), in milliseconds since the epoch. */
  readonly exp?: number | undefined;
  readonly note?: string | undefined;
  readonly add?: readonly string[] | undefined;
  readonly remove?: readonly string[] | undefined;
  readonly createdAt: number;
}

/** An event as kept: its place in the history, and its subject. */
export interface KeptEvent extends ModEvent {
  readonly seq: number;
  readonly subject: string;
}

const optional = (value: SqlStorageValue | undefined): string | undefined =>
  value === null || value === undefined ? undefined : text(value);

const list = (value: SqlStorageValue | undefined): string[] => {
  const kept = optional(value);

  const parsed: unknown = kept === undefined ? [] : JSON.parse(kept);

  return Array.isArray(parsed)
    ? parsed.filter((item): item is string => typeof item === "string")
    : [];
};

const statusOf = (value: SqlStorageValue | undefined): Queued["status"] => {
  const status = text(value);

  if (status !== "open" && status !== "resolved") {
    throw new TypeError(`a subject held the status ${status}`);
  }

  return status;
};

const queuedOf = (row: Record<string, SqlStorageValue>): Queued => ({
  subject: text(row["subject"]),
  status: statusOf(row["status"]),
  createdAt: integer(row["created_at"]),
  updatedAt: integer(row["updated_at"]),
  reports: integer(row["reports"]),
  tags: list(row["tags"])
});

const eventOf = (row: Record<string, SqlStorageValue>): KeptEvent => {
  const status = optional(row["status"]);

  return {
    seq: integer(row["seq"]),
    subject: text(row["subject"]),
    // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- a kind this file wrote
    kind: text(row["kind"]) as ModEvent["kind"],
    actor: optional(row["actor"]),
    cid: optional(row["cid"]),
    reasonType: optional(row["reason_type"]),
    reason: optional(row["reason"]),
    rule: optional(row["rule"]),
    status:
      status === undefined
        ? undefined
        : status === "open"
          ? "open"
          : "resolved",
    val: optional(row["val"]),
    uri: optional(row["uri"]),
    note: optional(row["note"]),
    add: list(row["added"]),
    remove: list(row["removed"]),
    createdAt: integer(row["created_at"])
  };
};

const SUBJECT_COLUMNS = `s.subject, s.status, s.created_at, s.updated_at,
  (SELECT count(*) FROM mod_event e WHERE e.subject = s.subject AND e.kind = 'report') AS reports,
  (SELECT json_group_array(tag) FROM (SELECT tag FROM mod_tag t WHERE t.subject = s.subject ORDER BY tag)) AS tags`;

/** The order of a history, the newest first or the oldest, and where a page after the event `after` starts. */
const order = (
  newest: boolean,
  after: number | undefined
): { op: string; dir: string; from: number } =>
  newest
    ? { op: "<", dir: "DESC", from: after ?? Number.MAX_SAFE_INTEGER }
    : { op: ">", dir: "ASC", from: after ?? 0 };

/** The group's moderation queue and its history. */
export class Moderation {
  readonly #sql: SqlStorage;

  constructor(sql: SqlStorage) {
    this.#sql = sql;
    sql.exec(MODERATION_SCHEMA);

    const [subjects] = sql
      .exec(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'mod_subject'"
      )
      .toArray();

    if (!text(subjects?.["sql"]).includes("CHECK")) {
      sql.exec(SUBJECT_STATUS);
    }
  }

  /**
   * Keeps `event` on `subject`, putting the subject in the queue, `open`, if it is new. A status set is the subject's, and the tags its to have or lose; a report or an appeal reopens one resolved, as someone asks again, while a label or an ejection, a moderator's own act, leaves it as it is. The event's place in the history. The caller makes it one transaction.
   */
  moderate(subject: string, event: ModEvent): number {
    const reopens = event.kind === "report" || event.kind === "appeal";

    this.#sql.exec(
      `INSERT INTO mod_subject (subject, status, created_at, updated_at) VALUES (?, coalesce(?, 'open'), ?, ?)
       ON CONFLICT (subject) DO UPDATE SET updated_at = excluded.updated_at,
       status = coalesce(?, CASE WHEN ? = 1 AND status = 'resolved' THEN 'open' ELSE status END)`,
      subject,
      event.status ?? null,
      event.createdAt,
      event.createdAt,
      event.status ?? null,
      reopens ? 1 : 0
    );

    for (const tag of event.add ?? []) {
      this.#sql.exec(
        "INSERT INTO mod_tag (subject, tag) VALUES (?, ?) ON CONFLICT DO NOTHING",
        subject,
        tag
      );
    }

    for (const tag of event.remove ?? []) {
      this.#sql.exec(
        "DELETE FROM mod_tag WHERE subject = ? AND tag = ?",
        subject,
        tag
      );
    }

    const [row] = this.#sql
      .exec(
        `INSERT INTO mod_event (subject, kind, actor, cid, reason_type, reason, rule, status, val, uri, note, added, removed, exp, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING seq`,
        subject,
        event.kind,
        event.actor ?? null,
        event.cid ?? null,
        event.reasonType ?? null,
        event.reason ?? null,
        event.rule ?? null,
        event.status ?? null,
        event.val ?? null,
        event.uri ?? null,
        event.note ?? null,
        event.add === undefined || event.add.length === 0
          ? null
          : JSON.stringify(event.add),
        event.remove === undefined || event.remove.length === 0
          ? null
          : JSON.stringify(event.remove),
        event.exp ?? null,
        event.createdAt
      )
      .toArray();

    return integer(row?.["seq"]);
  }

  /** `subject` in the queue, if it is there. */
  subject(subject: string): Queued | undefined {
    const [row] = this.#sql
      .exec(
        `SELECT ${SUBJECT_COLUMNS} FROM mod_subject s WHERE s.subject = ?`,
        subject
      )
      .toArray();

    return row === undefined ? undefined : queuedOf(row);
  }

  /**
   * The queue, of `status` if named, with any of `tags` if any are named, in the order `sort` names (the `oldest` or `newest` made, or the latest `updated` first), after `after` (the time it sorts by, and a subject), at most `limit`.
   */
  subjects(asked: {
    readonly status: string | undefined;
    readonly tags: readonly string[];
    readonly sort: "oldest" | "newest" | "updated";
    readonly after:
      | { readonly at: number; readonly subject: string }
      | undefined;
    readonly limit: number;
  }): Queued[] {
    const [column, op, dir, start] =
      asked.sort === "newest"
        ? ["created_at", "<", "DESC", Number.MAX_SAFE_INTEGER]
        : asked.sort === "updated"
          ? ["updated_at", "<", "DESC", Number.MAX_SAFE_INTEGER]
          : ["created_at", ">", "ASC", Number.MIN_SAFE_INTEGER];
    const at = asked.after?.at ?? start;
    const past = asked.after?.subject ?? "";
    const tags = asked.tags.length === 0 ? null : JSON.stringify(asked.tags);

    return this.#sql
      .exec(
        `SELECT ${SUBJECT_COLUMNS} FROM mod_subject s
         WHERE (? IS NULL OR s.status = ?)
         AND (? IS NULL OR EXISTS (SELECT 1 FROM mod_tag t WHERE t.subject = s.subject AND t.tag IN (SELECT value FROM json_each(?))))
         AND (s.${column} ${op} ? OR (s.${column} = ? AND s.subject > ?))
         ORDER BY s.${column} ${dir}, s.subject LIMIT ?`,
        asked.status ?? null,
        asked.status ?? null,
        tags,
        tags,
        at,
        at,
        past,
        asked.limit
      )
      .toArray()
      .map(queuedOf);
  }

  /** What happened to `subject`, the `newest` first or the oldest: of the version `cid` alone if named, after the event `after`, at most `limit`. */
  events(
    subject: string,
    asked: {
      readonly cid: string | undefined;
      readonly newest: boolean;
      readonly after: number | undefined;
      readonly limit: number;
    }
  ): KeptEvent[] {
    const { op, dir, from } = order(asked.newest, asked.after);

    return this.#sql
      .exec(
        `SELECT * FROM mod_event WHERE subject = ? AND (? IS NULL OR cid = ?) AND seq ${op} ? ORDER BY seq ${dir} LIMIT ?`,
        subject,
        asked.cid ?? null,
        asked.cid ?? null,
        from,
        asked.limit
      )
      .toArray()
      .map(eventOf);
  }

  /** The subjects in the queue that are `account`, or a record of theirs in one of `group`'s spaces. */
  subjectsOf(group: string, account: string): string[] {
    return this.#sql
      .exec(
        "SELECT subject FROM mod_subject WHERE subject = ? OR substr(subject, 1, ?) = ? ORDER BY subject",
        account,
        `at:space/${group}/`.length,
        `at:space/${group}/`
      )
      .toArray()
      .map((row) => text(row["subject"]))
      .filter((subject) => {
        const found = subjectOf(group, subject);

        return found !== undefined && accountOf(found) === account;
      });
  }

  /** What happened to `subjects` that their subject sees: neither reports nor tags. The `newest` first or the oldest, after the event `after`, at most `limit`. */
  ownEvents(
    subjects: readonly string[],
    asked: {
      readonly newest: boolean;
      readonly after: number | undefined;
      readonly limit: number;
    }
  ): KeptEvent[] {
    const { op, dir, from } = order(asked.newest, asked.after);

    return this.#sql
      .exec(
        `SELECT * FROM mod_event WHERE subject IN (SELECT value FROM json_each(?))
         AND kind NOT IN ('report', 'tag') AND seq ${op} ? ORDER BY seq ${dir} LIMIT ?`,
        JSON.stringify(subjects),
        from,
        asked.limit
      )
      .toArray()
      .map(eventOf);
  }

  /** Whether `subject` bears, at `now`, what its subject may appeal: an ejection, or a label that still applies, as its record was last written (neither deleted nor rewritten since) and its `exp`, if it has one, yet to come. */
  appealable(subject: string, now: number): boolean {
    const [row] = this.#sql
      .exec(
        `SELECT EXISTS (SELECT 1 FROM mod_event e WHERE e.subject = ?
           AND (e.kind = 'eject' OR (e.kind = 'label' AND (e.exp IS NULL OR e.exp > ?) AND NOT EXISTS (SELECT 1 FROM mod_event n
             WHERE n.kind IN ('label', 'negate') AND n.uri = e.uri AND n.seq > e.seq)))) AS found`,
        subject,
        now
      )
      .toArray();

    return integer(row?.["found"]) === 1;
  }

  /** Forgets the queue whole: the group is gone. */
  forget(): void {
    for (const table of ["mod_subject", "mod_tag", "mod_event"]) {
      this.#sql.exec(`DELETE FROM ${table}`);
    }
  }
}

const iso = (at: number): string => new Date(at).toISOString();

/** A subject as the queue answers it (`org.atgrp.mod.defs#subjectView`). */
export const subjectView = (queued: Queued): Record<string, unknown> => ({
  subject: queued.subject,
  status: queued.status,
  reportCount: queued.reports,
  tags: [...queued.tags],
  createdAt: iso(queued.createdAt),
  updatedAt: iso(queued.updatedAt)
});

/** `value` without the fields it holds nothing for. */
const present = (value: Record<string, unknown>): Record<string, unknown> =>
  Object.fromEntries(
    Object.entries(value).filter(([, held]) => held !== undefined)
  );

/** Tags as an event lists them: none, when there are none. */
const tagsOf = (tags: readonly string[] | undefined): string[] | undefined =>
  tags === undefined || tags.length === 0 ? undefined : [...tags];

/**
 * An event as a history answers it (`org.atgrp.mod.defs#eventView`): one of the kinds its union holds, a deletion being the label taken back. To a moderator (`whole`), with who did it and any note; to its own subject, without either.
 */
export const eventView = (
  event: KeptEvent,
  whole: boolean
): Record<string, unknown> => {
  const note = whole ? event.note : undefined;
  const label = {
    $type: `${DEFS}#labelEvent`,
    uri: event.uri,
    val: event.val,
    deleted: event.kind === "negate"
  };
  const kinds: Readonly<Record<ModEvent["kind"], Record<string, unknown>>> = {
    report: {
      $type: `${DEFS}#reportEvent`,
      reasonType: event.reasonType,
      reason: event.reason,
      rule: event.rule
    },
    appeal: { $type: `${DEFS}#appealEvent`, note },
    status: { $type: `${DEFS}#statusEvent`, status: event.status, note },
    tag: {
      $type: `${DEFS}#tagEvent`,
      add: tagsOf(event.add),
      remove: tagsOf(event.remove)
    },
    label,
    negate: label,
    eject: { $type: `${DEFS}#ejectEvent` }
  };
  const kind = kinds[event.kind];

  return present({
    eventId: String(event.seq),
    createdAt: iso(event.createdAt),
    subject: event.subject,
    cid: event.cid,
    createdBy: whole ? event.actor : undefined,
    event: present(kind)
  });
};

/** A tag a moderator gives a subject: label value syntax, lowercase letters and hyphens. */
export const isTag = (tag: string): boolean => /^[a-z-]+$/u.test(tag);
