/**
 * The host as it deploys, but for a way to run a group's alarm when a test asks, as the runtime runs it: `alarm` is not callable over RPC, so `runAlarm` calls it; for a way to make the next call its object makes of the host's object or of R2 fail, as one that can't be reached would (`failNext`), or wait (`holdNext`); for a caller who goes away while what they asked is under way (`LEAVES`); and for a way to set up what a test can't reach over the network, a group's tables as an older version of this host kept them. A Worker entry for the tests alone (`startSandbox({ entry })`): the production code has no hook for it.
 */
import { app } from "../app";
import type { Env } from "../config";
import { Credentials } from "../credentials";
import { Grants } from "../grants";
import { GroupDO as Base } from "../group-do";
import { Moderation, type Queued } from "../moderation";
import { hostObject } from "../objects";
import { text } from "../sql";

export { HostDO } from "../host-do";

/** The header a request names a handle in, whose caller goes away once the handle is held for the group they asked for. */
const LEAVES = "test-leaves-once-held";

// oxlint-disable-next-line import/no-default-export -- a Worker's handlers are its module's default export
export default {
  /** The host's own handler; but a request whose caller leaves is answered before it is done, and the runtime then drops what is left of it, as it may drop the work of a request whose client has gone: all but what was given to `waitUntil`. */
  async fetch(request: Request, env: Env, ctx: ExecutionContext) {
    const handle = request.headers.get(LEAVES);
    const answer = app.fetch(request, env, ctx);

    if (handle === null) {
      return answer;
    }

    // oxlint-disable-next-line eslint/no-await-in-loop -- asked again until it is
    while (!(await hostObject(env).held(handle))) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- a pause between askings
      await scheduler.wait(10);
    }

    return new Response(null, { status: 204 });
  }
} satisfies ExportedHandler<Env>;

/** What becomes of the next call of a method: it fails, or waits until it is let go. */
type Upset = "fails" | Promise<undefined>;

/** `target`, the next call of each of its methods `upsets` names upset as it says. */
const upsetting = <T extends object>(
  target: T,
  upsets: Map<string, Upset>
): T =>
  new Proxy(target, {
    get: (_target, name) => {
      const value: unknown = Reflect.get(target, name);

      return typeof value === "function"
        ? async (...args: unknown[]): Promise<unknown> => {
            const upset = upsets.get(String(name));

            upsets.delete(String(name));

            if (upset === "fails") {
              throw new Error(`${String(name)} fails, for the test`);
            }

            await upset;

            return Reflect.apply(value, target, args) as unknown;
          }
        : value;
    }
  });

/** The host's namespace, its object's methods upset as `upsetting` has them. */
const upsettingHost = (
  host: Env["HOST"],
  upsets: Map<string, Upset>
): Env["HOST"] =>
  // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- what of a namespace a group's object asks
  ({
    idFromName: (name: string) => host.idFromName(name),
    get: (id: DurableObjectId) => upsetting(host.get(id), upsets)
  }) as unknown as Env["HOST"];

export class GroupDO extends Base {
  /** The methods whose next call from this object is upset, by name. */
  readonly #upsets: Map<string, Upset>;
  /** Lets go the call `holdNext` holds. */
  #release: (() => void) | undefined;

  constructor(ctx: DurableObjectState, env: Env) {
    const upsets = new Map<string, Upset>();

    super(ctx, {
      ...env,
      HOST: upsettingHost(env.HOST, upsets),
      BLOBS: upsetting(env.BLOBS, upsets)
    });
    this.#upsets = upsets;
  }

  /** The next call this object makes of `method`, of the host's object or of R2, fails. */
  failNext(method: "forgetArrival" | "ingest" | "delete"): void {
    this.#upsets.set(method, "fails");
  }

  /** The next call this object makes of `method`, of R2, waits until `letGo`. */
  holdNext(method: "delete"): void {
    const { promise, resolve } = Promise.withResolvers<undefined>();

    this.#upsets.set(method, promise);
    this.#release = (): void => {
      resolve(undefined);
    };
  }

  letGo(): void {
    this.#release?.();
  }

  /** The word this object owes, as it keeps it. */
  owed(): Record<string, SqlStorageValue>[] {
    return this.ctx.storage.sql
      .exec(
        "SELECT kind, target, state, attempts, next_at FROM notice ORDER BY id"
      )
      .toArray();
  }

  /** The table of writer sets made again as an object kept it before any writer was held out of one, every writer in it listed: what this object finds when it next starts. */
  writersBefore(): void {
    this.ctx.storage.sql.exec(`
      CREATE TABLE before (space TEXT NOT NULL, did TEXT NOT NULL, repo_rev TEXT NOT NULL, data BLOB NOT NULL, space_rev TEXT NOT NULL, removed INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (space, did));
      INSERT INTO before SELECT space, did, repo_rev, data, space_rev, state = 'removed' FROM space_writer;
      DROP TABLE space_writer;
      ALTER TABLE before RENAME TO space_writer;
    `);
  }

  /** The tables of this object with a row that has `said` in it, by name: in a text, or in the bytes of a record. */
  saying(said: string): string[] {
    const { sql } = this.ctx.storage;
    const has = (value: SqlStorageValue): boolean =>
      value instanceof ArrayBuffer
        ? new TextDecoder("latin1").decode(value).includes(said)
        : String(value).includes(said);

    return sql
      .exec(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE '\\_cf%' ESCAPE '\\' AND name NOT LIKE 'sqlite%' ORDER BY name"
      )
      .toArray()
      .map((table) => text(table["name"]))
      .filter((table) =>
        sql
          .exec(`SELECT * FROM "${table}"`)
          .toArray()
          .some((row) => Object.values(row).some(has))
      );
  }

  /** Three days pass for whoever was forgotten and for the word owed, and the group's alarm fires, as the runtime fires it then. */
  async threeDaysOn(): Promise<void> {
    this.ctx.storage.sql.exec("UPDATE erasure SET due_at = 0");
    this.ctx.storage.sql.exec("UPDATE notice SET deliver_by = 0");
    await this.alarm();
  }

  /** When the group's alarm is set for, if it is. */
  async alarmAt(): Promise<number | null> {
    return this.ctx.storage.getAlarm();
  }

  /** The group's alarm, now: after anything running in the object that it waits on, as the runtime's would. */
  async runAlarm(): Promise<void> {
    await this.alarm();
  }

  /** The alarm `lapse` started. */
  #lapsing: Promise<void> | undefined;

  /** The arrival under way here lapsed, as if a day had passed, and the alarm started on it, as the runtime starts it then: answered as soon as the alarm has started, so a test may let go what it waits on; `lapsed` answers once it is done. */
  lapse(): void {
    this.ctx.storage.sql.exec(
      "UPDATE arrival SET lapses_at = ?",
      Date.now() - 1
    );
    this.#lapsing = this.alarm();
  }

  async lapsed(): Promise<void> {
    await this.#lapsing;
  }

  /** The tables of word owed and of the moderation queue's subjects made again as an object kept them before their kinds and statuses were checked, with `notices` and `subjects` in them, then read as this object reads them when it starts, twice: what they hold after, what is claimed of the word owed, and what the schema says to a status no subject may have. */
  keptBefore(
    notices: readonly { kind: string; nextAt: number }[],
    subjects: readonly { subject: string; status: string }[]
  ): {
    notices: Record<string, SqlStorageValue>[];
    claimed: number[];
    subjects: (Queued | undefined)[];
    refused: string;
  } {
    const { sql } = this.ctx.storage;

    sql.exec(`
      DROP TABLE notice;
      CREATE TABLE notice (id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, space TEXT NOT NULL, target TEXT NOT NULL, token TEXT NOT NULL, body TEXT NOT NULL, retries INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, next_at INTEGER NOT NULL, deliver_by INTEGER NOT NULL);
      DROP TABLE mod_subject;
      CREATE TABLE mod_subject (subject TEXT PRIMARY KEY, status TEXT NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
    `);

    for (const { kind, nextAt } of notices) {
      sql.exec(
        "INSERT INTO notice (kind, space, target, token, body, retries, attempts, next_at, deliver_by) VALUES (?, 'at:space/did:plc:a/b.c/d', 'did:plc:t', '', '{}', 1, 2, ?, ?)",
        kind,
        nextAt,
        nextAt + 60_000
      );
    }

    for (const { subject, status } of subjects) {
      sql.exec(
        "INSERT INTO mod_subject (subject, status, created_at, updated_at) VALUES (?, ?, 1, 2)",
        subject,
        status
      );
    }

    // Each started as the object starts it, then again, as it starts again and again: the second finds nothing to make again.
    const credentials = [new Credentials(sql), new Credentials(sql)];
    const moderation = [new Moderation(sql), new Moderation(sql)];
    const claimed =
      credentials
        .at(-1)
        ?.claim(Date.now(), 10)
        .map(({ id }) => id) ?? [];
    const queued = subjects.map(({ subject }) =>
      moderation.at(-1)?.subject(subject)
    );
    let refused = "";

    try {
      sql.exec(
        "UPDATE mod_subject SET status = 'escalated' WHERE subject = ?",
        subjects[0]?.subject ?? ""
      );
    } catch (cause) {
      refused = cause instanceof Error ? cause.message : String(cause);
    }

    return {
      notices: sql
        .exec(
          "SELECT id, kind, attempts, next_at, state, lease_until FROM notice ORDER BY id"
        )
        .toArray(),
      claimed,
      subjects: queued,
      refused
    };
  }

  /** The table of what was spent made again as an object kept it before it was indexed by when each lapses, with `spent` in it, then started as this object starts it, twice: what it holds after, its indexes, and how what lapsed is forgotten as each new thing is spent. */
  spentBefore(spent: readonly { key: string; until: number }[]): {
    spent: Record<string, SqlStorageValue>[];
    indexes: Record<string, SqlStorageValue>[];
    plan: Record<string, SqlStorageValue>[];
  } {
    const { sql } = this.ctx.storage;

    sql.exec(`
      DROP TABLE spent;
      CREATE TABLE spent (kind TEXT NOT NULL, key TEXT NOT NULL, until INTEGER NOT NULL, PRIMARY KEY (kind, key));
    `);

    for (const { key, until } of spent) {
      sql.exec(
        "INSERT INTO spent (kind, key, until) VALUES ('dpop', ?, ?)",
        key,
        until
      );
    }

    // Started as the object starts it, then again.
    void [new Grants(sql), new Grants(sql)];

    return {
      spent: sql.exec("SELECT key, until FROM spent ORDER BY key").toArray(),
      indexes: sql
        .exec(
          "SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'spent' AND sql IS NOT NULL"
        )
        .toArray(),
      plan: sql
        .exec("EXPLAIN QUERY PLAN DELETE FROM spent WHERE until <= ?", 0)
        .toArray()
    };
  }
}
