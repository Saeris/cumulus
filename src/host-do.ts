/**
 * The host's one Durable Object for what is host-wide: the registry of its groups (DID, handle, status, and the head the firehose last carried), handles' uniqueness, and the firehose, one sequence across every group, read over hibernating WebSockets (`com.atproto.sync.subscribeRepos`).
 *
 * Its firehose follows Cirrus's `packages/pds/src/repo/firehose.ts` (https://github.com/ascorbic/cirrus, MIT, © Matt Kane): a backfill from the socket's cursor, then each event as it is sequenced, to every socket the object holds. Changed here: events arrive from the groups' objects (`ingest`), each held once by its group and its id there; a backfill and a broadcast are each one synchronous run, so no event falls between them or is sent twice; and a cursor past the last event is refused as the reference group host refuses it.
 */
import { DurableObject } from "cloudflare:workers";
import { configFrom, type Env } from "./config";
import { commitHead, errorFrame, frame } from "./events";
import { blob, integer, text } from "./sql";
import type { Pending } from "./repo/engine";
import { invalid } from "./xrpc";

/** How long a handle is held for a group being made, before it is free again. */
const RESERVED_MS = 10 * 60 * 1000;

/** How long between asking the relays to read the firehose. */
const CRAWL_EVERY_MS = 20 * 60 * 1000;

/** How many events a backfill reads at a time. */
const PAGE = 500;

const SCHEMA = `
  CREATE TABLE IF NOT EXISTS reservation (
    handle TEXT PRIMARY KEY,
    reserved_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS grp (
    did TEXT PRIMARY KEY,
    handle TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL DEFAULT 'active',
    head TEXT,
    rev TEXT,
    created_at TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS event (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    did TEXT NOT NULL,
    kind TEXT NOT NULL,
    body BLOB NOT NULL
  );
  CREATE TABLE IF NOT EXISTS delivered (
    did TEXT PRIMARY KEY,
    last_id INTEGER NOT NULL
  );
`;

/** A group here, as the registry has it. */
export interface Registered {
  readonly did: string;
  readonly handle: string;
  readonly status: string;
  /** Its head and revision as the firehose last carried them. */
  readonly head: string;
  readonly rev: string;
}

const registered = (row: Record<string, SqlStorageValue>): Registered => ({
  did: text(row["did"]),
  handle: text(row["handle"]),
  status: text(row["status"]),
  head: text(row["head"]),
  rev: text(row["rev"])
});

export class HostDO extends DurableObject<Env> {
  readonly #sql: SqlStorage;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.#sql = ctx.storage.sql;
    this.#sql.exec(SCHEMA);

    // The relays asked to read the firehose as the host first wakes, and every 20 minutes after: a relay that stopped reading reads again only when asked.
    void ctx.blockConcurrencyWhile(async () => {
      if (
        this.#crawlers().length > 0 &&
        (await ctx.storage.getAlarm()) === null
      ) {
        await ctx.storage.setAlarm(Date.now());
      }
    });
  }

  #crawlers(): readonly string[] {
    try {
      return configFrom(this.env).crawlers;
    } catch {
      return [];
    }
  }

  /** Asks each relay `PDS_CRAWLERS` names to read the firehose (`requestCrawl`), whether or not anything was written: a relay that stopped reading reads again only when asked. */
  override async alarm(): Promise<void> {
    const config = configFrom(this.env);
    const hostname = new URL(config.publicUrl).host;

    await Promise.all(
      config.crawlers.map(async (crawler) => {
        try {
          const response = await fetch(
            `${crawler}/xrpc/com.atproto.sync.requestCrawl`,
            {
              method: "POST",
              headers: { "content-type": "application/json" },
              body: JSON.stringify({ hostname })
            }
          );

          await response.body?.cancel();
        } catch (cause) {
          // oxlint-disable-next-line no-console -- said in the log, and asked again in 20 minutes
          console.error(`requestCrawl to ${crawler} failed`, cause);
        }
      })
    );
    await this.ctx.storage.setAlarm(Date.now() + CRAWL_EVERY_MS);
  }

  /** Holds `handle` for a group being made: `false` if a group has it, or another is being made with it. */
  reserve(handle: string): boolean {
    return this.ctx.storage.transactionSync(() => {
      const held =
        this.#sql.exec("SELECT 1 FROM grp WHERE handle = ?", handle).toArray()
          .length > 0;
      const [reserved] = this.#sql
        .exec("SELECT reserved_at FROM reservation WHERE handle = ?", handle)
        .toArray();

      if (
        held ||
        (reserved !== undefined &&
          integer(reserved["reserved_at"]) > Date.now() - RESERVED_MS)
      ) {
        return false;
      }

      this.#sql.exec(
        "INSERT OR REPLACE INTO reservation (handle, reserved_at) VALUES (?, ?)",
        handle,
        Date.now()
      );

      return true;
    });
  }

  /** Lets a reserved handle go: its group was never made. */
  release(handle: string): void {
    this.#sql.exec("DELETE FROM reservation WHERE handle = ?", handle);
  }

  /** Registers the group made at `did` under its reserved handle. It is found once its first commit is sequenced. */
  register(did: string, handle: string): void {
    this.ctx.storage.transactionSync(() => {
      this.#sql.exec(
        "INSERT INTO grp (did, handle, created_at) VALUES (?, ?, ?)",
        did,
        handle,
        new Date().toISOString()
      );
      this.#sql.exec("DELETE FROM reservation WHERE handle = ?", handle);
    });
  }

  /** Forgets a group whose account could not be made, so its handle is free again. */
  unregister(did: string): void {
    this.#sql.exec("DELETE FROM grp WHERE did = ?", did);
  }

  /** The group `didOrHandle` names, by its DID or its handle in any case, once its first commit is sequenced. */
  find(didOrHandle: string): Registered | undefined {
    const [row] = this.#sql
      .exec(
        "SELECT did, handle, status, head, rev FROM grp WHERE (did = ? OR handle = lower(?)) AND head IS NOT NULL",
        didOrHandle,
        didOrHandle
      )
      .toArray();

    return row === undefined ? undefined : registered(row);
  }

  /** A page of the groups here, in DID order after `cursor`. */
  list(cursor: string | undefined, limit: number): Registered[] {
    return this.#sql
      .exec(
        "SELECT did, handle, status, head, rev FROM grp WHERE did > ? AND head IS NOT NULL ORDER BY did LIMIT ?",
        cursor ?? "",
        limit
      )
      .toArray()
      .map(registered);
  }

  /**
   * Sequences `did`'s events from its outbox, in order, each once: an event whose id is at or below the last held from `did` is held already, and skipped. A `#commit` moves the group's head as the registry has it. Answers the last id held, for the group to forget those up to it. Each new event goes to every open socket as it is sequenced.
   */
  ingest(did: string, events: readonly Pending[]): number {
    const frames: Uint8Array[] = [];
    const held = this.ctx.storage.transactionSync(() => {
      const [row] = this.#sql
        .exec("SELECT last_id FROM delivered WHERE did = ?", did)
        .toArray();
      let last = row === undefined ? 0 : integer(row["last_id"]);

      for (const event of [...events].toSorted((a, b) => a.id - b.id)) {
        if (event.id > last) {
          const seq = integer(
            this.#sql
              .exec(
                "INSERT INTO event (did, kind, body) VALUES (?, ?, ?) RETURNING seq",
                did,
                event.kind,
                event.body
              )
              .one()["seq"]
          );

          if (event.kind === "#commit") {
            const { cid, rev } = commitHead(event.body);

            this.#sql.exec(
              "UPDATE grp SET head = ?, rev = ? WHERE did = ?",
              cid,
              rev,
              did
            );
          }

          frames.push(frame(event.kind, seq, event.body));
          last = event.id;
        }
      }

      this.#sql.exec(
        "INSERT INTO delivered (did, last_id) VALUES (?, ?) ON CONFLICT (did) DO UPDATE SET last_id = excluded.last_id",
        did,
        last
      );

      return last;
    });

    for (const socket of this.ctx.getWebSockets()) {
      for (const sent of frames) {
        try {
          socket.send(sent);
        } catch {
          // A socket closing as this is sent: it is gone, and its reader resumes from its cursor.
        }
      }
    }

    return held;
  }

  #lastSeq(): number {
    const [row] = this.#sql
      .exec("SELECT COALESCE(MAX(seq), 0) AS seq FROM event")
      .toArray();

    return integer(row?.["seq"]);
  }

  /** `com.atproto.sync.subscribeRepos`: every event after `cursor`, or from now with none, then each as it is sequenced. */
  override fetch(request: Request): Response {
    const asked = new URL(request.url).searchParams.get("cursor");

    if (asked !== null && !/^\d+$/u.test(asked)) {
      const refusal = invalid("cursor is a sequence number");

      return Response.json(
        { error: refusal.error, message: refusal.message },
        { status: 400 }
      );
    }

    if (request.headers.get("upgrade")?.toLowerCase() !== "websocket") {
      return Response.json(
        {
          error: "InvalidRequest",
          message: "subscribeRepos is read over a WebSocket"
        },
        { status: 400 }
      );
    }

    const { 0: client, 1: server } = new WebSocketPair();
    const last = this.#lastSeq();

    this.ctx.acceptWebSocket(server);

    if (asked !== null && Number(asked) > last) {
      server.send(errorFrame("FutureCursor", "Cursor in the future."));
      server.close(1008, "FutureCursor");

      return new Response(null, { status: 101, webSocket: client });
    }

    let cursor = asked === null ? last : Number(asked);

    for (;;) {
      const rows = this.#sql
        .exec(
          "SELECT seq, kind, body FROM event WHERE seq > ? ORDER BY seq LIMIT ?",
          cursor,
          PAGE
        )
        .toArray();

      for (const row of rows) {
        cursor = integer(row["seq"]);
        server.send(frame(text(row["kind"]), cursor, blob(row["body"])));
      }

      if (rows.length < PAGE) {
        break;
      }
    }

    return new Response(null, { status: 101, webSocket: client });
  }

  override webSocketClose(
    socket: WebSocket,
    code: number,
    reason: string
  ): void {
    try {
      socket.close(code, reason);
    } catch {
      // closed already
    }
  }
}
