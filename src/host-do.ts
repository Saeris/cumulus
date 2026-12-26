/**
 * The host's one Durable Object for what is host-wide: the registry of its groups (DID, handle, status, and the head the firehose last carried), handles' uniqueness, that a host set to hold one group (`SINGLE_GROUP`) holds one at most, the index of who is in which group, and the firehose, one sequence across every group, read over hibernating WebSockets (`com.atproto.sync.subscribeRepos`).
 *
 * The registry and the indexes follow what each group's object hands over (`ingest`): a `#commit` or a `#sync` moves its head, an `#account` its status (a deleted group's handle is free again, and its members and invitees are in it no more), a `member` entry, which goes on no firehose, puts someone in the index of its members or takes them out, and an `invite` entry, which goes on none either, does the same in the index of whom it has invited.
 *
 * Its firehose follows Cirrus's `packages/pds/src/repo/firehose.ts` (https://github.com/ascorbic/cirrus, MIT, © Matt Kane): a backfill from the socket's cursor, then each event as it is sequenced, to every socket the object holds. Changed here: events arrive from the groups' objects (`ingest`), each held once by its group and its id there; a backfill and a broadcast are each one synchronous run, so no event falls between them or is sent twice; and a cursor past the last event is refused as the reference group host refuses it.
 */
import { DurableObject } from "cloudflare:workers";
import { encodeUtf8 } from "@atcute/uint8array";
import { configFrom, type Env } from "./config";
import {
  accountStatus,
  commitHead,
  errorFrame,
  frame,
  inviteOf,
  memberOf
} from "./events";
import { blob, integer, text } from "./sql";
import type { Pending } from "./repo/engine";
import {
  Founders,
  type Admitted,
  type Founder,
  type InviteCode,
  type Redeemed
} from "./founders";
import { Requests, type Pushed, type Spend } from "./requests";
import { checkParams } from "./lexicons";
import { XrpcError } from "./core/xrpc-error";

/** How long a handle is held for a group being made, before it is free again. */
const RESERVED_MS = 10 * 60 * 1000;

/** How long between asking the relays to read the firehose. */
const CRAWL_EVERY_MS = 20 * 60 * 1000;

/** How many events a backfill reads at a time. */
const PAGE = 500;

/** The most a reader of the firehose may send at once, in bytes. */
const READER_AT_MOST = 64 * 1024;

const SCHEMA = `
  CREATE TABLE IF NOT EXISTS reservation (
    handle TEXT PRIMARY KEY,
    reserved_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS grp (
    did TEXT PRIMARY KEY,
    handle TEXT UNIQUE,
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
  CREATE TABLE IF NOT EXISTS member_of (
    member TEXT NOT NULL,
    grp TEXT NOT NULL,
    PRIMARY KEY (member, grp)
  );
  CREATE TABLE IF NOT EXISTS invited_by (
    invitee TEXT NOT NULL,
    grp TEXT NOT NULL,
    PRIMARY KEY (invitee, grp)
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
  readonly #requests: Requests;
  readonly #founders: Founders;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.#sql = ctx.storage.sql;
    this.#sql.exec(SCHEMA);
    this.#requests = new Requests(ctx.storage.sql);
    this.#founders = new Founders(ctx.storage);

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

  /**
   * Whether this host is set to hold one group (`SINGLE_GROUP`) and holds it already: a group its registry still counts, which is any not deleted, as its handle stays held (one switched off, taken down, moved away or still arriving among them), but for the one at `besides`; with `making`, a group being made, its handle reserved, as well. Never, on a host set to hold as many as come.
   */
  #full(making: boolean, besides = ""): boolean {
    if (!configFrom(this.env).singleGroup) {
      return false;
    }

    return (
      this.#sql
        .exec(
          "SELECT 1 FROM grp WHERE status != 'deleted' AND did != ? LIMIT 1",
          besides
        )
        .toArray().length > 0 ||
      (making &&
        this.#sql
          .exec(
            "SELECT 1 FROM reservation WHERE reserved_at > ? LIMIT 1",
            Date.now() - RESERVED_MS
          )
          .toArray().length > 0)
    );
  }

  /** Whether a new group can't take `handle`: a group has it, or another is being made with it, or this host holds its one group already. */
  held(handle: string): boolean {
    const [reserved] = this.#sql
      .exec("SELECT reserved_at FROM reservation WHERE handle = ?", handle)
      .toArray();

    return (
      this.#sql.exec("SELECT 1 FROM grp WHERE handle = ?", handle).toArray()
        .length > 0 ||
      (reserved !== undefined &&
        integer(reserved["reserved_at"]) > Date.now() - RESERVED_MS) ||
      this.#full(true)
    );
  }

  /** Holds `handle` for a group being made: `GroupLimitReached` if this host holds its one group already, or one is being made; `HandleTaken` if a group has the handle, or another is being made with it. */
  reserve(handle: string): "reserved" | "HandleTaken" | "GroupLimitReached" {
    return this.ctx.storage.transactionSync(() => {
      if (this.#full(true)) {
        return "GroupLimitReached";
      }

      if (this.held(handle)) {
        return "HandleTaken";
      }

      this.#sql.exec(
        "INSERT OR REPLACE INTO reservation (handle, reserved_at) VALUES (?, ?)",
        handle,
        Date.now()
      );

      return "reserved";
    });
  }

  /** Lets a reserved handle go: its group was never made. */
  release(handle: string): void {
    this.#sql.exec("DELETE FROM reservation WHERE handle = ?", handle);
  }

  /** Registers the group made at `did` under its reserved handle: `false`, registering nothing, if this host holds its one group already, should the reservation have lapsed while another was made. It is found once its first commit is sequenced. */
  register(did: string, handle: string): boolean {
    return this.ctx.storage.transactionSync(() => {
      if (this.#full(false)) {
        return false;
      }

      this.#sql.exec(
        "INSERT INTO grp (did, handle, created_at) VALUES (?, ?, ?)",
        did,
        handle,
        new Date().toISOString()
      );
      this.#sql.exec("DELETE FROM reservation WHERE handle = ?", handle);

      return true;
    });
  }

  /** Forgets a group whose account could not be made, so its handle is free again. */
  unregister(did: string): void {
    this.#sql.exec("DELETE FROM grp WHERE did = ?", did);
  }

  /**
   * Registers a group arriving from another host at `did`, under `handle`, switched off and found nowhere until it is switched on here, which its `#sync` says: `HandleTaken` if another group has the handle or is being made with it, `AlreadyExists` if the group is here already, `GroupLimitReached` if this host holds its one group already, or one is being made. An arrival at `did` never switched on (a move started before and not finished) gives way to this one, its handle free again: only once this one is taken, as one refused leaves the move under way its place.
   */
  arrive(
    did: string,
    handle: string
  ): "arriving" | "HandleTaken" | "AlreadyExists" | "GroupLimitReached" {
    return this.ctx.storage.transactionSync(() => {
      if (
        this.#sql
          .exec(
            "SELECT 1 FROM grp WHERE did = ? AND NOT (head IS NULL AND status = 'deactivated')",
            did
          )
          .toArray().length > 0
      ) {
        return "AlreadyExists";
      }

      if (this.#full(true, did)) {
        return "GroupLimitReached";
      }

      const [reserved] = this.#sql
        .exec("SELECT reserved_at FROM reservation WHERE handle = ?", handle)
        .toArray();

      if (
        this.#sql
          .exec("SELECT 1 FROM grp WHERE handle = ? AND did != ?", handle, did)
          .toArray().length > 0 ||
        (reserved !== undefined &&
          integer(reserved["reserved_at"]) > Date.now() - RESERVED_MS)
      ) {
        return "HandleTaken";
      }

      // Forgotten here and not before: a refusal is answered, not thrown, so what was deleted before it would stay deleted.
      this.forgetArrival(did);
      this.#sql.exec(
        "INSERT INTO grp (did, handle, status, created_at) VALUES (?, ?, 'deactivated', ?)",
        did,
        handle,
        new Date().toISOString()
      );

      return "arriving";
    });
  }

  /** Forgets the arrival at `did` if it was never switched on here, so its handle is free again: a move abandoned, or started over. A group switched on here is left as it is. */
  forgetArrival(did: string): void {
    this.#sql.exec(
      "DELETE FROM grp WHERE did = ? AND head IS NULL AND status = 'deactivated'",
      did
    );
  }

  /** The group `didOrHandle` names, by its DID or its handle in any case, once its first commit is sequenced, and while it isn't deleted. */
  find(didOrHandle: string): Registered | undefined {
    const [row] = this.#sql
      .exec(
        "SELECT did, handle, status, head, rev FROM grp WHERE (did = ? OR handle = lower(?)) AND head IS NOT NULL AND status != 'deleted'",
        didOrHandle,
        didOrHandle
      )
      .toArray();

    return row === undefined ? undefined : registered(row);
  }

  /** A page of every group with keys here, in DID order after `after`: those `list` lists, those arriving, and those being made. */
  keyHolders(after: string, limit: number): string[] {
    return this.#sql
      .exec(
        "SELECT did FROM grp WHERE did > ? AND status != 'deleted' ORDER BY did LIMIT ?",
        after,
        limit
      )
      .toArray()
      .map((row) => text(row["did"]));
  }

  /** A page of the groups here, in DID order after `cursor`. */
  list(cursor: string | undefined, limit: number): Registered[] {
    return this.#sql
      .exec(
        "SELECT did, handle, status, head, rev FROM grp WHERE did > ? AND head IS NOT NULL AND status != 'deleted' ORDER BY did LIMIT ?",
        cursor ?? "",
        limit
      )
      .toArray()
      .map(registered);
  }

  // ── Signing in (`src/requests.ts`) ─────────────────────────────────

  /** Keeps a pushed request, once what it may use once is spent: whether it was, `false` for a proof or assertion used before. */
  pushRequest(pushed: Pushed, spends: readonly Spend[], now: number): boolean {
    return this.ctx.storage.transactionSync(() => {
      if (!this.#requests.spend(spends, now)) {
        return false;
      }

      this.#requests.push(pushed, now);

      return true;
    });
  }

  pendingRequest(id: string, now: number): Pushed | undefined {
    return this.#requests.pending(id, now);
  }

  takeRequest(id: string, now: number): boolean {
    return this.#requests.take(id, now);
  }

  putLogin(
    state: string,
    pending: string,
    started: number,
    lapsed: number
  ): void {
    this.#requests.putLogin(state, pending, started, lapsed);
  }

  takeLogin(state: string): { pending: string; started: number } | undefined {
    return this.#requests.takeLogin(state);
  }

  signOut(did: string, at: number): void {
    this.#requests.signOut(did, at);
  }

  signedOut(did: string): number | undefined {
    return this.#requests.signedOut(did);
  }

  lexicon(nsid: string, since: number): string | null | undefined {
    return this.#requests.lexicon(nsid, since);
  }

  keepLexicon(nsid: string, doc: string | null, now: number): void {
    this.#requests.keepLexicon(nsid, doc, now);
  }

  /** Whether `did` is a founder admitted here (`src/founders.ts`). */
  isFounder(did: string): boolean {
    return this.#founders.isFounder(did);
  }

  /** Every founder admitted here, by DID. */
  founderDids(): string[] {
    return this.#founders.dids();
  }

  addFounder(
    did: string,
    admitted: Extract<Admitted, { by: string }>,
    now: number
  ): void {
    this.#founders.add(did, admitted, now);
  }

  removeFounder(did: string): void {
    this.#founders.remove(did);
  }

  founders(before: number, limit: number): Founder[] {
    return this.#founders.founders(before, limit);
  }

  createInviteCode(
    code: string,
    useCount: number,
    by: string,
    now: number
  ): void {
    this.#founders.createCode(code, useCount, by, now);
  }

  disableInviteCode(code: string): boolean {
    return this.#founders.disableCode(code);
  }

  inviteCodes(before: number, limit: number): InviteCode[] {
    return this.#founders.codes(before, limit);
  }

  redeemInviteCode(code: string, did: string, now: number): Redeemed {
    return this.#founders.redeem(code, did, now);
  }

  /** When the group `did` was made here, in milliseconds since the epoch. */
  createdAt(did: string): number | undefined {
    const [row] = this.#sql
      .exec("SELECT created_at FROM grp WHERE did = ?", did)
      .toArray();

    return row === undefined ? undefined : Date.parse(text(row["created_at"]));
  }

  /** The groups here, switched on, whose invite to `invitee` waits, as their objects last said, by DID. */
  invitersOf(invitee: string): string[] {
    return this.#sql
      .exec(
        "SELECT i.grp FROM invited_by i JOIN grp g ON g.did = i.grp WHERE i.invitee = ? AND g.status = 'active' ORDER BY i.grp",
        invitee
      )
      .toArray()
      .map((row) => text(row["grp"]));
  }

  /** The groups here, switched on, that `member` is in, by DID. */
  groupsOf(member: string): string[] {
    return this.#sql
      .exec(
        "SELECT m.grp FROM member_of m JOIN grp g ON g.did = m.grp WHERE m.member = ? AND g.status = 'active' ORDER BY m.grp",
        member
      )
      .toArray()
      .map((row) => text(row["grp"]));
  }

  /**
   * Takes `did`'s outbox, in order, each entry once: one whose id is at or below the last held from `did` is held already, and skipped. Each event is sequenced: a `#commit` moves the group's head as the registry has it, and an `#account` its status. A `member` entry is no event: it changes the index of members, and nothing else, as an `invite` entry changes the index of invites. Answers the last id held, for the group to forget those up to it. Each new event goes to every open socket as it is sequenced. A group the registry has no row for is refused, thrown, and nothing of it taken: its status and head would have nowhere to be kept, so its object keeps the events, says so in the log and hands them over again.
   */
  ingest(did: string, events: readonly Pending[]): number {
    const frames: Uint8Array[] = [];
    const held = this.ctx.storage.transactionSync(() => {
      if (
        this.#sql.exec("SELECT 1 FROM grp WHERE did = ?", did).toArray()
          .length === 0
      ) {
        throw new Error(`no group here is ${did}, whose events these are`);
      }

      const [row] = this.#sql
        .exec("SELECT last_id FROM delivered WHERE did = ?", did)
        .toArray();
      let last = row === undefined ? 0 : integer(row["last_id"]);

      for (const event of [...events].toSorted((a, b) => a.id - b.id)) {
        if (event.id > last && event.kind === "invite") {
          const { invitee, held: holding } = inviteOf(event.body);

          this.#sql.exec(
            holding
              ? "INSERT OR IGNORE INTO invited_by (invitee, grp) VALUES (?, ?)"
              : "DELETE FROM invited_by WHERE invitee = ? AND grp = ?",
            invitee,
            did
          );
          last = event.id;
        } else if (event.id > last && event.kind === "member") {
          const { member, held: holding } = memberOf(event.body);

          this.#sql.exec(
            holding
              ? "INSERT OR IGNORE INTO member_of (member, grp) VALUES (?, ?)"
              : "DELETE FROM member_of WHERE member = ? AND grp = ?",
            member,
            did
          );
          last = event.id;
        } else if (event.id > last) {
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

          if (event.kind === "#commit" || event.kind === "#sync") {
            const { cid, rev } = commitHead(event.body);

            this.#sql.exec(
              "UPDATE grp SET head = ?, rev = ? WHERE did = ?",
              cid,
              rev,
              did
            );
          }

          if (event.kind === "#account") {
            const status = accountStatus(event.body);

            this.#sql.exec(
              "UPDATE grp SET status = ? WHERE did = ?",
              status,
              did
            );

            // Deleted, it is gone: its handle is free again, and nobody is in it.
            if (status === "deleted") {
              this.#sql.exec("UPDATE grp SET handle = NULL WHERE did = ?", did);
              this.#sql.exec("DELETE FROM member_of WHERE grp = ?", did);
              this.#sql.exec("DELETE FROM invited_by WHERE grp = ?", did);
            }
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
    // Said once the socket is open, in a frame, as atproto's PDS says it: a reader of frames sees no answer to its upgrade but that it failed.
    const refuse = (error: string, message: string): Response => {
      // Not one the object hibernates with (`acceptWebSocket`), whose close, asked before the answer is sent, never reaches the reader.
      server.accept();
      server.send(errorFrame(error, message));
      server.close(1008, error);

      return new Response(null, { status: 101, webSocket: client });
    };

    let asked: unknown;

    try {
      asked = checkParams(
        "com.atproto.sync.subscribeRepos",
        new URL(request.url).searchParams
      )["cursor"];
    } catch (cause) {
      if (!(cause instanceof XrpcError)) {
        throw cause;
      }

      return refuse(cause.error, cause.message);
    }

    let cursor = typeof asked === "number" ? asked : last;

    if (cursor > last) {
      return refuse("FutureCursor", "Cursor in the future.");
    }

    this.ctx.acceptWebSocket(server);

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

  /** A reader has nothing to say: what it sends is let go, and one that sends more than 64 KiB at once is closed, as the reference group host closes it. */
  override webSocketMessage(
    socket: WebSocket,
    message: string | ArrayBuffer
  ): void {
    const size =
      typeof message === "string"
        ? encodeUtf8(message).length
        : message.byteLength;

    if (size > READER_AT_MOST) {
      socket.close(1009, "message too big");
    }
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
