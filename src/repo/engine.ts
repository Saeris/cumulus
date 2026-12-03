/**
 * A group's public repo: its account and keys, its records, its MST and signed head commit, and the firehose events its commits make, all in its Durable Object's SQLite.
 *
 * Adapted from Cirrus's `packages/pds/src/repo/engine.ts` (https://github.com/ascorbic/cirrus, MIT, © Matt Kane): one engine owning the signing key and every write, at most 200 ops a commit, each op's `prev`, and a commit's CAR slice holding the new blocks and the covering proof of each changed path (sync 1.1). Changed here: built on `@atcute/mst` rather than `@atproto/repo`'s `Repo`; records kept by path, as the reference group host keeps them, with their existence and `$type` checked as it checks them; and a commit's event written to an outbox in the same transaction as the commit, for the host's Durable Object to sequence (`GroupDO`), rather than sequenced here.
 */
import { decode, encode, toBytes, type CidLink } from "@atcute/cbor";
import * as CID from "@atcute/cid";
import { Secp256k1PrivateKey } from "@atcute/crypto";
import {
  MemoryBlockStore,
  MSTNode,
  NodeStore,
  NodeWrangler,
  OverlayBlockStore,
  findRpathAndBuildProof,
  mstDiff
} from "@atcute/mst";
import * as TID from "@atcute/tid";
import {
  accountEvent,
  commitEvent,
  identityEvent,
  kindOf,
  type RepoOp,
  type Unsequenced
} from "../events";
import { checkRecord } from "../lexicons";
import { invalid, XrpcError } from "../xrpc";
import { writeCar } from "./car";
import {
  blobRefs,
  checkPath,
  encodeRecord,
  type Encoded,
  type Made,
  type Write
} from "./records";
import { blob, integer, text } from "../sql";
import { SqliteBlockStore } from "./storage";

/** Sync 1.1: at most 200 record operations per commit. */
export const MAX_OPS_PER_COMMIT = 200;

export const SCHEMA = `
  CREATE TABLE IF NOT EXISTS account (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    did TEXT NOT NULL,
    handle TEXT NOT NULL,
    signing_key BLOB NOT NULL,
    kem_key BLOB NOT NULL,
    created_at TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    takedown_ref TEXT
  );
  CREATE TABLE IF NOT EXISTS head (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    cid TEXT NOT NULL,
    rev TEXT NOT NULL,
    data TEXT NOT NULL,
    block BLOB NOT NULL
  );
  CREATE TABLE IF NOT EXISTS mst_block (
    cid TEXT PRIMARY KEY,
    bytes BLOB NOT NULL
  );
  CREATE TABLE IF NOT EXISTS record (
    path TEXT PRIMARY KEY,
    collection TEXT NOT NULL,
    rkey TEXT NOT NULL,
    cid TEXT NOT NULL,
    value BLOB NOT NULL
  );
  CREATE UNIQUE INDEX IF NOT EXISTS record_by_collection ON record (collection, rkey);
  CREATE INDEX IF NOT EXISTS record_by_cid ON record (cid);
  CREATE TABLE IF NOT EXISTS outbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    body BLOB NOT NULL
  );
`;

export interface NewAccount {
  readonly did: string;
  readonly handle: string;
  /** The raw K256 private key the group's commits are signed with. */
  readonly signingKey: Uint8Array;
  /** The raw P-256 private key of its `atproto_kem` verification method. */
  readonly kemKey: Uint8Array;
}

/** A repo's current commit. */
export interface Head {
  readonly cid: string;
  readonly rev: string;
  /** Its MST root. */
  readonly data: string;
  readonly block: Uint8Array;
}

/** A commit made, and its ops: none, and the head as it was, when the writes changed nothing. */
export interface Committed {
  readonly cid: string;
  readonly rev: string;
  readonly ops: ReadonlyArray<{
    readonly action: RepoOp["action"];
    readonly path: string;
    readonly cid?: string;
  }>;
}

/** What a commit's writes ask of the repo as it stands, and of whoever makes them. */
export interface WriteOptions {
  /** The commit the repo must be at. */
  readonly swapCommit?: string | undefined;
  /** The record the first write's path must hold, by CID, or `null` for none. */
  readonly swapRecord?: string | null | undefined;
  /** Deletes of what isn't there make no change, rather than being refused. */
  readonly ensure?: boolean | undefined;
  /** Asked of the writes as they will be made, `put`s resolved, before anything is kept: refuses by throwing. */
  readonly allow?: ((made: readonly Made[]) => void) | undefined;
}

/** Where a repo's records' blobs are checked and kept track of. */
export interface BlobKeeper {
  /** Refuses a record whose blobs were not uploaded to `did`. */
  check(did: string, value: unknown): void;
  /** Forgets what every record of `space` held, the space gone. */
  forgetSpace(space: string): void;
  /** The blob `cid`, if it was uploaded. */
  uploaded(
    cid: string
  ): { cid: string; mimeType: string; size: number } | undefined;
  /** Keeps what each changed path references now, in the commit's transaction. */
  referenced(
    space: string,
    changed: Iterable<readonly [path: string, value: unknown]>
  ): void;
}

const invalidSwap = (message: string): XrpcError =>
  new XrpcError(400, "InvalidSwap", message);

/** An event not yet handed to the host to sequence. */
export interface Pending extends Unsequenced {
  readonly id: number;
}

const link = (cid: string): CidLink => ({ $link: cid });

/** A revision after `prev`: now, unless the clock hasn't passed it. */
export const nextRev = (prev?: string): string => {
  const now = TID.now();

  if (prev === undefined || now > prev) {
    return now;
  }

  const { timestamp, clockid } = TID.parse(prev);

  return TID.create(timestamp + 1, clockid);
};

/** `did`'s commit (version 3) of the tree at `data`, signed, and its CID. */
const signCommit = async (
  key: Secp256k1PrivateKey,
  { did, data, rev }: { did: string; data: string; rev: string }
): Promise<{ cid: string; block: Uint8Array<ArrayBuffer> }> => {
  const unsigned = { did, version: 3, data: link(data), rev, prev: null };
  const sig = await key.sign(encode(unsigned));
  const block = encode({ ...unsigned, sig: toBytes(sig) });

  return { cid: CID.toString(await CID.create(CID.CODEC_DCBOR, block)), block };
};

/**
 * The MST nodes a reader needs to find `path` in the tree at `root`, or find it absent, and to find its neighbours on each side: what a reader needs to undo a change there (the covering proof).
 */
const coveringProof = async (
  ns: NodeStore,
  root: string,
  paths: ReadonlyArray<string | undefined>
): Promise<Set<string>> => {
  const proof = new Set<string>();

  for (const path of paths) {
    if (path !== undefined) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each proof walks the same small tree
      const [, nodes] = await findRpathAndBuildProof(ns, root, path);

      for (const cid of nodes) {
        proof.add(cid);
      }
    }
  }

  return proof;
};

export class Repo {
  readonly #sql: SqlStorage;
  readonly #transaction: <T>(run: () => T) => T;
  readonly #blobs: BlobKeeper;
  #key: Secp256k1PrivateKey | undefined;

  constructor(
    sql: SqlStorage,
    transaction: <T>(run: () => T) => T,
    blobs: BlobKeeper
  ) {
    this.#sql = sql;
    this.#transaction = transaction;
    this.#blobs = blobs;
    sql.exec(SCHEMA);
  }

  /** The account, if it has been made here and not deleted since. */
  account(): { did: string; handle: string; status: string } | undefined {
    const [row] = this.#sql
      .exec("SELECT did, handle, status FROM account WHERE status != 'deleted'")
      .toArray();

    return row === undefined
      ? undefined
      : {
          did: text(row["did"]),
          handle: text(row["handle"]),
          status: text(row["status"])
        };
  }

  /** The DID of the account made here, deleted or not: whose events the outbox holds. */
  owner(): string | undefined {
    const [row] = this.#sql.exec("SELECT did FROM account").toArray();

    return row === undefined ? undefined : text(row["did"]);
  }

  /**
   * Deletes the account: its keys, its repo and every record and block of it, leaving its DID and its status, `deleted`, and an `#account` event saying so for the host to hand on. Run in the transaction that forgets whatever else the group's object keeps of it.
   */
  forget(): void {
    const account = this.account();

    if (account === undefined) {
      return;
    }

    this.#sql.exec(
      "UPDATE account SET status = 'deleted', signing_key = x'', kem_key = x''"
    );
    this.#sql.exec("DELETE FROM head");
    this.#sql.exec("DELETE FROM mst_block");
    this.#sql.exec("DELETE FROM record");
    this.queue([
      accountEvent(account.did, new Date().toISOString(), "deleted")
    ]);
    this.#key = undefined;
  }

  /** The account's takedown, as an operator applied it: its reference, if it is taken down. */
  takedownRef(): string | undefined {
    const [row] = this.#sql
      .exec("SELECT takedown_ref FROM account WHERE status != 'deleted'")
      .toArray();
    const ref = row?.["takedown_ref"];

    return ref === null || ref === undefined ? undefined : text(ref);
  }

  /**
   * Takes the account down, `ref` saying by what, or puts it back with none: its status `takendown` or `active`, and an `#account` event saying so for the host to hand on, as a PDS tells the network of an account's takedown. Whether its status changed; a takedown applied again keeps its new reference.
   */
  takedown(ref: string | undefined): boolean {
    const account = this.account();

    if (account === undefined) {
      throw new XrpcError(400, "RepoNotFound", "no such repo here");
    }

    const status = ref === undefined ? "active" : "takendown";

    this.#sql.exec(
      "UPDATE account SET status = ?, takedown_ref = ?",
      status,
      ref ?? null
    );

    if (status === account.status) {
      return false;
    }

    this.queue([
      accountEvent(
        account.did,
        new Date().toISOString(),
        ref === undefined ? undefined : "takendown"
      )
    ]);

    return true;
  }

  head(): Head | undefined {
    const [row] = this.#sql
      .exec("SELECT cid, rev, data, block FROM head")
      .toArray();

    return row === undefined
      ? undefined
      : {
          cid: text(row["cid"]),
          rev: text(row["rev"]),
          data: text(row["data"]),
          block: blob(row["block"])
        };
  }

  /** The account's P-256 KEM key, raw: what a space's syncer agrees a secret with. */
  kemKey(): Uint8Array<ArrayBuffer> {
    const [row] = this.#sql.exec("SELECT kem_key FROM account").toArray();

    return blob(row?.["kem_key"]);
  }

  /** The account's signing key: what signs its commits, and its space credentials and delegation tokens. */
  async signer(): Promise<Secp256k1PrivateKey> {
    return this.#signingKey();
  }

  async #signingKey(): Promise<Secp256k1PrivateKey> {
    if (this.#key === undefined) {
      const [row] = this.#sql.exec("SELECT signing_key FROM account").toArray();

      this.#key = await Secp256k1PrivateKey.importRaw(
        blob(row?.["signing_key"])
      );
    }

    return this.#key;
  }

  /**
   * Makes the account: its keys kept, an empty repo with its first commit, and its first events (`#identity`, `#account`, and that `#commit`), all in one transaction.
   */
  async create(account: NewAccount): Promise<Head> {
    if (this.account() !== undefined) {
      throw new Error(`${account.did} is made here already`);
    }

    const key = await Secp256k1PrivateKey.importRaw(account.signingKey);
    const empty = MSTNode.empty();
    const data = (await empty.cid()).$link;
    const emptyBytes = await empty.serialize();
    const rev = nextRev();
    const commit = await signCommit(key, { did: account.did, data, rev });
    const time = new Date().toISOString();
    const events = [
      identityEvent(account.did, account.handle, time),
      accountEvent(account.did, time),
      commitEvent({
        repo: account.did,
        commit: link(commit.cid),
        rev,
        since: null,
        blocks: toBytes(
          await writeCar(commit.cid, [
            [commit.cid, commit.block],
            [data, emptyBytes]
          ])
        ),
        ops: [],
        blobs: [],
        rebase: false,
        tooBig: false,
        time
      })
    ];

    this.#transaction(() => {
      this.#sql.exec(
        "INSERT INTO account (id, did, handle, signing_key, kem_key, created_at) VALUES (1, ?, ?, ?, ?, ?)",
        account.did,
        account.handle,
        account.signingKey,
        account.kemKey,
        time
      );
      this.#sql.exec(
        "INSERT OR IGNORE INTO mst_block (cid, bytes) VALUES (?, ?)",
        data,
        emptyBytes
      );
      this.#sql.exec(
        "INSERT INTO head (id, cid, rev, data, block) VALUES (1, ?, ?, ?, ?)",
        commit.cid,
        rev,
        data,
        commit.block
      );
      this.queue(events);
    });
    this.#key = key;

    return { cid: commit.cid, rev, data, block: commit.block };
  }

  /** Keeps `events` in the outbox, for the host to sequence: in the transaction of what they say. */
  queue(events: readonly Unsequenced[]): void {
    for (const { kind, body } of events) {
      this.#sql.exec(
        "INSERT INTO outbox (kind, body) VALUES (?, ?)",
        kind,
        body
      );
    }
  }

  /** The record at `path`'s CID, as kept. */
  #cidAt(path: string): string | undefined {
    const [row] = this.#sql
      .exec("SELECT cid FROM record WHERE path = ?", path)
      .toArray();

    return row === undefined ? undefined : text(row["cid"]);
  }

  /**
   * The nearest paths on each side of `path` in the tree as `changed` leaves it: the kept records with the batch's changes over them (`undefined` for a path the batch deletes).
   */
  #neighbours(
    path: string,
    changed: ReadonlyMap<string, unknown>
  ): [below: string | undefined, above: string | undefined] {
    const live = (candidate: string): boolean =>
      !changed.has(candidate) || changed.get(candidate) !== undefined;
    const kept = (query: string): string | undefined => {
      for (const row of this.#sql.exec(query, path)) {
        const candidate = text(row["path"]);

        if (live(candidate)) {
          return candidate;
        }
      }

      return undefined;
    };
    let below = kept(
      "SELECT path FROM record WHERE path < ? ORDER BY path DESC"
    );
    let above = kept(
      "SELECT path FROM record WHERE path > ? ORDER BY path ASC"
    );

    for (const [candidate, record] of changed) {
      if (
        record !== undefined &&
        candidate < path &&
        (below === undefined || candidate > below)
      ) {
        below = candidate;
      }

      if (
        record !== undefined &&
        candidate > path &&
        (above === undefined || candidate < above)
      ) {
        above = candidate;
      }
    }

    return [below, above];
  }

  /**
   * Makes `writes` as one signed commit, and its `#commit` event, in one transaction. A create must find its path free, and an update or a delete must find a record there, as the writes before it in the batch leave the repo.
   */
  async write(
    writes: readonly Write[],
    { swapCommit, swapRecord, ensure = false, allow }: WriteOptions = {}
  ): Promise<Committed> {
    const account = this.account();
    const head = this.head();

    if (account === undefined || head === undefined) {
      throw new Error("no repo here yet");
    }

    if (writes.length === 0 || writes.length > MAX_OPS_PER_COMMIT) {
      throw invalid(`a commit is 1 to ${String(MAX_OPS_PER_COMMIT)} writes`);
    }

    if (swapCommit !== undefined && swapCommit !== head.cid) {
      throw invalidSwap(`the repo is not at ${swapCommit}`);
    }

    // What the batch leaves at each path it touches: the record put, or `undefined` for none.
    const changed = new Map<
      string,
      (Encoded & { collection: string; rkey: string }) | undefined
    >();
    const ops: RepoOp[] = [];
    // Every record the batch puts, even one a later write in it takes back: a reader of its create looks for it.
    const put: Encoded[] = [];
    const at = (path: string): string | undefined =>
      changed.has(path) ? changed.get(path)?.cid : this.#cidAt(path);
    // The writes as they will be made, for `allow`: a put that changes nothing among them, as it is asked for.
    const made: Made[] = [];
    const [first] = writes;

    if (
      swapRecord !== undefined &&
      first !== undefined &&
      (at(`${first.collection}/${first.rkey}`) ?? null) !== swapRecord
    ) {
      throw invalidSwap("the record is not the one swapped");
    }

    for (const write of writes) {
      const path = checkPath(write.collection, write.rkey);
      const prev = at(path);

      if (write.action === "create" && prev !== undefined) {
        throw invalid(`there is a record already at ${path}`);
      }

      if (write.action === "delete" && prev === undefined && ensure) {
        continue;
      }

      if (
        (write.action === "update" || write.action === "delete") &&
        prev === undefined
      ) {
        throw invalid(`there is no record at ${path}`);
      }

      if (write.action === "delete") {
        made.push(write);
        changed.set(path, undefined);
        ops.push({
          action: "delete",
          path,
          cid: null,
          ...(prev !== undefined && { prev: link(prev) })
        });
        continue;
      }

      made.push({
        action: prev === undefined ? "create" : "update",
        collection: write.collection,
        rkey: write.rkey,
        value: write.value
      });
      // A record may reference only blobs uploaded to its account.
      this.#blobs.check(account.did, write.value);

      // A record of the group's own collections is kept only as its lexicon describes it.
      checkRecord(write.collection, write.value);

      // oxlint-disable-next-line eslint/no-await-in-loop -- each record is hashed in turn, in the batch's order
      const encoded = await encodeRecord(write.collection, write.value);

      // A put of the record there already changes nothing, and is left out.
      if (write.action === "put" && prev === encoded.cid) {
        continue;
      }

      put.push(encoded);
      changed.set(path, {
        ...encoded,
        collection: write.collection,
        rkey: write.rkey
      });
      ops.push({
        action: prev === undefined ? "create" : "update",
        path,
        cid: link(encoded.cid),
        ...(prev !== undefined && { prev: link(prev) })
      });
    }

    allow?.(made);

    if (ops.length === 0) {
      return { cid: head.cid, rev: head.rev, ops: [] };
    }

    // The new tree, built over the kept one: new nodes held in memory until the commit is kept.
    const ns = new NodeStore(
      new OverlayBlockStore(
        new MemoryBlockStore(),
        new SqliteBlockStore(this.#sql)
      )
    );
    const wrangler = new NodeWrangler(ns);
    let root = head.data;

    for (const op of ops) {
      const changing =
        op.cid === null
          ? wrangler.deleteRecord(root, op.path)
          : wrangler.putRecord(root, op.path, op.cid);

      // oxlint-disable-next-line eslint/no-await-in-loop -- each op builds on the tree the one before left
      root = await changing;
    }

    const [created, removed] = await mstDiff(ns, head.data, root);
    const proof = await coveringProof(
      ns,
      root,
      [...changed.keys()].flatMap((path) => [
        path,
        ...this.#neighbours(path, changed)
      ])
    );
    const nodes = new Map<string, Uint8Array<ArrayBuffer>>();

    for (const cid of new Set([...created, ...proof])) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- nodes come from the tree just built, in memory or kept
      nodes.set(cid, await (await ns.get(cid)).serialize());
    }

    const rev = nextRev(head.rev);
    const commit = await signCommit(await this.#signingKey(), {
      did: account.did,
      data: root,
      rev
    });
    const event = commitEvent({
      repo: account.did,
      commit: link(commit.cid),
      rev,
      since: head.rev,
      blocks: toBytes(
        await writeCar(commit.cid, [
          [commit.cid, commit.block],
          ...nodes,
          ...put.map(({ cid, bytes }) => [cid, bytes] as const)
        ])
      ),
      ops,
      // The blobs the commit's new records reference.
      blobs: [
        ...new Set(
          [...changed.values()].flatMap((record) =>
            record === undefined ? [] : blobRefs(decode(record.bytes))
          )
        )
      ].map(link),
      prevData: link(head.data),
      rebase: false,
      tooBig: false,
      time: new Date().toISOString()
    });

    this.#transaction(() => {
      // One commit at a time builds on the head: one that moved meanwhile is a bug, not a race to retry.
      if (this.head()?.cid !== head.cid) {
        throw new Error(`${account.did}'s repo moved under a write`);
      }

      for (const cid of created) {
        this.#sql.exec(
          "INSERT OR IGNORE INTO mst_block (cid, bytes) VALUES (?, ?)",
          cid,
          nodes.get(cid) ?? null
        );
      }

      for (const cid of removed) {
        this.#sql.exec("DELETE FROM mst_block WHERE cid = ?", cid);
      }

      for (const [path, record] of changed) {
        if (record === undefined) {
          this.#sql.exec("DELETE FROM record WHERE path = ?", path);
        } else {
          this.#sql.exec(
            "INSERT OR REPLACE INTO record (path, collection, rkey, cid, value) VALUES (?, ?, ?, ?, ?)",
            path,
            record.collection,
            record.rkey,
            record.cid,
            record.bytes
          );
        }
      }

      this.#sql.exec(
        "UPDATE head SET cid = ?, rev = ?, data = ?, block = ? WHERE id = 1",
        commit.cid,
        rev,
        root,
        commit.block
      );
      this.queue([event]);

      this.#blobs.referenced(
        "",
        [...changed].map(([path, record]) => [
          path,
          record === undefined ? undefined : decode(record.bytes)
        ])
      );
    });

    return {
      cid: commit.cid,
      rev,
      ops: ops.map(({ action, path, cid }) => ({
        action,
        path,
        ...(cid !== null && { cid: cid.$link })
      }))
    };
  }

  /** The events not yet handed to the host, oldest first. */
  pending(limit: number): Pending[] {
    return this.#sql
      .exec("SELECT id, kind, body FROM outbox ORDER BY id LIMIT ?", limit)
      .toArray()
      .map((row) => ({
        id: integer(row["id"]),
        kind: kindOf(text(row["kind"])),
        body: blob(row["body"])
      }));
  }

  /** Forgets the events the host has sequenced, up to and including `id`. */
  delivered(id: number): void {
    this.#sql.exec("DELETE FROM outbox WHERE id <= ?", id);
  }

  /** The collections the repo holds records in. */
  collections(): string[] {
    return this.#sql
      .exec("SELECT DISTINCT collection FROM record ORDER BY collection")
      .toArray()
      .map((row) => text(row["collection"]));
  }

  getRecord(
    collection: string,
    rkey: string
  ): { cid: string; bytes: Uint8Array } | undefined {
    const [row] = this.#sql
      .exec(
        "SELECT cid, value FROM record WHERE collection = ? AND rkey = ?",
        collection,
        rkey
      )
      .toArray();

    return row === undefined
      ? undefined
      : { cid: text(row["cid"]), bytes: blob(row["value"]) };
  }

  /** A page of a collection's records, by rkey: newest first, or oldest first with `reverse`, after `cursor`. */
  listRecords(
    collection: string,
    {
      limit,
      cursor,
      reverse
    }: { limit: number; cursor?: string | undefined; reverse: boolean }
  ): Array<{ rkey: string; cid: string; bytes: Uint8Array }> {
    // No rkey sorts before "" or after "\u{7f}": its characters are ASCII.
    const query = reverse
      ? "SELECT rkey, cid, value FROM record WHERE collection = ? AND rkey > ? ORDER BY rkey LIMIT ?"
      : "SELECT rkey, cid, value FROM record WHERE collection = ? AND rkey < ? ORDER BY rkey DESC LIMIT ?";

    return this.#sql
      .exec(query, collection, cursor ?? (reverse ? "" : "\u007F"), limit)
      .toArray()
      .map((row) => ({
        rkey: text(row["rkey"]),
        cid: text(row["cid"]),
        bytes: blob(row["value"])
      }));
  }

  #recordBlock(cid: string): Uint8Array | undefined {
    const [row] = this.#sql
      .exec("SELECT value FROM record WHERE cid = ? LIMIT 1", cid)
      .toArray();

    return row === undefined ? undefined : blob(row["value"]);
  }

  /**
   * The whole repo as a CAR: its commit, then each node of its tree, parents first, with the records it holds in the order it holds them, as the reference host and sync 1.1 order them.
   */
  async exportCar(): Promise<Uint8Array<ArrayBuffer>> {
    const head = this.head();

    if (head === undefined) {
      throw new Error("no repo here yet");
    }

    const blocks: Array<[string, Uint8Array]> = [[head.cid, head.block]];
    const store = new SqliteBlockStore(this.#sql);
    const walk = async (cid: string): Promise<void> => {
      const bytes = await store.get(cid);

      if (bytes === null) {
        throw new Error(`MST node ${cid} is missing`);
      }

      blocks.push([cid, bytes]);

      const node = await MSTNode.deserialize(bytes);

      for (let index = 0; index <= node.keys.length; index++) {
        const subtree = node.subtrees[index];

        if (subtree !== null && subtree !== undefined) {
          // oxlint-disable-next-line eslint/no-await-in-loop -- the order of the walk is the order of the CAR
          await walk(subtree.$link);
        }

        const value = node.values[index];

        if (value !== undefined) {
          const record = this.#recordBlock(value.$link);

          if (record === undefined) {
            throw new Error(`record ${value.$link} is missing`);
          }

          blocks.push([value.$link, record]);
        }
      }
    };

    await walk(head.data);

    return writeCar(head.cid, blocks);
  }

  /**
   * The proof of `collection/rkey` in the repo as it is now, as a CAR rooted at its signed commit: the commit, the tree's nodes down to the key's place and its neighbours', and the record when it is there; when it is not, the same nodes prove it absent.
   */
  async proofCar(
    collection: string,
    rkey: string
  ): Promise<Uint8Array<ArrayBuffer>> {
    const head = this.head();

    if (head === undefined) {
      throw new Error("no repo here yet");
    }

    const path = `${collection}/${rkey}`;
    const ns = new NodeStore(new SqliteBlockStore(this.#sql));
    const proof = await coveringProof(ns, head.data, [
      path,
      ...this.#neighbours(path, new Map())
    ]);
    const blocks: Array<[string, Uint8Array]> = [[head.cid, head.block]];

    for (const cid of proof) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- nodes are read from SQLite behind resolved promises
      blocks.push([cid, await (await ns.get(cid)).serialize()]);
    }

    const cid = this.#cidAt(path);
    const record = cid === undefined ? undefined : this.#recordBlock(cid);

    if (cid !== undefined && record !== undefined) {
      blocks.push([cid, record]);
    }

    return writeCar(head.cid, blocks);
  }
}
