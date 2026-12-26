/**
 * A group's public repo: its account and keys, its records, its MST and signed head commit, and the firehose events its commits make, all in its Durable Object's SQLite.
 *
 * Adapted from Cirrus's `packages/pds/src/repo/engine.ts` (https://github.com/ascorbic/cirrus, MIT, © Matt Kane): one engine owning the signing key and every write, at most 200 ops a commit, each op's `prev`, and a commit's CAR slice holding the new blocks and the covering proof of each changed path (sync 1.1). Changed here: built on `@atcute/mst` rather than `@atproto/repo`'s `Repo`; records kept by path, as the reference group host keeps them, with their existence and `$type` checked as it checks them; and a commit's event written to an outbox in the same transaction as the commit, for the host's Durable Object to sequence (`GroupDO`), rather than sequenced here.
 */
import { fromUint8Array } from "@atcute/car";
import {
  decode,
  encode,
  fromBytes,
  isBytes,
  isCidLink,
  toBytes,
  type CidLink
} from "@atcute/cbor";
import * as CID from "@atcute/cid";
import {
  P256PrivateKey,
  P256PrivateKeyExportable,
  Secp256k1PrivateKey,
  Secp256k1PrivateKeyExportable,
  verifySigWithDidKey
} from "@atcute/crypto";
import {
  MemoryBlockStore,
  MSTNode,
  NodeStore,
  NodeWalker,
  NodeWrangler,
  OverlayBlockStore,
  findRpathAndBuildProof,
  mstDiff,
  type BlockMap
} from "@atcute/mst";
import * as TID from "@atcute/tid";
import {
  accountEvent,
  commitEvent,
  identityEvent,
  kindOf,
  syncEvent,
  type RepoOp,
  type Unsequenced
} from "../events";
import type { KeyEncryption } from "../config";
import { importKem, type Kem } from "../kem";
import { checkRecord } from "../lexicons";
import { open, seal, storing, under } from "../sealed-keys";
import { invalid, XrpcError } from "../core/xrpc-error";
import { writeCar } from "./car";
import { KeyChanges, type KeyChange, type PublicKeys } from "./key-change";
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
    takedown_ref TEXT,
    deactivated_at TEXT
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
  readonly signingKey: Uint8Array<ArrayBuffer>;
  /** The raw P-256 private key of its `atproto_kem` verification method. */
  readonly kemKey: Uint8Array<ArrayBuffer>;
}

/** An account's keys as they are stored (`src/sealed-keys.ts`). */
export interface StoredKeys {
  readonly signing: Uint8Array;
  readonly kem: Uint8Array;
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
  /** Done with the writes that change the repo, in the transaction that keeps the commit. */
  readonly meaning?: ((made: readonly Made[]) => void) | undefined;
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
  readonly #keyEncryption: () => KeyEncryption;
  readonly #keyChanges: KeyChanges;
  /** The account's keys as they were last imported, and how many times the account's keys have been others since this object started: one imported while they changed is never remembered (`#rekeyed`). */
  #key: Secp256k1PrivateKey | undefined;
  #kem: Kem | undefined;
  #rekeyings = 0;

  /** `keyEncryption` answers the host's key-encryption keys, if it has any, which the account's keys are stored sealed under. */
  constructor(
    sql: SqlStorage,
    transaction: <T>(run: () => T) => T,
    blobs: BlobKeeper,
    keyEncryption: () => KeyEncryption
  ) {
    this.#sql = sql;
    this.#transaction = transaction;
    this.#blobs = blobs;
    this.#keyEncryption = keyEncryption;
    sql.exec(SCHEMA);
    this.#keyChanges = new KeyChanges(sql);
  }

  /** Forgets the keys remembered, as the account's are others now, or none: `key` is its signing key, if it is at hand. */
  #rekeyed(key?: Secp256k1PrivateKey): void {
    this.#key = key;
    this.#kem = undefined;
    this.#rekeyings += 1;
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
    this.#keyChanges.forget();
    this.#rekeyed();
  }

  /** The account's takedown, as an operator applied it: its reference, if it is taken down. */
  takedownRef(): string | undefined {
    const [row] = this.#sql
      .exec("SELECT takedown_ref FROM account WHERE status != 'deleted'")
      .toArray();
    const ref = row?.["takedown_ref"];

    return ref === null || ref === undefined ? undefined : text(ref);
  }

  /** When the account was switched off (`deactivated`), if it is: kept apart from a takedown, so lifting one never lifts the other. */
  deactivatedAt(): string | undefined {
    const [row] = this.#sql
      .exec("SELECT deactivated_at FROM account WHERE status != 'deleted'")
      .toArray();
    const at = row?.["deactivated_at"];

    return at === null || at === undefined ? undefined : text(at);
  }

  /**
   * The account's status made what its takedown and its switch say, as a PDS reads them (a takedown first, then switched off): `takendown`, `deactivated` or `active`, and an `#account` event saying so for the host to hand on when that changes it. Whether it did.
   *
   * Made active, its `#identity` and `#sync` follow in that order, as a PDS sequences them for an account switched on: whoever dropped what they knew of it while it was off reads its DID document again before they check the commit in `syncBlocks`, which declares the repo whole.
   */
  #settle(
    account: { did: string; handle: string; status: string },
    syncBlocks?: Uint8Array
  ): boolean {
    const status =
      this.takedownRef() === undefined
        ? this.deactivatedAt() === undefined
          ? "active"
          : "deactivated"
        : "takendown";

    if (status === account.status) {
      return false;
    }

    const time = new Date().toISOString();

    this.#sql.exec("UPDATE account SET status = ?", status);

    if (status !== "active") {
      this.queue([accountEvent(account.did, time, status)]);

      return true;
    }

    const head = this.head();

    if (head === undefined || syncBlocks === undefined) {
      throw new Error(`${account.did} would be on with no repo to declare`);
    }

    this.queue([
      accountEvent(account.did, time),
      identityEvent(account.did, account.handle, time),
      syncEvent({
        did: account.did,
        rev: head.rev,
        blocks: toBytes(syncBlocks),
        time
      })
    ]);

    return true;
  }

  /** The account here, not deleted, or `RepoNotFound`. */
  #here(): { did: string; handle: string; status: string } {
    const account = this.account();

    if (account === undefined) {
      throw new XrpcError(400, "RepoNotFound", "no such repo here");
    }

    return account;
  }

  /**
   * Takes the account down, `ref` saying by what, as a PDS's operator does: its status, and an `#account` event saying so for the host to hand on, as a PDS tells the network of an account's takedown. Whether its status changed; a takedown applied again keeps its new reference.
   */
  takedown(ref: string): boolean {
    const account = this.#here();

    this.#sql.exec("UPDATE account SET takedown_ref = ?", ref);

    return this.#settle(account);
  }

  /** Lifts the account's takedown, given its repo's `syncBlocks`: its status and the events saying so, as `#settle` has them. An account switched off is left so. Whether its status changed. */
  restore(syncBlocks: Uint8Array): boolean {
    const account = this.#here();

    this.#sql.exec("UPDATE account SET takedown_ref = NULL");

    return this.#settle(account, syncBlocks);
  }

  /**
   * Switches the account off (`deactivated`), as `deactivateAccount` asks of a PDS: its status, and an `#account` event saying so when that changes it. A takedown is kept apart. Whether its status changed.
   */
  deactivate(at: string): boolean {
    const account = this.#here();

    this.#sql.exec("UPDATE account SET deactivated_at = ?", at);

    return this.#settle(account);
  }

  /** Switches the account on, as `activateAccount` asks of a PDS, be it one switched off here or one arrived from another host, given its repo's `syncBlocks`: its status and the events saying so, as `#settle` has them. An account taken down is left so. Whether its status changed. */
  activate(syncBlocks: Uint8Array): boolean {
    const account = this.#here();

    this.#sql.exec("UPDATE account SET deactivated_at = NULL");

    return this.#settle(account, syncBlocks);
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

  /** `account`'s keys as they are to be stored: sealed, if the host has a key-encryption key. */
  async sealed({
    did,
    signingKey,
    kemKey
  }: Omit<NewAccount, "handle">): Promise<StoredKeys> {
    const keys = this.#keyEncryption();

    return {
      signing: await seal(keys, did, "signing", signingKey),
      kem: await seal(keys, did, "kem", kemKey)
    };
  }

  /**
   * The account's keys, raw, or with `of` those its change made (`KeyChanges`). Stored otherwise than the host's settings say now (sealed under the key-encryption key before, or not at all, or sealed where sealing is off), they are stored again as they say, unless `change` is false: both in one statement, and only in place of what was read, so stopped at any point they are stored one way or the other, never half, and are read the same either way.
   */
  async #keys(
    change = true,
    of: "account" | "key_change" = "account"
  ): Promise<Omit<NewAccount, "handle">> {
    const did = text(this.owner());
    const [row] = this.#sql
      .exec(`SELECT signing_key, kem_key FROM ${of}`)
      .toArray();
    const signing = blob(row?.["signing_key"]);
    const kem = blob(row?.["kem_key"]);
    const keys = this.#keyEncryption();
    const now = await storing(keys);
    const account = {
      did,
      signingKey: await open(keys, did, "signing", signing),
      kemKey: await open(keys, did, "kem", kem)
    };

    if (change && (under(signing) !== now || under(kem) !== now)) {
      const stored = await this.sealed(account);

      this.#sql.exec(
        `UPDATE ${of} SET signing_key = ?, kem_key = ? WHERE signing_key = ? AND kem_key = ?`,
        stored.signing,
        stored.kem,
        signing,
        kem
      );
    }

    return account;
  }

  /** Reads the account's keys, and those a change of them made (`KeyChanges`), from what is stored, whatever this object remembers of them, and stores them again as the host's settings say now, if `change`: what each is under then (`src/sealed-keys.ts`), or why one can't be read, with nothing changed. None of an account deleted, or never made. */
  async storeKeys(
    change: boolean
  ): Promise<{ under: string[] } | { message: string }> {
    if (this.account() === undefined) {
      return { under: [] };
    }

    try {
      await this.#keys(change);

      if (this.#keyChanges.stored() !== undefined) {
        await this.#keys(change, "key_change");
      }

      const [row] = this.#sql
        .exec("SELECT signing_key, kem_key FROM account")
        .toArray();
      const made = this.#keyChanges.stored();

      return {
        under: [
          under(blob(row?.["signing_key"])),
          under(blob(row?.["kem_key"])),
          ...(made === undefined ? [] : [under(made.signing), under(made.kem)])
        ]
      };
    } catch (cause) {
      return {
        message: cause instanceof Error ? cause.message : String(cause)
      };
    }
  }

  /** The account's KEM key, imported once for as long as the account keeps it, to agree a MAC's secret with a syncer's key share (`src/kem.ts`). */
  async kem(): Promise<Kem> {
    for (;;) {
      if (this.#kem !== undefined) {
        return this.#kem;
      }

      const from = this.#rekeyings;
      // oxlint-disable-next-line eslint/no-await-in-loop -- read again only where the keys changed as they were read
      const kem = await importKem((await this.#keys()).kemKey);

      if (from === this.#rekeyings) {
        this.#kem = kem;
      }
    }
  }

  /** The account's signing key: what signs its commits, and its space credentials and delegation tokens. */
  async signer(): Promise<Secp256k1PrivateKey> {
    return this.#signingKey();
  }

  async #signingKey(): Promise<Secp256k1PrivateKey> {
    for (;;) {
      if (this.#key !== undefined) {
        return this.#key;
      }

      const from = this.#rekeyings;
      // oxlint-disable-next-line eslint/no-await-in-loop -- read again only where the keys changed as they were read
      const key = await Secp256k1PrivateKey.importRaw(
        // oxlint-disable-next-line eslint/no-await-in-loop -- as above
        (await this.#keys()).signingKey
      );

      if (from === this.#rekeyings) {
        this.#key = key;
      }
    }
  }

  // ── Changing the account's keys (`KeyChangeState`) ─────────────────

  /** The last change of the account's keys, if they ever were changed. */
  keyChange(): KeyChange | undefined {
    return this.#keyChanges.last();
  }

  /** When the keys the account has were made: with it, unless they were changed since. Asked while no change is under way. */
  keysMadeAt(): string {
    const [row] = this.#sql.exec("SELECT created_at FROM account").toArray();

    return this.keyChange()?.madeAt ?? text(row?.["created_at"]);
  }

  /** The account's keys, or with `of` those its change made, as a DID document names them, read from what is stored: thrown where they don't open. */
  async publicKeys(
    of: "account" | "key_change" = "account"
  ): Promise<PublicKeys> {
    const { signingKey, kemKey } = await this.#keys(false, of);

    return {
      signing: await (
        await Secp256k1PrivateKey.importRaw(signingKey)
      ).exportPublicKey("did"),
      kem: await (await P256PrivateKey.importRaw(kemKey)).exportPublicKey("did")
    };
  }

  /** Makes new keys for the account and keeps them, in place of any a change under way had made. The account's own stay as they are, and in use, until `takeKeys`. */
  async makeKeys(): Promise<void> {
    const did = text(this.owner());
    const signing = await Secp256k1PrivateKeyExportable.createKeypair();
    const kem = await P256PrivateKeyExportable.createKeypair();
    const stored = await this.sealed({
      did,
      signingKey: await signing.exportPrivateKey("raw"),
      kemKey: await kem.exportPrivateKey("raw")
    });
    const named = {
      signing: await signing.exportPublicKey("did"),
      kem: await kem.exportPublicKey("did")
    };

    this.#keyChanges.move(this.keyChange()?.state ?? "none", "made", {
      stored,
      named
    });
  }

  /** Keeps that the operation naming the new keys goes to the directory: before it does. */
  sendingKeys(): void {
    this.#keyChanges.move("made", "sent");
  }

  /** Keeps that the directory did not take the operation naming the new keys, and will not. */
  keysRefused(): void {
    this.#keyChanges.move("sent", "made");
  }

  /**
   * Makes the new keys the account's, once the directory names them: in one transaction, with `also`, so nothing ever signs with one key what is checked against the other. The latest commit is signed again, its tree the same and its revision later, as whoever reads the repo checks the commit it is at against the key its DID document names now; and its `#identity` and `#sync` events queued in that order, for the network to read the document again before it checks that commit. The keys before are not opened, so one lost stops nothing. While the account is `arriving` from another host there is no `#sync`, as its repo is for its switching on to declare.
   */
  async takeKeys(arriving: boolean, also: () => void): Promise<void> {
    const account = this.#here();
    const { state } = this.keyChange() ?? { state: "none" as const };
    const head = this.head();
    const key = await Secp256k1PrivateKey.importRaw(
      (await this.#keys(true, "key_change")).signingKey
    );
    const time = new Date().toISOString();
    const events = [identityEvent(account.did, account.handle, time)];
    let signed: { cid: string; rev: string; block: Uint8Array } | undefined;

    if (head !== undefined) {
      const rev = nextRev(head.rev);
      const { cid, block } = await signCommit(key, {
        did: account.did,
        data: head.data,
        rev
      });

      signed = { cid, rev, block };

      if (!arriving) {
        events.push(
          syncEvent({
            did: account.did,
            rev,
            blocks: toBytes(await writeCar(cid, [[cid, block]])),
            time
          })
        );
      }
    }

    this.#transaction(() => {
      this.#sql.exec(
        "UPDATE account SET (signing_key, kem_key) = (SELECT signing_key, kem_key FROM key_change)"
      );
      this.#keyChanges.move(state, "done");

      if (signed !== undefined) {
        this.#sql.exec(
          "UPDATE head SET cid = ?, rev = ?, block = ?",
          signed.cid,
          signed.rev,
          signed.block
        );
      }

      this.queue(events);
      also();
    });
    this.#rekeyed(key);
  }

  /**
   * Makes the account: its keys kept, an empty repo with its first commit, and its first events (`#identity`, `#account`, and that `#commit`), all in one transaction.
   */
  async create(account: NewAccount): Promise<Head> {
    if (this.account() !== undefined) {
      throw new Error(`${account.did} is made here already`);
    }

    const key = await Secp256k1PrivateKey.importRaw(account.signingKey);
    const stored = await this.sealed(account);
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
        stored.signing,
        stored.kem,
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
    this.#rekeyed(key);

    return { cid: commit.cid, rev, data, block: commit.block };
  }

  /**
   * Makes the account of a group arriving from another host, under the DID it has there: its own keys kept, `stored` as `sealed` has them, switched off (`deactivated`) until it is switched on here, and no repo until one is imported (`importCar`). No event: what the network is told of it is for its switching on to say.
   */
  arrive(account: NewAccount, stored: StoredKeys): void {
    if (this.owner() !== undefined) {
      throw new Error(`${account.did} is made here already`);
    }

    const time = new Date().toISOString();

    this.#sql.exec(
      "INSERT INTO account (id, did, handle, signing_key, kem_key, created_at, status, deactivated_at) VALUES (1, ?, ?, ?, ?, ?, 'deactivated', ?)",
      account.did,
      account.handle,
      stored.signing,
      stored.kem,
      time,
      time
    );
  }

  /** Forgets an account that arrived from another host and was never switched on here, its repo and every block of it, with no event: the network never heard of it here. */
  discard(): void {
    for (const table of ["account", "head", "mst_block", "record", "outbox"]) {
      this.#sql.exec(`DELETE FROM ${table}`);
    }

    this.#keyChanges.forget();
    this.#rekeyed();
  }

  /** The CAR a `#sync` of the repo as it is carries: its commit, alone. */
  async syncBlocks(): Promise<Uint8Array<ArrayBuffer>> {
    this.#here();

    const head = this.head();

    if (head === undefined) {
      throw invalid("the group's repo has not been imported yet");
    }

    return writeCar(head.cid, [[head.cid, head.block]]);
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
    {
      swapCommit,
      swapRecord,
      ensure = false,
      allow,
      meaning
    }: WriteOptions = {}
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
      meaning?.(
        made.filter((write) => changed.has(`${write.collection}/${write.rkey}`))
      );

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

  /** How much the repo holds, as `checkAccountStatus` counts it: its blocks (the commit, its tree's nodes and its records') and its records. */
  counts(): { blocks: number; records: number } {
    const count = (query: string): number =>
      integer(this.#sql.exec(query).one()["n"]);

    return {
      blocks:
        1 +
        count("SELECT COUNT(*) AS n FROM mst_block") +
        count("SELECT COUNT(DISTINCT cid) AS n FROM record"),
      records: count("SELECT COUNT(*) AS n FROM record")
    };
  }

  /**
   * Imports a repo exported from another host (`com.atproto.sync.getRepo`'s CAR) into the account arriving here, as a PDS's `com.atproto.repo.importRepo` takes one: its commit, which `signedBy` (the account's `#atproto` key there, as its DID document says) must have signed, kept as it is, with its revision; every node of its tree and every record the tree holds, each checked against its CID as it is read; and the blobs its records reference, to be uploaded. Records and their CIDs, the tree and the commit are the same here as there. A repo is imported once, into an account that has none yet. Its head.
   */
  async importCar(
    car: Uint8Array,
    signedBy: string
  ): Promise<{ cid: string; rev: string }> {
    const account = this.#here();

    if (this.head() !== undefined) {
      throw invalid("the repo is here already");
    }

    const blocks: BlockMap = new Map();
    let root: string | undefined;

    try {
      const reader = fromUint8Array(car);

      if (reader.roots.length !== 1) {
        throw invalid("a repo's CAR has one root, its commit");
      }

      root = reader.roots[0]?.$link;

      for (const entry of reader) {
        blocks.set(CID.toString(entry.cid), new Uint8Array(entry.bytes));
      }
    } catch (cause) {
      throw cause instanceof XrpcError
        ? cause
        : invalid(`not a CAR: ${cause instanceof Error ? cause.message : ""}`);
    }

    const block = root === undefined ? undefined : blocks.get(root);

    if (root === undefined || block === undefined) {
      throw invalid("the CAR holds no commit at its root");
    }

    const decoded: unknown = decode(block);
    const fields = new Map<string, unknown>(
      typeof decoded === "object" && decoded !== null
        ? Object.entries(decoded)
        : []
    );
    const sig = fields.get("sig");
    const unsigned = Object.fromEntries(
      [...fields].filter(([key]) => key !== "sig")
    );
    const data = unsigned["data"];
    const rev = unsigned["rev"];

    if (
      unsigned["did"] !== account.did ||
      unsigned["version"] !== 3 ||
      !isCidLink(data) ||
      typeof rev !== "string" ||
      !isBytes(sig)
    ) {
      throw invalid(`the CAR's root is no commit of ${account.did}'s`);
    }

    if (
      !(await verifySigWithDidKey(
        signedBy,
        new Uint8Array(fromBytes(sig)),
        encode(unsigned)
      ))
    ) {
      throw invalid(`the commit is not signed by ${signedBy}`);
    }

    const ns = new NodeStore(new MemoryBlockStore(blocks));
    const nodes: string[] = [];
    const records: Array<{ path: string; cid: string; bytes: Uint8Array }> = [];

    try {
      for await (const cid of (
        await NodeWalker.create(ns, data.$link)
      ).nodeCids()) {
        nodes.push(cid.$link);
      }

      for await (const [path, cid] of (
        await NodeWalker.create(ns, data.$link)
      ).entries()) {
        const bytes = blocks.get(cid.$link);

        if (bytes === undefined) {
          throw invalid(`the CAR lacks the record at ${path}`);
        }

        records.push({ path, cid: cid.$link, bytes });
      }
    } catch (cause) {
      throw cause instanceof XrpcError
        ? cause
        : invalid(
            `the CAR's tree is not whole: ${cause instanceof Error ? cause.message : ""}`
          );
    }

    this.#transaction(() => {
      for (const cid of nodes) {
        this.#sql.exec(
          "INSERT OR IGNORE INTO mst_block (cid, bytes) VALUES (?, ?)",
          cid,
          blocks.get(cid) ?? null
        );
      }

      for (const { path, cid, bytes } of records) {
        const [collection = "", rkey = ""] = path.split("/");

        checkPath(collection, rkey);
        this.#sql.exec(
          "INSERT INTO record (path, collection, rkey, cid, value) VALUES (?, ?, ?, ?, ?)",
          path,
          collection,
          rkey,
          cid,
          bytes
        );
      }

      this.#sql.exec(
        "INSERT INTO head (id, cid, rev, data, block) VALUES (1, ?, ?, ?, ?)",
        root,
        rev,
        data.$link,
        block
      );
      this.#blobs.referenced(
        "",
        records.map(({ path, bytes }) => [path, decode(bytes)])
      );
    });

    return { cid: root, rev };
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
