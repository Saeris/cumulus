/**
 * One group's Durable Object, keyed by its DID: its keys, its repo's blocks and records, its spaces and what it holds in them (`Group`), and the events its commits make until the host's Durable Object has sequenced them.
 *
 * The same outbox carries the entries of the host's index of who is in which group (`member`), each kept in the transaction of the membership it is about, so the index is fed by the hand-over the firehose is: none lost, none twice, in order.
 *
 * Every commit is made one at a time here, so each builds on the one before. A commit and its event are kept in one transaction (`Repo.write`), the event in an outbox; the outbox is then handed to `HostDO.ingest`, which sequences each event once, by its id here, and answers the last it holds. Until it has answered, the events stay in the outbox. An alarm is set before each commit is made, so whatever happens to this object after the commit (a failed hand-over, an eviction, a crash), the alarm wakes it within seconds to hand the outbox over again: no event is lost. A second hand-over of an event the host holds already changes nothing: none is sent twice.
 */
import { DurableObject } from "cloudflare:workers";
import { decode } from "@atcute/cbor";
import * as CID from "@atcute/cid";
import { defs, type Operation } from "@atcute/did-plc";
import { toBase64 } from "@atcute/multibase";
import { concat } from "@atcute/uint8array";
import {
  createCommitMacHeaders,
  createRecordMacHeaders
} from "@atcute/space/mac";
import { readSpaceMeta, writeSpaceMeta } from "@atcute/space/meta";
import {
  readSpaceRepo,
  serializeSpaceRecord,
  writeSpaceRepoStream
} from "@atcute/space/repo";
import {
  CLOCK_SKEW_SEC,
  createDelegationToken,
  createSpaceCredential,
  parseSpaceToken,
  spaceHostAud
} from "@atcute/space/token";
import * as valicon from "@saeris/valicon";
import * as v from "valibot";
import { Activity, type Act } from "./activity";
import { misnamed } from "./archives";
import type {
  KeysOutcome,
  KeysState,
  RotationOutcome,
  RotationStands
} from "./change-keys";
import { configFrom } from "./config";
import { identityEvent } from "./events";
import type { Founding } from "./founders";
import { Preferences } from "./preferences";
import type { RecoveryKeysView } from "./recovery";
import { RECOVERY_KEYS_AT_MOST, RecoveryKeys } from "./recovery-keys";
import { listedKey, rotationKeysOf, type RotationKeys } from "./rotation-keys";
import { integer, text } from "./sql";
import {
  latest,
  nextOperation,
  offer,
  operationAfter,
  operationCid,
  PLC_MS,
  submit,
  taken,
  withdraw,
  type Change,
  type Latest,
  type Outstanding
} from "./plc";
import { confirmRegistration, deliverNotice, serviceJwt } from "./notices";
import {
  Credentials,
  REGISTRATIONS_AT_MOST,
  SENDING_FOR_MS,
  type Claimed,
  type Registration
} from "./credentials";
import { spaceAt } from "./core/rbac";
import type { HostDO } from "./host-do";
import { recordJson } from "./repo/records";
import { readRepo } from "./space-records";
import {
  asDid,
  asSpace,
  type MacAsked,
  type SpaceCommitJson,
  type SpaceReadAnswer,
  type SpaceReadAsked
} from "./space-reads";
import type { Env } from "./config";
import {
  Group,
  type IndexAsked,
  type IndexedPage,
  type TokenWrite,
  type GroupView,
  type JoinRequestView,
  type Joined,
  type NewGroup,
  type Offered
} from "./group";
import type { Committed, Head, NewAccount } from "./repo/engine";
import {
  blobKey,
  Blobs,
  PUBLIC,
  TEMPORARY_FOR_MS,
  type BlobRow
} from "./blobs";
import { Repo } from "./repo/engine";
import {
  GROUP_AUTH_CLIENT,
  GROUP_TOKEN_MS,
  Grants,
  sameAuth,
  type ClientAuth,
  type Code,
  type Grant,
  type Listed
} from "./grants";
import { narrow } from "./core/narrow";
import { unattested, type Attested } from "./oauth-clients";
import { concrete, type OtherSet } from "./core/scopes";
import { forHost } from "./service-auth";
import type { Write } from "./repo/records";
import type { JsonValue } from "./core/json";
import { Invites } from "./invites";
import { decapsulated } from "./kem";
import { Moderation } from "./moderation";
import { didRkey } from "./core/member-writes";
import { MEMBER_RECORD } from "./core/space-policy";
import { Erasures } from "./erasures";
import { PublicWrites } from "./public-writes";
import {
  Spaces,
  writerUpdate,
  type Made,
  type SpaceCommit,
  type SpaceMember
} from "./spaces";
import { answer, answered, answerNow, inactive, type Answer } from "./xrpc";
import { invalid, XrpcError } from "./core/xrpc-error";

/** How long after a failed hand-over the outbox is tried again. */
const RETRY_MS = 5000;

/** How many events are handed over at a time. */
const BATCH = 100;

/** How long a list of a space waits on the index to read its writers, as the reference has it: past that, it lists the index as it is, which reads on. */
const INDEX_MS = 5000;

/** How many writers' repos the index reads of a space at once, so one whose PDS doesn't answer holds up no other. */
const INDEX_AT_ONCE = 4;

/** A record's URI, a space's among them, as a `listRecords` cursor is one. */
const RECORD_URI = v.pipe(v.string(), valicon.atUri());

/** A code or refresh token refused, as OAuth names it. */
const invalidGrant = (message: string): XrpcError =>
  new XrpcError(400, "invalid_grant", message);

/** How long a code waits on its client, as the reference has it. */
const CODE_MS = 60_000;

/**
 * Where a group arriving from another host stands, kept in its arrival's row (`arrival.state`):
 * - `waiting`: its account made switched off (`arrive`), its PLC operation not sent to the directory by this host.
 * - `submitting`: its operation sent (`submitPlcOperation`), kept so before it goes, and no answer heard: none yet, or none ever, the request having timed out or this object having stopped. The directory may have taken it.
 * - `submitted`: the directory took it, or names this host as it holds the group: the group is this host's, and only switching it on (`activateArrived`) ends its arrival.
 *
 * `waiting` → `submitting` as this host sends the operation; `submitting` → `waiting` if the directory refused that send, → `submitted` once it took one. Once `lapses_at` passes, an arrival not `submitted` is decided by the alarm (`#lapseArrival`): forgotten, with everything it took in, only once the directory answers that it does not name this host; `submitted` if it does (from `waiting` too, as anyone holding the operation may send it); asked again in a minute if the directory can't be asked. `createAccount` again starts a move over, its arrival forgotten and another made `waiting`, only from `waiting`, and only while the directory does not name this host (`#mayStartOver`). Every change is made in the group's serial section (`#serially`), so none is decided on a state a send in flight is about to change, and a change from a state the arrival is not in is refused loudly (`#moveArrival`).
 */
type ArrivalState = "waiting" | "submitting" | "submitted";

/** A group arriving from another host, while it does: the hash of the session `createAccount` gave, when the arrival lapses unless the directory names this host by then, and where it stands (`ArrivalState`). */
const arrivalTable = (name: string): string => `
  CREATE TABLE IF NOT EXISTS ${name} (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    token_hash TEXT NOT NULL,
    lapses_at INTEGER NOT NULL,
    state TEXT NOT NULL DEFAULT 'waiting' CHECK (state IN ('waiting', 'submitting', 'submitted'))
  );
`;

/** The arrival as it was kept before it stood in a state, `submitted` or not: made again as `arrivalTable` has it, `submitted` if it was, `waiting` if not. */
const ARRIVAL_STATES = `
  DROP TABLE IF EXISTS arrival_states;
  ${arrivalTable("arrival_states")}
  INSERT INTO arrival_states (id, token_hash, lapses_at, state)
    SELECT id, token_hash, lapses_at, CASE submitted WHEN 1 THEN 'submitted' ELSE 'waiting' END FROM arrival;
  DROP TABLE arrival;
  ALTER TABLE arrival_states RENAME TO arrival;
`;

/**
 * The PLC operation this host signed for the group and handed out that the directory may still take (`signPlcOperation`): its CID and the CID it was built on, the member it was signed for, when, and when it is to be withdrawn (`withdraw`): a day after it was signed, or at once once another is signed, the group is switched on here again, or the member's roles no longer grant `identity:*`. One at a time. And when each operation the directory could take was signed, for a week, to hold signing to a share of what the directory takes of a DID.
 */
const SIGNED_SCHEMA = `
  CREATE TABLE IF NOT EXISTS plc_outstanding (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    cid TEXT NOT NULL,
    prev TEXT NOT NULL,
    member TEXT NOT NULL,
    signed_at INTEGER NOT NULL,
    due_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS plc_signing (at INTEGER NOT NULL);
`;

const HOUR_MS = 60 * 60 * 1000;

/** How long an operation the host signed is good for before it withdraws it: a day, as long as an arrival here waits for its operation (`createAccount`'s session, from before the operation is signed), so no move this host could take in is cut short, and no longer, as nothing in the flow waits longer. */
const SIGNED_FOR_MS = 24 * HOUR_MS;

/** How long after the directory could not be reached a withdrawal, or a change of keys sent, is tried again. */
const WITHDRAW_RETRY_MS = 60_000;

/** How many operations the directory could take the host signs for a group in an hour, a day and a week: a third of what plc.directory takes of a DID in each (10, 30 and 100), as each comes to one operation there (itself, or the one that withdraws it), leaving the rest to the group's other operations. */
const SIGNINGS: ReadonlyArray<
  readonly [ms: number, most: number, directory: number, per: string]
> = [
  [HOUR_MS, 3, 10, "hour"],
  [24 * HOUR_MS, 10, 30, "day"],
  [7 * 24 * HOUR_MS, 30, 100, "week"]
];

/** A request to the token endpoint, as the Worker has checked it: the client and how it authenticated, the DPoP proof's key and `jti`, the client assertion's `jti` if it sent one, each to be spent until it would lapse anyway. */
interface TokenRequest {
  readonly clientId: string;
  readonly clientAuth: ClientAuth;
  readonly jkt: string;
  readonly jti: string;
  readonly spentUntil: number;
  readonly assertion?:
    | { readonly jti: string; readonly until: number }
    | undefined;
  readonly now: number;
}

/** A grant's new tokens, by their hashes, and when each lapses: the access token, and the grant itself unrefreshed. */
interface NewTokens {
  readonly id: string;
  readonly accessHash: string;
  readonly refreshHash: string;
  readonly accessExpires: number;
  readonly expiresAt: number;
}

/** `did`'s last operation, for a method that must say so where the directory can't be asked: `UpstreamFailure`. */
const lastOf = async (plcUrl: string, did: string): Promise<Latest> => {
  try {
    return await latest(plcUrl, did);
  } catch (cause) {
    throw new XrpcError(
      502,
      "UpstreamFailure",
      `the PLC directory: ${cause instanceof Error ? cause.message : String(cause)}`
    );
  }
};

/** Refuses adding `key` to the recovery keys `stewards`, or taking it off them, where the reference does. */
const mayChangeKey = (
  how: "add" | "remove",
  key: string,
  stewards: readonly string[],
  keys: RotationKeys
): void => {
  const hosts = listedKey(keys, [key]) !== undefined;

  if (how === "remove") {
    if (hosts) {
      throw new XrpcError(
        400,
        "HostKey",
        "this host's own key is not a recovery key"
      );
    }

    if (!stewards.includes(key)) {
      throw new XrpcError(
        400,
        "UnknownKey",
        "that key is not one of the group's recovery keys"
      );
    }

    return;
  }

  if (hosts || stewards.includes(key)) {
    throw new XrpcError(
      400,
      "AlreadyAdded",
      "that key is a rotation key already"
    );
  }

  if (stewards.length >= RECOVERY_KEYS_AT_MOST) {
    throw new XrpcError(
      400,
      "TooManyKeys",
      `a group has ${String(RECOVERY_KEYS_AT_MOST)} recovery keys at most`
    );
  }
};

export class GroupDO extends DurableObject<Env> {
  readonly #repo: Repo;
  readonly #group: Group;
  readonly #grants: Grants;
  readonly #blobs: Blobs;
  readonly #credentials: Credentials;
  readonly #activity: Activity;
  readonly #recovery: RecoveryKeys;
  readonly #preferences: Preferences;
  /** The spaces whose writers' repos the index is reading, each with the writers still to read: those who have written since, or `everyone` it is behind, for a list. */
  readonly #indexing = new Map<
    string,
    {
      wrote: Set<string>;
      everyone: boolean;
      readonly done: Promise<undefined>;
    }
  >();
  /** The commit being made, which the next waits on: it never fails. */
  #writing: Promise<undefined> = Promise.resolve(undefined);
  /** The deletion of files under way, which the next, and an upload, waits on: it never fails. */
  #dropping: Promise<undefined> = Promise.resolve(undefined);

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.#blobs = new Blobs(ctx.storage.sql);
    this.#repo = new Repo(
      ctx.storage.sql,
      (run) => ctx.storage.transactionSync(run),
      this.#blobs,
      () => configFrom(env).keyEncryption
    );
    this.#grants = new Grants(ctx.storage.sql);
    this.#credentials = new Credentials(ctx.storage.sql);
    this.#activity = new Activity(ctx.storage.sql);
    this.#recovery = new RecoveryKeys(ctx.storage.sql);
    this.#preferences = new Preferences(ctx.storage.sql);

    const spaces = new Spaces(
      ctx.storage.sql,
      this.#blobs,
      (space, did, update) => {
        if (update !== undefined) {
          this.#credentials.changed(space, update, update.spaceRev, Date.now());
        }

        // A write of one held out of the set, told to nobody, is still the index's to read, for the group's moderators.
        if (update?.$type !== "com.atproto.space.defs#repoRemoved") {
          ctx.waitUntil(this.#index(space, did));
        }
      }
    );

    this.#group = new Group(
      this.#repo,
      spaces,
      (run) => ctx.storage.transactionSync(run),
      (member) => {
        this.#putOut(member);
      },
      new Invites(ctx.storage.sql),
      (commit) => {
        this.#oweAuthority(commit);
      },
      new Moderation(ctx.storage.sql),
      this.#activity,
      new PublicWrites(ctx.storage.sql),
      new Erasures(ctx.storage.sql)
    );
    ctx.storage.sql.exec(arrivalTable("arrival"));

    const [arrival] = ctx.storage.sql
      .exec(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'arrival'"
      )
      .toArray();

    if (!text(arrival?.["sql"]).includes("state")) {
      ctx.storage.sql.exec(ARRIVAL_STATES);
    }

    ctx.storage.sql.exec(SIGNED_SCHEMA);
    // Events kept before this object last stopped, still to hand over; and whoever the group had taken down before its writer sets said so, still to hold out of them.
    void ctx.blockConcurrencyWhile(async () => {
      if (
        (this.#repo.pending(1).length > 0 || spaces.broughtUp) &&
        (await ctx.storage.getAlarm()) === null
      ) {
        await ctx.storage.setAlarm(Date.now());
      }
    });
  }

  /** `run`, after every commit before it has been made. */
  async #serially<T>(run: () => T | Promise<T>): Promise<T> {
    const before = this.#writing;
    const { promise, resolve } = Promise.withResolvers<undefined>();

    this.#writing = promise;

    try {
      await before;

      return await run();
    } finally {
      resolve(undefined);
    }
  }

  /**
   * Hands the outbox to the host, oldest first, until it is empty; on a failure, sets the alarm to try again. Two hand-overs at once (a commit's and the alarm's) are safe: the host holds each event once, by its id, and answers the last it holds.
   */
  async #deliver(): Promise<void> {
    // Its owner's, deleted or not: a deletion's own event is handed over after it.
    const did = this.#repo.owner();

    if (did === undefined) {
      return;
    }

    try {
      const host = this.env.HOST.get(this.env.HOST.idFromName("host"));
      let pending = this.#repo.pending(BATCH);

      while (pending.length > 0) {
        // oxlint-disable-next-line eslint/no-await-in-loop -- each batch waits on the host's answer to the one before
        this.#repo.delivered(await host.ingest(did, pending));
        pending = this.#repo.pending(BATCH);
      }
    } catch (cause) {
      // oxlint-disable-next-line no-console -- said in the log; the alarm tries again
      console.error("handing events to the host failed", cause);
      await this.#rearm(Date.now() + RETRY_MS);
    }
  }

  /** Owes the authority of a space elsewhere (an invitee's inbox, at their PDS) word of `commit`, the group's write to its own repo there, as the group's repo host tells it: `notifyRepoUpdate`, tried now and again by the alarm until it lands or a day has passed. */
  #oweAuthority(commit: SpaceCommit): void {
    const group = this.#repo.owner();
    const authority = spaceAt(commit.space)?.authority;

    if (group === undefined || authority === undefined) {
      return;
    }

    this.#credentials.owe(
      "notifyRepoUpdate",
      commit.space,
      authority,
      "",
      {
        space: commit.space,
        repo: group,
        repoRev: commit.rev,
        data: { $bytes: toBase64(commit.data) }
      },
      true,
      Date.now()
    );
  }

  /** Takes back the invites lapsed by now, lets back into the writer sets whoever a label lapsed by now held out of them, and drops the last of whoever was forgotten three days ago, one write at a time with the rest, and sets the alarm for the next to lapse. */
  async #sweepLapsed(): Promise<void> {
    await this.#serially(async () => {
      await this.#group.sweepInvites(Date.now());
      this.#group.holdTakenDown();

      const now = Date.now();

      this.#group.dropForgotten(now, (did) => {
        this.#credentials.forgetWordOf(did, now);
      });
    });

    const next = this.#group.nextLapse();

    if (next !== undefined) {
      await this.#rearm(next);
    }
  }

  /** Ends what someone put out holds of the group beyond its records: every grant they approved, and the credentials it issued them, revoked here and told to the host of each writer of those spaces elsewhere. */
  #putOut(member: string): void {
    const now = Date.now();

    this.#grants.revokeMember(member);
    this.#revoke(this.#credentials.takeIssuedTo(member, now), now);
    this.#endGrantReads();
  }

  /** Revokes `issued`, each its space, jti and lapse: at once for the group's own repos, and as word owed, as the group, to the PDS of each writer elsewhere in those spaces. */
  #revoke(
    issued: ReadonlyArray<{ space: string; jti: string; expiresAt: number }>,
    now: number
  ): void {
    const group = this.#repo.owner();
    const bySpace = Map.groupBy(issued, ({ space }) => space);

    for (const [space, held] of bySpace) {
      const jtis = held.map(({ jti }) => jti);

      this.#credentials.revoke(
        space,
        jtis,
        Math.max(...held.map(({ expiresAt }) => expiresAt))
      );

      for (const writer of this.#group.writersOf(space)) {
        if (writer !== group) {
          this.#credentials.owe(
            "notifyCredentialsRevoked",
            space,
            writer,
            "",
            { space, credentials: jtis },
            false,
            now
          );
        }
      }
    }
  }

  /** Ends what grants bought of the group's spaces that they read no more, the grant gone or its member no longer reading there: their credentials revoked, and their syncers' registrations withdrawn. */
  #endGrantReads(): void {
    const now = Date.now();
    const reads = (grant: string, space: string): boolean => {
      const held = this.#grants.byId(grant, now);

      return held !== undefined && this.#group.memberReads(space, held.member);
    };
    const gone = this.#credentials
      .bought(now)
      .filter(({ grant, space }) => !reads(grant, space));

    for (const { space, jti } of gone) {
      this.#credentials.forgetBought(space, jti);
    }

    this.#revoke(gone, now);

    for (const { space, to, grant } of this.#credentials.boundTo()) {
      if (!reads(grant, space)) {
        this.#credentials.unregister(space, to);
      }
    }
  }

  /** Delivers the word owed now: to a syncer's endpoint, or a writer's PDS, as the group, each notice claimed first (`Credentials.claim`), so no other sending at once sends it too. What may land later is tried again by the alarm, if it is word that is; the rest is given up. With `beside`, word to syncers is sent without being waited for: a syncer is whoever a reader named, and one slow to answer would hold up every member's writes, so a write is answered without it, as the reference group host's is. */
  async #sendNotices(beside = false): Promise<void> {
    const group = this.#repo.owner();
    const now = Date.now();

    if (group === undefined) {
      return;
    }

    for (
      let claimed = this.#credentials.claim(now, BATCH);
      claimed.length > 0;
      claimed = this.#credentials.claim(now, BATCH)
    ) {
      // Should this object stop before it settles them, the alarm takes them again once their lease lapses.
      // oxlint-disable-next-line eslint/no-await-in-loop -- before each round is sent
      await this.#rearm(now + SENDING_FOR_MS);

      const send = async (notice: Claimed): Promise<void> => {
        const told = await deliverNotice(
          this.env,
          group,
          await this.#repo.signer(),
          notice
        );

        if (told === "retry" && notice.retries && notice.deliverBy > now) {
          this.#credentials.later(notice, now);
        } else {
          this.#credentials.done(notice);
        }
      };
      const left = (notice: Claimed): boolean =>
        beside && notice.kind === "notifySpaceUpdate";

      // The alarm, set above, looks again at what these leave owed.
      this.ctx.waitUntil(Promise.all(claimed.filter(left).map(send)));
      // oxlint-disable-next-line eslint/no-await-in-loop -- a round at a time, all of it at once
      await Promise.all(claimed.filter((notice) => !left(notice)).map(send));
    }

    const next = this.#credentials.nextDue();

    if (next !== undefined) {
      await this.#rearm(next);
    }
  }

  /** Deletes the files of blobs no record holds any more, and of uploads no record took within a day: on a failure, the alarm tries again. `did`'s, the group's here unless named: an arrival forgotten is no group's here any more. */
  async #dropFiles(did = this.#repo.owner()): Promise<void> {
    if (did === undefined) {
      return;
    }

    const before = this.#dropping;
    const { promise, resolve } = Promise.withResolvers<undefined>();

    this.#dropping = promise;

    try {
      await before;
      this.#blobs.sweep(Date.now() - TEMPORARY_FOR_MS);

      for (
        let gone = this.#blobs.gone(BATCH);
        gone.length > 0;
        gone = this.#blobs.gone(BATCH)
      ) {
        // oxlint-disable-next-line eslint/no-await-in-loop -- a batch at a time, each forgotten once its files are gone
        await this.env.BLOBS.delete(gone.map((cid) => blobKey(did, cid)));
        this.#blobs.deleted(gone);
      }
    } catch (cause) {
      // oxlint-disable-next-line no-console -- said in the log; the alarm tries again
      console.error("deleting blobs' files failed", cause);
      await this.#rearm(Date.now() + RETRY_MS);
    } finally {
      resolve(undefined);
    }
  }

  /** Sets the alarm for `at`, unless it is set sooner already. */
  async #rearm(at: number): Promise<void> {
    const set = await this.ctx.storage.getAlarm();

    if (set === null || set > at) {
      await this.ctx.storage.setAlarm(at);
    }
  }

  /** Commits `run` makes, then hands their events over before answering. The alarm is set first, kept before the commit is, so it fires whether or not the hand-over happens; one that finds the outbox empty does nothing. One set sooner is left as it is: it hands over what this commits as well, as it waits on what is being committed, and putting it off at every change would keep what it is due for (a PLC operation to withdraw, an arrival lapsed) from ever being done. */
  async #committing<T>(run: () => T | Promise<T>): Promise<T> {
    const done = await this.#serially(async () => {
      await this.#rearm(Date.now() + RETRY_MS);

      return run();
    });

    await this.#deliver();
    await this.#dropFiles();
    await this.#sendNotices(true);

    const lapse = this.#group.nextLapse();

    if (lapse !== undefined) {
      await this.#rearm(lapse);
    }

    await this.#signerHolds();

    return done;
  }

  /** Ends an arrival lapsed, withdraws a PLC operation handed out that is due, goes on with a change of keys the directory may have taken, takes back the invites lapsed, lets back in whom a takedown lapsed held out of the writer sets, drops the last of whoever was forgotten, hands the outbox over, deletes the files owed deletion, sends the word owed, and sets itself for the next upload, invite, takedown or wait of someone forgotten to lapse. */
  override async alarm(): Promise<void> {
    await this.#lapseArrival(Date.now());
    await this.#withdrawDue(Date.now());
    await this.#resumeKeyChange();
    await this.#sweepLapsed();
    await this.#deliver();
    await this.#dropFiles();
    await this.#sendNotices();

    const sweep = this.#blobs.nextSweep();

    if (sweep !== undefined) {
      await this.#rearm(sweep);
    }
  }

  /** Makes the group's account here: its keys, its empty repo, and its first events. */
  async create(account: NewAccount): Promise<Head> {
    return this.#committing(async () => this.#repo.create(account));
  }

  /** The group's keys stored as the host's settings say now, if `change`, or only read: what each is under, as `Repo.storeKeys` has it. */
  async storeKeys(
    change: boolean
  ): Promise<{ under: string[] } | { message: string }> {
    return this.#repo.storeKeys(change);
  }

  /**
   * Gives the group new keys where those it has were made before `before`, or are not those its DID document names, and finishes a change begun already, or with `check` only says how its keys stand: each `KeysState`, or why they could not be read or changed. None of an account being made, or deleted. In the serial section, so no commit is made as its keys change.
   */
  async changeKeys(
    before: number,
    check: boolean
  ): Promise<KeysOutcome | undefined> {
    return check
      ? this.#serially(async () => this.#keysNow(before, true))
      : this.#committing(async () => this.#keysNow(before, false));
  }

  /** Goes on with a change of keys whose operation was sent and no answer heard: the directory may name them already, with the group signing under the ones before. */
  async #resumeKeyChange(): Promise<void> {
    await this.#serially(async () => {
      if (this.#repo.keyChange()?.state === "sent") {
        await this.#keysNow(0, false);
      }
    });
  }

  /** `changeKeys`'s answer. A change sent whose end the directory did not tell is `changing`, whatever failed, and the alarm set to ask again. */
  async #keysNow(
    before: number,
    check: boolean
  ): Promise<KeysOutcome | undefined> {
    const account = this.#repo.account();
    const arrival = this.#arrival();

    if (account === undefined) {
      return undefined;
    }

    const { did, status } = account;

    // Its DID document may name this host with the keys made for it at any moment, as whoever moves it holds the operation that says so.
    if (arrival !== undefined && arrival.state !== "submitted") {
      return { state: "arriving" };
    }

    try {
      const state = await this.#changeKeys(did, before, check);

      return state === "elsewhere" ? { state, status } : { state };
    } catch (cause) {
      // oxlint-disable-next-line no-console -- said in the log, as the alarm has nobody else to tell
      console.error(`changing ${did}'s keys failed`, cause);

      if (this.#repo.keyChange()?.state === "sent") {
        await this.#rearm(Date.now() + WITHDRAW_RETRY_MS);

        return { state: "changing" };
      }

      return {
        message: cause instanceof Error ? cause.message : String(cause)
      };
    }
  }

  /** One step of a change of `did`'s keys, as `KeyChangeState` has it, from what the directory says of it now, so that whatever stopped the one before, this one goes on from what became of it. */
  async #changeKeys(
    did: string,
    before: number,
    check: boolean
  ): Promise<KeysState> {
    const { plcUrl, publicUrl } = configFrom(this.env);
    const rotation = await this.#rotationKeys();
    const last = await latest(plcUrl, did);
    const says = last.says;
    const change = this.#repo.keyChange();
    const pending = change?.state === "done" ? undefined : change;
    const names = (
      document: typeof says,
      { signing, kem }: { signing: string; kem: string }
    ): boolean =>
      document?.verificationMethods["atproto"] === signing &&
      document.verificationMethods["atproto_kem"] === kem;

    if (says?.services["atproto_pds"]?.endpoint !== publicUrl) {
      // Not this host's to change any more, and what was sent was built on an operation that is not the last.
      if (!check && change?.state === "sent") {
        this.#repo.keysRefused();
      }

      return says === undefined ? "ended" : "elsewhere";
    }

    const controlled = listedKey(rotation, says.rotationKeys) !== undefined;

    if (
      !check &&
      pending !== undefined &&
      names(says, pending) &&
      (await this.#opens())
    ) {
      await this.#takeKeys(last.prev);

      return controlled ? "current" : "uncontrolled";
    }

    if (!controlled) {
      if (!check && change?.state === "sent") {
        this.#repo.keysRefused();
      }

      return "uncontrolled";
    }

    if (
      pending === undefined &&
      Date.parse(this.#repo.keysMadeAt()) >= before
    ) {
      if (names(says, await this.#repo.publicKeys())) {
        return "current";
      }

      if (check) {
        return "astray";
      }
    } else if (check) {
      return pending === undefined ? "old" : "changing";
    }

    if (pending === undefined || !(await this.#opens())) {
      await this.#repo.makeKeys();
    }

    const made = this.#repo.keyChange();

    if (made === undefined) {
      throw new Error(`${did}'s new keys were not kept`);
    }

    const operation = await operationAfter(last.cid, says, rotation, {
      verificationMethods: {
        ...says.verificationMethods,
        atproto: made.signing,
        atproto_kem: made.kem
      }
    });

    // Kept before it goes, as the directory may take it whether or not its answer comes back.
    if (made.state === "made") {
      this.#repo.sendingKeys();
    }

    const refused = await offer(plcUrl, did, operation);

    if (refused !== undefined) {
      // A failure of the directory's own says nothing of whether it took it.
      if (refused.status >= 500) {
        throw new Error(refused.message);
      }

      // The same operation sent before, its answer lost, may be why this one was refused.
      if (!names((await latest(plcUrl, did)).says, made)) {
        this.#repo.keysRefused();

        throw new Error(refused.message);
      }
    }

    await this.#takeKeys(last.cid);

    return "current";
  }

  /** Whether the keys a change made still open: not once the key-encryption key they were sealed under is gone. */
  async #opens(): Promise<boolean> {
    try {
      await this.#repo.publicKeys("key_change");

      return true;
    } catch {
      return false;
    }
  }

  /** Makes the new keys the group's (`Repo.takeKeys`), the directory having taken the operation naming them, built on the one at `prev`: one handed out that was built on the same (`signPlcOperation`) can never be taken now, and is forgotten. */
  async #takeKeys(prev: string | null): Promise<void> {
    await this.#repo.takeKeys(this.#arrival() !== undefined, () => {
      this.#outrun(prev);
    });
  }

  /** Forgets the operation handed out if it was built on the one at `prev`, as is one the directory has taken since from this host, by a key of the same rank: it can never be taken now. */
  #outrun(prev: string | null): void {
    this.ctx.storage.sql.exec(
      "DELETE FROM plc_outstanding WHERE prev = ?",
      prev
    );
  }

  /**
   * Puts the host's rotation key in the place of the one before it in the group's DID document, where that is listed still, or with `check` only says which it lists: each `RotationState`, with every key it lists where one is another's, or why the directory could not be asked or refused. None of an account being made, or deleted. Nothing of it is kept here, as the directory's last operation says how far it is; and nothing is told the network, as a DID document names no rotation keys. In the serial section, as every operation this host signs for the group is.
   */
  async changeRotationKey(
    check: boolean
  ): Promise<RotationOutcome | undefined> {
    return this.#serially(async () => {
      const account = this.#repo.account();
      const arrival = this.#arrival();

      if (account === undefined) {
        return undefined;
      }

      if (arrival !== undefined && arrival.state !== "submitted") {
        return { state: "arriving" };
      }

      try {
        const now = await this.#changeRotationKey(account, check);

        // Its key is changed, and it needs the one before all the same: the session that brings it may have been given out under that, and there is no other to finish with.
        return arrival !== undefined && now.state === "current"
          ? { state: "arriving" }
          : now;
      } catch (cause) {
        return {
          message: cause instanceof Error ? cause.message : String(cause)
        };
      }
    });
  }

  async #changeRotationKey(
    { did, status }: { readonly did: string; readonly status: string },
    check: boolean
  ): Promise<RotationStands> {
    const { plcUrl, publicUrl } = configFrom(this.env);
    const keys = await this.#rotationKeys();
    const { current, previous } = keys;
    const { cid, says } = await latest(plcUrl, did);

    if (says === undefined) {
      return { state: "ended" };
    }

    const { rotationKeys: listed, services } = says;
    // Another's key is a steward's or a stranger's, and only the group's stewards can say which.
    const stands = (
      state: "previous" | "current",
      rotationKeys: readonly string[]
    ): RotationStands =>
      rotationKeys.every((key) => key === current.did || key === previous?.did)
        ? { state }
        : { state, rotationKeys };

    if (previous === undefined || !listed.includes(previous.did)) {
      if (listed.includes(current.did)) {
        return stands("current", listed);
      }

      return services["atproto_pds"]?.endpoint === publicUrl
        ? { state: "uncontrolled", rotationKeys: listed }
        : { state: "elsewhere", status };
    }

    if (check) {
      return stands("previous", listed);
    }

    // In its place, so whoever else holds a key to the DID ranks before or after this host as they did; and never beside it, as one that got out would keep its power.
    const operation = await operationAfter(cid, says, keys, {
      rotationKeys: [
        ...new Set(
          listed.map((key) => (key === previous.did ? current.did : key))
        )
      ]
    });
    const refused = await offer(plcUrl, did, operation).then(
      (refusal) => refusal?.message,
      (cause: unknown) =>
        cause instanceof Error ? cause.message : String(cause)
    );

    let { rotationKeys } = operation;

    if (refused !== undefined) {
      // Taken all the same, if its answer was lost.
      const { says: now } = await latest(plcUrl, did);

      if (
        now?.rotationKeys.includes(current.did) !== true ||
        now.rotationKeys.includes(previous.did)
      ) {
        throw new Error(refused);
      }

      ({ rotationKeys } = now);
    }

    this.#outrun(cid);

    return stands("current", rotationKeys);
  }

  /** The rotation keys the group's DID lists, to `member`, who configures it, as `org.atgrp.internal.listRecoveryKeys` answers: whatever the account's status here, and though this host's is no longer among them. `NotController` once the DID is ended. */
  async recoveryKeys(member: string): Promise<Answer<RecoveryKeysView>> {
    return answer(async () => {
      this.#configures(member);

      const { did } = this.#account();
      const { says } = await lastOf(configFrom(this.env).plcUrl, did);

      if (says === undefined) {
        throw new XrpcError(400, "NotController", "the group's DID is ended");
      }

      const ours = await this.#rotationKeys();
      const notes = this.#recovery.notes();

      return {
        keys: says.rotationKeys.map((key) => {
          const note = notes.get(key);

          return {
            key,
            holder:
              listedKey(ours, [key]) === undefined
                ? ("steward" as const)
                : ("host" as const),
            ...(note !== undefined && {
              addedBy: note.by,
              addedAt: new Date(note.at).toISOString()
            })
          };
        }),
        hostHolds: listedKey(ours, says.rotationKeys) !== undefined,
        max: RECOVERY_KEYS_AT_MOST
      };
    });
  }

  /**
   * Adds the recovery key `key` to the group's DID, or takes it off, for `member`, who configures the group, at `now`: one operation after the last, changing the rotation keys alone, signed by whichever of this host's keys the last lists. That one is written last, whatever rank it had, and every other key above it in the order it had, a key added after them, as the reference writes them. Refused by the reference's names, in the order it asks: `InvalidKey` for one the directory doesn't take; `NotController` once the DID is ended or lists no key of this host's; `AlreadyAdded`, `TooManyKeys`; `HostKey`, `UnknownKey`. Either of this host's keys is the host's, listed or not, while they are being changed: the one before, added as a recovery key, would rank above the one that replaced it because it got out.
   *
   * Refused besides, by this host alone: while the group is taken down (`RepoTakendown`), and past `CHANGES_AT_MOST` (`RateLimitExceeded`). The directory refusing it is `InvalidOperation`; its answer lost is settled by asking what it took, and `UpstreamFailure` if it can't say, or didn't take it. In the serial section, as every operation this host signs for the group is.
   */
  async changeRecoveryKeys(
    member: string,
    how: "add" | "remove",
    key: string,
    now: number
  ): Promise<Answer<undefined>> {
    return answer(async () =>
      this.#serially(async () => {
        this.#configures(member);

        const { did, status } = this.#account();

        if (status === "takendown") {
          throw inactive(did, status);
        }

        if (how === "add" && !v.is(defs.didKeyString, key)) {
          throw new XrpcError(
            400,
            "InvalidKey",
            "not a did:key the PLC directory takes (secp256k1 or P-256)"
          );
        }

        const { plcUrl } = configFrom(this.env);
        const keys = await this.#rotationKeys();
        const { cid, says } = await lastOf(plcUrl, did);

        if (says === undefined) {
          throw new XrpcError(400, "NotController", "the group's DID is ended");
        }

        const host = listedKey(keys, says.rotationKeys);

        if (host === undefined) {
          throw new XrpcError(
            400,
            "NotController",
            "this host no longer holds a rotation key of the group's, so it can't change them"
          );
        }

        const stewards = says.rotationKeys.filter(
          (listed) => listedKey(keys, [listed]) === undefined
        );

        mayChangeKey(how, key, stewards, keys);
        this.#recovery.mayChange(now);

        const operation = await operationAfter(cid, says, keys, {
          rotationKeys: [
            ...(how === "add"
              ? [...stewards, key]
              : stewards.filter((listed) => listed !== key)),
            host.did
          ]
        });

        await this.#offerRecovery(plcUrl, did, operation, now);
        this.ctx.storage.transactionSync(() => {
          this.#outrun(cid);
          this.#recovery.changed(now);
          this.#recovery.note(
            key,
            how === "add" ? { by: member, at: now } : undefined
          );
          this.#activity.log(
            member,
            undefined,
            how === "add" ? "added a recovery key" : "removed a recovery key",
            now
          );
        });

        return undefined;
      })
    );
  }

  /** Sends `operation`, a change of recovery keys, to the directory, and answers once it is known to be taken. One that may have been taken is counted, though nobody can say. */
  async #offerRecovery(
    plcUrl: string,
    did: string,
    operation: Operation,
    now: number
  ): Promise<void> {
    let why: string;

    try {
      const refused = await offer(plcUrl, did, operation);

      if (refused === undefined) {
        return;
      }

      if (refused.status < 500) {
        throw new XrpcError(400, "InvalidOperation", refused.message);
      }

      why = refused.message;
    } catch (cause) {
      if (cause instanceof XrpcError && cause.error === "InvalidOperation") {
        throw cause;
      }

      why = cause instanceof Error ? cause.message : String(cause);
    }

    // A failure of the directory's own, or no answer, says nothing of whether it took it.
    const cid = await operationCid(operation);

    if (!(await taken(plcUrl, did, cid).catch(() => false))) {
      this.#recovery.changed(now);

      throw new XrpcError(502, "UpstreamFailure", why);
    }
  }

  /** The group's account here, for a method already asked of a group that is. */
  #account(): { did: string; status: string } {
    const account = this.#repo.account();

    if (account === undefined) {
      throw new XrpcError(400, "RepoNotFound", "no such repo here");
    }

    return account;
  }

  /** Makes `writes` to the group's repo as one commit: the write path the host's own methods use. */
  async write(writes: readonly Write[]): Promise<Committed> {
    return this.#committing(async () => this.#repo.write(writes));
  }

  /** `run` as one of the group's changes, after those before it, its events and index entries handed over before it answers: its value or its refusal. */
  async #changing<T>(run: () => T | Promise<T>): Promise<Answer<T>> {
    return this.#committing(async () => answer(run));
  }

  /** Makes this account the group `asked` is: its spaces, and what they hold from its first day. */
  async setUp(
    asked: NewGroup
  ): Promise<Answer<{ meta: string; members: string }>> {
    return this.#changing(async () => this.#group.setUp(asked));
  }

  /** Deletes the group whole, its `#account` event saying so handed to the host. */
  async forget(): Promise<void> {
    await this.#committing(() => {
      this.#group.forget();
      this.#grants.forget();
      this.#blobs.forget();
      this.#credentials.forget();
      this.#activity.forget();
      this.#recovery.forget();
      this.#preferences.forget();
    });
  }

  /**
   * Takes the group down, `ref` saying by what, or puts it back with none, as `com.atproto.admin.updateSubjectStatus` asks of a PDS: its status changed and the events saying so handed to the host. Taken down, every grant that acts as it ends, as a PDS ends a taken-down account's sessions, and what the grants bought of its spaces ends with them. Its takedown as it is then.
   */
  async takedown(
    ref: string | undefined
  ): Promise<Answer<{ applied: boolean; ref?: string }>> {
    return this.#changing(async () => {
      if (ref === undefined) {
        const blocks = await this.#repo.syncBlocks();

        this.ctx.storage.transactionSync(() => {
          this.#repo.restore(blocks);
          // Put back, whoever's label lapsed while it was off is back in its spaces.
          this.#group.holdTakenDown();
        });
      } else {
        this.ctx.storage.transactionSync(() => {
          this.#repo.takedown(ref);
          this.#grants.revokeAll();
          this.#endGrantReads();
          this.#group.holdTakenDown();
        });
      }

      return this.#takedownNow();
    });
  }

  /** The group's takedown, as `com.atproto.admin.getSubjectStatus` answers it: applied, and by what, or not. */
  subjectStatus(): Answer<{ applied: boolean; ref?: string }> {
    return answerNow(() => {
      if (this.#repo.account() === undefined) {
        throw new XrpcError(400, "RepoNotFound", "no such repo here");
      }

      return this.#takedownNow();
    });
  }

  /** Whether the group is switched off (`deactivated`), taken down besides or not. */
  isDeactivated(): boolean {
    return this.#repo.deactivatedAt() !== undefined;
  }

  #takedownNow(): { applied: boolean; ref?: string } {
    const ref = this.#repo.takedownRef();

    return ref === undefined ? { applied: false } : { applied: true, ref };
  }

  /**
   * Writes `writes` in the group's `space` as the group, as `member` may: the write path the host's own methods, and the tests, write as the group by, until the authenticated routes arrive. The writes as made.
   */
  async writeAs(
    member: string,
    space: string,
    writes: readonly Write[]
  ): Promise<Answer<readonly Made[]>> {
    return this.#changing(async () =>
      this.#group.writeAs(member, space, writes)
    );
  }

  /**
   * A group token for `member` in `space`, for the DPoP key `jkt`, whose proof (`jti`) is spent here first: its scope, as `Group.groupScope` has it, and the token kept by its hash. A proof used before is refused, as is a member whose roles may do nothing there as the group.
   */
  issueToken(asked: {
    readonly member: string;
    readonly space: string;
    readonly jkt: string;
    readonly jti: string;
    readonly spentUntil: number;
    readonly id: string;
    readonly accessHash: string;
    readonly now: number;
  }): Answer<{
    scope: string;
    collections: string[];
    repoCollections: string[];
    expiresAt: number;
  }> {
    return answerNow(() => {
      this.#spendProof(asked.jkt, asked.jti, asked.spentUntil, asked.now);

      const scoped = this.#group.groupScope(asked.member, asked.space);
      const expiresAt = asked.now + GROUP_TOKEN_MS;

      this.ctx.storage.transactionSync(() => {
        this.#grants.issue(
          {
            id: asked.id,
            member: asked.member,
            clientId: GROUP_AUTH_CLIENT,
            source: GROUP_AUTH_CLIENT,
            scope: scoped.scope,
            dpopJkt: asked.jkt,
            accessExpires: expiresAt,
            expiresAt
          },
          { access: asked.accessHash },
          asked.now
        );
        this.#activity.log(
          asked.member,
          GROUP_AUTH_CLIENT,
          `took a token for ${asked.space}`,
          asked.now
        );
      });

      return { ...scoped, expiresAt };
    });
  }

  #spendProof(jkt: string, jti: string, until: number, now: number): void {
    if (!this.#grants.spend(`dpop:${jkt}`, jti, until, now)) {
      throw new XrpcError(
        401,
        "invalid_dpop_proof",
        "a DPoP proof used before"
      );
    }
  }

  /** Spends what a request to the token endpoint may use once: its DPoP proof, and its client assertion if it sends one, refused as OAuth names it. */
  #spendTokenRequest(asked: TokenRequest): void {
    this.#spendProof(asked.jkt, asked.jti, asked.spentUntil, asked.now);

    const { assertion } = asked;

    if (
      assertion !== undefined &&
      !this.#grants.spend(
        `client:${asked.clientId}`,
        assertion.jti,
        assertion.until,
        asked.now
      )
    ) {
      throw new XrpcError(
        400,
        "invalid_client",
        "a client assertion used before"
      );
    }
  }

  /** The group as the approval page shows it to `member`, for an app asking `requested`, as `Group.offered` has it. */
  offer(
    member: string,
    requested: readonly string[],
    sets: Readonly<Record<string, OtherSet>>,
    serviceDid: string
  ): Answer<Offered> {
    return answerNow(() =>
      this.#group.offered(
        member,
        requested,
        new Map(Object.entries(sets)),
        (aud) => forHost(serviceDid, aud)
      )
    );
  }

  /**
   * `member` approves an app's request to act as the group: it gets what their roles allow of what it asked (`narrow`), made concrete, and a code to exchange for it within a minute, kept by `codeHash`. `Forbidden` for a member who holds no role, as a group has no password and there is nothing to act with without one. The scope given.
   */
  approve(asked: {
    readonly member: string;
    readonly requested: readonly string[];
    readonly sets: Readonly<Record<string, OtherSet>>;
    readonly serviceDid: string;
    readonly codeHash: string;
    readonly code: Omit<Code, "member" | "scope" | "expiresAt">;
    readonly now: number;
  }): Answer<{ scope: string }> {
    return answerNow(() => {
      const held = this.#group.holding(asked.member, (aud) =>
        forHost(asked.serviceDid, aud)
      );
      const sets = new Map(Object.entries(asked.sets));

      if (this.#group.roles(held.group, asked.member).length === 0) {
        throw new XrpcError(403, "Forbidden", "you hold no role in this group");
      }

      const scope = concrete(
        narrow(held, asked.requested, sets),
        held.group,
        sets
      ).join(" ");

      this.#grants.keepCode(
        asked.codeHash,
        {
          ...asked.code,
          member: asked.member,
          scope,
          expiresAt: asked.now + CODE_MS
        },
        asked.now
      );

      return { scope };
    });
  }

  /**
   * A code exchanged for a grant, as the reference's token endpoint has it: the request's proof and client assertion spent, the code forgotten as it is read, and refused (`invalid_grant`, or `invalid_dpop_key_binding`) unless it is current, the client's, for the same redirect, proved by the PKCE verifier (`challenge`, its S256), bound to the request's DPoP key, and the client authenticates as it did. The grant is kept with its tokens' hashes. What it acts as: its scope and member.
   */
  exchangeCode(
    asked: TokenRequest & {
      readonly codeHash: string;
      readonly redirectUri: string | undefined;
      readonly challenge: string;
      readonly tokens: NewTokens;
    }
  ): Answer<{ scope: string; member: string }> {
    return answerNow(() => {
      this.#spendTokenRequest(asked);

      const code = this.#grants.redeemCode(asked.codeHash);

      if (code === undefined) {
        throw invalidGrant("an unknown code");
      }

      if (code.expiresAt <= asked.now) {
        throw invalidGrant("the code has lapsed");
      }

      if (code.clientId !== asked.clientId) {
        throw invalidGrant("the code was not issued to this client");
      }

      if (asked.redirectUri !== code.redirectUri) {
        throw invalidGrant("redirect_uri is not the request's");
      }

      if (asked.challenge !== code.codeChallenge) {
        throw invalidGrant("the code_verifier is not the challenge's");
      }

      if (code.dpopJkt !== asked.jkt) {
        throw new XrpcError(
          400,
          "invalid_dpop_key_binding",
          "the DPoP key is not the request's"
        );
      }

      if (!sameAuth(code.clientAuth, asked.clientAuth)) {
        throw invalidGrant("the client authenticates otherwise than it did");
      }

      this.ctx.storage.transactionSync(() => {
        this.#grants.issue(
          {
            id: asked.tokens.id,
            member: code.member,
            clientId: code.clientId,
            clientAuth: asked.clientAuth,
            source: "oauth",
            scope: code.scope,
            dpopJkt: asked.jkt,
            accessExpires: asked.tokens.accessExpires,
            expiresAt: asked.tokens.expiresAt
          },
          {
            access: asked.tokens.accessHash,
            refresh: asked.tokens.refreshHash
          },
          asked.now
        );
        this.#activity.log(
          code.member,
          code.clientId,
          `signed in ${code.clientId}`,
          asked.now
        );
      });

      return { scope: code.scope, member: code.member };
    });
  }

  /**
   * A refresh token exchanged for new tokens, as the reference's token endpoint has it: refused (`invalid_grant`, or `invalid_dpop_key_binding`) unless it is current, the client's, bound to this DPoP key, and the client authenticates as it did, and once refreshed, the old tokens stop working. The scope stays what was approved; each write asks the member's roles again.
   */
  refreshGrant(
    asked: TokenRequest & {
      readonly refreshHash: string;
      readonly tokens: NewTokens;
    }
  ): Answer<{ scope: string; member: string }> {
    return answerNow(() => {
      this.#spendTokenRequest(asked);

      const found = this.#grants.byRefresh(asked.refreshHash, asked.now);

      if (found === undefined) {
        throw invalidGrant("an unknown or lapsed refresh token");
      }

      if (found.clientId !== asked.clientId) {
        throw invalidGrant("the token was not issued to this client");
      }

      if (found.dpopJkt !== asked.jkt) {
        throw new XrpcError(
          400,
          "invalid_dpop_key_binding",
          "the DPoP key is not the token's"
        );
      }

      if (!sameAuth(found.clientAuth, asked.clientAuth)) {
        throw invalidGrant("the client authenticates otherwise than it did");
      }

      if (
        !this.#grants.rotate(
          asked.refreshHash,
          {
            access: asked.tokens.accessHash,
            accessExpires: asked.tokens.accessExpires,
            refresh: asked.tokens.refreshHash,
            expiresAt: asked.tokens.expiresAt
          },
          asked.now
        )
      ) {
        throw invalidGrant("the refresh token was used");
      }

      return { scope: found.scope, member: found.member };
    });
  }

  /**
   * The grant whose access token hashes to `accessHash`, for a request proved by the key `jkt` (its proof, `jti`, spent here): unknown or lapsed tokens, a proof used before, and another key than the token is bound to are refused, each as OAuth names it.
   */
  authenticate(asked: {
    readonly accessHash: string;
    readonly jkt: string;
    readonly jti: string;
    readonly spentUntil: number;
    readonly now: number;
  }): Answer<Grant> {
    return answerNow(() => {
      const grant = this.#grants.byAccess(asked.accessHash, asked.now);

      if (grant === undefined) {
        throw new XrpcError(401, "invalid_token", "an unknown or lapsed token");
      }

      this.#spendProof(asked.jkt, asked.jti, asked.spentUntil, asked.now);

      if (grant.dpopJkt !== asked.jkt) {
        throw new XrpcError(
          401,
          "invalid_token",
          "the DPoP key is not the token's"
        );
      }

      this.#grants.touch(grant.id, asked.now);

      return grant;
    });
  }

  /** Ends the grant either of whose tokens (access or refresh) hashes to `hash`, if there is one, and what it bought of the group's spaces. */
  async revokeToken(hash: string): Promise<void> {
    if (this.#grants.revokeToken(hash)) {
      await this.#committing(() => {
        this.#endGrantReads();
      });
    }
  }

  /** Refuses `member` unless their roles hold `group.configure`, as the reference asks of one who sees or ends the grants that act as the group. */
  #configures(member: string): void {
    if (!this.#group.appPasswordStanding(member).configures) {
      throw new XrpcError(403, "Forbidden", "missing group.configure");
    }
  }

  /** Every grant that acts as the group and lasts past `now`, the newest first, and the latest `shown` rows of its activity log, to `member`, who configures it: what `org.atgrp.internal.listGroupTokens` shows. */
  groupTokens(
    member: string,
    shown: number,
    now: number
  ): Answer<{ sessions: Listed[]; activity: Act[] }> {
    return answerNow(() => {
      this.#configures(member);

      return {
        sessions: this.#grants.lasting(now),
        activity: this.#activity.latest(shown)
      };
    });
  }

  /** Ends the grant `id`, for `member`, who configures the group, as `org.atgrp.internal.revokeGroupToken` asks: what it bought of the group's spaces with it, and the revocation logged, in one transaction. `NotFound` for a grant the group has not. */
  async revokeGroupToken(
    member: string,
    id: string
  ): Promise<Answer<undefined>> {
    return this.#changing(() => {
      this.#configures(member);

      const now = Date.now();
      const grant = this.#grants.byId(id, now);

      if (grant === undefined) {
        throw new XrpcError(400, "NotFound", "no such grant of this group");
      }

      this.ctx.storage.transactionSync(() => {
        this.#grants.revoke(id);
        this.#endGrantReads();
        this.#activity.log(
          member,
          grant.clientId,
          `revoked ${grant.member}'s grant to ${grant.clientId}`,
          now
        );
      });

      return undefined;
    });
  }

  /** Writes `writes` in the group's `space` as the group with a token `member` approved: as far as its scope reaches, and their roles now let them. The writes as made. */
  async writeWithToken(
    member: string,
    space: string,
    writes: readonly Write[],
    token: TokenWrite
  ): Promise<Answer<readonly Made[]>> {
    return this.#changing(async () => {
      const made = await this.#group.writeAs(member, space, writes, token);

      // Who reads less now ends what their grants bought.
      this.#endGrantReads();

      return made;
    });
  }

  /** Refuses `member` unless their roles still let an app call another service as the group (`repo:*`), as Bluesky's AppView's preferences ask. */
  #mayPrefer(member: string): void {
    this.#active();

    if (!this.#group.actsAnywhere(member)) {
      throw new XrpcError(
        403,
        "Forbidden",
        "the member who signed this app in may no longer call other services as the group"
      );
    }
  }

  /** The group's preferences in Bluesky's apps, to a token `member` approved (`src/preferences.ts`). */
  preferences(member: string): Answer<unknown[]> {
    return answerNow(() => {
      this.#mayPrefer(member);

      return this.#preferences.all();
    });
  }

  /** Puts `preferences` as the group's in Bluesky's apps, in place of those kept, with a token `member` approved. */
  putPreferences(
    member: string,
    preferences: readonly unknown[]
  ): Answer<undefined> {
    return answerNow(() => {
      this.#mayPrefer(member);
      this.ctx.storage.transactionSync(() => {
        this.#preferences.put(preferences);
      });

      return undefined;
    });
  }

  /** Clears the group's own repo in `space` with a token `member` approved, as `Group.clear` has it. */
  async clearWithToken(
    member: string,
    space: string,
    token: TokenWrite
  ): Promise<Answer<readonly Made[]>> {
    return this.#changing(async () => {
      const made = await this.#group.clear(member, space, token);

      this.#endGrantReads();

      return made;
    });
  }

  /** Writes `writes` to the group's public repo as one commit with a token `member` approved, as `Group.writePublic` has it. */
  async writePublic(
    member: string,
    writes: readonly Write[],
    token: TokenWrite,
    swaps: {
      swapCommit?: string | undefined;
      swapRecord?: string | null | undefined;
    }
  ): Promise<Answer<Committed>> {
    return this.#changing(async () =>
      this.#group.writePublic(member, writes, token, swaps)
    );
  }

  /** Refuses an upload of type `mimeType` for a member whose roles do not let them upload one for the group's records now. */
  mayUpload(member: string, mimeType: string): Answer<undefined> {
    return answerNow(() => {
      if (!this.#group.mayUpload(member, mimeType)) {
        throw new XrpcError(
          403,
          "Forbidden",
          "the member's roles do not let this app upload that file type"
        );
      }

      return undefined;
    });
  }

  /** As `Group.appPasswordStanding` has it. */
  appPasswordStanding(
    member: string
  ): Answer<{ configures: boolean; issues: boolean }> {
    return answerNow(() => this.#group.appPasswordStanding(member));
  }

  /** Asked before an upload's file is put in R2, where the same bytes may have been before: a deletion of it owed is owed no more, and one under way is over once this answers, so neither takes the file put there. */
  async expectUpload(cid: string): Promise<void> {
    this.#blobs.wanted(cid);
    await this.#dropping;
  }

  /** Keeps an upload, its file already in R2, until a record takes it or a day passes. */
  async keepUpload(cid: string, mimeType: string, size: number): Promise<void> {
    this.#blobs.upload(cid, mimeType, size, Date.now());

    const sweep = this.#blobs.nextSweep();

    if (sweep !== undefined) {
      await this.#rearm(sweep);
    }
  }

  /** The blob `cid`, if a record in `space` (`""`, the public repo) references it. */
  blob(space: string, cid: string): BlobRow | undefined {
    return this.#blobs.held(space, cid);
  }

  /** The blobs records in `space` reference, after `cursor`. */
  listBlobs(space: string, cursor: string, limit: number): string[] {
    return this.#blobs.list(space, cursor, limit);
  }

  /** The blob `cid`, if `viewer` (`undefined` for someone signed in nowhere) may see a record of the group's that references it, as the reference's `/img` asks (`blobs.rs`): while the group is neither taken down nor switched off, one in its public repo, to anyone; one in one of its spaces, to someone signed in whom its policy lets read it, unless a `!takedown` of the group's takes that record out. */
  seenFile(viewer: string | undefined, cid: string): BlobRow | undefined {
    if (this.#repo.account()?.status !== "active") {
      return undefined;
    }

    const seen = this.#blobs
      .holders(cid)
      .some(
        ({ space, path }) =>
          space === PUBLIC ||
          (viewer !== undefined &&
            this.#group.reads(space, viewer) &&
            !this.#group.takenDown(space, path))
      );

    return seen ? this.#blobs.uploaded(cid) : undefined;
  }

  // ── Moving to another host ─────────────────────────────────────────

  /** Whether the group's DID document names this host as it holds the group, as a PDS checks an account's before switching it on (`validDid`): a rotation key of this host's among its rotation keys, this host as its PDS, and the group's signing and KEM keys here as its own. */
  async #validDid(did: string): Promise<boolean> {
    return (await this.#namesHere(did)) ?? false;
  }

  /** `#validDid`'s answer, or none if the directory gave no document (it refused, or failed): not reached in time is thrown. */
  async #namesHere(did: string): Promise<boolean | undefined> {
    const config = configFrom(this.env);
    const response = await fetch(`${config.plcUrl}/${did}/data`, {
      signal: AbortSignal.timeout(PLC_MS)
    });

    if (!response.ok) {
      return undefined;
    }

    const doc = await response.json<{
      rotationKeys?: string[];
      verificationMethods?: Record<string, string>;
      services?: Record<string, { endpoint?: string }>;
    }>();
    const rotation = await rotationKeysOf(config);
    const keys = doc.verificationMethods ?? {};

    return (
      listedKey(rotation, doc.rotationKeys ?? []) !== undefined &&
      doc.services?.["atproto_pds"]?.endpoint === config.publicUrl &&
      keys["atproto"] ===
        (await (await this.#repo.signer()).exportPublicKey("did")) &&
      keys["atproto_kem"] === (await this.#repo.kem()).did
    );
  }

  /** The group's account as `com.atproto.server.checkAccountStatus` answers it, switched on or not: whether it is, whether its DID document names this host as it holds it, its repo's head and what it holds, and the blobs its records reference, all of which are here. */
  async accountStatus(): Promise<
    Answer<{
      activated: boolean;
      validDid: boolean;
      repoCommit: string;
      repoRev: string;
      repoBlocks: number;
      indexedRecords: number;
      privateStateValues: number;
      expectedBlobs: number;
      importedBlobs: number;
    }>
  > {
    return answer(async () => {
      const account = this.#repo.account();
      const head = this.#repo.head();

      if (account === undefined || head === undefined) {
        throw new XrpcError(400, "RepoNotFound", "no such repo here");
      }

      const { blocks, records } = this.#repo.counts();
      const { expected, imported } = this.#blobs.counts();

      return {
        activated: this.#repo.deactivatedAt() === undefined,
        validDid: await this.#validDid(account.did),
        repoCommit: head.cid,
        repoRev: head.rev,
        repoBlocks: blocks,
        indexedRecords: records,
        // What a PDS counts here it answers 0 for; what the group keeps privately (its requests, its moderation queue, its activity log) does not move.
        privateStateValues: 0,
        expectedBlobs: expected,
        importedBlobs: imported
      };
    });
  }

  /** Refuses `member` unless the group is switched on and their roles grant `identity:*` now, as signing its PLC operation asks. */
  mayChangeIdentity(member: string): Answer<undefined> {
    return answerNow(() => {
      this.#active();
      this.#group.mayChangeIdentity(member);

      return undefined;
    });
  }

  /** The operation handed out that the directory may still take, if there is one. */
  #outstanding():
    | (Outstanding & { member: string; dueAt: number })
    | undefined {
    const [row] = this.ctx.storage.sql
      .exec("SELECT cid, prev, member, due_at FROM plc_outstanding")
      .toArray();

    return row === undefined
      ? undefined
      : {
          cid: text(row["cid"]),
          prev: text(row["prev"]),
          member: text(row["member"]),
          dueAt: integer(row["due_at"])
        };
  }

  /** Refuses another signing, as `RateLimitExceeded`, once as many have been signed for the group in an hour, a day or a week as `SIGNINGS` allows, saying when it may be asked again. */
  #mayStillSign(now: number): void {
    for (const [ms, most, directory, per] of SIGNINGS) {
      const [row] = this.ctx.storage.sql
        .exec(
          "SELECT COUNT(*) AS n, MIN(at) AS first FROM plc_signing WHERE at > ?",
          now - ms
        )
        .toArray();

      if (integer(row?.["n"]) >= most) {
        throw new XrpcError(
          429,
          "RateLimitExceeded",
          `the group's PLC operation has been signed ${String(most)} times in the last ${per}, each an operation the PLC directory counts against the ${String(directory)} it takes of a DID in a ${per}: sign it again after ${new Date(integer(row?.["first"]) + ms).toISOString()}`
        );
      }
    }
  }

  /** Makes the operation handed out due to be withdrawn now, and sets the alarm to. */
  async #withdrawNow(): Promise<void> {
    const now = Date.now();

    this.ctx.storage.sql.exec(
      "UPDATE plc_outstanding SET due_at = MIN(due_at, ?)",
      now
    );

    if (this.#outstanding() !== undefined) {
      await this.#rearm(now);
    }
  }

  /** Withdraws the operation handed out now, once the member it was signed for no longer holds `identity:*` by their roles, which let them ask for it: asked after every change the group makes, so a demotion or a member put out is seen at once. */
  async #signerHolds(): Promise<void> {
    const held = this.#outstanding();

    if (held === undefined || held.dueAt <= Date.now()) {
      return;
    }

    try {
      this.#group.mayChangeIdentity(held.member);
    } catch {
      await this.#withdrawNow();
    }
  }

  /** Withdraws the operation handed out, if it is due (`withdraw`): forgotten once the directory took it or can never take it; due again when `withdraw` says. If the directory could not be reached or refused, it stays due and the alarm tries again in a minute, as nothing else will withdraw it. */
  async #withdrawDue(now: number): Promise<void> {
    const next = await this.#serially(async (): Promise<number | undefined> => {
      const held = this.#outstanding();
      const did = this.#repo.owner();

      if (held === undefined || held.dueAt > now) {
        return held?.dueAt;
      }

      if (did === undefined) {
        this.ctx.storage.sql.exec("DELETE FROM plc_outstanding");

        return undefined;
      }

      try {
        const settled = await withdraw(
          configFrom(this.env).plcUrl,
          did,
          await this.#rotationKeys(),
          held,
          now
        );

        if (typeof settled === "number") {
          this.ctx.storage.sql.exec(
            "UPDATE plc_outstanding SET due_at = ?",
            settled
          );

          return settled;
        }

        this.ctx.storage.sql.exec("DELETE FROM plc_outstanding");

        return undefined;
      } catch (cause) {
        // oxlint-disable-next-line no-console -- said in the log; the alarm tries again
        console.error("withdrawing a signed PLC operation failed", cause);

        return now + WITHDRAW_RETRY_MS;
      }
    });

    if (next !== undefined) {
      await this.#rearm(next);
    }
  }

  async #rotationKeys(): Promise<RotationKeys> {
    return rotationKeysOf(configFrom(this.env));
  }

  /**
   * The group's next PLC operation, as `com.atproto.identity.signPlcOperation` asks it (`nextOperation`), for `member`, whose roles grant `identity:*` now, while the group is switched on, at `now`. One the directory could take is good for a bounded time: kept as handed out, and withdrawn by the alarm a day after (`SIGNED_FOR_MS`), or sooner (`#withdrawNow`); signing another first withdraws it, as only one is handed out at a time. Refused as `RateLimitExceeded` past `SIGNINGS`, so asking again and again cannot spend what the directory takes of the group; as `UpstreamFailure` if the one before could not be withdrawn, which is kept to be withdrawn still.
   */
  async signPlcOperation(
    member: string,
    change: Change,
    now: number
  ): Promise<Answer<Operation>> {
    return answer(async () =>
      this.#serially(async () => {
        const did = this.#active();

        this.#group.mayChangeIdentity(member);
        this.#mayStillSign(now);

        const { plcUrl, publicUrl } = configFrom(this.env);
        const keys = await this.#rotationKeys();
        const before = this.#outstanding();

        if (before !== undefined) {
          let settled: Awaited<ReturnType<typeof withdraw>>;

          try {
            settled = await withdraw(plcUrl, did, keys, before, now);
          } catch (cause) {
            throw new XrpcError(
              502,
              "UpstreamFailure",
              `the operation signed before for the group, which signing another withdraws, could not be withdrawn: ${cause instanceof Error ? cause.message : String(cause)}`
            );
          }

          if (typeof settled === "number") {
            throw invalid(
              `the operation signed before for the group may be taken by the PLC directory until ${new Date(settled).toISOString()}, and only one is handed out at a time: sign another after then`
            );
          }

          this.ctx.storage.sql.exec("DELETE FROM plc_outstanding");
        }

        const { operation, applicable } = await nextOperation(
          plcUrl,
          did,
          keys,
          change,
          publicUrl
        );

        // One signed by a key the directory no longer lists can never be taken: nothing to withdraw, and nothing spent.
        if (applicable && operation.prev !== null) {
          const cid = await operationCid(operation);

          this.ctx.storage.transactionSync(() => {
            this.ctx.storage.sql.exec(
              "INSERT INTO plc_outstanding (id, cid, prev, member, signed_at, due_at) VALUES (1, ?, ?, ?, ?, ?)",
              cid,
              operation.prev,
              member,
              now,
              now + SIGNED_FOR_MS
            );
            this.ctx.storage.sql.exec(
              "DELETE FROM plc_signing WHERE at <= ?",
              now - 7 * 24 * HOUR_MS
            );
            this.ctx.storage.sql.exec(
              "INSERT INTO plc_signing (at) VALUES (?)",
              now
            );
          });
          await this.#rearm(now + SIGNED_FOR_MS);
        }

        return operation;
      })
    );
  }

  /** Service auth signed by the group for `lxm` at `aud`, lapsing at `exp` (in seconds) or in a minute, for `member`, whose roles let an app call it there now: what `com.atproto.server.getServiceAuth` gives a session. */
  async serviceAuth(asked: {
    readonly member: string;
    readonly aud: string;
    readonly lxm: string;
    readonly exp?: number | undefined;
  }): Promise<Answer<string>> {
    return answer(async () => {
      const did = this.#active();

      this.#group.mayCallElsewhere(asked.member, asked.aud, asked.lxm);

      return serviceJwt(await this.#repo.signer(), {
        iss: did,
        aud: asked.aud,
        lxm: asked.lxm,
        exp: asked.exp
      });
    });
  }

  /**
   * Switches the group off (`deactivated`), for `member`, whose roles grant `account:status?action=manage` now, as `com.atproto.server.deactivateAccount` asks of a PDS: its status and the `#account` event saying so. Kept apart from a takedown. What it keeps privately stays with it here, the sessions acting as it among it, so its stewards may switch it on again; what they may do with them while it is off is only that and asking how it stands.
   */
  async deactivate(member: string): Promise<Answer<undefined>> {
    return this.#changing(() => {
      this.#group.mayManageStatus(member);
      this.ctx.storage.transactionSync(() => {
        this.#repo.deactivate(new Date().toISOString());
      });

      return undefined;
    });
  }

  /**
   * Switches the group on again, for `member`, whose roles grant `account:status?action=manage` now, as `com.atproto.server.activateAccount` asks of a PDS: only while its DID document names this host as it holds the group, so two hosts never both act for it, and never while it is taken down. Its status and the events saying so.
   */
  async activate(member: string): Promise<Answer<undefined>> {
    return this.#changing(async () => {
      this.#group.mayManageStatus(member);

      const account = this.#repo.account();

      if (account === undefined) {
        throw new XrpcError(400, "RepoNotFound", "no such repo here");
      }

      if (this.#repo.takedownRef() !== undefined) {
        throw inactive(account.did, "takendown");
      }

      if (!(await this.#validDid(account.did))) {
        throw invalid(
          "the group's DID document does not name this host as it holds the group: it is switched on where it does"
        );
      }

      const blocks = await this.#repo.syncBlocks();

      this.ctx.storage.transactionSync(() => {
        this.#repo.activate(blocks);
        this.#group.holdTakenDown();
      });
      // Switched on here again, the move is over: what was signed for it is withdrawn.
      await this.#withdrawNow();

      return undefined;
    });
  }

  /** The spaces the group has a repo in that a session `member` signed in, its scope `scope`, reads, as `Group.spacesOf` has them. */
  listSpaces(
    member: string,
    scope: string,
    asked: Parameters<Group["spacesOf"]>[2]
  ): Answer<ReturnType<Group["spacesOf"]>> {
    return answerNow(() => this.#group.spacesOf(member, scope, asked));
  }

  /** The group's repo in `space` as a STAR archive: its commit, then each record in path order, as `com.atproto.space.getRepo` serves it. */
  async #repoStar(group: string, space: string): Promise<Uint8Array> {
    const head = this.#group.head(space);

    if (head === undefined) {
      throw new XrpcError(400, "RepoNotFound", `no repo in ${space}`);
    }

    const chunks: Uint8Array[] = [];

    for await (const chunk of writeSpaceRepoStream(
      // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- a commit the host made
      { ver: 1, repo: group, space, rev: head.rev, data: head.data } as never,
      // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- records the host kept, by their paths
      this.#group.allSpaceRecords(space) as never
    )) {
      chunks.push(chunk);
    }

    return concat(chunks);
  }

  /** The group's own repo in `space`, as a STAR archive, to a session `member` signed in, its scope `scope`, that reads it: as a PDS serves an account its own repo in a space, with no MAC, which a credential's reader asks for. */
  async ownSpaceRepo(
    member: string,
    scope: string,
    space: string
  ): Promise<Answer<Uint8Array>> {
    return answer(async () => {
      this.#group.readsOwn(member, scope, space);

      return this.#repoStar(this.#active(), space);
    });
  }

  /** The blobs the group's records in `space` reference, after `cursor`, to a session `member` signed in, its scope `scope`, that reads its repo there. */
  ownSpaceBlobs(
    member: string,
    scope: string,
    space: string,
    cursor: string,
    limit: number
  ): Answer<string[]> {
    return answerNow(() => {
      this.#group.readsOwn(member, scope, space);

      return this.#blobs.list(space, cursor, limit);
    });
  }

  /** The blob `cid`, which the group's records in `space` reference, to a session `member` signed in, its scope `scope`, that reads its repo there: `BlobNotFound` if none does. */
  ownSpaceBlob(
    member: string,
    scope: string,
    space: string,
    cid: string
  ): Answer<BlobRow> {
    return answerNow(() => {
      this.#group.readsOwn(member, scope, space);

      const held = this.#blobs.held(space, cid);

      if (held === undefined) {
        throw new XrpcError(400, "BlobNotFound", `no blob ${cid} here`);
      }

      return held;
    });
  }

  /** The blobs the group's records in `space` reference, after `cursor`, for a credential (`jti`) for that space: refused if the credential was revoked since. */
  spaceBlobs(asked: {
    readonly space: string;
    readonly jti: string;
    readonly cursor: string;
    readonly limit: number;
  }): Answer<string[]> {
    return answerNow(() => {
      this.#active();
      this.#unrevoked(asked.space, asked.jti);

      return this.#blobs.list(asked.space, asked.cursor, asked.limit);
    });
  }

  /** The blob `cid`, which the group's records in `space` reference, for a credential (`jti`) the group issued for that space: refused if the credential was revoked since, `BlobNotFound` if no record there references it. */
  spaceBlob(asked: {
    readonly space: string;
    readonly jti: string;
    readonly cid: string;
  }): Answer<BlobRow> {
    return answerNow(() => {
      this.#active();

      this.#unrevoked(asked.space, asked.jti);

      const held = this.#blobs.held(asked.space, asked.cid);

      if (held === undefined) {
        throw new XrpcError(400, "BlobNotFound", `no blob ${asked.cid} here`);
      }

      return held;
    });
  }

  /** Refuses the credential `jti` for `space`, if it was revoked since it was issued. */
  #unrevoked(space: string, jti: string): void {
    if (this.#credentials.revoked(space, jti, Date.now())) {
      throw new XrpcError(
        401,
        "CredentialRevoked",
        "space credential has been revoked"
      );
    }
  }

  /** What the group keeps of its space `space` as its authority, as a STAR archive (`atproto-space-meta`), to a session `member` signed in, its scope `scope`, that reads it: what `com.atproto.space.exportSpaceMeta` carries to another host, as `Group.spaceMeta` has it. */
  async exportSpaceMeta(
    member: string,
    scope: string,
    space: string
  ): Promise<Answer<Uint8Array>> {
    return answer(async () => {
      const { policy, members, writers } = this.#group.spaceMeta(
        member,
        scope,
        space
      );
      return writeSpaceMeta({
        // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- a space of the group's
        space: space as never,
        // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- a policy the host kept, as JSON
        policy: policy as never,
        // A memberspace's members, each keyed as its published record would be, as atproto's PDS carries them.
        policyState: members.map(({ did, read, write }) => ({
          key: `${MEMBER_RECORD}/${didRkey(did)}`,
          value: { $type: MEMBER_RECORD, read, write }
        })),
        // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- writers by their DIDs
        writers: writers as never
      });
    });
  }

  // ── A group arriving from another host ─────────────────────────────
  // The arriving host's half of the standard account migration flow (`src/migration.ts`): the account made switched off, its repos, spaces and files taken in, its PLC operation submitted, and it switched on, each by the session `createAccount` gave, which lasts the arrival and no longer.

  /** The arrival under way here, if the group is arriving: its session's hash, when it lapses unless the directory names this host by then, and where it stands. */
  #arrival():
    | { tokenHash: string; lapsesAt: number; state: ArrivalState }
    | undefined {
    const [row] = this.ctx.storage.sql
      .exec("SELECT token_hash, lapses_at, state FROM arrival")
      .toArray();
    const state = row === undefined ? undefined : text(row["state"]);

    if (
      state !== undefined &&
      state !== "waiting" &&
      state !== "submitting" &&
      state !== "submitted"
    ) {
      throw new TypeError(`an arrival held the state ${state}`);
    }

    return row === undefined || state === undefined
      ? undefined
      : {
          tokenHash: text(row["token_hash"]),
          lapsesAt: integer(row["lapses_at"]),
          state
        };
  }

  /** Moves the arrival from `from` to `to`, as `ArrivalState` has it: refused loudly if it is not in `from`. */
  #moveArrival(from: ArrivalState, to: ArrivalState): void {
    if (
      this.ctx.storage.sql.exec(
        "UPDATE arrival SET state = ? WHERE state = ?",
        to,
        from
      ).rowsWritten !== 1
    ) {
      throw new Error(
        `an arrival ${this.#arrival()?.state ?? "gone"} is not ${from}, to become ${to}`
      );
    }
  }

  /** The arrival is `submitted`, from `from`: the network told its identity changed (`#identity`), as a PDS tells it once the directory takes an account's operation. */
  #submitted(from: ArrivalState, did: string, handle: string): void {
    this.ctx.storage.transactionSync(() => {
      if (from !== "submitted") {
        this.#moveArrival(from, "submitted");
      }

      this.#repo.queue([identityEvent(did, handle, new Date().toISOString())]);
    });
  }

  /** The arrival under way here, or `InvalidRequest`: the group is here already, switched on, or was never brought here. */
  #arriving(): { tokenHash: string; lapsesAt: number; state: ArrivalState } {
    const arrival = this.#arrival();

    if (arrival === undefined) {
      throw invalid("the group is not arriving here");
    }

    return arrival;
  }

  /**
   * Makes the account of a group arriving from another host, under its DID, with keys of this host's, as `com.atproto.server.createAccount` makes one for a DID that exists: switched off, with no repo until one is imported, and its session, kept by `tokenHash`, good for the move alone until `lapsesAt`. An arrival never switched on, a move started before and not finished, gives way to this one, everything it took in forgotten, unless the directory may name the keys made for it (`#mayStartOver`); a group here otherwise is refused. The host's registry is asked for its place from here, once that is decided and before anything is forgotten, so what it refuses, and what this refuses, leaves an arrival under way as it was in both. What the registry says (`HostDO.arrive`).
   */
  async arrive(asked: {
    readonly account: NewAccount;
    readonly tokenHash: string;
    readonly lapsesAt: number;
  }): Promise<Answer<ReturnType<HostDO["arrive"]>>> {
    return answer(async () =>
      this.#serially(async () => {
        const { did, handle } = asked.account;

        if (this.#arrival() !== undefined) {
          await this.#mayStartOver(did);
        } else if (this.#repo.owner() !== undefined) {
          return "AlreadyExists";
        }

        const host = this.env.HOST.get(this.env.HOST.idFromName("host"));
        const held = await host.arrive(did, handle);

        if (held !== "arriving") {
          return held;
        }

        try {
          // The host's registry has the new arrival already, in place of this one.
          if (this.#arrival() !== undefined) {
            await this.#discardArrival(false);
          }

          const keys = await this.#repo.sealed(asked.account);

          this.ctx.storage.transactionSync(() => {
            this.#repo.arrive(asked.account, keys);
            this.ctx.storage.sql.exec(
              "INSERT INTO arrival (id, token_hash, lapses_at) VALUES (1, ?, ?)",
              asked.tokenHash,
              asked.lapsesAt
            );
          });
        } catch (cause) {
          // Nothing arriving here behind its place in the registry: its handle is free again.
          if (this.#arrival() === undefined) {
            await host.forgetArrival(did);
          }

          throw cause;
        }

        await this.#rearm(asked.lapsesAt);

        return held;
      })
    );
  }

  /** Refuses (`AlreadyExists`) to start the arrival of `did` under way over once the directory names this host for it, or may: its operation sent from here, or by whoever holds it. The keys made for the arrival are then the group's own, and nobody could act for it once they were forgotten. */
  async #mayStartOver(did: string): Promise<void> {
    if (this.#arrival()?.state === "waiting") {
      const named = await this.#namesHere(did).catch(() => undefined);

      if (named === undefined) {
        throw new XrpcError(
          502,
          "UpstreamFailure",
          "the PLC directory did not say whether the group's move is finished there: ask again"
        );
      }

      if (!named) {
        return;
      }
    }

    throw new XrpcError(
      400,
      "AlreadyExists",
      "the group's PLC operation has gone to the directory: its move is finished with the session it has, not started over"
    );
  }

  /** The group a session `createAccount` gave acts as, by its token's hash, while the arrival lasts: refused as `InvalidToken` for another, or one whose arrival has ended or lapsed. */
  arrivalSession(tokenHash: string, now: number): Answer<string> {
    return answerNow(() => {
      const arrival = this.#arrival();
      const did = this.#repo.owner();

      if (
        arrival === undefined ||
        did === undefined ||
        arrival.tokenHash !== tokenHash ||
        (arrival.state === "waiting" && arrival.lapsesAt <= now)
      ) {
        throw new XrpcError(
          401,
          "InvalidToken",
          "the token is not of a group arriving here"
        );
      }

      return did;
    });
  }

  /** Refuses to take in an arriving group whose members space is not here yet (`GroupNotFound`), or, where this host starts groups only for its founders (`founding`), none of whom is among those its roles let configure it (`NotAllowed`): who may bring a group here is who may start one, as a group's founder is its first admin, read from the group's own records since the service auth that brought it names the group and no person. */
  #mayTakeIn(founding: Founding): void {
    this.#group.ensure();

    if (
      founding.kind === "founders" &&
      !this.#group.configuredByAny(founding.founders)
    ) {
      throw new XrpcError(
        403,
        "NotAllowed",
        "this host is not taking in groups none of whose stewards it starts groups for"
      );
    }
  }

  /** Forgets the arrival under way, whatever it took in, its files' too, and, with `unregister`, first tells the host its handle is free again, thrown if it can't be told, with nothing forgotten here: nothing is said to the network, which never heard of it here. */
  async #discardArrival(unregister: boolean): Promise<void> {
    const did = this.#repo.owner();

    if (did === undefined) {
      return;
    }

    // Told while there is an arrival here to tell of: forgotten first, a host that didn't hear would hold its handle for good.
    if (unregister) {
      await this.env.HOST.get(this.env.HOST.idFromName("host")).forgetArrival(
        did
      );
    }

    this.ctx.storage.transactionSync(() => {
      this.#group.discard();
      this.#blobs.forget();
      this.#credentials.forget();
      this.#grants.forget();
      this.#activity.forget();
      this.#recovery.forget();
      this.#preferences.forget();
      this.ctx.storage.sql.exec("DELETE FROM arrival");
    });
    await this.#dropFiles(did);
  }

  /** Ends an arrival whose session has lapsed while the directory does not name this host: what a move abandoned leaves here, so it squats on no DID and no handle. Decided in the serial section, after any send of its operation in flight has settled, and only once the directory has said it does not name this host: an arrival it names is the host's, `submitted`, and only switching it on ends it. Sets the alarm for when it is next to be looked at. */
  async #lapseArrival(now: number): Promise<void> {
    const next = await this.#serially(async (): Promise<number | undefined> => {
      const arrival = this.#arrival();
      const account = this.#repo.account();

      if (arrival === undefined || arrival.state === "submitted") {
        return undefined;
      }

      if (arrival.lapsesAt > now || account === undefined) {
        return arrival.lapsesAt;
      }

      let named: boolean | undefined;

      try {
        named = await this.#namesHere(account.did);
      } catch (cause) {
        // oxlint-disable-next-line no-console -- said in the log; the alarm asks again
        console.error("asking the directory of a lapsed arrival failed", cause);
      }

      if (named === undefined) {
        return now + WITHDRAW_RETRY_MS;
      }

      if (named) {
        this.#submitted(arrival.state, account.did, account.handle);

        return undefined;
      }

      try {
        await this.#discardArrival(true);
      } catch (cause) {
        // oxlint-disable-next-line no-console -- said in the log; the alarm tries again
        console.error("forgetting a lapsed arrival failed", cause);

        return now + WITHDRAW_RETRY_MS;
      }

      return undefined;
    });

    if (next !== undefined) {
      await this.#rearm(next);
    }
  }

  /** Imports the group's public repo from the CAR its old host served, its commit signed by `signedBy`, as `Repo.importCar` has it, while it arrives. Its head. */
  async importRepo(
    car: Uint8Array,
    signedBy: string
  ): Promise<Answer<{ cid: string; rev: string }>> {
    return answer(async () =>
      this.#serially(async () => {
        this.#arriving();

        return this.#repo.importCar(car, signedBy);
      })
    );
  }

  /** Keeps a space of the group's from the archive its old host exported (`atproto-space-meta`), as `Group.importSpaceMeta` has it, while it arrives. */
  async importSpaceMeta(star: Uint8Array): Promise<Answer<undefined>> {
    return answer(async () =>
      this.#serially(async () => {
        this.#arriving();
        let archive: Awaited<ReturnType<typeof readSpaceMeta>>;

        try {
          archive = await readSpaceMeta(star);
        } catch (cause) {
          throw (
            (await misnamed(new Uint8Array(star), this.#repo.owner())) ??
            new XrpcError(
              400,
              "InvalidSpaceMeta",
              cause instanceof Error ? cause.message : String(cause)
            )
          );
        }

        this.#group.importSpaceMeta(archive);

        return undefined;
      })
    );
  }

  /** Keeps the group's repo in a space from the archive its old host served (`atproto-space-repo`), each record checked against its CID and all of them against the commit's digest, as `Group.importSpaceRepo` has it, while it arrives. Its commit. */
  async importSpaceRepo(
    star: Uint8Array
  ): Promise<Answer<{ space: string; rev: string; data: Uint8Array }>> {
    return answer(async () =>
      this.#serially(async () => {
        this.#arriving();

        const records: Array<Parameters<Group["importSpaceRepo"]>[1][number]> =
          [];
        let commit: { repo: string; space: string; rev: string };

        try {
          await using repo = await readSpaceRepo(star);

          commit = repo.commit;

          for await (const record of repo.records) {
            const encoded = serializeSpaceRecord(
              record.collection,
              record.rkey,
              record.value
            );
            const cid = CID.toString(encoded.cid);

            if (cid !== CID.toString(record.cid)) {
              throw invalid(
                `${record.collection}/${record.rkey} is not canonical DRISL`
              );
            }

            const bytes = new Uint8Array(encoded.bytes);

            records.push({
              collection: record.collection,
              rkey: record.rkey,
              cid,
              bytes,
              value: decode(bytes)
            });
          }
        } catch (cause) {
          if (cause instanceof XrpcError) {
            throw cause;
          }

          throw (
            (await misnamed(new Uint8Array(star), this.#repo.owner())) ??
            new XrpcError(
              400,
              "InvalidRepoFile",
              cause instanceof Error ? cause.message : String(cause)
            )
          );
        }

        return this.#group.importSpaceRepo(commit, records);
      })
    );
  }

  /** The blobs the group's records reference that were never uploaded here, after `cursor`, each with a record of the group's referencing it: what `com.atproto.repo.listMissingBlobs` lists of an account arriving. A record in its public repo is named by its `at://` URI, one in a space by its URI there. */
  missingBlobs(
    cursor: string,
    limit: number
  ): Answer<Array<{ cid: string; recordUri: string }>> {
    return answerNow(() => {
      const did = this.#repo.owner();

      if (did === undefined) {
        throw new XrpcError(400, "RepoNotFound", "no such repo here");
      }

      return this.#blobs.missing(cursor, limit).map(({ cid, space, path }) => ({
        cid,
        recordUri:
          space === "" ? `at://${did}/${path}` : `${space}/${did}/${path}`
      }));
    });
  }

  /** Keeps a file the group brought with it, its bytes already in R2, while it arrives: kept for good if a record of its references it, until a day passes if none does, as any upload. */
  async keepArrivingUpload(
    cid: string,
    mimeType: string,
    size: number
  ): Promise<Answer<undefined>> {
    return answer(async () => {
      this.#arriving();
      await this.keepUpload(cid, mimeType, size);

      return undefined;
    });
  }

  /** What the arriving group's DID document should say for this host to hold it, as `com.atproto.identity.getRecommendedDidCredentials` answers: `rotationKey`, this host's, alone; its handle here; its signing and KEM keys here; and this host as its PDS. */
  async recommendedCredentials(asked: {
    readonly rotationKey: string;
    readonly publicUrl: string;
  }): Promise<
    Answer<{
      rotationKeys: string[];
      alsoKnownAs: string[];
      verificationMethods: { atproto: string; atproto_kem: string };
      services: {
        atproto_pds: { type: string; endpoint: string };
      };
    }>
  > {
    return answer(async () => {
      this.#arriving();

      const account = this.#repo.account();

      if (account === undefined) {
        throw new XrpcError(400, "RepoNotFound", "no such repo here");
      }

      return {
        rotationKeys: [asked.rotationKey],
        alsoKnownAs: [`at://${account.handle}`],
        verificationMethods: {
          atproto: await (await this.#repo.signer()).exportPublicKey("did"),
          atproto_kem: (await this.#repo.kem()).did
        },
        services: {
          atproto_pds: {
            type: "AtprotoPersonalDataServer",
            endpoint: asked.publicUrl
          }
        }
      };
    });
  }

  /**
   * Sends the arriving group's PLC operation, which its old host signed, to the directory, as `com.atproto.identity.submitPlcOperation` does: refused unless it is a valid operation and names what `recommendedCredentials` says (this host's rotation key among its rotation keys, this host as its PDS, the group's keys here, its handle here first in `alsoKnownAs`) and the group is one this host takes in (`#mayTakeIn`), so the group is never pointed somewhere it cannot be held. Once the directory takes it the group is this host's: its arrival no longer lapses, and the network is told its identity changed (`#identity`), as a PDS tells it.
   */
  async submitPlcOperation(
    operation: unknown,
    asked: {
      readonly rotationKey: string;
      readonly publicUrl: string;
      readonly founding: Founding;
    }
  ): Promise<Answer<undefined>> {
    return this.#changing(async () => {
      this.#arriving();

      const account = this.#repo.account();

      if (account === undefined) {
        throw new XrpcError(400, "RepoNotFound", "no such repo here");
      }

      const recommended = await answered(this.recommendedCredentials(asked));
      const op = v.safeParse(defs.operation, operation);

      if (!op.success) {
        throw invalid("Invalid operation");
      }

      const { rotationKeys, services, verificationMethods, alsoKnownAs } =
        op.output;
      const pds = services["atproto_pds"];

      if (!rotationKeys.some((key) => key === asked.rotationKey)) {
        throw invalid("Rotation keys do not include server's rotation key");
      }

      if (pds?.type !== "AtprotoPersonalDataServer") {
        throw invalid("Incorrect type on atproto_pds service");
      }

      if (pds.endpoint !== asked.publicUrl) {
        throw invalid("Incorrect endpoint on atproto_pds service");
      }

      if (
        verificationMethods["atproto"] !==
        recommended.verificationMethods.atproto
      ) {
        throw invalid("Incorrect signing key");
      }

      if (
        verificationMethods["atproto_kem"] !==
        recommended.verificationMethods.atproto_kem
      ) {
        throw invalid("Incorrect KEM key");
      }

      if (alsoKnownAs[0] !== recommended.alsoKnownAs[0]) {
        throw invalid("Incorrect handle in alsoKnownAs");
      }

      // Asked here, before the directory names this host, as after that the old host cannot take the group back.
      this.#mayTakeIn(asked.founding);

      // Kept before it goes, as the directory may take it whether or not its answer comes back: an arrival `submitting` is never forgotten while the directory may name this host.
      const { state } = this.#arriving();

      if (state === "waiting") {
        this.#moveArrival("waiting", "submitting");
      }

      try {
        await submit(configFrom(this.env).plcUrl, account.did, op.output);
      } catch (cause) {
        // Refused by the directory, which so did not take it: waiting again, as before this send. Not answered, it may have: left `submitting`.
        if (
          state === "waiting" &&
          cause instanceof XrpcError &&
          cause.error === "InvalidRequest"
        ) {
          this.#moveArrival("submitting", "waiting");
        }

        throw cause;
      }

      this.#submitted(
        state === "submitted" ? "submitted" : "submitting",
        account.did,
        account.handle
      );

      return undefined;
    });
  }

  /**
   * Switches on a group arriving from another host, as `com.atproto.server.activateAccount` switches on an account a PDS took in: only once its repo is here and its DID document names this host as it holds the group, so two hosts never both act for it; never while it is taken down; and, where this host starts groups only for its founders (`founding`), only if one of them is among those the group's roles let configure it, as a group's founder is its first admin. Then its `#account`, `#identity` and `#sync` events, what it keeps beside its records made again from them (`Group.settleArrival`), and its arrival ended, the session that brought it with it.
   */
  async activateArrived(founding: Founding): Promise<Answer<undefined>> {
    return this.#changing(async () => {
      this.#arriving();

      const account = this.#repo.account();

      if (account === undefined) {
        throw new XrpcError(400, "RepoNotFound", "no such repo here");
      }

      if (this.#repo.takedownRef() !== undefined) {
        throw inactive(account.did, "takendown");
      }

      const blocks = await this.#repo.syncBlocks();

      if (!(await this.#validDid(account.did))) {
        throw invalid(
          "the group's DID document does not name this host as it holds the group: submit its PLC operation first"
        );
      }

      this.#mayTakeIn(founding);

      this.ctx.storage.transactionSync(() => {
        this.#repo.activate(blocks);
        this.#group.settleArrival();
        this.#group.holdTakenDown();
        this.ctx.storage.sql.exec("DELETE FROM arrival");
      });

      return undefined;
    });
  }

  /** The group's DID, while it is active: refused as `RepoTakendown` while it is taken down, `RepoDeactivated` while it is switched off. */
  #active(): string {
    const account = this.#repo.account();

    if (account === undefined) {
      throw new XrpcError(400, "RepoNotFound", "no such repo here");
    }

    if (account.status !== "active") {
      throw inactive(account.did, account.status);
    }

    return account.did;
  }

  /** The MAC headers of `asked`, a MAC a reader asked for, over `vouched`: a record's URI and CID, or a commit; none, where a session asked for none. */
  async #mac(
    asked: MacAsked | undefined,
    vouched: { uri: string; cid: string } | SpaceCommitJson
  ): Promise<Record<string, string>> {
    if (asked === undefined) {
      return {};
    }

    const params = {
      ...asked,
      secret: await decapsulated(await this.#repo.kem(), asked.keyShare)
    };

    return (
      "uri" in vouched
        ? await createRecordMacHeaders(
            // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- a record's URI in a space, as the host wrote it
            vouched.uri as never,
            vouched.cid,
            params
          )
        : await createCommitMacHeaders(
            // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- a commit the host made
            vouched.commit as never,
            params
          )
    ).headers;
  }

  /**
   * A read of the group's own repo in `space`, for a credential (`jti`) its authority, this group, issued, refused if the credential was revoked since; or for a session acting as the group whose member reads its repo there now (`Group.readsOwn`: in one of its own spaces, a member who reads it or may change it; in another account's, one whose roles act as the group anywhere, or may invite, in an inbox). Its JSON or bytes, and the MAC over what it vouches for, if one is asked.
   */
  async spaceRead(asked: SpaceReadAsked): Promise<Answer<SpaceReadAnswer>> {
    return answer(async () => {
      const group = this.#active();
      const { space, reader } = asked;

      if (reader.kind === "session") {
        this.#group.readsOwn(reader.member, reader.scope, space);
      } else if (this.#credentials.revoked(space, reader.jti, Date.now())) {
        throw new XrpcError(
          401,
          "CredentialRevoked",
          "space credential has been revoked"
        );
      }

      const uri = (collection: string, rkey: string): string =>
        `${space}/${group}/${collection}/${rkey}`;
      const commit = (): SpaceCommitJson => {
        const head = this.#group.head(space);

        if (head === undefined) {
          throw new XrpcError(400, "RepoNotFound", `no repo in ${space}`);
        }

        const made = {
          ver: 1 as const,
          repo: group,
          space: head.space,
          rev: head.rev,
          data: head.data
        };

        return {
          json: { ...made, data: { $bytes: toBase64(made.data) } },
          commit: made
        };
      };

      switch (asked.kind) {
        case "getRecord": {
          const found = this.#group.rawRecord(
            space,
            asked.collection,
            asked.rkey
          );
          const at = uri(asked.collection, asked.rkey);

          if (found === undefined) {
            throw new XrpcError(400, "RecordNotFound", `no record ${at}`);
          }

          return {
            body: { uri: at, cid: found.cid, value: recordJson(found.bytes) },
            headers: await this.#mac(asked.mac, { uri: at, cid: found.cid })
          };
        }
        case "listRecords": {
          const prefix = `${space}/${group}/`;

          // A record's URI, as a PDS reads a cursor (`isAtUriString`), and in the repo asked, as this host has it.
          if (
            asked.cursor !== undefined &&
            (!v.is(RECORD_URI, asked.cursor) ||
              !asked.cursor.startsWith(prefix))
          ) {
            throw new XrpcError(
              400,
              "InvalidCursor",
              "the cursor is not a record of this repo"
            );
          }

          const records = this.#group.listSpaceRecords(
            space,
            asked.collection,
            asked.cursor?.slice(prefix.length) ?? "",
            asked.limit
          );
          const last = records.at(-1);

          return {
            body: {
              records: records.map(({ collection, rkey, cid, bytes }) => ({
                collection,
                rkey,
                cid,
                ...(!asked.excludeValues && { value: recordJson(bytes) })
              })),
              ...(last !== undefined &&
                records.length === asked.limit && {
                  cursor: uri(last.collection, last.rkey)
                })
            },
            headers: {}
          };
        }
        case "getLatestCommit": {
          const made = commit();

          return {
            body: { commit: made.json },
            headers: await this.#mac(asked.mac, made)
          };
        }
        case "listRepoOps": {
          const made = commit();
          const ops = this.#group.spaceOps(space, asked.after, asked.limit);
          const last = ops.at(-1);

          return {
            body: {
              ops: ops.map((op) => ({
                rev: op.rev,
                collection: op.collection,
                rkey: op.rkey,
                cid: op.cid,
                prev: op.prev,
                ...(op.bytes !== undefined &&
                  !asked.excludeValues && { value: recordJson(op.bytes) })
              })),
              commit: made.json,
              ...(last !== undefined &&
                ops.length === asked.limit && {
                  cursor: `${last.rev}/${String(last.idx)}`
                })
            },
            headers: await this.#mac(asked.mac, made)
          };
        }
        case "getRepo": {
          return {
            bytes: await this.#repoStar(group, space),
            headers: await this.#mac(asked.mac, commit())
          };
        }
        default: {
          throw new Error("no such read");
        }
      }
    });
  }

  /** Brings the index of `space` to the repo of `writer`, who has just written there, or, without one, to its whole writer set, once the change under way is made: one read of a space at a time, and once more for whoever it is asked of meanwhile. A write reads its writer's repo alone, so one write has the host ask one PDS, however many others in the space it could not read. */
  async #index(space: string, writer?: string): Promise<void> {
    const { promise, resolve } = Promise.withResolvers<undefined>();
    const running = this.#indexing.get(space);
    const pass = running ?? {
      wrote: new Set<string>(),
      everyone: false,
      done: promise
    };

    if (writer === undefined) {
      pass.everyone = true;
    } else {
      pass.wrote.add(writer);
    }

    if (running !== undefined) {
      await running.done;

      return;
    }

    this.#indexing.set(space, pass);

    try {
      while (pass.everyone || pass.wrote.size > 0) {
        // oxlint-disable-next-line eslint/no-await-in-loop -- one pass after another
        await this.#indexOnce(space, pass);
      }
    } finally {
      this.#indexing.delete(space);
      resolve(undefined);
    }
  }

  /** Reads each repo `pass` asks of `space` that the index is behind, a few at once. One that can't be read, or doesn't check out, is said in the log and left as it was, to be tried the next time the space changes or is listed. */
  async #indexOnce(
    space: string,
    pass: { wrote: Set<string>; everyone: boolean }
  ): Promise<void> {
    const behind = (
      await this.#serially(() => {
        const { wrote, everyone } = pass;

        pass.wrote = new Set();
        pass.everyone = false;

        return this.#group.unindexed(space, everyone ? undefined : wrote);
      })
    ).values();

    await Promise.all(
      Array.from({ length: INDEX_AT_ONCE }, async () => {
        for (const { did, from } of behind) {
          try {
            // oxlint-disable-next-line eslint/no-await-in-loop -- each of these takes the next once it is done with one
            const found = await readRepo({
              plcUrl: configFrom(this.env).plcUrl,
              group: asDid(spaceAt(space)?.authority ?? ""),
              // oxlint-disable-next-line eslint/no-await-in-loop -- as above
              signer: await this.#repo.signer(),
              space,
              did,
              from
            });

            this.#group.indexRepo(space, did, from, found);
          } catch (cause) {
            // oxlint-disable-next-line no-console -- said in the log; read again the next time
            console.warn(`${did}'s repo in ${space} was not indexed`, cause);
          }
        }
      })
    );
  }

  /** The records of `space`, every writer's, from the index, for `me`, as `Group.listIndexed` has them: brought to the space's writer set first, for a few seconds at most. Whether they may read it is asked before, so nobody else has the host read anything, and again after, as they may have been put out meanwhile. */
  async listIndexed(
    me: string,
    space: string,
    asked: IndexAsked
  ): Promise<Answer<IndexedPage>> {
    return answer(async () => {
      this.#group.mayList(space, me);
      await Promise.race([
        this.#index(space),
        new Promise((resolve) => {
          setTimeout(resolve, INDEX_MS);
        })
      ]);

      return this.#group.listIndexed(me, space, asked);
    });
  }

  /** Keeps `jtis`, credentials another space's authority issued for `space` and says are revoked, as revoked until `until`, when they would have lapsed: the group's repo there reads to none of them. */
  credentialsRevoked(
    space: string,
    jtis: readonly string[],
    until: number
  ): void {
    this.#credentials.revoke(space, jtis, until);
  }

  /** A page of the writer set of `space`, for a credential (`jti`) for this group as its authority. */
  listWriters(asked: {
    readonly space: string;
    readonly jti: string;
    readonly cursor: string;
    readonly limit: number;
  }): Answer<{ repos: unknown[]; cursor?: string }> {
    return answerNow(() => {
      this.#active();

      if (this.#group.policy(asked.space) === undefined) {
        throw new XrpcError(400, "SpaceNotFound", "space not found");
      }

      if (this.#credentials.revoked(asked.space, asked.jti, Date.now())) {
        throw new XrpcError(
          401,
          "CredentialRevoked",
          "space credential has been revoked"
        );
      }

      const changes = this.#group.writerLog(
        asked.space,
        asked.cursor,
        asked.limit
      );
      const last = changes.at(-1);

      return {
        // Without the revision before each, as the lexicon says: only a syncer told of each change is told it.
        repos: changes.map((writer) => writerUpdate(writer, undefined)),
        ...(last !== undefined && { cursor: last.spaceRev })
      };
    });
  }

  /**
   * A space credential for `credentialKey`, and the space's revision, as `authorizeSpaceSync` gives one: to the user a delegation token for this space (spent here before anything else is asked of it) names, if the space lets them read it, a delegation the group signed only for a grant it kept, while the grant lasts and its member reads; to anyone, without one, for a space anyone may read; and, where the space names the apps that may read it, only to one of them, `attested` (spent here too), whoever the user. A user it does not let read is answered as if there were no such space, an app `AppNotAuthorized`, and the registration they ask for withdrawn, which is asked again in the step that issues the credential, after the endpoint has answered. With `notify`, the endpoint is asked to confirm, unless it has, and told of the space's changes while the credential lasts: at most `REGISTRATIONS_AT_MOST` to a space at once, one active renewing whatever the count.
   */
  async authorizeSync(asked: {
    readonly space: string;
    /** A P-256 `did:key`, as the Worker checked it. */
    readonly credentialKey: `did:key:${string}`;
    /** Whom its delegation token, if it sent one, names, or why it verifies as none. */
    readonly delegation?:
      | { readonly refused: string }
      | {
          readonly iss: string;
          readonly sub: string;
          readonly jti: string;
          readonly exp: number;
        }
      | undefined;
    /** The app its client attestation proves is asking, or why it proves none, if it sent one. */
    readonly attested?: Attested | { readonly refused: string } | undefined;
    readonly notify?: Registration | undefined;
  }): Promise<Answer<{ credential: string; spaceRev?: string }>> {
    return answer(async () => {
      const group = this.#active();
      const { space, delegation, attested, notify } = asked;
      const now = Date.now();

      if (this.#credentials.wasDeleted(space)) {
        throw new XrpcError(400, "SpaceDeleted", "the space was deleted");
      }

      if (delegation !== undefined && "refused" in delegation) {
        throw new XrpcError(400, "InvalidDelegationToken", delegation.refused);
      }

      // Spent as soon as it is known to be its signer's, as the reference has it: refused after this for whatever reason, it can't be traded again. Kept for as long as it would be taken, its `exp` and the skew past it.
      if (delegation !== undefined) {
        if (
          !this.#grants.spend(
            `delegation:${delegation.iss}`,
            delegation.jti,
            (delegation.exp + CLOCK_SKEW_SEC) * 1000,
            now
          )
        ) {
          throw new XrpcError(
            400,
            "InvalidDelegationToken",
            "the delegation token was used already"
          );
        }

        if (delegation.sub !== space) {
          throw new XrpcError(
            400,
            "InvalidDelegationToken",
            `a token for ${delegation.sub}, not ${space}`
          );
        }
      }

      if (attested !== undefined && "refused" in attested) {
        throw unattested(attested.refused);
      }

      if (
        attested !== undefined &&
        !this.#grants.spend(
          `attestation:${attested.client}`,
          attested.jti,
          attested.until,
          now
        )
      ) {
        throw unattested("the client attestation was used already");
      }

      const user = delegation?.iss;
      const grant =
        delegation === undefined
          ? undefined
          : this.#credentials.delegationGrant(delegation.jti);

      // The group signs a delegation for a grant alone (`delegationToken`), and keeps which: one it kept nothing of can't be held to its grant, and is not the group itself asking.
      if (user === group && grant === undefined) {
        throw new XrpcError(
          400,
          "InvalidDelegationToken",
          "a delegation token the group signed for no grant it knows of"
        );
      }

      /** Refuses, at `at`, a user the space does not let read, as if there were no such space, the registration they ask for withdrawn; and a syncer one too many for it, unless it renews. Whether `notify` is still to confirm: one never registered. */
      const decide = (at: number): boolean => {
        const policy = this.#group.policy(space);

        if (policy === undefined) {
          throw new XrpcError(400, "SpaceNotFound", "space not found");
        }

        let may =
          user === undefined
            ? policy.publicRead
            : user === group || this.#group.reads(space, user);

        if (grant !== undefined && may) {
          const held = this.#grants.byId(grant, at);

          may =
            held !== undefined && this.#group.memberReads(space, held.member);
        }

        const kept = this.#group.spacePolicy(space);
        const apps = kept?.kind === "member" ? kept.allowedApps : undefined;
        const refused = may
          ? apps !== undefined &&
            (attested === undefined || !apps.includes(attested.client))
            ? new XrpcError(
                400,
                "AppNotAuthorized",
                "the space lets other apps read it"
              )
            : undefined
          : new XrpcError(400, "SpaceNotFound", "space not found");

        if (refused !== undefined) {
          if (notify !== undefined) {
            this.#credentials.unregister(space, notify);
          }

          throw refused;
        }

        const registered =
          notify === undefined
            ? undefined
            : this.#credentials.registeredUntil(space, notify);

        // Renewed if it is active already; else within the space's limit, and confirmed, now or when it first registered, as the reference has it.
        if (
          notify === undefined ||
          (registered !== undefined && registered > at)
        ) {
          return false;
        }

        if (
          this.#credentials.registrations(space, at) >= REGISTRATIONS_AT_MOST
        ) {
          throw new XrpcError(
            400,
            "TooManyRegistrations",
            `the space has ${String(REGISTRATIONS_AT_MOST)} registrations`
          );
        }

        return registered === undefined;
      };

      if (decide(now) && notify !== undefined) {
        await confirmRegistration(
          space,
          notify,
          configFrom(this.env).publicUrl
        );
      }

      const credential = await createSpaceCredential({
        iss: asDid(group),
        sub: asSpace(space),
        keyId: asked.credentialKey,
        keypair: await this.#repo.signer()
      });
      const { payload } = parseSpaceToken("credential", credential);
      const expiresAt = payload.exp * 1000;

      // Decided again in the step that issues it: the endpoint, which its owner may hold for seconds, and the signing were awaited, and the user may have been put out, or the space filled, meanwhile. A credential issued after that would read for ten minutes, and nothing would revoke it.
      decide(Date.now());
      this.#credentials.issued(
        space,
        payload.jti,
        expiresAt,
        user === group ? undefined : user,
        grant
      );

      if (notify !== undefined) {
        this.#credentials.register(space, notify, expiresAt, grant);
      }

      // Read once registered, so any change after it is told.
      const spaceRev = this.#group.spaceRev(space);

      return { credential, ...(spaceRev !== undefined && { spaceRev }) };
    });
  }

  /** The group's `#atproto` key, as a `did:key`, while it is active here: what its space credentials and delegation tokens are signed with, for the Worker to check them by without asking the directory for the group's own document. */
  async signingKey(): Promise<string | undefined> {
    return this.#repo.account()?.status === "active"
      ? (await this.#repo.signer()).exportPublicKey("did")
      : undefined;
  }

  /** A delegation token the group signs for a space, for a grant whose member reads it now: one of its own, which their roles read; or another account's, for one whose roles let them act as the group anywhere, as the reference has it from v0.14.0, for that space's host. Kept as the grant's, so what it buys ends with the grant or its member's reading. */
  async delegationToken(asked: {
    readonly member: string;
    readonly grant: string;
    readonly space: string;
  }): Promise<Answer<string>> {
    return answer(async () => {
      const group = this.#active();
      const at = spaceAt(asked.space);
      const ours = at?.authority === group;

      if (
        at === undefined ||
        (ours && this.#group.policy(asked.space) === undefined)
      ) {
        throw new XrpcError(
          400,
          "SpaceNotFound",
          "the group has no such space"
        );
      }

      if (
        ours
          ? !this.#group.memberReads(asked.space, asked.member)
          : !this.#group.actsAnywhere(asked.member)
      ) {
        throw new XrpcError(403, "NotAuthorized", "you do not read this space");
      }

      const token = await createDelegationToken({
        iss: asDid(group),
        sub: asSpace(asked.space),
        aud: spaceHostAud(asDid(at.authority)),
        keypair: await this.#repo.signer()
      });
      const { payload } = parseSpaceToken("delegation", token);

      this.#credentials.delegated(payload.jti, asked.grant, payload.exp * 1000);

      return token;
    });
  }

  /** The group's `space` and its policy, for `member`, who reads it or may change it. */
  getSpace(
    member: string,
    space: string
  ): Answer<{ space: string; policy: unknown }> {
    return answerNow(() => {
      const group = this.#active();
      const policy = this.#group.policy(space);

      if (spaceAt(space)?.authority !== group || policy === undefined) {
        throw new XrpcError(
          400,
          "SpaceNotFound",
          "the group has no such space"
        );
      }

      if (
        !this.#group.memberReads(space, member) &&
        !this.#group.mayManage(space, member, "update")
      ) {
        throw new XrpcError(403, "NotAuthorized", "you do not read this space");
      }

      return { space, policy: this.#group.keptPolicy(space) };
    });
  }

  /** Puts members on a memberspace's list, as `Group.putMembers` has it. */
  async putMembers(
    member: string,
    token: TokenWrite,
    space: string,
    members: readonly SpaceMember[]
  ): Promise<Answer<undefined>> {
    return this.#changing(async () => {
      await this.#group.putMembers(member, token, space, members);

      return undefined;
    });
  }

  /** Takes members off a memberspace's list, as `Group.removeMembers` has it. */
  async removeMembers(
    member: string,
    token: TokenWrite,
    space: string,
    dids: readonly string[]
  ): Promise<Answer<undefined>> {
    return this.#changing(async () => {
      await this.#group.removeMembers(member, token, space, dids);

      return undefined;
    });
  }

  /** A page of a memberspace's list, as `Group.listMembers` has it. */
  listSpaceMembers(
    member: string,
    scope: string,
    space: string,
    cursor: string,
    limit: number
  ): Answer<ReturnType<Group["listMembers"]>> {
    return answerNow(() =>
      this.#group.listMembers(member, scope, space, cursor, limit)
    );
  }

  /** Takes a repo out of a space's writer set, as `Group.removeWriter` has it. */
  async removeWriter(
    member: string,
    token: TokenWrite,
    space: string,
    repo: string
  ): Promise<Answer<undefined>> {
    return this.#changing(() => {
      this.#group.removeWriter(member, token, space, repo);

      return undefined;
    });
  }

  /** Makes a space, as `Group.createSpace` has it: a space made again after it was deleted is no deleted space. Its URI. */
  async createSpace(
    member: string,
    token: TokenWrite,
    asked: { spaceType: string; skey?: string | undefined; policy: unknown }
  ): Promise<Answer<string>> {
    return this.#changing(async () => {
      const uri = await this.#group.createSpace(member, token, asked);

      this.#credentials.made(uri);

      return uri;
    });
  }

  /** Changes a space's policy, as `Group.updateSpace` has it; a grant whose member reads it no more ends what it bought. */
  async updateSpace(
    member: string,
    token: TokenWrite,
    space: string,
    policy: unknown
  ): Promise<Answer<undefined>> {
    return this.#changing(async () => {
      await this.#group.updateSpace(member, token, space, policy);
      this.#endGrantReads();

      return undefined;
    });
  }

  /** Ends a space, as `Group.deleteSpace` has it, and owes each syncer registered for it word that it is gone: nothing, for one deleted already. */
  async deleteSpace(
    member: string,
    token: TokenWrite,
    space: string
  ): Promise<Answer<undefined>> {
    return this.#changing(async () => {
      if (
        await this.#group.deleteSpace(
          member,
          token,
          space,
          this.#credentials.wasDeleted(space)
        )
      ) {
        this.#credentials.deleted(space, Date.now());
      }

      return undefined;
    });
  }

  async requestJoin(
    me: string,
    asked: { message?: string | undefined; invite?: string | undefined }
  ): Promise<Answer<Joined>> {
    return this.#changing(async () => this.#group.requestJoin(me, asked));
  }

  async cancelJoinRequest(me: string): Promise<Answer<undefined>> {
    return this.#changing(() => {
      this.#group.cancelJoinRequest(me);

      return undefined;
    });
  }

  async denyJoinRequest(
    by: string,
    member: string,
    serviceDid: string
  ): Promise<Answer<undefined>> {
    return this.#changing(() => {
      this.#group.denyJoinRequest(by, member, (aud) =>
        forHost(serviceDid, aud)
      );

      return undefined;
    });
  }

  async forgetMember(
    by: string,
    member: string,
    serviceDid: string
  ): Promise<Answer<undefined>> {
    return this.#changing(async () => {
      await this.#group.forgetMember(by, member, (aud) =>
        forHost(serviceDid, aud)
      );
      this.ctx.storage.transactionSync(() => {
        this.#recovery.forgetPerson(member);
        this.#grants.forgetPerson(member);
        this.#endGrantReads();
      });

      return undefined;
    });
  }

  async leave(me: string): Promise<Answer<undefined>> {
    return this.#changing(async () => {
      await this.#group.leave(me);

      return undefined;
    });
  }

  /** The group's invites waiting, for `by`, who must hold `invite` or the method's `rpc:` permission. */
  async listInvites(
    by: string,
    before: number | undefined,
    limit: number,
    serviceDid: string
  ): Promise<Answer<ReturnType<Group["listInvites"]>>> {
    return answer(() =>
      this.#group.listInvites(by, before, limit, (aud) =>
        forHost(serviceDid, aud)
      )
    );
  }

  /** The group's invite to `me`, if one waits, as `getActorInvites` shows it. */
  async actorInvite(
    me: string
  ): Promise<Answer<Record<string, unknown> | undefined>> {
    return answer(() => this.#group.actorInvite(me));
  }

  /** `me` turns down the group's invite. */
  async declineInvite(me: string): Promise<Answer<undefined>> {
    return this.#changing(async () => {
      await this.#group.declineInvite(me);

      return undefined;
    });
  }

  async notifyRepoUpdate(
    space: string,
    repo: string,
    rev: string,
    data: Uint8Array
  ): Promise<Answer<undefined>> {
    return this.#changing(() => {
      this.#group.notifyRepoUpdate(space, repo, rev, data);

      return undefined;
    });
  }

  /** `me`'s report, into the queue, as `Group.report` has it. */
  report(
    me: string,
    asked: Parameters<Group["report"]>[1]
  ): Answer<ReturnType<Group["report"]>> {
    return answerNow(() => this.#group.report(me, asked));
  }

  /** `me`'s appeal, into the queue, as `Group.appeal` has it. */
  appeal(
    me: string,
    asked: Parameters<Group["appeal"]>[1]
  ): Answer<ReturnType<Group["appeal"]>> {
    return answerNow(() => this.#group.appeal(me, asked));
  }

  /** What the group did to `me` and their records, as `Group.selfHistory` has it. */
  selfHistory(
    me: string,
    asked: Parameters<Group["selfHistory"]>[1]
  ): Answer<ReturnType<Group["selfHistory"]>> {
    return answerNow(() => this.#group.selfHistory(me, asked));
  }

  /** The queue, for `by`, as `Group.querySubjects` has it. */
  querySubjects(
    by: string,
    asked: Parameters<Group["querySubjects"]>[1],
    serviceDid: string
  ): Answer<ReturnType<Group["querySubjects"]>> {
    return answerNow(() =>
      this.#group.querySubjects(by, asked, (aud) => forHost(serviceDid, aud))
    );
  }

  /** A subject's history, for `by`, as `Group.subjectHistory` has it. */
  subjectHistory(
    by: string,
    subject: string,
    asked: Parameters<Group["subjectHistory"]>[2],
    serviceDid: string
  ): Answer<ReturnType<Group["subjectHistory"]>> {
    return answerNow(() =>
      this.#group.subjectHistory(by, subject, asked, (aud) =>
        forHost(serviceDid, aud)
      )
    );
  }

  /** A subject changed by `by`, as `Group.updateSubject` has it. */
  updateSubject(
    by: string,
    asked: Parameters<Group["updateSubject"]>[1],
    serviceDid: string
  ): Answer<ReturnType<Group["updateSubject"]>> {
    return answerNow(() =>
      this.#group.updateSubject(by, asked, (aud) => forHost(serviceDid, aud))
    );
  }

  async ensure(): Promise<Answer<undefined>> {
    return answer(() => {
      this.#group.ensure();

      return undefined;
    });
  }

  async getJoinRequest(
    me: string
  ): Promise<Answer<{ request?: JoinRequestView }>> {
    return answer(() => this.#group.getJoinRequest(me));
  }

  async listJoinRequests(
    by: string,
    before: number | undefined,
    limit: number,
    serviceDid: string
  ): Promise<Answer<{ requests: JoinRequestView[]; cursor?: string }>> {
    return answer(() =>
      this.#group.listJoinRequests(by, before, limit, (aud) =>
        forHost(serviceDid, aud)
      )
    );
  }

  async view(viewer: string): Promise<Answer<GroupView>> {
    return answer(() => this.#group.view(viewer));
  }

  async basic(viewer: string): Promise<Answer<Record<string, unknown>>> {
    return answer(() => this.#group.basic(viewer));
  }

  async members(
    viewer: string,
    after: string
  ): Promise<
    Answer<Array<{ did: string; roles: string[]; accepted: boolean }>>
  > {
    return answer(() => this.#group.members(viewer, after));
  }

  /** The group's index of its spaces, each entry with its key, in key order. */
  indexEntries(): Array<[string, JsonValue]> {
    const did = this.#repo.account()?.did;

    return did === undefined
      ? []
      : this.#group.records(
          `at:space/${did}/org.atgrp.members/self`,
          "org.atgrp.space"
        );
  }

  /** The group's own record at `collection/rkey` in `space`, as JSON: what the credentialed read routes will serve. */
  spaceRecord(
    space: string,
    collection: string,
    rkey: string
  ): JsonValue | undefined {
    return this.#group.record(space, collection, rkey);
  }

  describe():
    | { did: string; handle: string; collections: string[] }
    | undefined {
    const account = this.#repo.account();

    return account === undefined
      ? undefined
      : { ...account, collections: this.#repo.collections() };
  }

  latest(): { cid: string; rev: string } | undefined {
    const head = this.#repo.head();

    return head === undefined ? undefined : { cid: head.cid, rev: head.rev };
  }

  getRecord(
    collection: string,
    rkey: string
  ): { cid: string; bytes: Uint8Array } | undefined {
    return this.#repo.getRecord(collection, rkey);
  }

  listRecords(
    collection: string,
    options: { limit: number; cursor?: string | undefined; reverse: boolean }
  ): Array<{ rkey: string; cid: string; bytes: Uint8Array }> {
    return this.#repo.listRecords(collection, options);
  }

  async exportCar(): Promise<Uint8Array> {
    return this.#repo.exportCar();
  }

  async proofCar(collection: string, rkey: string): Promise<Uint8Array> {
    return this.#repo.proofCar(collection, rkey);
  }
}
