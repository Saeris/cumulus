/**
 * One group's Durable Object, keyed by its DID: its keys, its repo's blocks and records, its spaces and what it holds in them (`Group`), and the events its commits make until the host's Durable Object has sequenced them.
 *
 * The same outbox carries the entries of the host's index of who is in which group (`member`), each kept in the transaction of the membership it is about, so the index is fed by the hand-over the firehose is: none lost, none twice, in order.
 *
 * Every commit is made one at a time here, so each builds on the one before. A commit and its event are kept in one transaction (`Repo.write`), the event in an outbox; the outbox is then handed to `HostDO.ingest`, which sequences each event once, by its id here, and answers the last it holds. Until it has answered, the events stay in the outbox. An alarm is set before each commit is made, so whatever happens to this object after the commit (a failed hand-over, an eviction, a crash), the alarm wakes it within seconds to hand the outbox over again: no event is lost. A second hand-over of an event the host holds already changes nothing: none is sent twice.
 */
import { DurableObject } from "cloudflare:workers";
import type { Env } from "./config";
import {
  Group,
  type TokenWrite,
  type GroupView,
  type JoinRequestView,
  type Joined,
  type NewGroup
} from "./group";
import type { Committed, Head, NewAccount } from "./repo/engine";
import { blobKey, Blobs, TEMPORARY_FOR_MS, type BlobRow } from "./blobs";
import { Repo } from "./repo/engine";
import {
  GROUP_AUTH_CLIENT,
  GROUP_TOKEN_MS,
  Grants,
  type Grant
} from "./grants";
import type { JsonValue, Write } from "./repo/records";
import { Spaces, type Made } from "./spaces";
import { answer, answerNow, XrpcError, type Answer } from "./xrpc";

/** How long after a failed hand-over the outbox is tried again. */
const RETRY_MS = 5000;

/** How many events are handed over at a time. */
const BATCH = 100;

export class GroupDO extends DurableObject<Env> {
  readonly #repo: Repo;
  readonly #group: Group;
  readonly #grants: Grants;
  readonly #blobs: Blobs;
  /** The commit being made, which the next waits on: it never fails. */
  #writing: Promise<undefined> = Promise.resolve(undefined);

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.#blobs = new Blobs(ctx.storage.sql);
    this.#repo = new Repo(
      ctx.storage.sql,
      (run) => ctx.storage.transactionSync(run),
      this.#blobs
    );
    this.#grants = new Grants(ctx.storage.sql);
    this.#group = new Group(
      this.#repo,
      new Spaces(ctx.storage.sql, this.#blobs),
      (run) => ctx.storage.transactionSync(run),
      (member) => {
        this.#putOut(member);
      }
    );
    // Events kept before this object last stopped, still to hand over.
    void ctx.blockConcurrencyWhile(async () => {
      if (
        this.#repo.pending(1).length > 0 &&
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
      await this.ctx.storage.setAlarm(Date.now() + RETRY_MS);
    }
  }

  /** Ends what someone put out holds of the group beyond its records: every grant they approved. */
  #putOut(member: string): void {
    this.#grants.revokeMember(member);
  }

  /** Deletes the files of blobs no record holds any more, and of uploads no record took within a day: on a failure, the alarm tries again. */
  async #dropFiles(): Promise<void> {
    const did = this.#repo.owner();

    if (did === undefined) {
      return;
    }

    this.#blobs.sweep(Date.now() - TEMPORARY_FOR_MS);

    try {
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
    }
  }

  /** Sets the alarm for `at`, unless it is set sooner already. */
  async #rearm(at: number): Promise<void> {
    const set = await this.ctx.storage.getAlarm();

    if (set === null || set > at) {
      await this.ctx.storage.setAlarm(at);
    }
  }

  /** Commits `run` makes, then hands their events over before answering. The alarm is set first, kept before the commit is, so it fires whether or not the hand-over happens; one that finds the outbox empty does nothing. */
  async #committing<T>(run: () => T | Promise<T>): Promise<T> {
    const done = await this.#serially(async () => {
      await this.ctx.storage.setAlarm(Date.now() + RETRY_MS);

      return run();
    });

    await this.#deliver();
    await this.#dropFiles();

    return done;
  }

  /** Hands the outbox over, deletes the files owed deletion, and sets itself for the next upload to lapse. */
  override async alarm(): Promise<void> {
    await this.#deliver();
    await this.#dropFiles();

    const sweep = this.#blobs.nextSweep();

    if (sweep !== undefined) {
      await this.#rearm(sweep);
    }
  }

  /** Makes the group's account here: its keys, its empty repo, and its first events. */
  async create(account: NewAccount): Promise<Head> {
    return this.#committing(async () => this.#repo.create(account));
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
    });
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
        asked.accessHash,
        asked.now
      );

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

  /** Ends the grant of the access token hashing to `accessHash`, if there is one. */
  revokeToken(accessHash: string): void {
    this.#grants.revokeToken(accessHash);
  }

  /** Writes `writes` in the group's `space` as the group with a token `member` approved: as far as its scope reaches, and their roles now let them. The writes as made. */
  async writeWithToken(
    member: string,
    space: string,
    writes: readonly Write[],
    token: TokenWrite
  ): Promise<Answer<readonly Made[]>> {
    return this.#changing(async () =>
      this.#group.writeAs(member, space, writes, token)
    );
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

  /** Refuses an upload for a member whose roles no longer let them write anything as the group. */
  mayUpload(member: string): Answer<undefined> {
    return answerNow(() => {
      if (!this.#group.writesAnything(member)) {
        throw new XrpcError(
          403,
          "Forbidden",
          "the member who signed this app in may no longer write anything as the group"
        );
      }

      return undefined;
    });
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
    member: string
  ): Promise<Answer<undefined>> {
    return this.#changing(() => {
      this.#group.denyJoinRequest(by, member);

      return undefined;
    });
  }

  async leave(me: string): Promise<Answer<undefined>> {
    return this.#changing(async () => {
      await this.#group.leave(me);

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
    limit: number
  ): Promise<Answer<{ requests: JoinRequestView[]; cursor?: string }>> {
    return answer(() => this.#group.listJoinRequests(by, before, limit));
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
  ): Promise<Answer<Array<{ did: string; roles: string[] }>>> {
    return answer(() => this.#group.members(viewer, after));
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
