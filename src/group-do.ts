/**
 * One group's Durable Object, keyed by its DID: its keys, its repo's blocks and records, and the events its commits make until the host's Durable Object has sequenced them.
 *
 * Every commit is made one at a time here, so each builds on the one before. A commit and its event are kept in one transaction (`Repo.write`), the event in an outbox; the outbox is then handed to `HostDO.ingest`, which sequences each event once, by its id here, and answers the last it holds. Until it has answered, the events stay in the outbox. An alarm is set before each commit is made, so whatever happens to this object after the commit (a failed hand-over, an eviction, a crash), the alarm wakes it within seconds to hand the outbox over again: no event is lost. A second hand-over of an event the host holds already changes nothing: none is sent twice.
 */
import { DurableObject } from "cloudflare:workers";
import type { Env } from "./config";
import type { Committed, Head, NewAccount } from "./repo/engine";
import { Repo } from "./repo/engine";
import type { Write } from "./repo/records";

/** How long after a failed hand-over the outbox is tried again. */
const RETRY_MS = 5000;

/** How many events are handed over at a time. */
const BATCH = 100;

export class GroupDO extends DurableObject<Env> {
  readonly #repo: Repo;
  /** The commit being made, which the next waits on: it never fails. */
  #writing: Promise<undefined> = Promise.resolve(undefined);

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.#repo = new Repo(ctx.storage.sql, (run) =>
      ctx.storage.transactionSync(run)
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
  async #serially<T>(run: () => Promise<T>): Promise<T> {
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
    const did = this.#repo.account()?.did;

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

  /** Commits `run` makes, then hands their events over before answering. The alarm is set first, kept before the commit is, so it fires whether or not the hand-over happens; one that finds the outbox empty does nothing. */
  async #committing<T>(run: () => Promise<T>): Promise<T> {
    const done = await this.#serially(async () => {
      await this.ctx.storage.setAlarm(Date.now() + RETRY_MS);

      return run();
    });

    await this.#deliver();

    return done;
  }

  override async alarm(): Promise<void> {
    await this.#deliver();
  }

  /** Makes the group's account here: its keys, its empty repo, and its first events. */
  async create(account: NewAccount): Promise<Head> {
    return this.#committing(async () => this.#repo.create(account));
  }

  /** Makes `writes` to the group's repo as one commit: the write path the host's own methods use. */
  async write(writes: readonly Write[]): Promise<Committed> {
    return this.#committing(async () => this.#repo.write(writes));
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
