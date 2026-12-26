/**
 * The host as it deploys, but that a test can read what a group's object stores of its keys, and put back what it stored before, as a host restored from a copy of its storage has it; make the next operation it sends the PLC directory go wrong (`upsetNext`); run its alarm; and ask for its signing key as its keys change (`signerAcrossChange`). A Worker entry for the tests alone (`startSandbox({ entry })`): the production code has no way to any of it.
 */
import { app } from "../app";
import { GroupDO as Base } from "../group-do";
import { KeyChanges, type KeyChangeState } from "../repo/key-change";

export { HostDO } from "../host-do";

const bytes = (value: SqlStorageValue | undefined): number[] =>
  value instanceof ArrayBuffer ? [...new Uint8Array(value)] : [];

/**
 * What becomes of the next operation sent to the directory, so that a group's object can be stopped at that very point (the host started again as it waits) or go on without an answer:
 * - `unsent`: it never leaves, and nothing more happens.
 * - `unheard`: the directory has it, and nothing more happens.
 * - `lost`: the directory has it, and its answer never comes.
 */
export type Upset = "unsent" | "unheard" | "lost";

let upset: Upset | undefined;

const { fetch } = globalThis;

globalThis.fetch = async (input, init) => {
  const next = upset;

  if (
    next === undefined ||
    init?.method !== "POST" ||
    typeof input !== "string" ||
    !input.includes("/did:plc:")
  ) {
    return fetch(input, init);
  }

  upset = undefined;

  if (next === "unsent") {
    await scheduler.wait(600_000);
  }

  const answer = await fetch(input, init);

  if (next === "unheard") {
    await scheduler.wait(600_000);
  }

  await answer.body?.cancel();
  throw new Error("the answer was lost, for the test");
};

export class GroupDO extends Base {
  /** The group's keys as they are stored, each as its bytes. */
  storedKeys(): { signing: number[]; kem: number[] } {
    const [row] = this.ctx.storage.sql
      .exec("SELECT signing_key, kem_key FROM account")
      .toArray();
    return {
      signing: bytes(row?.["signing_key"]),
      kem: bytes(row?.["kem_key"])
    };
  }

  /** Stores `signing` in place of the group's signing key as it is stored. */
  storeSigningKey(signing: readonly number[]): void {
    this.ctx.storage.sql.exec(
      "UPDATE account SET signing_key = ?",
      new Uint8Array(signing)
    );
  }

  /** What `query` finds in what the group's object stores, bytes as numbers. */
  rows(query: string): Record<string, unknown>[] {
    return this.ctx.storage.sql
      .exec(query)
      .toArray()
      .map((row) =>
        Object.fromEntries(
          Object.entries(row).map(([name, value]) => [
            name,
            value instanceof ArrayBuffer ? bytes(value) : value
          ])
        )
      );
  }

  // oxlint-disable-next-line eslint/class-methods-use-this -- called over RPC, which reaches an object's own methods
  upsetNext(how: Upset): void {
    upset = how;
  }

  async runAlarm(): Promise<void> {
    await this.alarm();
  }

  /** The group's signing key, as a `did:key`: the one asked for before its keys changed and answered after, its stored key read and not yet opened meanwhile, and the one it signs with from then on. Its keys are sealed, and this object has remembered none yet. */
  async signerAcrossChange(before: number): Promise<{
    changed: unknown;
    asked: string | undefined;
    after: string | undefined;
  }> {
    const { subtle } = crypto;
    const decrypt = subtle.decrypt.bind(subtle);
    const reading = Promise.withResolvers<undefined>();
    const changed = Promise.withResolvers<undefined>();
    let first = true;

    subtle.decrypt = async (...args) => {
      if (first) {
        first = false;
        reading.resolve(undefined);
        await changed.promise;
      }

      return decrypt(...args);
    };

    try {
      const asking = this.signingKey();

      await reading.promise;

      const outcome = await this.changeKeys(before, false);

      changed.resolve(undefined);

      return {
        changed: outcome,
        asked: await asking,
        after: await this.signingKey()
      };
    } finally {
      subtle.decrypt = decrypt;
    }
  }

  /** Each of `moves` made of a change of keys kept in this object, which no group's is, in order: what it was refused with, or where the change stands then. */
  keyChangeMoves(
    moves: readonly (readonly [
      from: KeyChangeState | "none",
      to: KeyChangeState,
      keyed: boolean
    ])[]
  ): string[] {
    const changes = new KeyChanges(this.ctx.storage.sql);

    return moves.map(([from, to, keyed]) => {
      try {
        changes.move(
          from,
          to,
          keyed
            ? {
                stored: {
                  signing: new Uint8Array(32),
                  kem: new Uint8Array(32)
                },
                named: { signing: "did:key:s", kem: "did:key:k" }
              }
            : undefined
        );

        return changes.last()?.state ?? "none";
      } catch (cause) {
        return cause instanceof Error ? cause.message : String(cause);
      }
    });
  }
}

// oxlint-disable-next-line import/no-default-export -- a Worker's handlers are its module's default export
export default app;
