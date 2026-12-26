/**
 * The host as it deploys, but that a test can read what a group's object stores of its keys, and put back what it stored before, as a host restored from a copy of its storage has it. A Worker entry for the tests alone (`startSandbox({ entry })`): the production code has no way to either.
 */
import { app } from "../app";
import { GroupDO as Base } from "../group-do";

export { HostDO } from "../host-do";

const bytes = (value: SqlStorageValue | undefined): number[] =>
  value instanceof ArrayBuffer ? [...new Uint8Array(value)] : [];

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
}

// oxlint-disable-next-line import/no-default-export -- a Worker's handlers are its module's default export
export default app;
