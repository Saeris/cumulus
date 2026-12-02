/**
 * A group's MST nodes in its Durable Object's SQLite, as `@atcute/mst` reads and writes blocks.
 *
 * Adapted from Cirrus's `packages/pds/src/repo/storage.ts` (https://github.com/ascorbic/cirrus, MIT, © Matt Kane), which keeps every block of the repo for `@atproto/repo`. Changed here: it implements `@atcute/mst`'s `BlockStore`, and holds only the tree's nodes, since records are kept by their path (`record`) and the head commit with the head (`head`), as the reference group host keeps them.
 */
/* oxlint-disable unicorn/no-useless-promise-resolve-reject -- `promise-function-async` wants `async` on `BlockStore`'s methods and `require-await` then wants a promise returned: the SQL behind them is synchronous. */
import type { BlockMap, BlockStore } from "@atcute/mst";
import { blob } from "../sql";

export class SqliteBlockStore implements BlockStore {
  readonly #sql: SqlStorage;

  constructor(sql: SqlStorage) {
    this.#sql = sql;
  }

  async get(cid: string): Promise<Uint8Array<ArrayBuffer> | null> {
    const [row] = this.#sql
      .exec("SELECT bytes FROM mst_block WHERE cid = ?", cid)
      .toArray();

    return Promise.resolve(row === undefined ? null : blob(row["bytes"]));
  }

  async getMany(
    cids: string[]
  ): Promise<{ found: BlockMap; missing: string[] }> {
    const found: BlockMap = new Map();
    const missing: string[] = [];

    for (const cid of cids) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each read is synchronous SQL behind a resolved promise
      const bytes = await this.get(cid);

      if (bytes === null) {
        missing.push(cid);
      } else {
        found.set(cid, bytes);
      }
    }

    return { found, missing };
  }

  async has(cid: string): Promise<boolean> {
    const rows = this.#sql
      .exec("SELECT 1 FROM mst_block WHERE cid = ?", cid)
      .toArray();

    return Promise.resolve(rows.length > 0);
  }

  async put(cid: string, bytes: Uint8Array<ArrayBuffer>): Promise<void> {
    this.#sql.exec(
      "INSERT OR IGNORE INTO mst_block (cid, bytes) VALUES (?, ?)",
      cid,
      bytes
    );

    return Promise.resolve();
  }

  async putMany(blocks: BlockMap): Promise<void> {
    for (const [cid, bytes] of blocks) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each write is synchronous SQL behind a resolved promise
      await this.put(cid, bytes);
    }
  }

  async delete(cid: string): Promise<void> {
    this.#sql.exec("DELETE FROM mst_block WHERE cid = ?", cid);

    return Promise.resolve();
  }

  async deleteMany(cids: string[]): Promise<void> {
    for (const cid of cids) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each write is synchronous SQL behind a resolved promise
      await this.delete(cid);
    }
  }
}
