import * as TID from "@atcute/tid";
import type { Account } from "@saeris/terrarium";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import { startSandbox, type Sandbox } from "./sandbox";
import {
  admit,
  call,
  create,
  LABEL,
  labelOn,
  makeGroup,
  membersOf,
  recordIn,
  writeAs,
  type Answer,
  type Group
} from "./spec/groups";

/**
 * The moderation queue and its histories are read a page at a time, and a moderator working through the queue, or someone reading what the group did to them, must see each subject or event once, in the order asked, and know when there are no more: a page that skips one hides it from moderation, and one that repeats or never ends keeps them reading. Labels written in one batch share their time, so paging past a tie is part of it.
 */

const MOD = "org.atgrp.mod";

let sandbox: Sandbox;
let alice: Account;
let bob: Account;
let group: Group;
/** Bob's records in the members space, each labelled, all in one batch. */
let records: string[];

/** `method` asked of the group by `who`, with `params`. */
const ask = async (
  who: Account,
  method: string,
  params: Record<string, string>
): Promise<Answer> =>
  call(sandbox, who, `${MOD}.${method}`, {
    params: { group: group.did, ...params }
  });

/** Each page of `method`'s `key` that `who` reads, `limit` at a time, following its cursors until it gives none. */
const pages = async (
  who: Account,
  method: string,
  key: string,
  params: Record<string, string>
): Promise<unknown[][]> => {
  const read: unknown[][] = [];
  let cursor: string | undefined;

  for (;;) {
    // oxlint-disable-next-line eslint/no-await-in-loop -- each page after the one before, by its cursor
    const { status, body } = await ask(who, method, {
      ...params,
      ...(cursor !== undefined && { cursor })
    });

    expect(status).toBe(200);
    read.push(body[key] as unknown[]);
    cursor = body["cursor"] as string | undefined;

    if (cursor === undefined) {
      return read;
    }
  }
};

/** What `method` lists of `key` to `who` in one page as long as it may be: what the pages, together, must be. */
const whole = async (
  who: Account,
  method: string,
  key: string,
  params: Record<string, string>
): Promise<unknown[]> => {
  const { status, body } = await ask(who, method, { ...params, limit: "100" });

  expect(status).toBe(200);
  expect(body["cursor"]).toBeUndefined();

  return body[key] as unknown[];
};

describe("the moderation queue and its histories, paged", () => {
  beforeAll(async () => {
    sandbox = await startSandbox({ accounts: ["alice", "bob"] });
    [alice, bob] = ["alice", "bob"].map((name) => sandbox.accounts[name]!) as [
      Account,
      Account
    ];
    group = await makeGroup(sandbox, "alice", "paged");
    await admit(sandbox, alice, group.did, [bob]);

    const members = membersOf(group.did);

    records = Array.from({ length: 5 }, () =>
      recordIn(members, bob.did, "com.example.note", TID.now())
    );

    // Five subjects made at the same moment, and five events on a sixth, bob's account.
    const written = await writeAs(sandbox, alice, group.did, members, [
      ...records.map((uri) => create(LABEL, TID.now(), labelOn(uri, "!hide"))),
      ...records.map(() => create(LABEL, TID.now(), labelOn(bob.did, "!hide")))
    ]);

    if (written.status !== 200) {
      throw new Error(`the labels refused: ${JSON.stringify(written.body)}`);
    }
  }, 240_000);

  afterAll(async () => {
    await sandbox.dispose();
  });

  describe("the queue, a page at a time (mod.querySubjects)", () => {
    it.each(["oldest", "newest", "updated"])(
      "pages through every subject once, in the order %s asks, past subjects made at the same moment",
      async (sort) => {
        const all = await whole(alice, "querySubjects", "subjects", { sort });
        const read = await pages(alice, "querySubjects", "subjects", {
          sort,
          limit: "2"
        });

        expect(all).toHaveLength(6);
        // Three full pages, each with a cursor, as a full page may have more after it; the fourth, empty, has none.
        expect(read.map((page) => page.length)).toEqual([2, 2, 2, 0]);
        expect(read.flat()).toEqual(all);
      }
    );

    it("ends on a page shorter than the limit, giving no cursor", async () => {
      const read = await pages(alice, "querySubjects", "subjects", {
        limit: "4"
      });

      expect(read.map((page) => page.length)).toEqual([4, 2]);
    });

    it("refuses a cursor it never gave", async () => {
      for (const cursor of ["nonsense", "1e3:x", ":at:space/x"]) {
        // oxlint-disable-next-line eslint/no-await-in-loop -- each in turn
        await expect(
          ask(alice, "querySubjects", { cursor })
        ).resolves.toMatchObject({
          status: 400,
          body: { error: "InvalidCursor" }
        });
      }
    });
  });

  describe("a subject's history, a page at a time (mod.querySubjectHistory)", () => {
    it.each(["newest", "oldest"])(
      "pages through every event once, the %s first",
      async (sort) => {
        const params = { subject: bob.did, sort };
        const all = await whole(alice, "querySubjectHistory", "events", params);
        const read = await pages(alice, "querySubjectHistory", "events", {
          ...params,
          limit: "2"
        });

        expect(all).toHaveLength(5);
        expect(read.map((page) => page.length)).toEqual([2, 2, 1]);
        expect(read.flat()).toEqual(all);
      }
    );

    it("refuses a cursor it never gave", async () => {
      await expect(
        ask(alice, "querySubjectHistory", { subject: bob.did, cursor: "x" })
      ).resolves.toMatchObject({
        status: 400,
        body: { error: "InvalidCursor" }
      });
    });
  });

  describe("someone's own history, a page at a time (mod.querySelfHistory)", () => {
    it.each(["newest", "oldest"])(
      "pages through everything done to them once, across their account and records, the %s first",
      async (sort) => {
        const all = await whole(bob, "querySelfHistory", "events", { sort });
        const read = await pages(bob, "querySelfHistory", "events", {
          sort,
          limit: "3"
        });

        expect(all).toHaveLength(10);
        expect(read.map((page) => page.length)).toEqual([3, 3, 3, 1]);
        expect(read.flat()).toEqual(all);
        // Each of his subjects among them.
        expect(
          new Set(
            read.flat().map((event) => (event as { subject: string }).subject)
          )
        ).toEqual(new Set([bob.did, ...records]));
      }
    );

    it("refuses a cursor it never gave", async () => {
      await expect(
        ask(bob, "querySelfHistory", { cursor: "12.5" })
      ).resolves.toMatchObject({
        status: 400,
        body: { error: "InvalidCursor" }
      });
    });
  });
});
