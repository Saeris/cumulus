import * as TID from "@atcute/tid";
import type { Account } from "@saeris/terrarium";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import { serviceAuth, startSandbox, type Sandbox } from "./sandbox";
import {
  admit,
  call,
  create,
  LABEL,
  labelOn,
  makeGroup,
  manage,
  membersOf,
  metaOf,
  recordIn,
  remove,
  session,
  spaceOf,
  update,
  writeAs,
  writeOwn,
  type Answer,
  type Group
} from "./spec/groups";

/**
 * `org.atgrp.internal.listSpaceRecords`, the reference host's own method: every record of a group's space, whoever wrote it and wherever their repo is, from one question to the host. An app that asks it shows the space without reading each member's repo itself, so what it answers must be what those repos hold, to nobody the space does not let read, and nothing the group has taken down.
 */

const LXM = "org.atgrp.internal.listSpaceRecords";
const NOTE = "com.example.note";

let sandbox: Sandbox;
let alice: Account;
/** A member whose PDS is Cirrus. */
let bob: Account;
/** A member whose PDS is the reference. */
let rita: Account;
/** In no group. */
let carol: Account;
let group: Group;

/** One record, as the method lists it. */
interface Listed {
  readonly uri: string;
  readonly cid: string;
  readonly repo: string;
  readonly value: { readonly text?: string };
  readonly createdAt: string;
}

/** The method asked by `who` of `space`, one of the group's. */
const list = async (
  who: Account,
  space: string,
  params: Record<string, string> = {}
): Promise<Answer> =>
  call(sandbox, who, LXM, { params: { group: group.did, space, ...params } });

const listed = async (
  who: Account,
  space: string,
  params: Record<string, string> = {}
): Promise<Listed[]> => {
  const { status, body } = await list(who, space, params);

  expect(body).toMatchObject({ records: expect.any(Array) });
  expect(status).toBe(200);

  return body["records"] as Listed[];
};

/** The texts of the notes `who` is listed in `space`, in the order they are listed. */
const texts = async (
  who: Account,
  space: string,
  params: Record<string, string> = {}
): Promise<(string | undefined)[]> =>
  (await listed(who, space, { collection: NOTE, ...params })).map(
    ({ value }) => value.text
  );

const ok = ({ status, body }: Answer): Record<string, unknown> => {
  expect(body).not.toHaveProperty("error");
  expect(status).toBe(200);

  return body;
};

/** A space of the group's of its own for a test, which its members read and write in. */
const makeSpace = async (
  skey: string,
  policy: Record<string, unknown> = {}
): Promise<string> => {
  const space = spaceOf(group.did, "com.example.forum", skey);

  ok(
    await manage(
      sandbox,
      alice,
      group.did,
      space,
      "com.atproto.space.createSpace",
      {
        spaceType: "com.example.forum",
        skey,
        policy: {
          $type: "org.atgrp.policy",
          grants: [
            { role: "member", read: true, write: true },
            {
              role: "admin",
              read: true,
              permissions: ["space:com.example.forum?collection=*"]
            }
          ],
          ...policy
        }
      }
    )
  );

  return space;
};

/** `who` writes a note of their own in `space`, at their own PDS. */
const note = async (
  who: Account,
  space: string,
  rkey: string,
  text: string,
  extra: Record<string, unknown> = {}
): Promise<void> => {
  ok(await writeOwn(sandbox, who, space, NOTE, rkey, { text, ...extra }));
};

/** The group writes in `space`, as alice's app does. */
const asGroup = async (
  space: string,
  writes: readonly Record<string, unknown>[]
): Promise<void> => {
  ok(await writeAs(sandbox, alice, group.did, space, writes));
};

describe(
  "every record of a group's space, listed by the host",
  { timeout: 60_000 },
  () => {
    beforeAll(async () => {
      sandbox = await startSandbox({
        accounts: ["alice", "bob", "carol"],
        reference: ["rita"]
      });
      alice = sandbox.accounts["alice"]!;
      bob = sandbox.accounts["bob"]!;
      carol = sandbox.accounts["carol"]!;
      rita = sandbox.accounts["rita"]!;
      group = await makeGroup(sandbox, "alice", "index");
      await admit(sandbox, alice, group.did, [bob, rita]);
    }, 180_000);

    afterAll(async () => {
      await sandbox?.dispose();
    });

    it("lists what the group and each member wrote, from their own PDSes on either engine, newest first, and follows each change to it", async () => {
      const space = await makeSpace("everyone");

      await note(bob, space, "one", "bob's first");
      await expect(texts(rita, space)).resolves.toEqual(["bob's first"]);
      await note(rita, space, "one", "rita's");
      await expect(texts(bob, space)).resolves.toEqual([
        "rita's",
        "bob's first"
      ]);
      await asGroup(space, [create(NOTE, "one", { text: "the group's" })]);
      await note(bob, space, "two", "bob's second");

      const all = await listed(rita, space, { collection: NOTE });

      expect(all.map(({ value }) => value.text)).toEqual([
        "bob's second",
        "the group's",
        "rita's",
        "bob's first"
      ]);
      expect(all[2]).toMatchObject({
        uri: recordIn(space, rita.did, NOTE, "one"),
        repo: rita.did,
        cid: expect.stringMatching(/^bafyrei/u),
        value: { $type: NOTE, text: "rita's" }
      });

      // One written again is the newest, being another record; one deleted is gone; one left alone keeps when it first came, though its repo has been read again since.
      await note(bob, space, "one", "bob's first, edited");
      ok(
        await writeAs(sandbox, alice, group.did, space, [
          update(NOTE, "one", { text: "the group's, edited" })
        ])
      );
      await sandbox.terrarium.fetch(
        new Request(`${rita.endpoint}/xrpc/com.atproto.space.deleteRecord`, {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${await session(sandbox, rita)}`
          },
          body: JSON.stringify({
            repo: rita.did,
            space,
            collection: NOTE,
            rkey: "one"
          })
        })
      );

      const after = await listed(rita, space, { collection: NOTE });

      expect(after.map(({ value }) => value.text)).toEqual([
        "the group's, edited",
        "bob's first, edited",
        "bob's second"
      ]);
      expect(after[2]).toEqual(all[0]);

      await asGroup(space, [remove(NOTE, "one")]);
      await expect(texts(rita, space)).resolves.toEqual([
        "bob's first, edited",
        "bob's second"
      ]);
    });

    it("answers nobody the space does not let read, nor anyone signed out, a space open to anyone included", async () => {
      const closed = await makeSpace("closed");
      const open = await makeSpace("open", { publicRead: true });

      await note(bob, closed, "one", "for members");
      await note(bob, open, "one", "for anyone");

      await expect(list(carol, closed)).resolves.toMatchObject({
        status: 401,
        body: { error: "NotAuthorized" }
      });
      await expect(texts(carol, open)).resolves.toEqual(["for anyone"]);

      const signedOut = await sandbox.fetch(
        `/xrpc/${LXM}?${new URLSearchParams({ group: group.did, space: open }).toString()}`
      );

      expect(signedOut.status).toBe(401);
      await expect(signedOut.json()).resolves.toMatchObject({
        error: "AuthMissing"
      });
    });

    it("pages through one collection or all of them, picks out the records with a field, and finds one by its URI", async () => {
      const space = await makeSpace("paged");

      await asGroup(space, [
        ...Array.from({ length: 5 }, (_, n) =>
          create(NOTE, `n${String(n)}`, {
            text: `note ${String(n)}`,
            likes: n,
            subject: { uri: `at://s/${String(n % 2)}` }
          })
        ),
        create("com.example.other", "x", { text: "other" })
      ]);

      // Every collection, the space's published policy among them.
      expect(
        new Set((await listed(bob, space)).map(({ uri }) => uri.split("/")[5]))
      ).toEqual(
        new Set([NOTE, "com.example.other", "com.atproto.space.policy"])
      );

      const read: (string | undefined)[][] = [];
      let cursor: string | undefined;

      do {
        // oxlint-disable-next-line eslint/no-await-in-loop -- each page after the one before, by its cursor
        const { body } = await list(bob, space, {
          collection: NOTE,
          limit: "2",
          ...(cursor !== undefined && { cursor })
        });

        read.push((body["records"] as Listed[]).map(({ value }) => value.text));
        cursor = body["cursor"] as string | undefined;
      } while (cursor !== undefined);

      expect(read).toEqual([
        ["note 4", "note 3"],
        ["note 2", "note 1"],
        ["note 0"]
      ]);

      // A page of what matches is filled past what doesn't, and a value that is no text is compared as JSON.
      await expect(
        texts(bob, space, {
          field: "subject.uri",
          equals: "at://s/0",
          limit: "2"
        })
      ).resolves.toEqual(["note 4", "note 2"]);
      await expect(
        texts(bob, space, { field: "likes", equals: "3" })
      ).resolves.toEqual(["note 3"]);
      await expect(
        list(bob, space, { field: "subject.uri.length", equals: "8" })
      ).resolves.toEqual({ status: 200, body: { records: [] } });

      await expect(
        texts(bob, space, { uri: recordIn(space, group.did, NOTE, "n3") })
      ).resolves.toEqual(["note 3"]);
      await expect(
        texts(bob, space, { uri: recordIn(space, group.did, NOTE, "n9") })
      ).resolves.toEqual([]);
    });

    it("refuses what is no space of the group's, no record of the space, or no page of it, by the names its lexicon gives", async () => {
      const space = await makeSpace("refusals");
      const refusals = await Promise.all(
        [
          { space: spaceOf(group.did, "com.example.forum", "never-made") },
          { space: spaceOf(bob.did, "com.example.forum", "refusals") },
          { space: "nope" },
          { group: bob.did },
          { uri: recordIn(metaOf(group.did), group.did, NOTE, "one") },
          { cursor: "x" },
          { limit: "101" }
        ].map(async (params) => {
          const { status, body } = await list(alice, space, params);

          return [status, body["error"]];
        })
      );

      expect(refusals).toEqual([
        [400, "NotFound"],
        [400, "NotFound"],
        [400, "NotFound"],
        [400, "NotFound"],
        [400, "NotFound"],
        [400, "InvalidRequest"],
        [400, "InvalidRequest"]
      ]);
    });

    it("lists nothing the group has taken down: a record, the version of it named, or everything an account wrote, until the label goes or lapses", async () => {
      const space = await makeSpace("moderated");
      const members = membersOf(group.did);
      // A label is kept at a TID.
      const KEYS = {
        ride: TID.now(),
        hidden: TID.now(),
        lapsed: TID.now(),
        before: TID.now(),
        now: TID.now(),
        bob: TID.now()
      };
      const ride = recordIn(space, bob.did, NOTE, "ride");
      const picnic = recordIn(space, bob.did, NOTE, "picnic");
      const versioned = async (): Promise<string> =>
        (await listed(bob, space, { uri: picnic }))[0]!.cid;

      await note(bob, space, "picnic", "picnic");
      await note(bob, space, "ride", "ride");
      await note(rita, space, "one", "rita's");

      const first = await versioned();

      await asGroup(space, [
        create(LABEL, KEYS.ride, labelOn(ride, "!takedown"))
      ]);
      await expect(texts(rita, space)).resolves.toEqual(["rita's", "picnic"]);
      await expect(listed(alice, space, { uri: ride })).resolves.toEqual([]);

      // No other label takes anything down: another value, one lapsed, one on a version it is no more, or a member's own.
      await note(bob, space, "picnic", "picnic, moved");
      await asGroup(space, [
        create(LABEL, KEYS.hidden, labelOn(picnic, "!hide")),
        create(
          LABEL,
          KEYS.lapsed,
          labelOn(picnic, "!takedown", { exp: "2000-01-01T00:00:00Z" })
        ),
        create(LABEL, KEYS.before, labelOn(picnic, "!takedown", { cid: first }))
      ]);
      ok(
        await writeOwn(
          sandbox,
          rita,
          space,
          LABEL,
          "3mzjdd6rnfise",
          labelOn(picnic, "!takedown")
        )
      );
      await expect(texts(rita, space)).resolves.toEqual([
        "picnic, moved",
        "rita's"
      ]);
      await asGroup(space, [
        create(
          LABEL,
          KEYS.now,
          labelOn(picnic, "!takedown", { cid: await versioned() })
        )
      ]);
      await expect(texts(rita, space)).resolves.toEqual(["rita's"]);

      // The labels deleted, both are back; the account's, in the members space, takes all they wrote out of every space.
      await asGroup(space, [remove(LABEL, KEYS.ride), remove(LABEL, KEYS.now)]);
      await expect(texts(rita, space)).resolves.toEqual([
        "picnic, moved",
        "rita's",
        "ride"
      ]);
      await asGroup(members, [
        create(LABEL, KEYS.bob, labelOn(bob.did, "!takedown"))
      ]);
      await expect(texts(rita, space)).resolves.toEqual(["rita's"]);
      await asGroup(members, [remove(LABEL, KEYS.bob)]);
    });

    it("lists the rest of a space while one writer's PDS doesn't serve their repo, and theirs once it does", async () => {
      const space = await makeSpace("unreachable");
      const refusing = new Set(["getRepo", "listRepoOps"]);

      sandbox.intercept = (request) => {
        const { hostname, pathname } = new URL(request.url);

        return hostname === new URL(bob.endpoint).hostname &&
          refusing.has(pathname.split(".").pop() ?? "")
          ? new Response("{}", { status: 500 })
          : undefined;
      };

      try {
        await note(bob, space, "one", "bob's");
        await note(rita, space, "one", "rita's");
        await expect(texts(rita, space)).resolves.toEqual(["rita's"]);
      } finally {
        sandbox.intercept = undefined;
      }

      await expect(texts(rita, space)).resolves.toEqual(["bob's", "rita's"]);
    });

    it("forgets what someone put out wrote, even while it was being read, and what a space ended held", async () => {
      const space = await makeSpace("leaving");
      const { promise: held, resolve: letGo } =
        Promise.withResolvers<undefined>();
      const { promise: asked, resolve: reached } =
        Promise.withResolvers<undefined>();

      await note(rita, space, "one", "rita's");

      // Bob's PDS holds the read of his repo until he has been put out.
      sandbox.intercept = async (request) => {
        if (
          request.url.includes("getRepo") &&
          request.url.includes("leaving")
        ) {
          reached(undefined);
          await held;
        }

        return undefined;
      };

      try {
        await note(bob, space, "one", "bob's");
        await asked;
        await asGroup(membersOf(group.did), [
          remove("org.atgrp.membership", bob.did)
        ]);
      } finally {
        letGo(undefined);
        sandbox.intercept = undefined;
      }

      await expect(texts(rita, space)).resolves.toEqual(["rita's"]);
      await expect(list(bob, space)).resolves.toMatchObject({
        status: 401,
        body: { error: "NotAuthorized" }
      });

      ok(
        await manage(
          sandbox,
          alice,
          group.did,
          space,
          "com.atproto.space.deleteSpace",
          { space }
        )
      );
      await makeSpace("leaving");
      await expect(texts(alice, space)).resolves.toEqual([]);
      await admit(sandbox, alice, group.did, [bob]);
    });

    it("ends a page early rather than answer more than crosses from the group's object at once, losing no record", async () => {
      const space = await makeSpace("large");

      for (let n = 0; n < 12; n += 1) {
        // oxlint-disable-next-line eslint/no-await-in-loop -- each as large as a call may carry
        await asGroup(space, [
          create(NOTE, `n${String(n)}`, {
            text: `${String(n)} ${"x".repeat(900_000)}`
          })
        ]);
      }

      const first = await list(bob, space, { collection: NOTE });
      const records = first.body["records"] as Listed[];
      const rest = await texts(bob, space, {
        cursor: String(first.body["cursor"])
      });

      expect(records.length).toBeLessThan(12);
      expect(
        [...records.map(({ value }) => value.text), ...rest].map(
          (text) => text?.split(" ")[0]
        )
      ).toEqual(Array.from({ length: 12 }, (_, n) => String(11 - n)));
    });

    it("asks only the PDS of whoever wrote when a member writes, however many others it could not read", async () => {
      const space = await makeSpace("asking");
      const asked: string[] = [];

      sandbox.intercept = (request) => {
        const { hostname, pathname } = new URL(request.url);

        if (!/\.(?:getRepo|listRepoOps)$/u.test(pathname)) {
          return undefined;
        }

        asked.push(hostname);

        return hostname === new URL(bob.endpoint).hostname
          ? new Response("{}", { status: 500 })
          : undefined;
      };

      try {
        await note(bob, space, "one", "bob's");
        await expect.poll(() => asked.length).toBeGreaterThan(0);
        asked.length = 0;
        await note(rita, space, "one", "rita's");
        await expect.poll(() => asked.length).toBeGreaterThan(0);
        expect(new Set(asked)).toEqual(
          new Set([new URL(rita.endpoint).hostname])
        );
      } finally {
        sandbox.intercept = undefined;
      }
    });

    it("takes no service auth signed for another method", async () => {
      const response = await sandbox.fetch(
        `/xrpc/${LXM}?${new URLSearchParams({ group: group.did, space: metaOf(group.did) }).toString()}`,
        {
          headers: {
            authorization: `Bearer ${await serviceAuth(sandbox, alice, "org.atgrp.internal.getGroup")}`
          }
        }
      );

      expect(response.status).toBe(401);
    });
  }
);
