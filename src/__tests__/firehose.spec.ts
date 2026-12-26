import { fromUint8Array as readCar } from "@atcute/car";
import { fromUint8Array as readRepo } from "@atcute/repo";
import {
  encode,
  fromBytes,
  type Bytes,
  type CidLink,
  decode
} from "@atcute/cbor";
import * as CID from "@atcute/cid";
import { getPublicKeyFromDidController, verifySig } from "@atcute/crypto";
import {
  getAtprotoVerificationMaterial,
  type DidDocument
} from "@atcute/identity";
import {
  MemoryBlockStore,
  NodeStore,
  NodeWrangler,
  OverlayBlockStore,
  ReadonlyMemoryBlockStore
} from "@atcute/mst";
import * as TID from "@atcute/tid";
import {
  readCarWithRoot,
  verifyProofs,
  verifyRecords,
  verifyRepoCar
} from "@atproto/repo";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import type { Committed } from "../repo/engine";
import type { Write } from "../repo/records";
import {
  createGroup,
  HANDLE_DOMAIN,
  startSandbox,
  subscribe,
  type Frame,
  type Sandbox
} from "./sandbox";

/**
 * The firehose is how relays and every app following the network learn what a group did, so it must carry each event once, in order, resumable from any cursor, and each `#commit` must be checkable on its own (sync 1.1): signed by the group's key, holding every block a reader needs to undo it and arrive at the repo before it. A reader that can't check one marks the host desynchronised and stops trusting it. Every commit, `createGroup`'s and the write path's, goes through the same commit and hand-over, so the write path is checked here through what the firehose carries of it.
 */

interface CommitBody {
  repo: string;
  commit: CidLink;
  rev: string;
  since: string | null;
  blocks: Bytes;
  ops: {
    action: string;
    path: string;
    cid: CidLink | null;
    prev?: CidLink;
  }[];
  prevData?: CidLink;
}

let sandbox: Sandbox;
let did: string;
let doc: DidDocument;

/** The write path, as the host's own methods reach it: the group's object. */
const write = async (writes: Write[]): Promise<Committed> =>
  sandbox.call<Committed>("GROUP", did, "write", writes);

/**
 * Checks a `#commit` as a sync 1.1 reader does, with its blocks alone: its commit signed by the group's key, and its ops undone, in reverse, from its tree back to `prevData`. A block missing from the CAR fails the undoing.
 */
const check = async (
  body: CommitBody,
  document = doc
): Promise<{ data: string }> => {
  const blocks = new Map<string, Uint8Array<ArrayBuffer>>();
  const car = readCar(fromBytes(body.blocks));

  for (const { cid, bytes } of car) {
    blocks.set(CID.toString(cid), new Uint8Array(bytes));
  }

  expect(car.roots.map(({ $link }) => $link)).toEqual([body.commit.$link]);

  const { sig, ...unsigned } = decode(blocks.get(body.commit.$link)!) as {
    sig: Bytes;
    data: CidLink;
    rev: string;
    did: string;
  };
  const key = getPublicKeyFromDidController(
    getAtprotoVerificationMaterial(document)!
  );

  expect(unsigned).toMatchObject({ did: body.repo, rev: body.rev, version: 3 });
  await expect(
    verifySig(key, new Uint8Array(fromBytes(sig)), encode(unsigned))
  ).resolves.toBe(true);

  const wrangler = new NodeWrangler(
    new NodeStore(
      new OverlayBlockStore(
        new MemoryBlockStore(),
        new ReadonlyMemoryBlockStore(blocks)
      )
    )
  );
  let root = unsigned.data.$link;

  for (const op of body.ops.toReversed()) {
    const undoing =
      op.action === "create"
        ? wrangler.deleteRecord(root, op.path)
        : wrangler.putRecord(root, op.path, op.prev!);

    // oxlint-disable-next-line eslint/no-await-in-loop -- each op is undone on the tree the one after it left
    root = await undoing;
  }

  if (body.prevData !== undefined) {
    expect(root).toBe(body.prevData.$link);
  }

  // Each record put is in the CAR, as a reader takes it from there.
  for (const op of body.ops) {
    if (op.cid !== null) {
      expect(blocks.has(op.cid.$link)).toBe(true);
    }
  }

  return { data: unsigned.data.$link };
};

/** The next `count` frames. */
const frames = async (
  subscription: Awaited<ReturnType<typeof subscribe>>,
  count: number
): Promise<Frame[]> => {
  const read: Frame[] = [];

  while (read.length < count) {
    // oxlint-disable-next-line eslint/no-await-in-loop -- frames are read in the order they come
    read.push(await subscription.next());
  }

  return read;
};

/** A record of a collection the host has no lexicon of, so these ask the write path alone, not what a lexicon says a record is. */
const note = (title: string): Record<string, unknown> => ({
  $type: "com.example.note",
  title,
  createdAt: "2026-11-03T00:00:00.000Z"
});

/** A page of the group's notes, one at a time. */
const page = async (
  query: string
): Promise<{ records: { uri: string }[]; cursor?: string }> =>
  (
    await sandbox.fetch(
      `/xrpc/com.atproto.repo.listRecords?repo=${did}&collection=com.example.note&limit=1${query}`
    )
  ).json<{ records: { uri: string }[]; cursor?: string }>();

/** An event as a group's outbox holds it. */
const pending = (
  id: number
): { id: number; kind: "#identity"; body: Uint8Array } => ({
  id,
  kind: "#identity",
  body: encode({
    did: "did:plc:handedoveraaaaaaaaaaaaa",
    time: new Date(id).toISOString()
  })
});

describe("the host's commits", () => {
  beforeAll(async () => {
    sandbox = await startSandbox({ accounts: ["alice", "bob"] });

    const response = await createGroup(sandbox, sandbox.accounts["alice"]!, {
      handle: `riders${HANDLE_DOMAIN}`,
      displayName: "Riders"
    });

    ({ did } = await response.json<{ did: string }>());
    doc = await (
      await sandbox.terrarium.fetch(new Request(`https://plc.directory/${did}`))
    ).json<DidDocument>();
  }, 120_000);

  afterAll(async () => {
    await sandbox.dispose();
  });

  describe("the firehose", () => {
    it("carries a group's making, in order: its identity, its account, its first commit, its declaration", async () => {
      const subscription = await subscribe(sandbox, "?cursor=0");
      const read = await frames(subscription, 4);
      const [identity, account, first, declared] = read as [
        Frame,
        Frame,
        Frame,
        Frame
      ];

      subscription.close();
      expect(read.map(({ header, body }) => [header, body["seq"]])).toEqual([
        [{ op: 1, t: "#identity" }, 1],
        [{ op: 1, t: "#account" }, 2],
        [{ op: 1, t: "#commit" }, 3],
        [{ op: 1, t: "#commit" }, 4]
      ]);
      expect(identity.body).toMatchObject({
        did,
        handle: `riders${HANDLE_DOMAIN}`
      });
      expect(account.body).toMatchObject({ did, active: true });

      // Its first commit: an empty repo, nothing before it.
      const genesis = first.body as unknown as CommitBody;

      expect(genesis).toMatchObject({
        repo: did,
        since: null,
        ops: [],
        rebase: false,
        tooBig: false
      });
      expect(genesis.prevData).toBeUndefined();

      const { data } = await check(genesis);
      const declaration = declared.body as unknown as CommitBody;

      expect(declaration.since).toBe(genesis.rev);
      expect(declaration.prevData?.$link).toBe(data);
      expect(declaration.ops).toEqual([
        expect.objectContaining({
          action: "create",
          path: "org.atgrp.declaration/self"
        })
      ]);
      await check(declaration);
    });

    it("resumes after any cursor, with what came after it", async () => {
      const subscription = await subscribe(sandbox, "?cursor=2");
      const [next] = await frames(subscription, 1);

      subscription.close();
      expect(next).toMatchObject({
        header: { t: "#commit" },
        body: { seq: 3, repo: did }
      });
    });

    it("refuses a cursor past its last event", async () => {
      const subscription = await subscribe(sandbox, "?cursor=999999");
      const [refused] = await frames(subscription, 1);

      expect(refused).toEqual({
        header: { op: -1 },
        body: { error: "FutureCursor", message: "Cursor in the future." }
      });
      await expect(subscription.closed).resolves.toEqual({
        code: 1008,
        reason: "FutureCursor"
      });
    });

    it("refuses a cursor that is no number as it refuses any, in a frame a reader of frames can read", async () => {
      const subscription = await subscribe(sandbox, "?cursor=x");

      await expect(subscription.next()).resolves.toMatchObject({
        header: { op: -1 },
        body: { error: "InvalidRequest" }
      });
      await expect(subscription.closed).resolves.toEqual({
        code: 1008,
        reason: "InvalidRequest"
      });
    });

    it("lets go a reader who sends more than a reader has to say", async () => {
      const subscription = await subscribe(sandbox);

      subscription.send("x".repeat(64 * 1024));
      await expect(subscription.quiet(200)).resolves.toBe(true);
      subscription.send("x".repeat(64 * 1024 + 1));
      await expect(subscription.closed).resolves.toMatchObject({ code: 1009 });
    });

    it("sends a reader with no cursor each event from now as it is made, and nothing before", async () => {
      const subscription = await subscribe(sandbox);

      await expect(subscription.quiet(300)).resolves.toBe(true);

      const response = await createGroup(sandbox, sandbox.accounts["bob"]!, {
        handle: `cyclists${HANDLE_DOMAIN}`,
        displayName: "Cyclists"
      });
      const { did: cyclists } = await response.json<{ did: string }>();
      const made = await frames(subscription, 4);

      subscription.close();
      expect(
        made.map(({ header, body }) => [
          header.t,
          body["seq"],
          body["did"] ?? body["repo"]
        ])
      ).toEqual([
        ["#identity", 5, cyclists],
        ["#account", 6, cyclists],
        ["#commit", 7, cyclists],
        ["#commit", 8, cyclists]
      ]);
    });
  });

  describe("the write path", () => {
    it("makes each batch one signed commit, its ops on the firehose, each undoable to the repo before it", async () => {
      const subscription = await subscribe(sandbox);
      const first = await write([
        {
          action: "create",
          collection: "com.example.note",
          rkey: "a",
          value: note("Ride safe")
        },
        {
          action: "create",
          collection: "com.example.note",
          rkey: "b",
          value: note("Be kind")
        },
        {
          action: "put",
          collection: "com.example.note",
          rkey: "c",
          value: note("No spam")
        }
      ]);
      const second = await write([
        {
          action: "put",
          collection: "com.example.note",
          rkey: "b",
          value: note("Be kinder")
        },
        { action: "delete", collection: "com.example.note", rkey: "c" },
        // Made and taken back in one batch: the record never shows, but its op does.
        {
          action: "create",
          collection: "com.example.note",
          rkey: "d",
          value: note("Brief")
        },
        { action: "delete", collection: "com.example.note", rkey: "d" }
      ]);
      const [one, two] = await frames(subscription, 2);

      subscription.close();
      // Each commit's revision after the one before.
      expect(TID.parse(second.rev).timestamp).toBeGreaterThan(
        TID.parse(first.rev).timestamp
      );
      expect(first.ops.map(({ action, path }) => `${action} ${path}`)).toEqual([
        "create com.example.note/a",
        "create com.example.note/b",
        // A put where there is none is a create.
        "create com.example.note/c"
      ]);

      const before = one!.body as unknown as CommitBody;
      const after = two!.body as unknown as CommitBody;

      expect(before.commit.$link).toBe(first.cid);
      expect(after).toMatchObject({
        commit: { $link: second.cid },
        since: first.rev
      });
      expect(
        after.ops.map(({ action, path, prev }) => [
          action,
          path,
          prev !== undefined
        ])
      ).toEqual([
        // A put where there is one is an update, and an update or a delete names what it replaced.
        ["update", "com.example.note/b", true],
        ["delete", "com.example.note/c", true],
        ["create", "com.example.note/d", false],
        ["delete", "com.example.note/d", true]
      ]);

      const { data } = await check(before);

      expect(after.prevData?.$link).toBe(data);
      await check(after);

      const listed = await (
        await sandbox.fetch(
          `/xrpc/com.atproto.repo.listRecords?repo=${did}&collection=com.example.note`
        )
      ).json<{ records: { uri: string; value: { title: string } }[] }>();

      // Newest first, as a PDS lists them.
      expect(
        listed.records.map(({ uri, value }) => [
          uri.split("/").at(-1),
          value.title
        ])
      ).toEqual([
        ["b", "Be kinder"],
        ["a", "Ride safe"]
      ]);
    });

    it("pages a collection by its cursor, either way", async () => {
      const newest = await page("");
      const older = await page(`&cursor=${newest.cursor!}`);
      const oldest = await page("&reverse=true");

      expect(newest.records[0]?.uri).toMatch(/\/b$/u);
      expect(older.records[0]?.uri).toMatch(/\/a$/u);
      expect(oldest.records[0]?.uri).toMatch(/\/a$/u);
    });

    it("makes no commit for a put of the record already there", async () => {
      const subscription = await subscribe(sandbox);
      const before = await (
        await sandbox.fetch(`/xrpc/com.atproto.sync.getLatestCommit?did=${did}`)
      ).json<{
        cid: string;
      }>();
      const unchanged = await write([
        {
          action: "put",
          collection: "com.example.note",
          rkey: "a",
          value: note("Ride safe")
        }
      ]);

      expect(unchanged).toEqual({
        cid: before.cid,
        rev: expect.any(String),
        ops: []
      });
      await expect(subscription.quiet(300)).resolves.toBe(true);
      subscription.close();
    });

    it.each([
      [
        "a create where there is a record",
        [
          {
            action: "create",
            collection: "com.example.note",
            rkey: "a",
            value: note("Twice")
          }
        ],
        "there is a record already at com.example.note/a"
      ],
      [
        "an update where there is none",
        [
          {
            action: "update",
            collection: "com.example.note",
            rkey: "zz",
            value: note("Nowhere")
          }
        ],
        "there is no record at com.example.note/zz"
      ],
      [
        "a delete where there is none",
        [{ action: "delete", collection: "com.example.note", rkey: "zz" }],
        "there is no record at com.example.note/zz"
      ],
      [
        "a record of another collection's $type",
        [
          {
            action: "create",
            collection: "com.example.note",
            rkey: "e",
            value: { $type: "org.atgrp.about" }
          }
        ],
        "a record in com.example.note has $type com.example.note"
      ],
      [
        "a number atproto's data model doesn't hold",
        [
          {
            action: "create",
            collection: "com.example.note",
            rkey: "e",
            value: { ...note("Pi"), order: 3.14 }
          }
        ],
        "Input/record/order is a number atproto's data model doesn't hold: integers only"
      ],
      [
        "a path that isn't a record's",
        [
          {
            action: "create",
            collection: "not a collection",
            rkey: "e",
            value: note("Lost")
          }
        ],
        "not a collection/e is not a record's path"
      ],
      [
        "more writes than one commit may hold",
        Array.from({ length: 201 }, (_, index) => ({
          action: "create",
          collection: "com.example.note",
          rkey: `r${String(index)}`,
          value: note("Many")
        })),
        "a commit is 1 to 200 writes"
      ]
    ])(
      "refuses %s, and commits nothing of the batch",
      async (_why, writes, message) => {
        const before = await (
          await sandbox.fetch(
            `/xrpc/com.atproto.sync.getLatestCommit?did=${did}`
          )
        ).json<{
          cid: string;
        }>();

        await expect(write(writes as Write[])).rejects.toThrow(message);

        const after = await (
          await sandbox.fetch(
            `/xrpc/com.atproto.sync.getLatestCommit?did=${did}`
          )
        ).json<{
          cid: string;
        }>();

        expect(after.cid).toBe(before.cid);
      }
    );
    it("is checked as atproto's own implementation checks a repo: the whole repo, a record's proof, and each commit's ops", async () => {
      // An implementation of another family than the engine's (`@atproto/repo`, where the engine is on `@atcute/mst`): what it accepts, any relay does.
      const signingKey = `did:key:${getAtprotoVerificationMaterial(doc)!.publicKeyMultibase}`;
      const subscription = await subscribe(sandbox);
      const committed = await write([
        {
          action: "create",
          collection: "com.example.proof",
          rkey: "checked",
          value: { ...note("Checked"), $type: "com.example.proof" }
        },
        {
          action: "create",
          collection: "com.example.proof",
          rkey: "gone",
          value: { ...note("Gone"), $type: "com.example.proof" }
        },
        { action: "delete", collection: "com.example.proof", rkey: "gone" }
      ]);
      const [frame] = await frames(subscription, 1);

      subscription.close();

      const body = frame!.body as unknown as CommitBody;
      const blocks = new Uint8Array(fromBytes(body.blocks));
      const { blocks: held } = await readCarWithRoot(blocks);
      const cidOf = (link: string) =>
        [...held.keys()].find((cid) => cid.toString() === link) ?? null;
      // What the commit leaves at each path it touched: the last op's record there, or none.
      const after = new Map(body.ops.map(({ path, cid }) => [path, cid]));
      const { verified, unverified } = await verifyProofs(
        blocks,
        [...after].map(([path, cid]) => {
          const [collection = "", rkey = ""] = path.split("/");

          return {
            collection,
            rkey,
            cid: cid === null ? null : cidOf(cid.$link)
          };
        }),
        did,
        signingKey
      );

      expect(body.rev).toBe(committed.rev);
      expect(unverified).toEqual([]);
      // Its records proven there, and the one it took back proven absent.
      expect(verified.map(({ rkey, cid }) => [rkey, cid === null])).toEqual([
        ["checked", false],
        ["gone", true]
      ]);

      const repo = new Uint8Array(
        await (
          await sandbox.fetch(`/xrpc/com.atproto.sync.getRepo?did=${did}`)
        ).arrayBuffer()
      );
      const whole = await verifyRepoCar(repo, did, signingKey);

      expect(whole.commit.rev).toBe(committed.rev);
      expect(
        whole.creates.map(({ collection, rkey }) => `${collection}/${rkey}`)
      ).toContain("com.example.proof/checked");

      const proof = new Uint8Array(
        await (
          await sandbox.fetch(
            `/xrpc/com.atproto.sync.getRecord?did=${did}&collection=com.example.proof&rkey=checked`
          )
        ).arrayBuffer()
      );

      await expect(verifyRecords(proof, did, signingKey)).resolves.toEqual([
        expect.objectContaining({
          collection: "com.example.proof",
          rkey: "checked",
          record: { ...note("Checked"), $type: "com.example.proof" }
        })
      ]);
    });
  });

  describe("handing events to the host", () => {
    it("refuses those of a group the registry has no row for, sequencing none, so its object keeps them until the host knows of it", async () => {
      const group = "did:plc:unregisteredaaaaaaaaaaaa";
      const ingest = async (): Promise<number> =>
        sandbox.call<number>("HOST", "host", "ingest", group, [pending(1)]);
      const subscription = await subscribe(sandbox);

      // Taken, they would go out on the firehose for a repo the host answers RepoNotFound for, and be forgotten by the group as delivered, its status and head never moved.
      await expect(ingest()).rejects.toThrow(`no group here is ${group}`);
      await expect(subscription.quiet(300)).resolves.toBe(true);

      await sandbox.call(
        "HOST",
        "host",
        "register",
        group,
        "late.cumulus.test"
      );
      await expect(ingest()).resolves.toBe(1);
      expect(
        (await frames(subscription, 1)).map(({ body }) => body["time"])
      ).toEqual([new Date(1).toISOString()]);
      subscription.close();
    });

    it("sequences each of a group's events once, however often it is handed over", async () => {
      const group = "did:plc:handedoveraaaaaaaaaaaaa";
      const ingest = async (events: unknown[]): Promise<number> =>
        sandbox.call<number>("HOST", "host", "ingest", group, events);
      const subscription = await subscribe(sandbox);

      await sandbox.call(
        "HOST",
        "host",
        "register",
        group,
        "handed.cumulus.test"
      );

      // A hand-over the group never heard answered, sent again with what came after it.
      await expect(ingest([pending(1), pending(2)])).resolves.toBe(2);
      await expect(ingest([pending(1), pending(2), pending(3)])).resolves.toBe(
        3
      );
      // And one long overtaken by others, arriving late.
      await expect(ingest([pending(2)])).resolves.toBe(3);

      const carried = await frames(subscription, 3);

      await expect(subscription.quiet(300)).resolves.toBe(true);
      subscription.close();
      expect(carried.map(({ body }) => body["time"])).toEqual(
        [1, 2, 3].map((id) => new Date(id).toISOString())
      );
    });
  });

  describe("a repo emptied again", () => {
    it("is whole, and its commits checkable, with no record left", async () => {
      const response = await createGroup(sandbox, sandbox.accounts["alice"]!, {
        handle: `emptied${HANDLE_DOMAIN}`,
        displayName: "Emptied",
        metaPublicRead: false
      });
      const { did: emptied } = await response.json<{ did: string }>();
      const emptiedDoc = await (
        await sandbox.terrarium.fetch(
          new Request(`https://plc.directory/${emptied}`)
        )
      ).json<DidDocument>();
      const subscription = await subscribe(sandbox);

      await sandbox.call("GROUP", emptied, "write", [
        {
          action: "create",
          collection: "com.example.note",
          rkey: "a",
          value: note("Once")
        }
      ]);
      await sandbox.call("GROUP", emptied, "write", [
        { action: "delete", collection: "com.example.note", rkey: "a" }
      ]);

      const [made, unmade] = (await frames(subscription, 2)) as [Frame, Frame];

      subscription.close();
      await check(made.body as unknown as CommitBody, emptiedDoc);

      const { data } = await check(
        unmade.body as unknown as CommitBody,
        emptiedDoc
      );
      const repo = await sandbox.fetch(
        `/xrpc/com.atproto.sync.getRepo?did=${emptied}`
      );
      const car = new Uint8Array(await repo.arrayBuffer());

      // The empty tree is its root again, and the CAR holds it: a reader finds a whole repo with nothing in it.
      expect(repo.status).toBe(200);
      expect([...readRepo(car)]).toEqual([]);
      expect([...readCar(car)].map(({ cid }) => CID.toString(cid))).toContain(
        data
      );
    });
  });
});
