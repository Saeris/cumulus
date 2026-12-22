// oxlint-disable vitest/valid-title -- each claim's test is titled by the claim it verifies, from spec/claims.ts
import { once } from "node:events";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { fromUint8Array } from "@atcute/car";
import { decode, decodeFirst, encode } from "@atcute/cbor";
import * as CID from "@atcute/cid";
import { P256PrivateKeyExportable } from "@atcute/crypto";
import { concat, encodeUtf8 } from "@atcute/uint8array";
import * as TID from "@atcute/tid";
import {
  readRepoStar,
  serializeRecord,
  writeRepoStar,
  writeSpaceMetaStar
} from "@atproto/space";
import {
  buildAtprotoLoopbackClientMetadata,
  NodeOAuthClient,
  requestLocalLock,
  type OAuthSession
} from "@atproto/oauth-client-node";
import {
  createTerrarium,
  type Account,
  type JetstreamEvent,
  type Terrarium
} from "@saeris/terrarium";
import * as v from "valibot";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import { lexicons } from "../../lexicons";
import { writeCar } from "../../repo/car";
import { EMPTY_DIGEST } from "../../spaces";
import { asGroup, proven } from "../as-group";
import {
  answerOf,
  arriving,
  bytesOf,
  CAR,
  consent,
  CREATE_ACCOUNT,
  move,
  MOVING,
  ok,
  sessionGet,
  sessionPost,
  STAR,
  type Moved,
  type Session
} from "../moving";
import { approve, groupSession } from "../oauth-app";
import { terrariumHost, type HostReach } from "../sandbox";
import { WORKER } from "../worker-host";
import { claim } from "./claim";
import {
  admit,
  call,
  confirm,
  create,
  eventually,
  inboxOf,
  invite,
  LABEL,
  labelOn,
  makeGroup,
  makeInbox,
  manage,
  membersOf,
  metaOf,
  query,
  recordIn,
  redeem,
  requestJoin,
  spaceOf,
  writeAs,
  writeOwn,
  type Answer,
  type Group
} from "./groups";
import {
  fromPds,
  listAll,
  mayRead,
  reader,
  readerFor,
  readRecord,
  readRepo,
  writers
} from "./readers";

/**
 * "Migration": a group moving between two cumulus hosts in one sandbox, each with keys and storage of its own, by the standard account migration flow alone, driven as a migration tool drives it over the sandbox's network: the group's service auth from its old host for `createAccount` at the new one; its repos, spaces and files carried across; the PLC operation the old host signs submitted by the new one to the sandbox's directory, under the directory's own rules; the group switched on there and off here. Then each party that knew the group is asked what it does now.
 *
 * Everything here calls a host by its address, the old or the new, as which of them answers is what each test shows.
 */

/** The old host, Terrarium's unnamed one, and the new one. */
const OLD = "groups";
const NEW = "guilds";
const FORUM = "com.example.forum";
const POST = "com.example.forum.post";
/** What an app signed in as the group asks: what the spec's basic set lets it write. */
const BASIC = "atproto include:org.atgrp.authManageBasic";

/** What is wrong with `body` as the output atproto's lexicon for `nsid` describes, each as `path: message`. */
const outputIssues = (nsid: string, body: unknown): string[] => {
  const def = lexicons[nsid]?.["main"];
  const schema =
    def?.kind === "definition" && "output" in def
      ? def.output?.schema
      : undefined;

  return schema === undefined
    ? [`no output for ${nsid}`]
    : (v.safeParse(schema, body).issues ?? []).map(
        (issue) => `${v.getDotPath(issue) ?? ""}: ${issue.message}`
      );
};

/** A port nothing listens on, for a host whose firehose this file reads itself. */
const freePort = async (): Promise<number> => {
  const probe = createServer().listen(0, "127.0.0.1");

  await once(probe, "listening");

  const { port } = probe.address() as AddressInfo;

  await new Promise((resolve) => {
    probe.close(resolve);
  });

  return port;
};

let terrarium: Terrarium;
let accounts: Record<string, Account>;
let old: HostReach;
let fresh: HostReach;
/** Each host's own port, where its firehose is read. */
const ports: Record<string, number> = {};
const closing: (() => void)[] = [];

/** `did`'s document data, as the sandbox's directory serves it now. */
const plcData = async (did: string): Promise<Record<string, unknown>> =>
  (
    await terrarium.fetch(new Request(`https://plc.directory/${did}/data`))
  ).json<Record<string, unknown>>();

const memory = <T>() => {
  const kept = new Map<string, T>();

  return {
    get: async (key: string) => kept.get(key),
    set: async (key: string, value: T) => {
      kept.set(key, value);
    },
    del: async (key: string) => {
      kept.delete(key);
    }
  };
};

/** Everything an app sends goes through the sandbox, as the network would carry it. */
const fetchInSandbox: typeof fetch = async (input, init) =>
  terrarium.fetch(
    input instanceof Request && init === undefined
      ? input
      : new Request(input, init)
  );

/** An app on this machine, with atproto's own OAuth client, as an independent app is: a loopback client, coming back to a server it listens on, with the client's own caches, as it ships them. */
const loopbackApp = async (scope: string): Promise<NodeOAuthClient> => {
  const server = createServer().listen(0, "127.0.0.1");

  await once(server, "listening");
  closing.push(() => {
    server.close();
  });

  return new NodeOAuthClient({
    clientMetadata: buildAtprotoLoopbackClientMetadata({
      scope,
      redirect_uris: [
        `http://127.0.0.1:${String((server.address() as AddressInfo).port)}/callback`
      ]
    }),
    stateStore: memory(),
    sessionStore: memory(),
    requestLock: requestLocalLock,
    fetch: fetchInSandbox
  });
};

/** Where `oauth`'s app sends the browser to sign in as `group`: the authorization server it found from the group's DID document. */
const signInAt = async (
  oauth: NodeOAuthClient,
  group: string,
  scope: string
): Promise<URL> => oauth.authorize(group, { scope });

/** `member` signs `oauth`'s app in as `group`, once the app sent the browser to `url` at `host`: the host sends it on to its console, where the member approves (here by their own service auth, as the console's page asks the host). The session the app's callback gets. */
const approveAt = async (
  oauth: NodeOAuthClient,
  host: HostReach,
  url: URL,
  member: Account,
  group: string
): Promise<OAuthSession> => {
  const sent = await terrarium.fetch(new Request(url, { redirect: "manual" }));
  const requestUri =
    new URL(sent.headers.get("location") ?? "").searchParams.get(
      "request_uri"
    ) ?? "";
  const back = await approve(host, member, requestUri, group);

  return (await oauth.callback(back.searchParams)).session;
};

/** The keys of `repo`'s records `read` finds, in its space. */
const postsOf = async (
  read: ReturnType<typeof reader>,
  repo: string
): Promise<string[]> => (await listAll(read, repo)).map(({ rkey }) => rkey);

/** The handle the group moving halfway asks for at the new host. */
const halfHandle = (): string => `half${fresh.handleDomain}`;

/** Each frame of a host's firehose about `did`, read from now as a relay reads it, at the host's own port. */
const firehoseOf = async (
  name: string,
  did: string
): Promise<{ t?: string | undefined; body: Record<string, unknown> }[]> => {
  const seen: { t?: string | undefined; body: Record<string, unknown> }[] = [];
  const socket = new WebSocket(
    `ws://127.0.0.1:${String(ports[name])}/xrpc/com.atproto.sync.subscribeRepos`
  );

  socket.binaryType = "arraybuffer";
  socket.addEventListener("message", ({ data }) => {
    const [header, rest] = decodeFirst(new Uint8Array(data as ArrayBuffer));
    const body = decode(rest) as Record<string, unknown>;

    if (body["did"] === did || body["repo"] === did) {
      seen.push({ t: (header as { t?: string }).t, body });
    }
  });
  await new Promise((resolve, reject) => {
    socket.addEventListener("open", resolve, { once: true });
    socket.addEventListener("error", reject, { once: true });
  });
  closing.push(() => {
    socket.close();
  });

  return seen;
};

/** Each of `records`, in path order, as `collection/rkey` with its CID: what a repo holds, to hold two repos to. */
const repoOfStar = async (
  star: Uint8Array
): Promise<{ commit: unknown; records: string[] }> => {
  const repo = await readRepoStar([star]);
  const records: string[] = [];

  for await (const record of repo.records) {
    records.push(
      `${record.collection}/${record.rkey} ${record.cid.toString()}`
    );
  }

  return { commit: repo.commit, records };
};

describe('the section "Migration"', () => {
  beforeAll(async () => {
    ports[OLD] = await freePort();
    ports[NEW] = await freePort();
    terrarium = await createTerrarium({
      groupHost: [
        { worker: WORKER, port: ports[OLD] },
        {
          name: NEW,
          worker: { ...WORKER, vars: { RESERVED_ADDRESSES: "www" } },
          port: ports[NEW]
        }
      ]
    });
    accounts = {};

    for (const name of ["alice", "carol", "dave", "erin"]) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- one at a time, as Terrarium gives each account its own PDS
      accounts[name] = await terrarium.createAccount({ name });
    }

    accounts["bob"] = await terrarium.createAccount({
      name: "bob",
      engine: "reference"
    });
    old = terrariumHost(terrarium, accounts, OLD);
    fresh = terrariumHost(terrarium, accounts, NEW);
  }, 180_000);

  afterAll(async () => {
    for (const close of closing) {
      close();
    }

    await terrarium?.dispose();
  });

  describe("a group moved between two hosts", () => {
    let alice: Account;
    let bob: Account;
    let carol: Account;
    let dave: Account;
    let erin: Account;
    let group: Group;
    let forum: string;
    let bobsPost: string;
    /** Alice's app at the old host, signed in as the group to move it. */
    let mover: Session;
    let moved: Moved;
    /** An app of the spec's basic set, signed in as the group at the old host with atproto's own client. */
    let app: NodeOAuthClient;
    let appSession: OAuthSession;
    /** The group's files: its public post's, and its face's in its meta space. */
    const files: Record<
      string,
      { cid: string; bytes: Uint8Array; type: string }
    > = {};
    /** What the old host served before the move. */
    let before: {
      car: Uint8Array;
      head: { cid: string; rev: string };
      spaces: Map<string, Uint8Array>;
      metas: Map<string, Uint8Array>;
      members: unknown;
      writers: string[];
      credential: Awaited<
        ReturnType<ReturnType<typeof readerFor>["authorize"]>
      >;
      handleRefused: Answer;
      signedAgain: Answer;
      directoryRefused: { status: number; text: string };
    };
    /** Each host's firehose of the group from before the move, and Jetstream's. */
    let firehoses: Record<
      string,
      { t?: string | undefined; body: Record<string, unknown> }[]
    >;
    const jetstream: JetstreamEvent[] = [];
    /** What a syncer registered for the forum was told. */
    const told: Record<string, unknown>[] = [];

    /** A record's reference to the file `name`. */
    const blobRef = (name: string) => ({
      $type: "blob",
      ref: { $link: files[name]?.cid },
      mimeType: files[name]?.type,
      size: files[name]?.bytes.length
    });

    /** The syncer, alice's, registered for the forum at `host`, as `authorizeSpaceSync` registers one with a credential, by a delegation from alice's own PDS: the host's answer. */
    const registerSyncer = async (host: HostReach): Promise<Answer> =>
      answerOf(
        await host.fetch("/xrpc/com.atproto.space.authorizeSpaceSync", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            space: forum,
            credentialKey: await (
              await P256PrivateKeyExportable.createKeypair()
            ).exportPublicKey("did"),
            delegationToken: await fromPds(host, alice)(forum),
            notify: { endpoint: "https://syncer.test", token: "forum-syncer" }
          })
        })
      );

    beforeAll(async () => {
      [alice, bob, carol, dave, erin] = [
        "alice",
        "bob",
        "carol",
        "dave",
        "erin"
      ].map((name) => accounts[name]!) as [
        Account,
        Account,
        Account,
        Account,
        Account
      ];
      group = await makeGroup(old, "alice", "crew");
      forum = spaceOf(group.did, FORUM, "main");

      // Bob (on the reference PDS) and carol (on a Cirrus) are members who confirm at their own PDSes and post in a forum the group makes; its labels mark one post and one member; carol is given a role of the group's own.
      await admit(old, alice, group.did, [bob, carol]);
      ok("bob's confirmation", await confirm(old, bob, group.did));
      ok("carol's confirmation", await confirm(old, carol, group.did));
      ok(
        "the scribe role, and carol made one",
        await writeAs(old, alice, group.did, membersOf(group.did), [
          create("org.atgrp.role", "scribe", {
            displayName: "Scribe",
            permissions: [`repo:${POST}`]
          }),
          {
            $type: "com.atproto.space.applyWrites#update",
            collection: "org.atgrp.membership",
            rkey: carol.did,
            value: {
              $type: "org.atgrp.membership",
              roles: ["member", "scribe"],
              createdAt: new Date().toISOString()
            }
          }
        ])
      );
      ok(
        "the forum",
        await manage(
          old,
          alice,
          group.did,
          forum,
          "com.atproto.space.createSpace",
          {
            spaceType: FORUM,
            skey: "main",
            policy: {
              $type: "org.atgrp.policy",
              grants: [
                { role: "member", read: true, write: true },
                { role: "scribe", read: true, write: true }
              ]
            }
          }
        )
      );
      bobsPost = TID.now();
      ok(
        "bob's post",
        await writeOwn(old, bob, forum, POST, bobsPost, {
          text: "from the reference PDS",
          createdAt: new Date().toISOString()
        })
      );
      ok(
        "carol's post",
        await writeOwn(old, carol, forum, POST, TID.now(), {
          text: "from a Cirrus",
          createdAt: new Date().toISOString()
        })
      );
      ok(
        "the label on bob's post",
        await writeAs(old, alice, group.did, forum, [
          create(
            LABEL,
            TID.now(),
            labelOn(recordIn(forum, bob.did, POST, bobsPost), "!hide")
          )
        ])
      );
      ok(
        "the label on carol",
        await writeAs(old, alice, group.did, membersOf(group.did), [
          create(LABEL, TID.now(), labelOn(carol.did, "!warn"))
        ])
      );

      // Alice's app, signed in as the group, gives it a public post with a file, and a face with another.
      mover = await groupSession(old, alice, group.did, MOVING);

      for (const [name, type, bytes] of [
        ["notes", "text/plain", encodeUtf8("the group's notes")],
        [
          "avatar",
          "image/png",
          Uint8Array.from([137, 80, 78, 71, 13, 10, 26, 10])
        ]
      ] as const) {
        // oxlint-disable-next-line eslint/no-await-in-loop -- one file, then the other
        const uploaded = await proven(
          old,
          mover.key,
          "/xrpc/com.atproto.repo.uploadBlob",
          {
            headers: { "content-type": type },
            body: bytes,
            token: mover.token
          }
        );
        // oxlint-disable-next-line eslint/no-await-in-loop -- as above
        const { blob } = await uploaded.json<{
          blob: { ref: { $link: string } };
        }>();

        files[name] = { cid: blob.ref.$link, bytes, type };
      }

      ok(
        "the post",
        await asGroup(old, mover, "com.atproto.repo.createRecord", {
          body: {
            repo: group.did,
            collection: "com.example.post",
            rkey: "notes",
            record: {
              $type: "com.example.post",
              text: "notes",
              file: blobRef("notes")
            }
          }
        })
      );
      ok(
        "the face",
        await asGroup(old, mover, "com.atproto.space.putRecord", {
          body: {
            repo: group.did,
            space: metaOf(group.did),
            collection: "org.atgrp.about",
            rkey: "self",
            record: {
              $type: "org.atgrp.about",
              displayName: "Crew",
              avatar: blobRef("avatar")
            }
          }
        })
      );

      // Dave asks to join, which waits; bob reports carol's post, which opens a subject in the moderation queue; erin is invited, in her inbox at her PDS.
      ok("dave's request", await requestJoin(old, dave, group.did));
      ok(
        "bob's report",
        await call(old, bob, "org.atgrp.mod.submitReport", {
          body: {
            group: group.did,
            subject: carol.did,
            reasonType: "org.atgrp.mod.defs#reasonRude"
          }
        })
      );
      ok("erin's inbox", await makeInbox(old, erin));
      ok("erin's invite", await invite(old, alice, group.did, erin.did));

      // An app of the spec's basic set signs in as the group, with atproto's own client.
      app = await loopbackApp(BASIC);

      const signIn = await signInAt(app, group.did, BASIC);

      if (signIn.origin !== old.url) {
        throw new Error(`the app went to ${signIn.origin} to sign in`);
      }

      appSession = await approveAt(app, old, signIn, alice, group.did);

      // A syncer registers for the forum, and is told of its changes.
      closing.push(
        terrarium.mount("syncer.test", async (request) => {
          const body = await request.json<Record<string, unknown>>();

          if (request.url.endsWith("com.atproto.space.confirmRegistration")) {
            return Response.json({ challenge: body["challenge"] });
          }

          told.push(body);

          return Response.json({});
        })
      );

      // The members' PDSes tell the group of their writes in their own time.
      if (
        !(await eventually(async () => {
          const now = await writers(old, forum, alice);

          return now.includes(bob.did) && now.includes(carol.did);
        }))
      ) {
        throw new Error(
          "the members' posts never reached the forum's writer set"
        );
      }

      ok("the syncer's registration", await registerSyncer(old));
      ok(
        "a label in the forum, which the syncer is told of",
        await writeAs(old, alice, group.did, forum, [
          create(
            LABEL,
            TID.now(),
            labelOn(recordIn(forum, bob.did, POST, bobsPost), "first")
          )
        ])
      );

      if (!(await eventually(async () => told.length > 0))) {
        throw new Error("the syncer was told nothing of the forum");
      }

      // What the old host serves of the group, as the tool will read it, and a credential to read its forum.
      const own = [metaOf(group.did), membersOf(group.did), forum];

      before = {
        car: await bytesOf(
          await query(old, "com.atproto.sync.getRepo", { did: group.did })
        ),
        head: await (
          await query(old, "com.atproto.sync.getLatestCommit", {
            did: group.did
          })
        ).json(),
        spaces: new Map(
          await Promise.all(
            [...own, inboxOf(erin.did)].map(
              async (space) =>
                [
                  space,
                  await bytesOf(
                    await sessionGet(old, mover, "com.atproto.space.getRepo", {
                      space,
                      repo: group.did
                    })
                  )
                ] as const
            )
          )
        ),
        metas: new Map(
          await Promise.all(
            own.map(
              async (space) =>
                [
                  space,
                  await bytesOf(
                    await sessionGet(
                      old,
                      mover,
                      "com.atproto.space.exportSpaceMeta",
                      { space }
                    )
                  )
                ] as const
            )
          )
        ),
        members: (
          await call(old, alice, "org.atgrp.internal.listMembers", {
            params: { group: group.did }
          })
        ).body,
        writers: (await writers(old, forum, alice)).toSorted(),
        credential: await readerFor(old, forum, alice).authorize(),
        // The handle a group has here is under this host's domain, which the new host does not serve: asked for it, the new host refuses it.
        handleRefused: await answerOf(
          await arriving(
            fresh,
            await consent({ from: old, to: fresh }, mover),
            CREATE_ACCOUNT,
            {
              json: { handle: group.handle, did: group.did }
            }
          )
        ),
        signedAgain: { status: 0, body: {} },
        directoryRefused: { status: 0, text: "" }
      };
      firehoses = {
        [OLD]: await firehoseOf(OLD, group.did),
        [NEW]: await firehoseOf(NEW, group.did)
      };
      closing.push(
        terrarium.jetstream.subscribe(
          { wantedDids: [group.did], wantedCollections: [] },
          (event) => {
            jetstream.push(event);
          }
        )
      );

      moved = await move(
        { from: old, to: fresh },
        group,
        mover,
        `crew${fresh.handleDomain}`,
        "activated"
      );

      // Before it is switched off, the old host signs another operation for the group, as it signed the last, and it is sent to the directory.
      before.signedAgain = await asGroup(
        old,
        mover,
        "com.atproto.identity.signPlcOperation",
        { body: {} }
      );

      const sent = await terrarium.fetch(
        new Request(`https://plc.directory/${group.did}`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(before.signedAgain.body["operation"])
        })
      );

      before.directoryRefused = {
        status: sent.status,
        text: await sent.text()
      };

      // The tool's last step: switched off where it was.
      ok(
        "switching it off at the old host",
        await asGroup(old, mover, "com.atproto.server.deactivateAccount", {
          body: {}
        })
      );
    }, 300_000);

    it(claim("migration.standard-flow"), async () => {
      // Each answer of the standard flow's methods is what atproto's lexicons describe, the old host's and the new's.
      for (const nsid of [
        "com.atproto.server.getServiceAuth",
        CREATE_ACCOUNT,
        "com.atproto.space.listSpaces",
        "com.atproto.repo.listMissingBlobs",
        "com.atproto.identity.getRecommendedDidCredentials"
      ]) {
        expect(outputIssues(nsid, moved.answers.get(nsid))).toEqual([]);
      }

      // Its space repos and their policies went with it, each archive taken in: three spaces of its own, and its repo in erin's inbox.
      expect(
        (
          moved.answers.get("com.atproto.space.listSpaces") as {
            spaces: unknown[];
          }
        ).spaces
      ).toHaveLength(4);
      // Its two files were listed missing until brought, one from its public repo, one from its meta space.
      expect(moved.answers.get("com.atproto.repo.listMissingBlobs")).toEqual({
        blobs: expect.arrayContaining([
          {
            cid: files["notes"]?.cid,
            recordUri: `at://${group.did}/com.example.post/notes`
          },
          {
            cid: files["avatar"]?.cid,
            recordUri: `${metaOf(group.did)}/${group.did}/org.atgrp.about/self`
          }
        ]) as unknown
      });

      // There it is the same group, switched on, its repo at the head it had.
      await expect(
        (
          await query(fresh, "com.atproto.sync.getLatestCommit", {
            did: group.did
          })
        ).json()
      ).resolves.toEqual(before.head);
      await expect(
        (
          await query(fresh, "com.atproto.sync.getRepoStatus", {
            did: group.did
          })
        ).json()
      ).resolves.toEqual({
        did: group.did,
        active: true,
        rev: before.head.rev
      });
    });

    // Asked before anything after the move shows a member's PDS a credential under the group's new key.
    it("is trusted under its old key by its members' PDSes until they are shown its new one, each such credential lasting ten minutes", async () => {
      const pinned = (credential: typeof before.credential) =>
        reader(fresh, forum, undefined, async () => credential);
      const fresher = await readerFor(fresh, forum, alice).authorize();

      // The new host resolves the group afresh at each read: a credential its old host issued, under its old key, is refused there.
      await expect(
        postsOf(pinned(before.credential), group.did)
      ).rejects.toMatchObject({ error: "BadJwtSignature" });
      // Bob's PDS (the reference PDS) and carol's (a Cirrus) resolved the group before the move, and still take that credential: what they cached trusts the old key. A finding about the members' PDSes, not the host.
      await expect(
        postsOf(pinned(before.credential), bob.did)
      ).resolves.toContain(bobsPost);
      await expect(
        postsOf(pinned(before.credential), carol.did)
      ).resolves.toHaveLength(1);
      // Shown one under the new key, each fails it against what it cached, resolves the group again, and takes it...
      await expect(postsOf(pinned(fresher), bob.did)).resolves.toContain(
        bobsPost
      );
      await expect(postsOf(pinned(fresher), carol.did)).resolves.toHaveLength(
        1
      );

      // ...and from then on refuses the old key's.
      for (const member of [bob, carol]) {
        // oxlint-disable-next-line eslint/no-await-in-loop -- one PDS, then the other
        await expect(
          postsOf(pinned(before.credential), member.did)
        ).rejects.toMatchObject({ error: "BadJwtSignature" });
      }

      // What bounds the window: a credential the old host issued lasts ten minutes, and the old host, switched off, issues no more.
      const { iat, exp } = JSON.parse(
        Buffer.from(
          before.credential.token.split(".")[1] ?? "",
          "base64url"
        ).toString()
      ) as { iat: number; exp: number };

      expect(exp - iat).toBe(600);
      await expect(registerSyncer(old)).resolves.toMatchObject({
        status: 400,
        body: { error: "RepoDeactivated" }
      });
    });

    it("is moved in the directory by the operation its old host signed, which only the new host's rotation key can follow", async () => {
      const audit = await (
        await terrarium.fetch(
          new Request(`https://plc.directory/${group.did}/log/audit`)
        )
      ).json<
        {
          cid: string;
          nullified: boolean;
          operation: Record<string, unknown>;
        }[]
      >();
      const [genesis, moving] = audit;
      const recommended = moved.answers.get(
        "com.atproto.identity.getRecommendedDidCredentials"
      ) as Record<string, unknown>;

      // The sandbox's directory took the operation the old host signed, after the group's genesis, under its rules: one chain, nothing nullified.
      expect(audit).toHaveLength(2);
      expect(audit.map(({ nullified }) => nullified)).toEqual([false, false]);
      expect(moving?.operation).toMatchObject({
        prev: genesis?.cid,
        ...recommended
      });
      expect(moved.operation).toEqual(moving?.operation);

      // The DID document names the new host as its PDS, its keys there, and its rotation key alone.
      await expect(plcData(group.did)).resolves.toEqual({
        did: group.did,
        ...recommended
      });
      expect(recommended).toMatchObject({
        services: { atproto_pds: { endpoint: fresh.url } }
      });
      expect(recommended["rotationKeys"]).not.toEqual(
        genesis?.operation["rotationKeys"]
      );

      // The old host's rotation key signs on as it did, and the directory refuses what it signed: the group's identity is no longer the old host's to change, there being no recovery key the old host holds.
      expect(before.signedAgain.status).toBe(200);
      expect(before.directoryRefused).toMatchObject({ status: 400 });
      // In plc.directory's own words, which the sandbox's directory gives since Terrarium 0.10.0.
      expect(before.directoryRefused.text).toContain("Invalid signature on op");
    });

    it(claim("migration.repos-move"), async () => {
      const at = await groupSession(fresh, alice, group.did, MOVING);

      // The public repo, CAR for CAR: the same records, CIDs, tree and signed commit.
      await expect(
        bytesOf(
          await query(fresh, "com.atproto.sync.getRepo", { did: group.did })
        )
      ).resolves.toEqual(before.car);
      // Its repo in each space, its own and erin's inbox, record for record and CID for CID, labels among them.
      await expect(
        Promise.all(
          [...before.spaces.keys()].map(async (space) =>
            repoOfStar(
              await bytesOf(
                await sessionGet(fresh, at, "com.atproto.space.getRepo", {
                  space,
                  repo: group.did
                })
              )
            )
          )
        )
      ).resolves.toEqual(
        await Promise.all([...before.spaces.values()].map(repoOfStar))
      );

      expect(
        [...before.spaces.values()].map((star) =>
          new TextDecoder().decode(star)
        )
      ).toEqual(expect.arrayContaining([expect.stringContaining(LABEL)]));
      // Its files, byte for byte: the public one as anyone reads it, the meta space's as a session as the group does.
      await expect(
        bytesOf(
          await query(fresh, "com.atproto.sync.getBlob", {
            did: group.did,
            cid: files["notes"]?.cid ?? ""
          })
        )
      ).resolves.toEqual(files["notes"]?.bytes);
      await expect(
        bytesOf(
          await sessionGet(fresh, at, "com.atproto.space.getBlob", {
            space: metaOf(group.did),
            repo: group.did,
            cid: files["avatar"]?.cid ?? ""
          })
        )
      ).resolves.toEqual(files["avatar"]?.bytes);
      await expect(
        (
          await sessionGet(fresh, at, "com.atproto.server.checkAccountStatus")
        ).json()
      ).resolves.toMatchObject({
        activated: true,
        validDid: true,
        expectedBlobs: 2,
        importedBlobs: 2
      });
    });

    it("keeps at the new host every space with its policy, members, roles and writer set, and its labels", async () => {
      const at = await groupSession(fresh, alice, group.did, MOVING);

      // Each space's state, archive for archive: its policy, and its writer set at the revisions it had.
      await expect(
        Promise.all(
          [...before.metas.keys()].map(async (space) =>
            bytesOf(
              await sessionGet(fresh, at, "com.atproto.space.exportSpaceMeta", {
                space
              })
            )
          )
        )
      ).resolves.toEqual([...before.metas.values()]);

      // Its members and their roles, as the group lists them there; and its writer set, as a member reads it there.
      await expect(
        call(fresh, alice, "org.atgrp.internal.listMembers", {
          params: { group: group.did }
        })
      ).resolves.toEqual({ status: 200, body: before.members });
      await expect(
        writers(fresh, forum, alice).then((now) => now.toSorted())
      ).resolves.toEqual(before.writers);
      await expect(
        readRecord(
          fresh,
          membersOf(group.did),
          group.did,
          "org.atgrp.membership",
          carol.did,
          bob
        )
      ).resolves.toMatchObject({ roles: ["member", "scribe"] });
      // Its labels, read as any member reads them there.
      await expect(
        readRepo(fresh, forum, group.did, bob).then((records) =>
          [...records.values()].filter((record) => record["val"] === "!hide")
        )
      ).resolves.toHaveLength(1);
    });

    it(claim("migration.private-state-stays"), async () => {
      // Dave's request waited at the old host, and is not at the new one.
      await expect(
        call(fresh, alice, "org.atgrp.listJoinRequests", {
          params: { group: group.did }
        })
      ).resolves.toEqual({ status: 200, body: { requests: [] } });
      // Nor is the moderation queue bob's report opened, nor its history.
      await expect(
        call(fresh, alice, "org.atgrp.mod.querySubjects", {
          params: { group: group.did }
        })
      ).resolves.toEqual({ status: 200, body: { subjects: [] } });
      await expect(
        call(fresh, alice, "org.atgrp.mod.querySubjectHistory", {
          params: { group: group.did, subject: carol.did }
        })
      ).resolves.toMatchObject({ status: 200, body: { events: [] } });
      // Nor any OAuth session: the app's token from the old host is unknown there, as is the session that moved the group.
      await expect(
        answerOf(
          await sessionGet(fresh, mover, "com.atproto.server.getSession")
        )
      ).resolves.toMatchObject({
        status: 401,
        body: { error: "invalid_token" }
      });
    });

    it("is switched off at its old host for good: said on its firehose and in getRepoStatus, refusing writes and sign-ins, never switched on there again, and vouching for it nowhere", async () => {
      // The network is told, as a PDS tells it of an account that moved away.
      expect(firehoses[OLD]).toEqual([
        {
          t: "#account",
          body: expect.objectContaining({
            did: group.did,
            active: false,
            status: "deactivated"
          }) as unknown
        }
      ]);
      await expect(
        (
          await query(old, "com.atproto.sync.getRepoStatus", { did: group.did })
        ).json()
      ).resolves.toEqual({
        did: group.did,
        active: false,
        status: "deactivated"
      });
      // Nothing written as it there, by the session that moved it or the app signed in before.
      await expect(
        asGroup(old, mover, "com.atproto.repo.createRecord", {
          body: {
            repo: group.did,
            collection: "com.example.post",
            record: { $type: "com.example.post", text: "left behind" }
          }
        })
      ).resolves.toMatchObject({ body: { error: "RepoDeactivated" } });
      // No app signed in as it there.
      await expect(groupSession(old, alice, group.did, BASIC)).rejects.toThrow(
        "RepoDeactivated"
      );
      // Never switched on there again, its DID document naming the new host.
      await expect(
        sessionGet(old, mover, "com.atproto.server.checkAccountStatus").then(
          async (answer) => answer.json()
        )
      ).resolves.toMatchObject({ activated: false, validDid: false });
      await expect(
        sessionPost(old, mover, "com.atproto.server.activateAccount")
      ).resolves.toMatchObject({
        status: 400,
        body: { error: "InvalidRequest" }
      });
      // Nor does it vouch for the group anywhere: no service auth, as no credential (above).
      expect(
        (
          await sessionGet(old, mover, "com.atproto.server.getServiceAuth", {
            aud: fresh.did,
            lxm: CREATE_ACCOUNT
          })
        ).status
      ).toBe(400);
    });

    it("cannot keep a handle under its old host's domain: it takes one under the new host's, which its DID document names and the new host answers, while the old one resolves to it nowhere it is checked", async () => {
      const handle = `crew${fresh.handleDomain}`;

      // Asked to take the group in under the handle it had, the new host refuses it: that handle is the old host's to answer, as a PDS refuses one under another service's domain.
      expect(before.handleRefused).toMatchObject({
        status: 400,
        body: { error: "UnsupportedDomain" }
      });
      // Its DID document names the handle under the new host's domain, which the new host answers, at the handle's address and by resolveHandle.
      await expect(plcData(group.did)).resolves.toMatchObject({
        alsoKnownAs: [`at://${handle}`]
      });
      await expect(
        terrarium
          .fetch(new Request(`https://${handle}/.well-known/atproto-did`))
          .then(async (answer) => answer.text())
      ).resolves.toBe(group.did);
      await expect(
        query(fresh, "com.atproto.identity.resolveHandle", { handle }).then(
          async (answer) => answer.json()
        )
      ).resolves.toEqual({ did: group.did });
      // The handle it had: its old host answers nothing for it, by its address or by resolveHandle...
      expect(
        (
          await terrarium.fetch(
            new Request(`https://${group.handle}/.well-known/atproto-did`)
          )
        ).status
      ).toBe(404);
      await expect(
        query(old, "com.atproto.identity.resolveHandle", {
          handle: group.handle
        }).then(async (answer) => answer.json())
      ).resolves.toMatchObject({ error: "HandleNotFound" });
      // ...nor does DNS, which the sandbox answers for a handle under a host's domain as that host answers its address...
      await expect(
        terrarium
          .fetch(
            new Request(
              `https://cloudflare-dns.com/dns-query?name=_atproto.${group.handle}&type=TXT`,
              { headers: { accept: "application/dns-json" } }
            )
          )
          .then(async (answer) => answer.json())
      ).resolves.toMatchObject({ Status: 3 });
      // ...and were anything to, no resolver that checks both ways would take it: its DID document no longer names it.
      expect((await plcData(group.did))["alsoKnownAs"]).not.toContain(
        `at://${group.handle}`
      );
    });

    it("is followed by an app's OAuth client only once its cached DID document lapses, the old host signing nobody in meanwhile", async () => {
      // The app signed in before the move still holds the group's old DID document (atproto's OAuth client keeps one an hour): it sends the member to the old host...
      const stale = await signInAt(app, group.did, BASIC);

      expect(stale.origin).toBe(old.url);
      // ...which signs nobody in as the group it holds switched off: the app gets no session there.
      await expect(
        approveAt(app, old, stale, alice, group.did)
      ).rejects.toThrow("RepoDeactivated");
      // The session it had acts as the group nowhere: its writes go to the old host, which refuses them.
      expect(
        (
          await appSession.fetchHandler("/xrpc/com.atproto.space.putRecord", {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({
              repo: group.did,
              space: metaOf(group.did),
              collection: "org.atgrp.about",
              rkey: "self",
              record: { $type: "org.atgrp.about", displayName: "Stale" }
            })
          })
        ).status
      ).toBe(400);

      // An app with nothing cached, a new one or this one an hour on, finds the new host.
      await expect(
        signInAt(await loopbackApp(BASIC), group.did, BASIC).then(
          (url) => url.origin
        )
      ).resolves.toBe(fresh.url);
    });

    it(claim("spec.migrate-without-disruption"), async () => {
      const revsOf = async (person: Account): Promise<Map<string, string>> =>
        new Map(
          (await readerFor(fresh, forum, person).getWriterSet()).writers.map(
            ({ repo, repoRev }) => [repo, repoRev]
          )
        );
      const was = await revsOf(alice);

      // Its members are members there as they were, none asking to join again.
      await expect(
        call(fresh, carol, "org.atgrp.internal.getGroup", {
          params: { group: group.did }
        })
      ).resolves.toMatchObject({
        body: {
          group: {
            viewer: {
              member: true,
              roles: [{ role: "member" }, { role: "scribe" }]
            }
          }
        }
      });
      await expect(
        call(fresh, bob, "org.atgrp.internal.getActorGroups", {
          params: { actor: bob.did }
        })
      ).resolves.toMatchObject({
        body: { groups: [expect.objectContaining({ did: group.did })] }
      });

      // Each writes in the forum from their own PDS, which finds the group at the new host: their writes reach its writer set there.
      const posts = { bob: TID.now(), carol: TID.now() };

      ok(
        "bob's post there",
        await writeOwn(fresh, bob, forum, POST, posts.bob, {
          text: "after the move",
          createdAt: new Date().toISOString()
        })
      );
      ok(
        "carol's post there",
        await writeOwn(fresh, carol, forum, POST, posts.carol, {
          text: "after the move",
          createdAt: new Date().toISOString()
        })
      );
      await expect(
        eventually(async () => {
          const now = await revsOf(alice);

          return (
            now.get(bob.did) !== was.get(bob.did) &&
            now.get(carol.did) !== was.get(carol.did)
          );
        })
      ).resolves.toBe(true);
      // And read each other's there, as any reader does.
      await expect(
        readRepo(fresh, forum, bob.did, carol).then((records) => [
          ...records.keys()
        ])
      ).resolves.toContain(`${POST}/${posts.bob}`);
      await expect(
        readRepo(fresh, forum, carol.did, bob).then((records) => [
          ...records.keys()
        ])
      ).resolves.toContain(`${POST}/${posts.carol}`);
      // Its policies hold there as they did: dave, who is no member, reads neither its members space nor its forum.
      await expect(mayRead(fresh, membersOf(group.did), dave)).resolves.toBe(
        "SpaceNotFound"
      );
      await expect(mayRead(fresh, forum, dave)).resolves.toBe("SpaceNotFound");
      // Erin's invite, which moved in her inbox, still lets her in there.
      await expect(redeem(fresh, erin, group.did)).resolves.toMatchObject({
        status: 200,
        body: { status: "admitted" }
      });

      // Alice signs an app in as the group afresh there, and it writes as the group.
      const another = await loopbackApp(BASIC);
      const url = await signInAt(another, group.did, BASIC);
      const session = await approveAt(another, fresh, url, alice, group.did);

      expect(url.origin).toBe(fresh.url);
      expect(
        (
          await session.fetchHandler("/xrpc/com.atproto.space.putRecord", {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({
              repo: group.did,
              space: metaOf(group.did),
              collection: "org.atgrp.about",
              rkey: "self",
              record: { $type: "org.atgrp.about", displayName: "Crew, moved" }
            })
          })
        ).status
      ).toBe(200);
    });

    it("is carried by the new host's firehose, as a PDS announces an account it took in, and by Jetstream from there", async () => {
      // Its identity once the directory named the new host, then switched on, its identity, and its repo declared whole from the commit it had.
      expect(firehoses[NEW]?.slice(0, 4)).toEqual([
        {
          t: "#identity",
          body: expect.objectContaining({ handle: `crew${fresh.handleDomain}` })
        },
        { t: "#account", body: expect.objectContaining({ active: true }) },
        {
          t: "#identity",
          body: expect.objectContaining({ handle: `crew${fresh.handleDomain}` })
        },
        {
          t: "#sync",
          body: expect.objectContaining({ rev: before.head.rev }) as unknown
        }
      ]);

      // A write to its public repo there goes out on the new host's firehose, and on Jetstream.
      const at = await groupSession(fresh, alice, group.did, MOVING);

      ok(
        "a post there",
        await asGroup(fresh, at, "com.atproto.repo.createRecord", {
          body: {
            repo: group.did,
            collection: "com.example.post",
            rkey: "moved",
            record: { $type: "com.example.post", text: "moved" }
          }
        })
      );
      await expect(
        eventually(async () =>
          jetstream.some(
            (event) => event.kind === "commit" && event.commit.rkey === "moved"
          )
        )
      ).resolves.toBe(true);
      expect(
        firehoses[NEW]?.some(
          ({ t, body }) =>
            t === "#commit" &&
            JSON.stringify(body["ops"]).includes("com.example.post/moved")
        )
      ).toBe(true);
    });

    it("is shown by Jetstream as switched on at the new host, the old host's switching it off afterwards dropped, as a relay drops an account's events from a host its DID document no longer names", async () => {
      const accountEvents = jetstream.flatMap((event) =>
        event.kind === "account" ? [event.account.active] : []
      );
      const fromOld = (
        await terrarium.events.list({
          kinds: ["firehose"],
          component: `host:${OLD}`,
          limit: 10_000
        })
      ).flatMap((event) =>
        event.kind === "firehose" &&
        event.data.did === group.did &&
        event.data.type === "#account"
          ? [event.data]
          : []
      );

      // A reader of Jetstream last hears that the group is switched on, where it lives now.
      expect(accountEvents).toEqual([true]);
      // The old host's word on the group was carried while the group was there, and when the old host said it switched the group off, which is right of it (above), Jetstream dropped that, as a relay would, the group's DID document naming the new host.
      expect(fromOld).toEqual([
        expect.objectContaining({ jetstream: "delivered" }),
        expect.objectContaining({
          jetstream: "rejected",
          reason: expect.stringContaining(new URL(fresh.url).host) as unknown
        })
      ]);
    });

    it("leaves its syncers' registrations at the old host, so a syncer finds the new host by the group's DID and registers again there", async () => {
      const heard = told.length;
      const label = async (val: string): Promise<Answer> =>
        writeAs(fresh, alice, group.did, forum, [
          create(
            LABEL,
            TID.now(),
            labelOn(recordIn(forum, bob.did, POST, bobsPost), val)
          )
        ]);

      // A change at the new host: the syncer the old host knew is told nothing, the new host never having heard of it.
      ok("a label there", await label("second"));
      // Registered again there, with a delegation from alice's own PDS, it is told of the next.
      ok("the syncer registered there", await registerSyncer(fresh));
      ok("another label there", await label("third"));
      await expect
        .poll(() => told.slice(heard))
        .toContainEqual(
          expect.objectContaining({ space: forum, token: "forum-syncer" })
        );
      // Of that alone: word of the first, sent before it, would be here by now.
      expect(told).toHaveLength(heard + 1);
    });
  });

  describe("a move that fails halfway", () => {
    let alice: Account;
    let half: Group;
    let mover: Session;

    beforeAll(async () => {
      alice = accounts["alice"]!;
      half = await makeGroup(old, "alice", "half");
      mover = await groupSession(old, alice, half.did, MOVING);
    }, 120_000);

    it("refuses an archive that fails verification, keeping nothing of it", async () => {
      const { token } = await move(
        { from: old, to: fresh },
        half,
        mover,
        halfHandle(),
        "created"
      );
      const car = await bytesOf(
        await query(old, "com.atproto.sync.getRepo", { did: half.did })
      );
      const parsed = fromUint8Array(car);
      const root = parsed.roots[0]?.$link ?? "";
      const blocks = [...parsed].map(
        ({ cid, bytes }) => [CID.toString(cid), new Uint8Array(bytes)] as const
      );
      const importing = async (bytes: Uint8Array): Promise<Answer> =>
        answerOf(
          await arriving(fresh, token, "com.atproto.repo.importRepo", {
            bytes,
            type: CAR
          })
        );

      // A record's bytes changed under the CID that names them.
      await expect(
        importing(
          await writeCar(
            root,
            blocks.map(([cid, bytes], index) =>
              index === blocks.length - 1
                ? [
                    cid,
                    Uint8Array.from(bytes, (byte, at) =>
                      at === bytes.length - 1 ? byte ^ 1 : byte
                    )
                  ]
                : [cid, bytes]
            )
          )
        )
      ).resolves.toMatchObject({
        status: 400,
        body: { error: "InvalidRequest" }
      });

      // A commit the group's key did not sign: its revision changed, so its signature is not over it.
      const commit = decode(blocks[0]?.[1] ?? new Uint8Array()) as Record<
        string,
        unknown
      >;
      const forged = encode({ ...commit, rev: TID.now() });
      const forgedCid = CID.toString(await CID.create(CID.CODEC_DCBOR, forged));

      await expect(
        importing(
          await writeCar(forgedCid, [[forgedCid, forged], ...blocks.slice(1)])
        )
      ).resolves.toMatchObject({
        status: 400,
        body: { message: expect.stringContaining("not signed by") as unknown }
      });

      // A space repo whose records are not what its commit's digest holds.
      const space = membersOf(half.did);

      ok(
        "the members space's state",
        await answerOf(
          await arriving(fresh, token, "com.atproto.space.importSpaceMeta", {
            bytes: await bytesOf(
              await sessionGet(
                old,
                mover,
                "com.atproto.space.exportSpaceMeta",
                {
                  space
                }
              )
            ),
            type: STAR
          })
        )
      );

      const real = await readRepoStar([
        await bytesOf(
          await sessionGet(old, mover, "com.atproto.space.getRepo", {
            space,
            repo: half.did
          })
        )
      ]);
      const records: Awaited<ReturnType<typeof serializeRecord>>[] = [];

      for await (const { collection, rkey, record } of real.records) {
        records.push(
          // oxlint-disable-next-line eslint/no-await-in-loop -- each record in turn, in the archive's order
          await serializeRecord(
            collection,
            rkey,
            collection === "org.atgrp.role" && rkey === "admin"
              ? { ...record, permissions: ["repo:*"] }
              : record
          )
        );
      }

      const chunks: Uint8Array[] = [];

      for await (const chunk of writeRepoStar(real.commit, records)) {
        chunks.push(chunk);
      }

      await expect(
        answerOf(
          await arriving(fresh, token, "com.atproto.space.importRepo", {
            bytes: concat(chunks),
            type: STAR
          })
        )
      ).resolves.toMatchObject({
        status: 400,
        body: { error: "InvalidRepoFile" }
      });

      // Nothing of them was kept: the archives as the old host served them are taken whole after.
      await expect(importing(car)).resolves.toEqual({ status: 200, body: {} });
      await expect(
        sessionGet(old, mover, "com.atproto.space.getRepo", {
          space,
          repo: half.did
        }).then(async (star) =>
          arriving(fresh, token, "com.atproto.space.importRepo", {
            bytes: await bytesOf(star),
            type: STAR
          })
        )
      ).resolves.toMatchObject({ status: 200 });
    });

    it(claim("migration.needs-policy"), async () => {
      const { token } = await move(
        { from: old, to: fresh },
        half,
        mover,
        halfHandle(),
        "created"
      );
      const archive = async (
        policy: unknown,
        authority = half.did,
        {
          skey = "main",
          policyState = []
        }: {
          skey?: string;
          policyState?: { key: string; value: unknown }[];
        } = {}
      ): Promise<Uint8Array> => {
        const chunks: Uint8Array[] = [];

        for await (const chunk of writeSpaceMetaStar({
          space: spaceOf(authority, FORUM, skey) as never,
          policy: policy as never,
          policyState: policyState as never,
          writers: []
        })) {
          chunks.push(chunk);
        }

        return concat(chunks);
      };
      const importing = async (bytes: Uint8Array): Promise<Answer> =>
        answerOf(
          await arriving(fresh, token, "com.atproto.space.importSpaceMeta", {
            bytes,
            type: STAR
          })
        );

      // A space under a policy the new host keeps no group's spaces under (here a PDS's baseline one that asks an app it would never ask) is refused: nothing arrives that the host could not enforce.
      await expect(
        importing(
          await archive({
            $type: "com.atproto.managedspace.policy",
            managingApp: "did:web:app.example#app"
          })
        )
      ).resolves.toMatchObject({
        status: 400,
        body: { error: "UnsupportedPolicy" }
      });
      // One under a baseline policy it does enforce arrives with its member list, as atproto's PDS carries it; state it can't read is refused, never dropped, which would quietly change who may write there.
      const listed = {
        key: `com.atproto.memberspace.member/${alice.did}`,
        value: {
          $type: "com.atproto.memberspace.member",
          read: true,
          write: false
        }
      };

      await expect(
        importing(
          await archive(
            { $type: "com.atproto.memberspace.policy", publicWrite: true },
            half.did,
            { skey: "inbox", policyState: [listed] }
          )
        )
      ).resolves.toEqual({ status: 200, body: {} });
      await expect(
        importing(
          await archive(
            { $type: "com.atproto.personalspace.policy" },
            half.did,
            { skey: "drafts", policyState: [listed] }
          )
        )
      ).resolves.toMatchObject({
        status: 400,
        body: { error: "InvalidSpaceMeta" }
      });
      // Another account's space is not the group's to bring: `NotAuthorized`, a 400, as atproto's `assertSpaceAuthority` answers it.
      await expect(
        importing(
          await archive(
            {
              $type: "org.atgrp.policy",
              grants: [{ role: "member", read: true }]
            },
            alice.did
          )
        )
      ).resolves.toMatchObject({
        status: 400,
        body: { error: "NotAuthorized" }
      });
      // One under org.atgrp.policy, which it implements, is taken in as it is (and is enforced once the group is switched on, as the move above shows).
      await expect(
        importing(
          await archive({
            $type: "org.atgrp.policy",
            grants: [{ role: "member", read: true }]
          })
        )
      ).resolves.toEqual({ status: 200, body: {} });
    });

    it("takes in no group at an address the new host's operator reserves, as the reference host takes in none (v0.15.0)", async () => {
      const arrivingAt = async (label: string): Promise<Answer> =>
        answerOf(
          await arriving(
            fresh,
            await consent({ from: old, to: fresh }, mover),
            CREATE_ACCOUNT,
            { json: { handle: `${label}${fresh.handleDomain}`, did: half.did } }
          )
        );

      await expect(arrivingAt("WWW")).resolves.toEqual({
        status: 400,
        body: {
          error: "HandleNotAvailable",
          message: `www${fresh.handleDomain} is reserved on this host`
        }
      });
      await expect(arrivingAt("www-crew")).resolves.toMatchObject({
        status: 200
      });
    });

    it("refuses an archive naming a space with a fragment for what it is, as atproto's PDS and the reference host name it, and keeps nothing of it", async () => {
      const { token } = await move(
        { from: old, to: fresh },
        half,
        mover,
        halfHandle(),
        "created"
      );
      const space = `${spaceOf(half.did, FORUM, "main")}#/x`;
      const importing = async (
        nsid: "importSpaceMeta" | "importRepo",
        archive: AsyncIterable<Uint8Array>
      ): Promise<Answer> => {
        const chunks: Uint8Array[] = [];

        for await (const chunk of archive) {
          chunks.push(chunk);
        }

        return answerOf(
          await arriving(fresh, token, `com.atproto.space.${nsid}`, {
            bytes: concat(chunks),
            type: STAR
          })
        );
      };
      const repoOf = (repo: string): AsyncGenerator<Uint8Array> =>
        writeRepoStar(
          {
            ver: 1,
            repo,
            space,
            rev: TID.now(),
            data: EMPTY_DIGEST
          } as never,
          []
        );

      await expect(
        importing(
          "importSpaceMeta",
          writeSpaceMetaStar({
            space: space as never,
            policy: { $type: "org.atgrp.policy", grants: [] },
            policyState: [],
            writers: []
          })
        )
      ).resolves.toMatchObject({
        status: 400,
        body: { error: "InvalidSpaceUri" }
      });
      await expect(
        importing("importRepo", repoOf(half.did))
      ).resolves.toMatchObject({
        status: 400,
        body: { error: "InvalidSpaceUri" }
      });
      // Whose repo it is comes first.
      await expect(
        importing("importRepo", repoOf(alice.did))
      ).resolves.toMatchObject({
        status: 400,
        body: { error: "RepoMismatch" }
      });
    });

    it("leaves the group working where it was when the move is abandoned before its PLC operation is sent, and the new host holding nothing of it once the move starts over", async () => {
      const first = await move(
        { from: old, to: fresh },
        half,
        mover,
        halfHandle(),
        "signed"
      );

      // The group goes on at its old host, its DID document naming it there.
      ok(
        "a label at the old host",
        await writeAs(old, alice, half.did, membersOf(half.did), [
          create(LABEL, TID.now(), labelOn(alice.did, "steward"))
        ])
      );
      await expect(
        query(old, "com.atproto.sync.getRepoStatus", { did: half.did }).then(
          async (answer) => answer.json()
        )
      ).resolves.toMatchObject({ active: true });
      await expect(plcData(half.did)).resolves.toMatchObject({
        services: { atproto_pds: { endpoint: old.url } }
      });
      // The new host serves nothing of it, under its DID or the handle it asked for.
      await expect(
        query(fresh, "com.atproto.sync.getRepoStatus", { did: half.did }).then(
          async (answer) => answer.json()
        )
      ).resolves.toMatchObject({ error: "RepoNotFound" });
      await expect(
        query(fresh, "com.atproto.identity.resolveHandle", {
          handle: halfHandle()
        }).then(async (answer) => answer.json())
      ).resolves.toMatchObject({ error: "HandleNotFound" });
      // What it took in answers only the session it gave, and only for the move.
      await expect(
        answerOf(
          await arriving(
            fresh,
            first.token,
            "com.atproto.server.checkAccountStatus"
          )
        )
      ).resolves.toMatchObject({
        status: 200,
        body: { activated: false, validDid: false }
      });

      // Started over, the arrival under way gives way: its session ends, and what it took in is gone.
      const again = await move(
        { from: old, to: fresh },
        half,
        mover,
        halfHandle(),
        "created"
      );

      await expect(
        answerOf(
          await arriving(
            fresh,
            first.token,
            "com.atproto.server.checkAccountStatus"
          )
        )
      ).resolves.toMatchObject({
        status: 401,
        body: { error: "InvalidToken" }
      });
      await expect(
        answerOf(
          await arriving(
            fresh,
            again.token,
            "com.atproto.server.checkAccountStatus"
          )
        )
      ).resolves.toMatchObject({
        status: 400,
        body: { error: "RepoNotFound" }
      });
      // The operation the old host signed for the first arrival names keys the new host no longer holds: submitted now, it is refused before the directory sees it.
      await expect(
        answerOf(
          await arriving(
            fresh,
            again.token,
            "com.atproto.identity.submitPlcOperation",
            { json: { operation: first.operation } }
          )
        )
      ).resolves.toMatchObject({
        status: 400,
        body: { message: "Incorrect signing key" }
      });
      await expect(plcData(half.did)).resolves.toMatchObject({
        services: { atproto_pds: { endpoint: old.url } }
      });
    });

    it("refuses to switch the group on before the directory names the new host, and switches it on once it does", async () => {
      const moving = await move(
        { from: old, to: fresh },
        half,
        mover,
        halfHandle(),
        "signed"
      );
      const activating = async (): Promise<Answer> =>
        answerOf(
          await arriving(
            fresh,
            moving.token,
            "com.atproto.server.activateAccount",
            { json: {} }
          )
        );

      // Everything is there but the directory's word: it is not switched on, so two hosts never both act for it.
      await expect(activating()).resolves.toMatchObject({
        status: 400,
        body: {
          error: "InvalidRequest",
          message: expect.stringContaining("does not name this host") as unknown
        }
      });
      await expect(
        query(fresh, "com.atproto.sync.getRepoStatus", { did: half.did }).then(
          async (answer) => answer.json()
        )
      ).resolves.toMatchObject({ error: "RepoNotFound" });

      // Once the operation is submitted, it is.
      ok(
        "the operation",
        await answerOf(
          await arriving(
            fresh,
            moving.token,
            "com.atproto.identity.submitPlcOperation",
            { json: { operation: moving.operation } }
          )
        )
      );
      await expect(activating()).resolves.toEqual({ status: 200, body: {} });
      await expect(
        query(fresh, "com.atproto.sync.getRepoStatus", { did: half.did }).then(
          async (answer) => answer.json()
        )
      ).resolves.toMatchObject({ active: true });
      // Its session ended with its arrival.
      await expect(activating()).resolves.toMatchObject({
        status: 401,
        body: { error: "InvalidToken" }
      });
    });
  });
});
