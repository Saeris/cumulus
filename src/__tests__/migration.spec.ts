import { verifySigWithDidKey } from "@atcute/crypto";
import { fromBytes, type Bytes } from "@atcute/cbor";
import { fromBase64Url } from "@atcute/multibase";
import { encodeUtf8 } from "@atcute/uint8array";
import {
  def as shapes,
  MemoryBlockstore,
  readCarWithRoot,
  verifyCommitSig
} from "@atproto/repo";
import { readRepoStar, readSpaceMetaStar } from "@atproto/space";
import type { Account } from "@saeris/terrarium";
import * as TID from "@atcute/tid";
import * as v from "valibot";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import { lexicons } from "../lexicons";
import { asGroup, proven, type Prover } from "./as-group";
import { groupSession } from "./oauth-app";
import {
  startSandbox,
  subscribe,
  type Sandbox,
  type Subscription
} from "./sandbox";
import {
  call,
  confirm,
  create,
  eventually,
  invite,
  inboxOf,
  LABEL,
  labelOn,
  makeGroup,
  makeInbox,
  manage,
  membersOf,
  membership,
  metaOf,
  query,
  recordIn,
  requestJoin,
  spaceOf,
  update,
  writeAs,
  writeOwn,
  admit,
  type Answer,
  type Group
} from "./spec/groups";
import { readRepo, writers } from "./spec/readers";

/**
 * A group leaving this host by the standard account migration flow, as the spec has it: every call the flow makes of the account's old host, answered for a session as the group, as far as the approving member's roles let it, asked again at each call, and what each serves. The host it moves to taking it in is rrival.spec.ts's, and a whole move between two hosts spec/migration.spec.ts's.
 */

const FORUM = "com.example.forum";
const POST = "com.example.forum.post";
/** The host the group is moving to, by its DID: what a PDS's `createAccount` takes as its service auth's audience. */
const NEW_HOST = "did:web:elsewhere.test";
const CREATE_ACCOUNT = "com.atproto.server.createAccount";
/** What an app moving a group asks for: reading every space, writing as an admin does, the public repo and its files, and what the standard flow asks of the account it moves. */
const MOVING = [
  "atproto",
  "include:org.atgrp.authManageAdmin",
  "space:*?action=read",
  "repo:*",
  "blob:*/*",
  "identity:*",
  "account:status?action=manage",
  // An `rpc:` permission names a service (`did#id`) or any audience, and createAccount takes a bare DID: any, then.
  `rpc:${CREATE_ACCOUNT}?aud=*`
].join(" ");

interface Session {
  token: string;
  key: Prover;
  body: Record<string, unknown>;
}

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

/** Fails the setting up of the file unless `answer` is a success. */
const ok = (what: string, { status, body }: Answer): void => {
  if (status !== 200) {
    throw new Error(`${what} refused: ${JSON.stringify(body)}`);
  }
};

/** A value a group's object answered over RPC, or its refusal thrown. */
const valueOf = <T>(
  got:
    | { value: T }
    | { refused: { status: number; error: string; message: string } }
): T => {
  if ("refused" in got) {
    throw Object.assign(new Error(got.refused.message), got.refused);
  }

  return got.value;
};

/** An answer's bytes. */
const bytesOf = async (response: Response): Promise<Uint8Array> =>
  new Uint8Array(await response.arrayBuffer());

/** The scopes a session was given. */
const granted = (session: Session): string[] =>
  String(session.body["scope"]).split(" ");

/** The next `#account` event the firehose carries of `did`. */
const accountEvent = async (
  firehose: Subscription,
  did: string
): Promise<Record<string, unknown>> => {
  for (;;) {
    // oxlint-disable-next-line eslint/no-await-in-loop -- each frame in turn, until the group's #account
    const { header, body } = await firehose.next();

    if (header.t === "#account" && body["did"] === did) {
      return body;
    }
  }
};

describe("a group leaving this host by the standard account migration flow", () => {
  let sandbox: Sandbox;
  let group: Group;
  let alice: Account;
  let bob: Account;
  let carol: Account;
  let dave: Account;
  /** Who runs the host. */
  let oscar: Account;
  let forum: string;
  /** Alice's app, signed in as the group to move it. */
  let mover: Session;
  /** The group's files: one its public repo references, one its about record in its meta space does. */
  let file: { cid: string; mimeType: string; size: number; bytes: Uint8Array };
  let avatar: {
    cid: string;
    mimeType: string;
    size: number;
    bytes: Uint8Array;
  };

  /** A GET of `nsid` with `session`: the raw answer. */
  const get = async (
    session: Session,
    nsid: string,
    params: Record<string, string> = {}
  ): Promise<Response> =>
    proven(
      sandbox,
      session.key,
      `/xrpc/${nsid}?${new URLSearchParams(params).toString()}`,
      { method: "GET", token: session.token }
    );

  /** A POST of `nsid` with `session` and no input, as a procedure taking none is called. */
  const post = async (session: Session, nsid: string): Promise<Answer> => {
    const response = await proven(sandbox, session.key, `/xrpc/${nsid}`, {
      token: session.token
    });
    const text = await response.text();

    return {
      status: response.status,
      body: text === "" ? {} : (JSON.parse(text) as Record<string, unknown>)
    };
  };

  /** A file uploaded as the group with `session`, as `uploadBlob` answered it. */
  const upload = async (
    session: Session,
    mimeType: string,
    bytes: Uint8Array
  ): Promise<{
    cid: string;
    mimeType: string;
    size: number;
    bytes: Uint8Array;
  }> => {
    const response = await proven(
      sandbox,
      session.key,
      "/xrpc/com.atproto.repo.uploadBlob",
      {
        headers: { "content-type": mimeType },
        body: bytes,
        token: session.token
      }
    );

    if (!response.ok) {
      throw new Error(`upload refused: ${await response.text()}`);
    }

    const { blob } = await response.json<{
      blob: { ref: { $link: string }; size: number };
    }>();

    return { cid: blob.ref.$link, mimeType, size: blob.size, bytes };
  };

  /** `did`'s document data, as the sandbox's directory serves it now. */
  const plcData = async (did: string): Promise<Record<string, unknown>> =>
    (
      await sandbox.terrarium.fetch(
        new Request(`https://plc.directory/${did}/data`)
      )
    ).json<Record<string, unknown>>();

  /** `did`'s status, as `getRepoStatus` answers anyone. */
  const repoStatus = async (did: string): Promise<Record<string, unknown>> =>
    (await query(sandbox, "com.atproto.sync.getRepoStatus", { did })).json<
      Record<string, unknown>
    >();

  beforeAll(async () => {
    sandbox = await startSandbox({
      accounts: ["alice", "bob", "carol", "dave", "oscar"],
      admins: ["oscar"]
    });
    alice = sandbox.accounts["alice"]!;
    bob = sandbox.accounts["bob"]!;
    carol = sandbox.accounts["carol"]!;
    dave = sandbox.accounts["dave"]!;
    oscar = sandbox.accounts["oscar"]!;
    group = await makeGroup(sandbox, "alice", "movers");
    forum = spaceOf(group.did, FORUM, "main");

    // Bob is a member, who confirms at his own PDS, and posts in a forum the group makes, which its labels then mark.
    await admit(sandbox, alice, group.did, [bob]);
    ok("bob's confirmation", await confirm(sandbox, bob, group.did));
    ok(
      "the forum",
      await manage(
        sandbox,
        alice,
        group.did,
        forum,
        "com.atproto.space.createSpace",
        {
          spaceType: FORUM,
          skey: "main",
          policy: {
            $type: "org.atgrp.policy",
            grants: [{ role: "member", read: true, write: true }]
          }
        }
      )
    );

    const rkey = TID.now();

    ok(
      "bob's post",
      await writeOwn(sandbox, bob, forum, POST, rkey, {
        text: "first",
        createdAt: new Date().toISOString()
      })
    );
    ok(
      "the label on bob",
      await writeAs(sandbox, alice, group.did, membersOf(group.did), [
        create(LABEL, TID.now(), labelOn(bob.did, "!hide"))
      ])
    );
    ok(
      "the label on bob's post",
      await writeAs(sandbox, alice, group.did, forum, [
        create(
          LABEL,
          TID.now(),
          labelOn(recordIn(forum, bob.did, POST, rkey), "!hide")
        )
      ])
    );

    // Alice's app, signed in as the group, gives it a face and a post with a file of its own.
    mover = await groupSession(sandbox, alice, group.did, MOVING);
    file = await upload(mover, "text/plain", encodeUtf8("the group's notes"));
    avatar = await upload(
      mover,
      "image/png",
      Uint8Array.from([137, 80, 78, 71, 13, 10, 26, 10])
    );
    ok(
      "the post",
      await asGroup(sandbox, mover, "com.atproto.repo.createRecord", {
        body: {
          repo: group.did,
          collection: "com.example.post",
          rkey: "notes",
          record: {
            $type: "com.example.post",
            text: "notes",
            file: {
              $type: "blob",
              ref: { $link: file.cid },
              mimeType: file.mimeType,
              size: file.size
            }
          }
        }
      })
    );
    ok(
      "the face",
      await asGroup(sandbox, mover, "com.atproto.space.putRecord", {
        body: {
          repo: group.did,
          space: metaOf(group.did),
          collection: "org.atgrp.about",
          rkey: "self",
          record: {
            $type: "org.atgrp.about",
            displayName: "Movers",
            avatar: {
              $type: "blob",
              ref: { $link: avatar.cid },
              mimeType: avatar.mimeType,
              size: avatar.size
            }
          }
        }
      })
    );

    // The group invites dave, in his inbox at his PDS; and carol asks to join, which the group keeps privately.
    ok("dave's inbox", await makeInbox(sandbox, dave));
    ok("dave's invite", await invite(sandbox, alice, group.did, dave.did));
    ok("carol's request", await requestJoin(sandbox, carol, group.did));

    // Bob's PDS tells the group of his writes in its own time.
    if (
      !(await eventually(async () =>
        (await writers(sandbox, forum, alice)).includes(bob.did)
      ))
    ) {
      throw new Error("bob's post never reached the forum's writer set");
    }
  }, 240_000);

  afterAll(async () => {
    await sandbox.dispose();
  });

  it("gives an app what moving the group asks only as far as the approving member's roles grant it, and asks their roles again at each call", async () => {
    // The admin role every group starts with grants it all; a member's grants none of it.
    expect(granted(mover)).toEqual(
      expect.arrayContaining([
        "identity:*",
        "account:status?action=manage",
        `rpc:${CREATE_ACCOUNT}?aud=*`
      ])
    );

    const member = await groupSession(sandbox, bob, group.did, MOVING);

    expect(
      granted(member).filter(
        (scope) =>
          scope.startsWith("identity:") ||
          scope.startsWith("account:") ||
          scope.startsWith("rpc:com.atproto")
      )
    ).toEqual([]);
    await expect(
      post(member, "com.atproto.identity.requestPlcOperationSignature")
    ).resolves.toMatchObject({ status: 403, body: { error: "ScopeMissing" } });

    // Made an admin, bob signs an app in with all of it; made a member again, the app keeps its scope and his roles refuse each call.
    const asAdmin = async (roles: string[]) =>
      writeAs(sandbox, alice, group.did, membersOf(group.did), [
        update("org.atgrp.membership", bob.did, membership(roles))
      ]);

    ok("bob made an admin", await asAdmin(["admin", "member"]));

    const promoted = await groupSession(sandbox, bob, group.did, MOVING);

    expect(granted(promoted)).toEqual(expect.arrayContaining(["identity:*"]));
    ok("bob made a member again", await asAdmin(["member"]));

    await expect(
      asGroup(sandbox, promoted, "com.atproto.identity.signPlcOperation", {
        body: {}
      })
    ).resolves.toMatchObject({
      status: 403,
      body: {
        error: "Forbidden",
        message: "no role of yours grants identity:*"
      }
    });
    await expect(
      asGroup(sandbox, promoted, "com.atproto.server.deactivateAccount", {
        body: {}
      })
    ).resolves.toMatchObject({ status: 403, body: { error: "Forbidden" } });
    expect(
      (
        await get(promoted, "com.atproto.server.getServiceAuth", {
          aud: NEW_HOST,
          lxm: CREATE_ACCOUNT
        })
      ).status
    ).toBe(403);
    await expect(repoStatus(group.did)).resolves.toMatchObject({
      active: true
    });
  });

  it("says how the group stands, as a PDS says of an account moving", async () => {
    const response = await get(mover, "com.atproto.server.checkAccountStatus");
    const status = await response.json<Record<string, unknown>>();
    const latest = await (
      await query(sandbox, "com.atproto.sync.getLatestCommit", {
        did: group.did
      })
    ).json<{ cid: string; rev: string }>();

    expect(
      outputIssues("com.atproto.server.checkAccountStatus", status)
    ).toEqual([]);
    // Its two files are both referenced and both here; its public repo holds its declaration and its post.
    expect(status).toEqual({
      activated: true,
      validDid: true,
      repoCommit: latest.cid,
      repoRev: latest.rev,
      repoBlocks: expect.any(Number) as unknown,
      indexedRecords: 2,
      privateStateValues: 0,
      expectedBlobs: 2,
      importedBlobs: 2
    });
  });

  it("gives the host the group moves to its consent, as service auth for createAccount signed by the group's own key", async () => {
    const exp = Math.floor(Date.now() / 1000) + 300;
    const response = await get(mover, "com.atproto.server.getServiceAuth", {
      aud: NEW_HOST,
      lxm: CREATE_ACCOUNT,
      exp: String(exp)
    });
    const body = await response.json<{ token: string }>();
    const [header = "", payload = "", sig = ""] = body.token.split(".");
    const claims = JSON.parse(
      new TextDecoder().decode(fromBase64Url(payload))
    ) as Record<string, unknown>;
    const { verificationMethods } = (await plcData(group.did)) as {
      verificationMethods: { atproto: string };
    };

    expect(response.status).toBe(200);
    expect(outputIssues("com.atproto.server.getServiceAuth", body)).toEqual([]);
    expect(claims).toMatchObject({
      iss: group.did,
      aud: NEW_HOST,
      lxm: CREATE_ACCOUNT,
      exp
    });
    // The new host checks it against the group's DID document, as any service auth: the key there signed it.
    await expect(
      verifySigWithDidKey(
        verificationMethods.atproto,
        new Uint8Array(fromBase64Url(sig)),
        encodeUtf8(`${header}.${payload}`)
      )
    ).resolves.toBe(true);

    // Only that method, lapsing within the hour, and only for another service: neither this host, nor the group, whoever holds it to have signed for itself, nor a service named as none is.
    for (const [params, error, status] of [
      ...[
        "did:web:cumulus.test",
        "did:web:cumulus.test#atproto_pds",
        group.did,
        `${group.did}#atproto_pds`,
        `${NEW_HOST}#`,
        `${NEW_HOST}#atproto_pds#more`
      ].map(
        (aud) => [{ aud, lxm: CREATE_ACCOUNT }, "InvalidRequest", 400] as const
      ),
      [
        { aud: NEW_HOST, lxm: "com.atproto.repo.createRecord" },
        "InvalidRequest",
        400
      ],
      [
        {
          aud: NEW_HOST,
          lxm: CREATE_ACCOUNT,
          exp: String(Math.floor(Date.now() / 1000) + 7200)
        },
        "BadExpiration",
        400
      ]
    ] as const) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each refusal in turn
      const refused = await get(
        mover,
        "com.atproto.server.getServiceAuth",
        params
      );

      expect(refused.status).toBe(status);
      // oxlint-disable-next-line eslint/no-await-in-loop -- as above
      await expect(refused.json()).resolves.toMatchObject({ error });
    }

    // A session whose scope names one service gets service auth for that one alone.
    const named = await groupSession(
      sandbox,
      alice,
      group.did,
      `atproto rpc:${CREATE_ACCOUNT}?aud=${encodeURIComponent(`${NEW_HOST}#atproto_pds`)}`
    );

    expect(
      (
        await get(named, "com.atproto.server.getServiceAuth", {
          aud: `${NEW_HOST}#atproto_pds`,
          lxm: CREATE_ACCOUNT
        })
      ).status
    ).toBe(200);
    await expect(
      (
        await get(named, "com.atproto.server.getServiceAuth", {
          aud: NEW_HOST,
          lxm: CREATE_ACCOUNT
        })
      ).json()
    ).resolves.toMatchObject({ error: "ScopeMissing" });
  });

  it("serves everything the group stores in repos, labels among it, and nothing it keeps privately", async () => {
    const listed = await (
      await get(mover, "com.atproto.space.listSpaces")
    ).json<{ spaces: { space: string; spaceRev?: string }[] }>();
    const own = [metaOf(group.did), membersOf(group.did), forum];

    expect(outputIssues("com.atproto.space.listSpaces", listed)).toEqual([]);
    // Every space it is the authority of, and its repo in dave's inbox, where its invite is: each with its repo there, and each of its own with the space's revision.
    expect(listed.spaces.map(({ space }) => space).toSorted()).toEqual(
      [...own, inboxOf(dave.did)].toSorted()
    );
    expect(
      listed.spaces.filter(({ spaceRev }) => spaceRev !== undefined)
    ).toHaveLength(3);

    // Each space's state: its policy as the space has it, and its writer set as any syncer lists it, the group's own repo among it.
    const states = await Promise.all(
      own.map(async (space) => {
        const meta = await readSpaceMetaStar([
          await bytesOf(
            await get(mover, "com.atproto.space.exportSpaceMeta", { space })
          )
        ]);
        const { policy } = (
          await asGroup(sandbox, mover, "com.atproto.space.getSpace", {
            params: { space }
          })
        ).body;

        expect(meta.space).toBe(space);
        expect(meta.policy).toEqual(policy);
        expect(meta.policyState).toEqual([]);
        expect(meta.writers.map(({ did }) => did).toSorted()).toEqual(
          (await writers(sandbox, space, alice)).toSorted()
        );

        return JSON.stringify(meta, (_key, value: unknown) =>
          value instanceof Uint8Array ? [...value] : value
        );
      })
    );
    // Its repo in each, and in dave's inbox, read by dave: every record of the group's there, as a reader with a credential reads them, labels among them.
    const repos = await Promise.all(
      [
        ...own.map((uri) => [uri, alice] as const),
        [inboxOf(dave.did), dave] as const
      ].map(async ([space, reader]) => {
        const star = await bytesOf(
          await get(mover, "com.atproto.space.getRepo", {
            space,
            repo: group.did
          })
        );
        const repo = await readRepoStar([star]);
        const paths: string[] = [];

        for await (const record of repo.records) {
          paths.push(`${record.collection}/${record.rkey}`);
        }

        expect(paths.toSorted()).toEqual(
          [
            ...(await readRepo(sandbox, space, group.did, reader)).keys()
          ].toSorted()
        );

        return new TextDecoder().decode(star);
      })
    );
    const exported = [...states, ...repos];

    expect(exported.join("\n")).toContain(LABEL);

    // Its files: the public repo's, as anyone reads them, and the meta space's, to the session.
    await expect(
      (
        await query(sandbox, "com.atproto.sync.listBlobs", { did: group.did })
      ).json()
    ).resolves.toEqual({ cids: [file.cid] });
    await expect(
      (
        await get(mover, "com.atproto.space.listBlobs", {
          space: metaOf(group.did),
          repo: group.did
        })
      ).json()
    ).resolves.toEqual({ cids: [avatar.cid] });
    await expect(
      bytesOf(
        await get(mover, "com.atproto.space.getBlob", {
          space: metaOf(group.did),
          repo: group.did,
          cid: avatar.cid
        })
      )
    ).resolves.toEqual(avatar.bytes);

    // Carol's request is the host's to keep: nothing exported names her, while the group's stewards see it waiting.
    expect(exported.join("\n")).not.toContain(carol.did);
    await expect(
      call(sandbox, alice, "org.atgrp.listJoinRequests", {
        params: { group: group.did }
      })
    ).resolves.toMatchObject({
      body: { requests: [expect.objectContaining({ member: carol.did })] }
    });

    // A member's session reads only what their roles do: bob reads the forum, not the group's repo in dave's inbox.
    const member = await groupSession(sandbox, bob, group.did, MOVING);

    expect(
      (
        await get(member, "com.atproto.space.getRepo", {
          space: inboxOf(dave.did),
          repo: group.did
        })
      ).status
    ).toBe(403);
    expect(
      (
        await get(member, "com.atproto.space.getRepo", {
          space: forum,
          repo: group.did
        })
      ).status
    ).toBe(200);
  });

  it("switches a group off apart from a takedown, so lifting one never lifts the other, and switches it on again only where its DID document names this host", async () => {
    const lamp = await makeGroup(sandbox, "alice", "lamp");
    const app = await groupSession(sandbox, alice, lamp.did, MOVING);
    const firehose = await subscribe(sandbox);
    const takedown = async (applied: boolean): Promise<Answer> =>
      call(sandbox, oscar, "com.atproto.admin.updateSubjectStatus", {
        body: {
          subject: { $type: "com.atproto.admin.defs#repoRef", did: lamp.did },
          takedown: { applied, ...(applied && { ref: "case-9" }) }
        }
      });
    const activate = async () =>
      sandbox.call<Parameters<typeof valueOf>[0]>(
        "GROUP",
        lamp.did,
        "activate",
        alice.did
      );

    try {
      await expect(
        asGroup(sandbox, app, "com.atproto.server.deactivateAccount", {
          body: {}
        })
      ).resolves.toEqual({ status: 200, body: {} });
      // The network is told as a PDS tells it of an account switched off.
      await expect(accountEvent(firehose, lamp.did)).resolves.toMatchObject({
        active: false,
        status: "deactivated"
      });
    } finally {
      firehose.close();
    }

    await expect(repoStatus(lamp.did)).resolves.toEqual({
      did: lamp.did,
      active: false,
      status: "deactivated"
    });
    await expect(
      (
        await query(sandbox, "com.atproto.sync.getRepo", { did: lamp.did })
      ).json()
    ).resolves.toMatchObject({ error: "RepoDeactivated" });

    // Its session stays, to ask how it stands and switch it on again; it writes nothing, and no new app is signed in as it.
    await expect(
      (await get(app, "com.atproto.server.checkAccountStatus")).json()
    ).resolves.toMatchObject({ activated: false, validDid: true });
    await expect(
      asGroup(sandbox, app, "com.atproto.space.putRecord", {
        body: {
          repo: lamp.did,
          space: metaOf(lamp.did),
          collection: "org.atgrp.about",
          rkey: "self",
          record: { $type: "org.atgrp.about", displayName: "Off" }
        }
      })
    ).resolves.toMatchObject({ body: { error: "RepoDeactivated" } });
    await expect(
      groupSession(sandbox, alice, lamp.did, MOVING)
    ).rejects.toThrow("RepoDeactivated");

    // Taken down and put back, it is still switched off: the takedown's lifting is not its switching on.
    ok("the takedown", await takedown(true));
    await expect(repoStatus(lamp.did)).resolves.toMatchObject({
      status: "takendown"
    });
    await expect(
      call(sandbox, oscar, "com.atproto.admin.getSubjectStatus", {
        params: { did: lamp.did }
      })
    ).resolves.toMatchObject({
      body: { takedown: { applied: true }, deactivated: { applied: true } }
    });
    // Nor does switching it on lift the takedown.
    expect(valueOf.bind(undefined, await activate())).toThrow(
      `${lamp.did} has been taken down`
    );

    const again = await subscribe(sandbox);

    try {
      ok("the takedown lifted", await takedown(false));
      await expect(repoStatus(lamp.did)).resolves.toMatchObject({
        active: false,
        status: "deactivated"
      });
      // The takedown ended its sessions, as a PDS ends a taken-down account's: its stewards switch it on as one would, here by the group's object itself.
      expect(valueOf(await activate())).toBeUndefined();

      const frames = [
        await again.next(),
        await again.next(),
        await again.next(),
        await again.next()
      ];

      // Put back but still off, it says only that: whoever reads it is told who it is and what its repo holds once it is on, its identity first, so what checks the commit is its DID document as it is now, whatever a relay kept of it from before.
      expect(frames.map(({ header, body }) => [header.t, body])).toEqual([
        [
          "#account",
          expect.objectContaining({ did: lamp.did, status: "deactivated" })
        ],
        ["#account", expect.objectContaining({ did: lamp.did, active: true })],
        [
          "#identity",
          expect.objectContaining({ did: lamp.did, handle: lamp.handle })
        ],
        ["#sync", expect.objectContaining({ did: lamp.did })]
      ]);

      // Its commit is the repo's latest, signed by the key the directory names, as a relay checks it.
      const { body } = frames[3]!;
      const { root, blocks } = await readCarWithRoot(
        fromBytes(body["blocks"] as Bytes)
      );
      const commit = await new MemoryBlockstore(blocks).readObj(
        root,
        shapes.commit
      );
      const { verificationMethods } = (await plcData(lamp.did)) as {
        verificationMethods: Record<string, string>;
      };

      await expect(
        (
          await query(sandbox, "com.atproto.sync.getLatestCommit", {
            did: lamp.did
          })
        ).json()
      ).resolves.toEqual({ cid: root.toString(), rev: body["rev"] });
      expect(commit).toMatchObject({ did: lamp.did, rev: body["rev"] });
      await expect(
        verifyCommitSig(commit, verificationMethods["atproto"]!)
      ).resolves.toBe(true);
    } finally {
      again.close();
    }

    await expect(repoStatus(lamp.did)).resolves.toMatchObject({
      active: true
    });
  });
});
