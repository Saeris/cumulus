import {
  P256PrivateKeyExportable,
  Secp256k1PrivateKeyExportable,
  verifySigWithDidKey
} from "@atcute/crypto";
import { fromBase64Url } from "@atcute/multibase";
import { concat, encodeUtf8 } from "@atcute/uint8array";
import {
  readRepoStar,
  readSpaceMetaStar,
  writeSpaceMetaStar
} from "@atproto/space";
import type { Account } from "@saeris/terrarium";
import * as TID from "@atcute/tid";
import * as v from "valibot";
import { afterAll, beforeAll, describe, expect, it, vi } from "vite-plus/test";
import { sha256 } from "../dpop";
import { lexicons } from "../lexicons";
import { submit } from "../plc";
import { asGroup, proven, type Prover } from "./as-group";
import { groupSession } from "./oauth-app";
import {
  SERVICE_DID,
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
  readRepo,
  recordIn,
  requestJoin,
  spaceOf,
  update,
  writeAs,
  writeOwn,
  writers,
  admit,
  type Answer,
  type Group
} from "./spec/groups";

/**
 * A group leaving this host by the standard account migration flow, as the spec has it: every call the flow makes of the account's old host, answered for a session as the group, as far as the approving member's roles let it, asked again at each call; and the pieces the host it moves to will be built from, each fed what this host exports and shown to hold the same group after. The spec's claims stay pending until a test shows a whole move, between two hosts, which the sandbox can't run yet: here the group is exported from the running host and imported into fresh storage of the same host's, under the same DID, its identity moved by a PLC operation this host signs.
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

    // Only that method, lapsing within the hour.
    for (const [params, error, status] of [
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
    ok("the takedown lifted", await takedown(false));
    await expect(repoStatus(lamp.did)).resolves.toMatchObject({
      active: false,
      status: "deactivated"
    });

    // The takedown ended its sessions, as a PDS ends a taken-down account's: its stewards switch it on as one would, here by the group's object itself.
    expect(valueOf(await activate())).toBeUndefined();
    await expect(repoStatus(lamp.did)).resolves.toMatchObject({
      active: true
    });
  });

  it("takes into fresh storage a public repo holding nothing, as a group whose face is private has", async () => {
    // No declaration is published for a group whose meta space only its members read, so its public repo is empty: a tree of no height.
    const hidden = await makeGroup(sandbox, "alice", "hidden", {
      metaPublicRead: false
    });
    const fresh = `empty:${hidden.did}`;
    const { verificationMethods } = (await plcData(hidden.did)) as {
      verificationMethods: { atproto: string };
    };
    const latest = await (
      await query(sandbox, "com.atproto.sync.getLatestCommit", {
        did: hidden.did
      })
    ).json();

    const car = await bytesOf(
      await query(sandbox, "com.atproto.sync.getRepo", { did: hidden.did })
    );

    expect(latest).toMatchObject({ cid: expect.any(String) as unknown });

    valueOf(
      await sandbox.call<Parameters<typeof valueOf>[0]>(
        "GROUP",
        fresh,
        "arrive",
        {
          did: hidden.did,
          handle: hidden.handle,
          signingKey: await (
            await Secp256k1PrivateKeyExportable.createKeypair()
          ).exportPrivateKey("raw"),
          kemKey: await (
            await P256PrivateKeyExportable.createKeypair()
          ).exportPrivateKey("raw")
        }
      )
    );
    expect(
      valueOf(
        await sandbox.call<Parameters<typeof valueOf>[0]>(
          "GROUP",
          fresh,
          "importRepo",
          car,
          verificationMethods.atproto
        )
      )
    ).toEqual(latest);
    // The same empty tree, its root kept, so the repo serves as it did and takes its next write.
    await expect(
      sandbox.call("GROUP", fresh, "describe")
    ).resolves.toMatchObject({ collections: [] });
    await expect(sandbox.call("GROUP", fresh, "exportCar")).resolves.toEqual(
      car
    );
  });

  it("takes into fresh storage only a repo the group's key signed, and only spaces under org.atgrp.policy", async () => {
    const fresh = `refusing:${group.did}`;
    const there = async <T>(method: string, ...args: unknown[]): Promise<T> =>
      sandbox.call<T>("GROUP", fresh, method, ...args);
    const stranger = await Secp256k1PrivateKeyExportable.createKeypair();
    const kem = await P256PrivateKeyExportable.createKeypair();
    const chunks: Uint8Array[] = [];

    valueOf(
      await there("arrive", {
        did: group.did,
        handle: group.handle,
        signingKey: await stranger.exportPrivateKey("raw"),
        kemKey: await kem.exportPrivateKey("raw")
      })
    );

    // A commit some other key signed is not the group's.
    await expect(
      there(
        "importRepo",
        await bytesOf(
          await query(sandbox, "com.atproto.sync.getRepo", { did: group.did })
        ),
        await stranger.exportPublicKey("did")
      )
    ).resolves.toMatchObject({
      refused: {
        error: "InvalidRequest",
        message: expect.stringContaining("not signed by") as unknown
      }
    });

    // A space under a PDS's baseline policy is none this host keeps a group's spaces under.
    for await (const chunk of writeSpaceMetaStar({
      space: forum as never,
      policy: { $type: "com.atproto.memberspace.policy", publicWrite: true },
      policyState: [],
      writers: []
    })) {
      chunks.push(chunk);
    }

    await expect(
      there("importSpaceMeta", concat(chunks))
    ).resolves.toMatchObject({ refused: { error: "UnsupportedPolicy" } });
  });

  it("is rebuilt whole from what it exports, in fresh storage, once its DID names the keys there: the same records, CIDs, policies, writer sets and files, and none of what this host keeps privately", async () => {
    // Fresh storage of the same host's, under the group's DID, with keys of its own: the sandbox runs one host, so the group arrives beside itself.
    const fresh = `arriving:${group.did}`;
    const there = async <T>(method: string, ...args: unknown[]): Promise<T> =>
      sandbox.call<T>("GROUP", fresh, method, ...args);
    const signing = await Secp256k1PrivateKeyExportable.createKeypair();
    const kem = await P256PrivateKeyExportable.createKeypair();
    const { verificationMethods } = (await plcData(group.did)) as {
      verificationMethods: { atproto: string; atproto_kem: string };
    };
    const scope = String(mover.body["scope"]);
    const own = [metaOf(group.did), membersOf(group.did), forum];
    const repoOf = async (space: string): Promise<Uint8Array> =>
      bytesOf(
        await get(mover, "com.atproto.space.getRepo", {
          space,
          repo: group.did
        })
      );
    const metaOfSpace = async (space: string): Promise<Uint8Array> =>
      bytesOf(await get(mover, "com.atproto.space.exportSpaceMeta", { space }));
    const car = await bytesOf(
      await query(sandbox, "com.atproto.sync.getRepo", { did: group.did })
    );

    valueOf(
      await there("arrive", {
        did: group.did,
        handle: group.handle,
        signingKey: await signing.exportPrivateKey("raw"),
        kemKey: await kem.exportPrivateKey("raw")
      })
    );

    // Its public repo: the commit its old key signed, as it was, so its head is the same.
    expect(
      valueOf(await there("importRepo", car, verificationMethods.atproto))
    ).toEqual(
      await (
        await query(sandbox, "com.atproto.sync.getLatestCommit", {
          did: group.did
        })
      ).json()
    );

    // Each space's state, then its repo there; and its repo in dave's inbox, whose state is dave's PDS's.
    await Promise.all(
      own.map(async (space) => {
        valueOf(await there("importSpaceMeta", await metaOfSpace(space)));
        valueOf(await there("importSpaceRepo", await repoOf(space)));
      })
    );
    valueOf(await there("importSpaceRepo", await repoOf(inboxOf(dave.did))));

    // Its files come after its records, as `listMissingBlobs` asks for them, kept once uploaded.
    await expect(there("missingBlobs", "", 100)).resolves.toEqual(
      [file.cid, avatar.cid].toSorted()
    );

    await Promise.all(
      [file, avatar].map(async (kept) =>
        there("keepUpload", kept.cid, kept.mimeType, kept.size)
      )
    );
    await expect(there("missingBlobs", "", 100)).resolves.toEqual([]);

    // Its identity moved by the operation this host signs: the keys there in place of its own, this host's rotation key kept, as nothing asked otherwise.
    const signed = await asGroup(
      sandbox,
      mover,
      "com.atproto.identity.signPlcOperation",
      {
        body: {
          verificationMethods: {
            atproto: await signing.exportPublicKey("did"),
            atproto_kem: await kem.exportPublicKey("did")
          }
        }
      }
    );

    expect(signed.status).toBe(200);
    expect(
      outputIssues("com.atproto.identity.signPlcOperation", signed.body)
    ).toEqual([]);
    expect(signed.body["operation"]).toMatchObject({
      type: "plc_operation",
      rotationKeys: [sandbox.rotationKey],
      alsoKnownAs: [`at://${group.handle}`]
    });
    await expect(
      post(mover, "com.atproto.identity.requestPlcOperationSignature")
    ).resolves.toEqual({ status: 200, body: {} });

    // Submitted by the host it moves to, as `submitPlcOperation` does.
    vi.stubGlobal(
      "fetch",
      async (input: RequestInfo | URL, init?: RequestInit) =>
        sandbox.terrarium.fetch(new Request(input, init))
    );

    try {
      await submit(
        "https://plc.directory",
        group.did,
        signed.body["operation"] as Parameters<typeof submit>[2]
      );
    } finally {
      vi.unstubAllGlobals();
    }

    // Here its DID document no longer names it as this host holds it, so it is not switched on again here; there, it is.
    await expect(
      (await get(mover, "com.atproto.server.checkAccountStatus")).json()
    ).resolves.toMatchObject({ validDid: false });
    valueOf(await there("activate", alice.did));

    // The same group: its repo, CAR for CAR; each space's state and repo, archive for archive; its files.
    await expect(there("exportCar")).resolves.toEqual(car);

    await Promise.all(
      [...own, inboxOf(dave.did)].map(async (space) => {
        expect(
          valueOf(await there("ownSpaceRepo", alice.did, scope, space))
        ).toEqual(await repoOf(space));
      })
    );
    await Promise.all(
      own.map(async (space) => {
        expect(
          valueOf(await there("exportSpaceMeta", alice.did, scope, space))
        ).toEqual(await metaOfSpace(space));
      })
    );

    await expect(there("listBlobs", "", "", 100)).resolves.toEqual([file.cid]);
    await expect(
      there("listBlobs", metaOf(group.did), "", 100)
    ).resolves.toEqual([avatar.cid]);

    // What this host keeps privately stayed: carol's request, the moderation queue its labels made, and the session moving it, which acts there as nothing.
    expect(
      valueOf(
        await there("listJoinRequests", alice.did, undefined, 50, SERVICE_DID)
      )
    ).toEqual({ requests: [] });
    expect(
      valueOf(
        await sandbox.call<Parameters<typeof valueOf>[0]>(
          "GROUP",
          group.did,
          "querySubjects",
          alice.did,
          { tags: [], sort: "oldest", limit: 50 },
          SERVICE_DID
        )
      )
    ).toMatchObject({ subjects: [expect.anything(), expect.anything()] });
    expect(
      valueOf(
        await there(
          "querySubjects",
          alice.did,
          { tags: [], sort: "oldest", limit: 50 },
          SERVICE_DID
        )
      )
    ).toEqual({ subjects: [] });
    await expect(
      there("authenticate", {
        accessHash: await sha256(mover.token),
        jkt: "unused",
        jti: "unused",
        spentUntil: Date.now() + 60_000,
        now: Date.now()
      })
    ).resolves.toMatchObject({ refused: { error: "invalid_token" } });

    // Here, once it has moved, the old host switches it off, and does not switch it on again.
    ok(
      "switching it off here",
      await asGroup(sandbox, mover, "com.atproto.server.deactivateAccount", {
        body: {}
      })
    );
    await expect(repoStatus(group.did)).resolves.toMatchObject({
      status: "deactivated"
    });
    await expect(
      post(mover, "com.atproto.server.activateAccount")
    ).resolves.toMatchObject({
      status: 400,
      body: { error: "InvalidRequest" }
    });
  });
});
