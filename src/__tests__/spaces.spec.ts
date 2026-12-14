import { membersSpace as membersOf, type Account } from "@saeris/terrarium";
import * as v from "valibot";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import { lexicons } from "../lexicons";
import { expectSpecRecord } from "./spec/conforms";
import { asGroup, askGroupAuth, groupToken, prover, proven } from "./as-group";
import {
  createGroup,
  serviceAuth,
  startSandbox,
  type Sandbox
} from "./sandbox";

/**
 * A group's other spaces, as the spec's "Group configuration spaces" has them: made and ended with `com.atproto.space.createSpace` and `deleteSpace` under an `org.atgrp.policy`, which the host publishes in the space and changes with `updateSpace`; listed in the members space's index (`org.atgrp.space`, which the host alone writes) unless `unlisted`; the meta and members spaces never ended. A space whose policy lets admins write as the group also lets them publish in its public repo, and files with it.
 */

let sandbox: Sandbox;
let alice: Account;
let bob: Account;
let group: string;

const metaOf = (did: string): string => `at:space/${did}/org.atgrp.meta/self`;
const forum = (): string => `at:space/${group}/com.example.forum/main`;
const hidden = (): string => `at:space/${group}/com.example.admins/main`;

const policy = (
  extra: Record<string, unknown> = {}
): Record<string, unknown> => ({
  $type: "org.atgrp.policy",
  grants: [
    { role: "member", read: true, write: true },
    {
      role: "admin",
      read: true,
      permissions: ["space:com.example.forum?collection=*"]
    }
  ],
  ...extra
});

const outputIssues = (nsid: string, body: unknown): string[] => {
  const def = lexicons[nsid]?.["main"];
  const schema =
    def?.kind === "definition" && "output" in def
      ? def.output?.schema
      : undefined;

  return schema === undefined
    ? ["no output"]
    : (v.safeParse(schema, body).issues ?? []).map(
        (issue) => `${v.getDotPath(issue) ?? ""}: ${issue.message}`
      );
};

const spaceRecord = async (
  space: string,
  collection: string,
  rkey: string
): Promise<unknown> =>
  sandbox.call("GROUP", group, "spaceRecord", space, collection, rkey);

const index = async (): Promise<unknown[]> =>
  (await sandbox.call<[string, unknown][]>("GROUP", group, "indexEntries")).map(
    ([, entry]) => entry
  );

const spacesSeenBy = async (who: Account): Promise<string[]> => {
  const response = await sandbox.fetch(
    `/xrpc/org.atgrp.internal.getGroup?group=${group}`,
    {
      headers: {
        authorization: `Bearer ${await serviceAuth(sandbox, who, "org.atgrp.internal.getGroup")}`
      }
    }
  );
  const { spaces = [] } = await response.json<{
    spaces?: { uri: string }[];
  }>();

  return spaces.map(({ uri }) => uri);
};

describe("a group's other spaces", () => {
  beforeAll(async () => {
    sandbox = await startSandbox({ accounts: ["alice", "bob"] });
    alice = sandbox.accounts["alice"]!;
    bob = sandbox.accounts["bob"]!;

    const made = await createGroup(sandbox, alice, {
      handle: "spaces.cumulus.test",
      displayName: "Spaces",
      joinPolicy: "open"
    });

    if (!made.ok) {
      throw new Error(await made.text());
    }

    group = (await made.json<{ did: string }>()).did;
    await sandbox.fetch("/xrpc/org.atgrp.requestJoin", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${await serviceAuth(sandbox, bob, "org.atgrp.requestJoin")}`
      },
      body: JSON.stringify({ group })
    });
  }, 120_000);

  afterAll(async () => {
    await sandbox?.dispose();
  });

  it("is made by an admin's token for a space not yet made, its policy published in it and the space listed in the index", async () => {
    const admin = await groupToken(sandbox, alice, group, forum());

    expect(admin.scope).toContain(
      `space:com.example.forum?authority=${group}&skey=main&action=read&manage=create`
    );

    const made = await asGroup(
      sandbox,
      admin,
      "com.atproto.space.createSpace",
      {
        body: { spaceType: "com.example.forum", skey: "main", policy: policy() }
      }
    );

    expect(made).toEqual({ status: 200, body: { space: forum() } });
    expect(outputIssues("com.atproto.space.createSpace", made.body)).toEqual(
      []
    );
    await expect(
      spaceRecord(forum(), "com.atproto.space.policy", "self")
    ).resolves.toEqual({ $type: "com.atproto.space.policy", policy: policy() });

    const entries = await index();

    expect(entries).toEqual([
      {
        $type: "org.atgrp.space",
        space: forum(),
        createdAt: expect.any(String)
      }
    ]);
    entries.forEach((entry) => {
      expectSpecRecord("org.atgrp.space", entry);
    });

    // A member's roles may make no space, so they get no token to.
    const members = await askGroupAuth(
      sandbox,
      prover(),
      bob,
      group,
      `at:space/${group}/com.example.forum/other`
    );

    expect(members.status).toBe(403);

    // Made once, and never of the two types every group has.
    await expect(
      asGroup(sandbox, admin, "com.atproto.space.createSpace", {
        body: { spaceType: "com.example.forum", skey: "main", policy: policy() }
      })
    ).resolves.toMatchObject({
      status: 400,
      body: { error: "SpaceAlreadyExists" }
    });
    await expect(
      asGroup(sandbox, admin, "com.atproto.space.createSpace", {
        body: { spaceType: "org.atgrp.meta", skey: "main", policy: policy() }
      })
    ).resolves.toMatchObject({
      status: 400,
      body: { error: "InvalidRequest" }
    });
    await expect(
      asGroup(sandbox, admin, "com.atproto.space.createSpace", {
        body: {
          spaceType: "com.example.forum",
          skey: "main",
          // A policy of a kind it keeps no space under (`src/core/space-policy.ts`).
          policy: {
            $type: "com.atproto.managedspace.policy",
            managingApp: "did:web:app.example#app"
          }
        }
      })
    ).resolves.toMatchObject({
      status: 400,
      body: { error: "UnsupportedPolicy" }
    });
    // The token is for the space it names: another needs its own.
    await expect(
      asGroup(sandbox, admin, "com.atproto.space.createSpace", {
        body: { spaceType: "com.example.chat", skey: "main", policy: policy() }
      })
    ).resolves.toMatchObject({ status: 403, body: { error: "ScopeMissing" } });
  });

  it("leaves an unlisted space out of the index, and out of the view of those who don't read it", async () => {
    const admin = await groupToken(sandbox, alice, group, hidden());

    await expect(
      asGroup(sandbox, admin, "com.atproto.space.createSpace", {
        body: {
          spaceType: "com.example.admins",
          skey: "main",
          policy: {
            $type: "org.atgrp.policy",
            grants: [{ role: "admin", read: true }],
            unlisted: true
          }
        }
      })
    ).resolves.toMatchObject({ status: 200 });
    expect(
      (await index()).map((entry) => (entry as { space: string }).space)
    ).toEqual([forum()]);
    await expect(spacesSeenBy(alice)).resolves.toEqual([
      metaOf(group),
      membersOf(group),
      forum(),
      hidden()
    ]);
    await expect(spacesSeenBy(bob)).resolves.toEqual([
      metaOf(group),
      membersOf(group),
      forum()
    ]);
  });

  it("is changed only as the changer holds, keeps the members space as it must be, and declares the group while its meta is public", async () => {
    const members = await groupToken(sandbox, alice, group, membersOf(group));

    await expect(
      asGroup(sandbox, members, "com.atproto.space.updateSpace", {
        body: {
          space: membersOf(group),
          policy: {
            $type: "org.atgrp.policy",
            grants: [{ role: "member", read: true, write: true }],
            publicRead: true
          }
        }
      })
    ).resolves.toMatchObject({
      status: 400,
      body: { error: "MembersSpaceFixed" }
    });

    const meta = await groupToken(sandbox, alice, group, metaOf(group));
    const closed = await asGroup(
      sandbox,
      meta,
      "com.atproto.space.updateSpace",
      {
        body: {
          space: metaOf(group),
          policy: {
            $type: "org.atgrp.policy",
            grants: [
              { role: "member", read: true },
              { role: "admin", read: true }
            ]
          }
        }
      }
    );

    expect(closed).toEqual({ status: 200, body: {} });

    const declaration = await sandbox.fetch(
      `/xrpc/com.atproto.repo.getRecord?repo=${group}&collection=org.atgrp.declaration&rkey=self`
    );

    expect(declaration.status).toBe(400);
  });

  it("lets a role that writes every collection in a space as the group publish in its repo, files and all, and serves the files records there reference", async () => {
    const admin = await groupToken(sandbox, alice, group, forum());

    expect(admin.scope.split(" ")).toEqual(
      expect.arrayContaining([
        "repo:*?action=create&action=delete&action=update",
        "blob:*/*"
      ])
    );

    const bytes = new TextEncoder().encode("hello, group");
    const uploaded = await proven(
      sandbox,
      admin.key,
      "/xrpc/com.atproto.repo.uploadBlob",
      {
        headers: { "content-type": "text/plain" },
        body: bytes,
        token: admin.token
      }
    );
    const { blob } = await uploaded.json<{
      blob: { ref: { $link: string } };
    }>();

    expect(uploaded.status).toBe(200);
    expect(outputIssues("com.atproto.repo.uploadBlob", { blob })).toEqual([]);

    const cid = blob.ref.$link;
    const unlinked = await sandbox.fetch(
      `/xrpc/com.atproto.sync.getBlob?did=${group}&cid=${cid}`
    );

    // Nothing references it yet.
    expect(unlinked.status).toBe(400);

    const posted = await asGroup(
      sandbox,
      admin,
      "com.atproto.repo.createRecord",
      {
        body: {
          repo: group,
          collection: "com.example.post",
          rkey: "first",
          record: { $type: "com.example.post", text: "hi", file: blob }
        }
      }
    );

    expect(posted).toMatchObject({
      status: 200,
      body: {
        uri: `at://${group}/com.example.post/first`,
        validationStatus: "unknown"
      }
    });
    expect(outputIssues("com.atproto.repo.createRecord", posted.body)).toEqual(
      []
    );

    const served = await sandbox.fetch(
      `/xrpc/com.atproto.sync.getBlob?did=${group}&cid=${cid}`
    );

    expect(served.status).toBe(200);
    expect(served.headers.get("content-type")).toBe("text/plain");
    await expect(served.text()).resolves.toBe("hello, group");

    const listed = await sandbox.fetch(
      `/xrpc/com.atproto.sync.listBlobs?did=${group}`
    );
    const cids = await listed.json();

    expect(cids).toEqual({ cids: [cid] });
    expect(outputIssues("com.atproto.sync.listBlobs", cids)).toEqual([]);

    // A swap of a commit the repo isn't at changes nothing.
    await expect(
      asGroup(sandbox, admin, "com.atproto.repo.putRecord", {
        body: {
          repo: group,
          collection: "com.example.post",
          rkey: "first",
          record: { $type: "com.example.post", text: "edited" },
          swapCommit:
            "bafyreigbtj4x7ip5legnfznufuopl4sg4knzc2cof6duas4b3q2fy6swua"
        }
      })
    ).resolves.toMatchObject({ status: 400, body: { error: "InvalidSwap" } });

    // The group's declaration only at self, and only while anyone reads its meta space (closed above).
    await expect(
      asGroup(sandbox, admin, "com.atproto.repo.createRecord", {
        body: {
          repo: group,
          collection: "org.atgrp.declaration",
          rkey: "self",
          record: { $type: "org.atgrp.declaration" }
        }
      })
    ).resolves.toMatchObject({
      status: 400,
      body: { error: "InvalidRequest" }
    });

    // Deleting the record lets its file go.
    await asGroup(sandbox, admin, "com.atproto.repo.deleteRecord", {
      body: { repo: group, collection: "com.example.post", rkey: "first" }
    });
    expect(
      (
        await sandbox.fetch(
          `/xrpc/com.atproto.sync.getBlob?did=${group}&cid=${cid}`
        )
      ).status
    ).toBe(400);
  });

  it("is ended out of the index, its syncers told it is gone; the meta and members spaces never are", async () => {
    const admin = await groupToken(sandbox, alice, group, forum());

    await expect(
      asGroup(sandbox, admin, "com.atproto.space.deleteSpace", {
        body: { space: forum() }
      })
    ).resolves.toEqual({ status: 200, body: {} });
    await expect(index()).resolves.toEqual([]);

    const again = await sandbox.fetch(
      "/xrpc/com.atproto.space.authorizeSpaceSync",
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          space: forum(),
          credentialKey:
            "did:key:zDnaembgSGUhZULN2Caob4HLJPaxBh92N7rtH21TErzqf8HQo"
        })
      }
    );

    await expect(again.json()).resolves.toMatchObject({
      error: "SpaceDeleted"
    });

    const meta = await groupToken(sandbox, alice, group, metaOf(group));

    await expect(
      asGroup(sandbox, meta, "com.atproto.space.deleteSpace", {
        body: { space: metaOf(group) }
      })
    ).resolves.toMatchObject({ status: 403, body: { error: "NotAuthorized" } });
  });

  it("answers its policy methods as atproto's do, in their order: the scope, the space's authority, the policy asked, whether the space is kept, then the member's roles", async () => {
    const elsewhere = `at:space/${alice.did}/com.example.forum/main`;
    const never = `at:space/${group}/com.example.forum/never`;
    // A grant reaching the space wherever it is, and one reaching only the group's: as an app's session may hold either.
    const anywhere = {
      scope: `space:com.example.forum?authority=${alice.did}&action=read_self&manage=update&manage=delete space:com.example.forum?manage=update&manage=delete`,
      clientId: "https://app.example/client-metadata.json"
    };
    const refusal = async (
      method: string,
      ...args: unknown[]
    ): Promise<unknown> => {
      const answer = await sandbox.call<{
        refused?: { status: number; error: string };
      }>("GROUP", group, method, alice.did, ...args);

      return answer.refused ?? "answered";
    };

    // Another account's space, once the scope reaches it, is no space of the group's to be found or not: `NotAuthorized`, a 400, as `assertSpaceAuthority` answers.
    await expect(
      refusal("updateSpace", anywhere, elsewhere, policy())
    ).resolves.toMatchObject({ status: 400, error: "NotAuthorized" });
    await expect(
      refusal("deleteSpace", anywhere, elsewhere)
    ).resolves.toMatchObject({ status: 400, error: "NotAuthorized" });
    await expect(
      refusal("exportSpaceMeta", anywhere.scope, elsewhere)
    ).resolves.toMatchObject({ status: 400, error: "NotAuthorized" });

    // The policy asked is read before whether the space is kept, as the PDS normalizes it first.
    await expect(
      refusal("updateSpace", anywhere, never, { $type: "com.example.policy" })
    ).resolves.toMatchObject({ status: 400, error: "UnsupportedPolicy" });
    await expect(
      refusal("updateSpace", anywhere, never, policy())
    ).resolves.toMatchObject({ status: 400, error: "SpaceNotFound" });

    // A space deleted (the forum, above) is deleted again, telling nobody; one never made is not found; and the scope is still asked first.
    await expect(refusal("deleteSpace", anywhere, forum())).resolves.toBe(
      "answered"
    );
    await expect(
      refusal("deleteSpace", anywhere, never)
    ).resolves.toMatchObject({ status: 400, error: "SpaceNotFound" });
    await expect(
      refusal(
        "deleteSpace",
        { ...anywhere, scope: "space:com.example.forum?manage=update" },
        forum()
      )
    ).resolves.toMatchObject({ status: 403, error: "ScopeMissing" });

    // `getSpace`'s `space` is read before its token, and its scope before the space's authority: a group token reaches only the group's own spaces.
    const unauthenticated = await sandbox.fetch(
      "/xrpc/com.atproto.space.getSpace?space=not-a-space"
    );

    expect(unauthenticated.status).toBe(400);
    await expect(unauthenticated.json()).resolves.toMatchObject({
      error: "InvalidRequest"
    });

    const meta = await groupToken(sandbox, alice, group, metaOf(group));

    await expect(
      asGroup(sandbox, meta, "com.atproto.space.getSpace", {
        params: { space: `at:space/${alice.did}/org.atgrp.meta/self` }
      })
    ).resolves.toMatchObject({ status: 403, body: { error: "ScopeMissing" } });
  });

  it("answers a procedure whose lexicon declares no output with nothing, and reads an encoding and an HTTP method as XRPC reads them", async () => {
    const admin = await groupToken(sandbox, alice, group, hidden());
    const { body: kept } = await asGroup(
      sandbox,
      admin,
      "com.atproto.space.getSpace",
      { params: { space: hidden() } }
    );
    const update = async (
      headers: Record<string, string>,
      body: BodyInit
    ): Promise<Response> =>
      proven(sandbox, admin.key, "/xrpc/com.atproto.space.updateSpace", {
        headers,
        body,
        token: admin.token
      });
    const input = JSON.stringify({ space: hidden(), policy: kept["policy"] });

    // A 200 with no body at all, as atproto's server ends a handler that answers nothing: no `{}`, no Content-Type. An encoding is read lower-cased, its parameters dropped.
    const updated = await update(
      { "content-type": "Application/JSON; charset=utf-8" },
      input
    );

    expect(updated.status).toBe(200);
    expect(updated.headers.get("content-type")).toBeNull();
    await expect(updated.text()).resolves.toBe("");

    // Refused as atproto's xrpc-server words it: no body, no Content-Type, or another one.
    for (const [headers, body, message] of [
      [
        { "content-type": "application/json" },
        new Uint8Array(),
        "A request body is expected but none was provided"
      ],
      [
        {},
        new TextEncoder().encode(input),
        "Request encoding (Content-Type) required but not provided"
      ],
      [
        { "content-type": "text/plain" },
        input,
        "Wrong request encoding (Content-Type): text/plain"
      ]
    ] as const) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each in turn
      const refused = await update(headers, body);

      expect(refused.status).toBe(400);
      // oxlint-disable-next-line eslint/no-await-in-loop -- each in turn
      await expect(refused.json()).resolves.toEqual({
        error: "InvalidRequest",
        message
      });
    }

    // One of the spec's own procedures that declares none answers nothing too.
    const left = await sandbox.fetch("/xrpc/org.atgrp.leaveGroup", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${await serviceAuth(sandbox, bob, "org.atgrp.leaveGroup")}`
      },
      body: JSON.stringify({ group })
    });

    expect(left.status).toBe(200);
    await expect(left.text()).resolves.toBe("");

    // HEAD asks a query as GET does, without its body.
    const head = await sandbox.fetch(
      "/xrpc/com.atproto.server.describeServer",
      { method: "HEAD" }
    );

    expect(head.status).toBe(200);
  });
});
