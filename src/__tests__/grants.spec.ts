import type { Account } from "@saeris/terrarium";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import { asGroup, groupToken, proven } from "./as-group";
import { groupSession } from "./oauth-app";
import { startSandbox, type Sandbox } from "./sandbox";
import {
  admit,
  create,
  makeGroup,
  manage,
  membersOf,
  spaceOf,
  update,
  writeAs,
  type Answer,
  type Group
} from "./spec/groups";

/**
 * How far each grant reaches, and no further: "Grants apply only to that space" of a space's policy, and "Any permission they add must already be covered by their own permissions" of whoever gives one. Each of these was a way past that which the reference host closed in v0.16.0: a policy's grant publishing in the group's public repo, managing one space taken for managing every one of its type, and a space made with a policy that gave its maker more than they held.
 */

const FORUM = "com.example.forum";
const POST = "com.example.post";

const ok = (what: string, { status, body }: Answer): void => {
  if (status !== 200) {
    throw new Error(`${what} refused: ${JSON.stringify(body)}`);
  }
};

describe("a grant", () => {
  let sandbox: Sandbox;
  let alice: Account;
  let bob: Account;
  let carol: Account;
  let dave: Account;
  let erin: Account;
  let frank: Account;
  let club: Group;
  let main: string;

  /** What an app `member` signs in to as the club gets of `scope`. */
  const given = async (member: Account, scope: string): Promise<string[]> => {
    const { body } = await groupSession(
      sandbox,
      member,
      club.did,
      `atproto ${scope}`
    );

    return String(body["scope"])
      .split(" ")
      .filter((one) => one !== "atproto");
  };

  const upload = async (
    held: { token: string; key: Parameters<typeof proven>[1] },
    type: string
  ): Promise<{ status: number; error: unknown }> => {
    const response = await proven(
      sandbox,
      held.key,
      "/xrpc/com.atproto.repo.uploadBlob",
      {
        headers: { "content-type": type },
        body: new TextEncoder().encode(`a file of ${type}`),
        token: held.token
      }
    );
    const { error } = await response.json<{ error?: string }>();

    return { status: response.status, error };
  };

  beforeAll(async () => {
    sandbox = await startSandbox({
      accounts: ["alice", "bob", "carol", "dave", "erin", "frank"]
    });
    [alice, bob, carol, dave, erin, frank] = [
      "alice",
      "bob",
      "carol",
      "dave",
      "erin",
      "frank"
    ].map((name) => sandbox.accounts[name]!) as [
      Account,
      Account,
      Account,
      Account,
      Account,
      Account
    ];
    club = await makeGroup(sandbox, "alice", "grants");
    main = spaceOf(club.did, FORUM, "main");

    ok(
      "the roles",
      await writeAs(sandbox, alice, club.did, membersOf(club.did), [
        // Makes spaces, and holds nothing else.
        create("org.atgrp.role", "maker", {
          permissions: ["space:*?manage=create"],
          canAssign: ["maker"]
        }),
        // Makes spaces at one key.
        create("org.atgrp.role", "keyed", {
          permissions: ["space:*?skey=mine&manage=create"]
        }),
        // Publishes posts, and takes none back.
        create("org.atgrp.role", "publisher", {
          permissions: [`repo:${POST}?action=create`]
        }),
        // Whatever each space's policy gives them.
        create("org.atgrp.role", "poster", {}),
        create("org.atgrp.role", "caretaker", {})
      ])
    );
    await admit(sandbox, alice, club.did, [bob], ["member", "maker"]);
    await admit(sandbox, alice, club.did, [carol], ["member", "keyed"]);
    await admit(sandbox, alice, club.did, [dave], ["member", "publisher"]);
    await admit(sandbox, alice, club.did, [erin], ["member", "poster"]);
    await admit(sandbox, alice, club.did, [frank], ["member", "caretaker"]);

    ok(
      "the forum",
      await manage(
        sandbox,
        alice,
        club.did,
        main,
        "com.atproto.space.createSpace",
        {
          spaceType: FORUM,
          skey: "main",
          policy: {
            $type: "org.atgrp.policy",
            grants: [
              { role: "member", read: true },
              ...["poster", "publisher"].map((role) => ({
                role,
                permissions: [`space:${FORUM}?collection=${POST}`]
              })),
              {
                role: "caretaker",
                permissions: [`space:${FORUM}?manage=update&manage=delete`]
              }
            ]
          }
        }
      )
    );
    ok(
      "the annex",
      await manage(
        sandbox,
        alice,
        club.did,
        spaceOf(club.did, FORUM, "annex"),
        "com.atproto.space.createSpace",
        {
          spaceType: FORUM,
          skey: "annex",
          policy: {
            $type: "org.atgrp.policy",
            grants: [{ role: "member", read: true }]
          }
        }
      )
    );
  }, 120_000);

  afterAll(async () => {
    await sandbox.dispose();
  });

  it("in a space's policy reaches that space, never the group's public repo", async () => {
    const poster = await groupToken(sandbox, erin, club.did, main);

    expect(poster.scope).toContain(`collection=${POST}`);
    expect(poster.scope).not.toContain("repo:");
    // Writing in the space is as it was.
    await expect(
      asGroup(sandbox, poster, "com.atproto.space.createRecord", {
        body: {
          repo: club.did,
          space: main,
          collection: POST,
          record: { $type: POST, text: "in the forum" }
        }
      })
    ).resolves.toMatchObject({ status: 200 });
    await expect(
      asGroup(sandbox, poster, "com.atproto.repo.createRecord", {
        body: {
          repo: club.did,
          collection: POST,
          record: { $type: POST, text: "in public" }
        }
      })
    ).resolves.toMatchObject({ status: 403, body: { error: "ScopeMissing" } });
  });

  it("to publish some writes of a collection gives those writes alone", async () => {
    await expect(given(dave, `repo:${POST}`)).resolves.toEqual([]);
    await expect(given(dave, `repo:${POST}?action=create`)).resolves.toEqual([
      `repo:${POST}?action=create`
    ]);

    // What the space's policy and their role both let them write.
    const publisher = await groupToken(sandbox, dave, club.did, main);

    expect(
      publisher.scope.split(" ").filter((one) => one.startsWith("repo:"))
    ).toEqual([`repo:${POST}?action=create`]);

    const posted = await asGroup(
      sandbox,
      publisher,
      "com.atproto.repo.createRecord",
      {
        body: {
          repo: club.did,
          collection: POST,
          rkey: "once",
          record: { $type: POST, text: "in public" }
        }
      }
    );

    expect(posted.status).toBe(200);
    await expect(
      asGroup(sandbox, publisher, "com.atproto.repo.deleteRecord", {
        body: { repo: club.did, collection: POST, rkey: "once" }
      })
    ).resolves.toMatchObject({ status: 403, body: { error: "ScopeMissing" } });
  });

  it("to manage one space is not one to manage every space of its type", async () => {
    await expect(given(frank, `space:${FORUM}?manage=delete`)).resolves.toEqual(
      []
    );
    await expect(
      given(frank, `space:${FORUM}?skey=annex&manage=delete`)
    ).resolves.toEqual([]);
    await expect(
      given(frank, `space:${FORUM}?skey=main&manage=delete`)
    ).resolves.toEqual([`space:${FORUM}?skey=main&manage=delete`]);
  });

  it("to make spaces at one key makes none at another", async () => {
    const policy = {
      $type: "org.atgrp.policy",
      grants: [{ role: "member", read: true }]
    };
    const made = async (skey: string): Promise<Answer> =>
      manage(
        sandbox,
        carol,
        club.did,
        spaceOf(club.did, "com.example.chat", skey),
        "com.atproto.space.createSpace",
        { spaceType: "com.example.chat", skey, policy }
      );

    await expect(made("other")).resolves.toMatchObject({ status: 403 });
    await expect(made("mine")).resolves.toMatchObject({ status: 200 });
  });

  it("to make spaces gives no more in the space made than its maker holds", async () => {
    // oxlint-disable-next-line unicorn/consistent-function-scoping -- asked only here
    const made = async (
      skey: string,
      grant: Record<string, unknown>
    ): Promise<Answer> =>
      manage(
        sandbox,
        bob,
        club.did,
        spaceOf(club.did, "com.example.chat", skey),
        "com.atproto.space.createSpace",
        {
          spaceType: "com.example.chat",
          skey,
          policy: {
            $type: "org.atgrp.policy",
            grants: [{ role: "member", read: true, write: true }, grant]
          }
        }
      );

    // Writing as the group in it, which no role of theirs does.
    await expect(
      made("seized", {
        role: "maker",
        permissions: ["space:com.example.chat?collection=*"]
      })
    ).resolves.toMatchObject({ status: 403, body: { error: "NotAuthorized" } });
    // To a role that isn't theirs to give.
    await expect(
      made("given", {
        role: "poster",
        permissions: ["space:com.example.chat?manage=create"]
      })
    ).resolves.toMatchObject({ status: 403, body: { error: "NotAuthorized" } });
    // What reading and writing in their own names it gives is the maker's to say.
    await expect(
      made("plain", { role: "maker", read: true })
    ).resolves.toMatchObject({ status: 200 });
  });

  it("to write in one space of a type is given to an app as that space alone, and reading the type beside it", async () => {
    const one = `authority=${club.did}&skey=main&collection=${POST}`;

    await expect(
      given(erin, `space:${FORUM}?collection=${POST}&action=create`)
    ).resolves.toEqual([`space:${FORUM}?${one}&action=create`]);
    await expect(
      given(erin, `space:${FORUM}?collection=${POST}&action=read&action=create`)
    ).resolves.toEqual([
      `space:${FORUM}?${one}&action=read&action=create`,
      `space:${FORUM}?authority=${club.did}&action=read`
    ]);
    // Named, it is given as asked.
    await expect(
      given(erin, `space:${FORUM}?skey=main&collection=${POST}`)
    ).resolves.toEqual([`space:${FORUM}?skey=main&collection=${POST}`]);
  });

  it("to upload files is the role's own, and of the types it names", async () => {
    // Their role holds nothing of its own, and so no files.
    const poster = await groupToken(sandbox, erin, club.did, main);

    expect(poster.scope).not.toContain("blob:");
    await expect(upload(poster, "image/png")).resolves.toEqual({
      status: 403,
      error: "Forbidden"
    });

    ok(
      "PNGs for posters",
      await writeAs(sandbox, alice, club.did, membersOf(club.did), [
        update("org.atgrp.role", "poster", { permissions: ["blob:image/png"] })
      ])
    );

    const pictures = await groupToken(sandbox, erin, club.did, main);

    expect(
      pictures.scope.split(" ").filter((one) => one.startsWith("blob:"))
    ).toEqual(["blob:image/png"]);
    await expect(upload(pictures, "image/png")).resolves.toEqual({
      status: 200,
      error: undefined
    });
    await expect(upload(pictures, "image/jpeg")).resolves.toEqual({
      status: 403,
      error: "Forbidden"
    });
    // An app gets files only of those types, whatever it asks.
    await expect(
      given(erin, `space:${FORUM}?skey=main&collection=${POST} blob:image/*`)
    ).resolves.toEqual([`space:${FORUM}?skey=main&collection=${POST}`]);
  });

  it("naming both records and managing in one is kept as the two it is", async () => {
    ok(
      "the role",
      await writeAs(sandbox, alice, club.did, membersOf(club.did), [
        create("org.atgrp.role", "both", {
          permissions: [`space:${FORUM}?collection=${POST}&manage=update`]
        })
      ])
    );
    await expect(
      sandbox.call<Record<string, unknown>>(
        "GROUP",
        club.did,
        "spaceRecord",
        membersOf(club.did),
        "org.atgrp.role",
        "both"
      )
    ).resolves.toMatchObject({
      permissions: [
        `space:${FORUM}?collection=${POST}`,
        `space:${FORUM}?manage=update`
      ]
    });
    await expect(
      given(frank, `space:${FORUM}?skey=main&collection=${POST}&manage=update`)
    ).resolves.toEqual([`space:${FORUM}?skey=main&manage=update`]);
  });
});
