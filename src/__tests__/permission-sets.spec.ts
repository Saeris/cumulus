import type { Account } from "@saeris/terrarium";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import { asMember, groupSession, loopbackClient, push } from "./oauth-app";
import { startSandbox, type Sandbox } from "./sandbox";
import {
  admit,
  create,
  makeGroup,
  membersOf,
  writeAs,
  type Group
} from "./spec/groups";

/**
 * Another app's permission set, resolved as atproto publishes lexicons: the app asks for `include:com.example.authPosts`, the host reads the `_lexicon` TXT record of `example.com` over DNS-over-HTTPS, which names the publisher's DID, and fetches the lexicon from the publisher's PDS as a record with its proof. What the app gets is the set narrowed to the approving member's roles (`src/core/narrow.ts`): the whole set to roles writing every collection it lists, the collections they write to roles writing some, nothing to roles writing none. Here the publisher is a sandbox account and the lookups are the sandbox's, so a set the host fails to resolve is one no member can give.
 */

const SET = "com.example.authPosts";
const POST = "com.example.post";
const LIKE = "com.example.like";
const SCOPE = `atproto include:${SET}`;
const CALLBACK = "http://127.0.0.1/callback";

/** The set as its publisher's lexicon has it: writing posts and likes in the account's repo. */
const authPosts = {
  lexicon: 1,
  id: SET,
  defs: {
    main: {
      type: "permission-set",
      title: "Posts",
      permissions: [
        { type: "permission", resource: "repo", collection: [POST, LIKE] }
      ]
    }
  }
};

/** A chat app's type of space, as its publisher declares it, and its set, which asks for such spaces as an app built for accounts' spaces does: writing messages in them and making them. */
const CHANNEL = "com.example.channel";
const MESSAGE = "com.example.message";
const CHAT = "com.example.authChat";
const channel = {
  lexicon: 1,
  id: CHANNEL,
  defs: {
    main: { type: "space", title: "Chat channel", collections: [MESSAGE] }
  }
};
const authChat = {
  lexicon: 1,
  id: CHAT,
  defs: {
    main: {
      type: "permission-set",
      title: "Chat",
      permissions: [
        {
          type: "permission",
          resource: "space",
          spaceType: CHANNEL,
          collection: [MESSAGE],
          action: ["read", "create"]
        },
        {
          type: "permission",
          resource: "space",
          spaceType: CHANNEL,
          manage: ["create"]
        }
      ]
    }
  }
};

describe("another app's permission set, resolved from where it is published", () => {
  let sandbox: Sandbox;
  let group: Group;
  let poster: Account;
  let writer: Account;
  let member: Account;

  beforeAll(async () => {
    sandbox = await startSandbox({
      accounts: ["alice", "bob", "carol", "dave", "posts"]
    });

    const alice = sandbox.accounts["alice"]!;

    poster = sandbox.accounts["bob"]!;
    writer = sandbox.accounts["carol"]!;
    member = sandbox.accounts["dave"]!;
    await sandbox.terrarium.publishLexicons("posts", [
      authPosts,
      channel,
      authChat
    ]);
    group = await makeGroup(sandbox, "alice", "posting");

    const roles = await writeAs(
      sandbox,
      alice,
      group.did,
      membersOf(group.did),
      [
        create("org.atgrp.role", "poster", { permissions: [`repo:${POST}`] }),
        create("org.atgrp.role", "writer", {
          permissions: [`repo:${POST}`, `repo:${LIKE}`]
        })
      ]
    );

    if (roles.status !== 200) {
      throw new Error(`refused: ${JSON.stringify(roles.body)}`);
    }

    await admit(sandbox, alice, group.did, [poster], ["member", "poster"]);
    await admit(sandbox, alice, group.did, [writer], ["member", "writer"]);
    await admit(sandbox, alice, group.did, [member]);
  }, 240_000);

  afterAll(async () => {
    await sandbox?.dispose();
  });

  /** The scope an app asking for the set gets from `approver`, its parts in order. */
  const granted = async (approver: Account): Promise<string[]> => {
    const session = await groupSession(sandbox, approver, group.did, SCOPE);

    return String(session.body["scope"]).split(" ");
  };

  it("gives the collections of it a member's roles write, and no more", async () => {
    await expect(granted(poster)).resolves.toEqual(["atproto", `repo:${POST}`]);
    await expect(granted(member)).resolves.toEqual(["atproto"]);
  });

  it("gives all of it to a member whose roles write every collection it lists", async () => {
    // The set made concrete, as the token keeps it, so it never depends on how the set is published later: both its collections.
    await expect(granted(writer)).resolves.toEqual([
      "atproto",
      `repo:${POST}`,
      `repo:${LIKE}`
    ]);
  });

  // A group signed in to a chat app built for accounts' spaces could make no channel and post in none while a set's space parts were dropped, as the reference host found with Colibri (v0.14.0).
  it("gives its space parts to a member whose roles reach them, though the group has no such space yet", async () => {
    const alice = sandbox.accounts["alice"]!;
    const session = await groupSession(
      sandbox,
      alice,
      group.did,
      `atproto include:${CHAT}`
    );
    const scope = String(session.body["scope"]).split(" ");

    // The founder's admin role writes every collection of the group's spaces and makes spaces, so the whole set, made concrete.
    expect(scope).toEqual([
      "atproto",
      `space:${CHANNEL}?collection=${MESSAGE}&action=read&action=create`,
      `space:${CHANNEL}?manage=create`
    ]);
    // A plain member makes nothing and writes nowhere: none of it.
    await expect(
      groupSession(sandbox, member, group.did, `atproto include:${CHAT}`).then(
        ({ body }) => String(body["scope"]).split(" ")
      )
    ).resolves.toEqual(["atproto"]);
  });

  // The approval page names each type of space by its lexicon's title, and says what a scope that names no collection would write, as a PDS's consent page does.
  it("names each type of space a request asks for as its lexicon declares it, and leaves out one that doesn't resolve", async () => {
    const asked = `atproto space:org.atgrp.meta?action=read space:${CHANNEL}?action=read space:com.example.nowhere?action=read`;
    const started = await push(sandbox, loopbackClient(asked, CALLBACK), {
      redirect_uri: CALLBACK,
      scope: asked,
      login_hint: group.did
    });
    const shown = await asMember(
      sandbox,
      sandbox.accounts["alice"]!,
      "org.atgrp.internal.getAuthorization",
      { params: { requestUri: started.requestUri } }
    );

    expect(shown.body["spaces"]).toEqual([
      {
        nsid: CHANNEL,
        title: "Chat channel",
        collections: [{ collection: MESSAGE }]
      },
      {
        nsid: "org.atgrp.meta",
        title: "Group info",
        collections: [
          { collection: "org.atgrp.about" },
          { collection: "org.atgrp.config" },
          { collection: "com.atproto.label.record" },
          { collection: "com.atproto.space.policy" }
        ]
      }
    ]);
  });
});
