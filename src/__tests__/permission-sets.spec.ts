import type { Account } from "@saeris/terrarium";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import { groupSession } from "./oauth-app";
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
 * Another app's permission set, resolved as atproto publishes lexicons: the app asks for `include:com.example.authPosts`, the host reads the `_lexicon` TXT record of `example.com` over DNS-over-HTTPS, which names the publisher's DID, and fetches the lexicon from the publisher's PDS as a record with its proof. What the app gets is the set narrowed to the approving member's roles (`src/narrow.ts`): the whole set to roles writing every collection it lists, the collections they write to roles writing some, nothing to roles writing none. Here the publisher is a sandbox account and the lookups are the sandbox's, so a set the host fails to resolve is one no member can give.
 */

const SET = "com.example.authPosts";
const POST = "com.example.post";
const LIKE = "com.example.like";
const SCOPE = `atproto include:${SET}`;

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
    await sandbox.terrarium.publishLexicons("posts", [authPosts]);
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
});
