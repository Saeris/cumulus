import type { Account } from "@saeris/terrarium";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import { HOST_URL, serviceAuth, startSandbox, type Sandbox } from "./sandbox";

/**
 * Who calls is asked before what they sent is read, as atproto's PDS asks and as the reference group host does from v0.16.0: a call with no caller, or a token refused, is 401 for that even when its input is wrong too, and a method of the host's operators is 403 to anyone else whatever they sent. A client that is told its input is wrong when it was never signed in mends the wrong thing; and a stranger learns nothing of what a method would take.
 */

/** Every method that needs a caller, with nothing else asked of it: one missing here is one nobody checked. */
const PROCEDURES = [
  "org.atgrp.internal.createGroup",
  "org.atgrp.internal.getGroupAuth",
  "org.atgrp.internal.approveAuthorization",
  "org.atgrp.internal.declineAuthorization",
  "org.atgrp.internal.revokeGroupToken",
  "org.atgrp.internal.addRecoveryKey",
  "org.atgrp.internal.removeRecoveryKey",
  "org.atgrp.internal.declineInvite",
  "org.atgrp.internal.redeemInviteCode",
  "org.atgrp.internal.redeemAdmission",
  "org.atgrp.internal.revokeConnectedApp",
  "org.atgrp.internal.createAppPassword",
  "org.atgrp.internal.revokeAppPassword",
  "org.atgrp.internal.startAccountMove",
  "org.atgrp.internal.finishAccountMove",
  "org.atgrp.requestJoin",
  "org.atgrp.cancelJoinRequest",
  "org.atgrp.leaveGroup",
  "org.atgrp.denyJoinRequest",
  "test.cumulus.forgetMember",
  "org.atgrp.mod.submitReport",
  "org.atgrp.mod.submitAppeal",
  "org.atgrp.mod.updateSubject",
  "app.bsky.actor.putPreferences",
  "com.atproto.repo.createRecord",
  "com.atproto.repo.putRecord",
  "com.atproto.repo.deleteRecord",
  "com.atproto.repo.applyWrites",
  "com.atproto.space.createRecord",
  "com.atproto.space.putRecord",
  "com.atproto.space.deleteRecord",
  "com.atproto.space.applyWrites",
  "com.atproto.space.clearRecords",
  "com.atproto.space.createSpace",
  "com.atproto.space.updateSpace",
  "com.atproto.space.deleteSpace",
  "com.atproto.space.removeWriter",
  "com.atproto.space.notifyCredentialsRevoked",
  "com.atproto.space.notifyRepoUpdate",
  "com.atproto.memberspace.putMembers",
  "com.atproto.memberspace.removeMembers",
  "com.atproto.identity.signPlcOperation",
  "com.atproto.identity.submitPlcOperation",
  "com.atproto.server.deactivateAccount"
];

const QUERIES = [
  "org.atgrp.internal.listMembers",
  "org.atgrp.internal.getActor",
  "org.atgrp.internal.getActorGroups",
  "org.atgrp.internal.getActorInvites",
  "org.atgrp.internal.listInvites",
  "org.atgrp.internal.listSpaceRecords",
  "org.atgrp.internal.getJoinRequest",
  "org.atgrp.internal.listConnectedApps",
  "org.atgrp.internal.listAppPasswords",
  "org.atgrp.internal.listGroupTokens",
  "org.atgrp.internal.listRecoveryKeys",
  "org.atgrp.internal.getAuthorization",
  "org.atgrp.listJoinRequests",
  "org.atgrp.mod.querySubjects",
  "org.atgrp.mod.querySubjectHistory",
  "org.atgrp.mod.querySelfHistory",
  "com.atproto.repo.listMissingBlobs",
  "com.atproto.server.getServiceAuth",
  "com.atproto.space.getRecord",
  "com.atproto.space.listRecords",
  "com.atproto.space.getRepo",
  "com.atproto.space.listBlobs",
  "com.atproto.space.getBlob",
  "com.atproto.space.getLatestCommit",
  "com.atproto.space.listRepoOps",
  "com.atproto.space.listSpaces",
  "com.atproto.space.listWriters",
  "com.atproto.space.exportSpaceMeta",
  "com.atproto.space.getDelegationToken",
  "com.atproto.space.getSpace",
  "com.atproto.memberspace.listMembers"
];

const OPERATORS = [
  "com.atproto.admin.updateSubjectStatus",
  "org.atgrp.internal.takeDownGroup",
  "org.atgrp.internal.restoreGroup",
  "org.atgrp.internal.createInviteCode",
  "org.atgrp.internal.disableInviteCode",
  "org.atgrp.internal.addFounder",
  "org.atgrp.internal.removeFounder",
  "test.cumulus.changeGroupKeys",
  "test.cumulus.changeRotationKey",
  "test.cumulus.resealGroupKeys"
];

const OPERATORS_ASK = [
  "com.atproto.admin.getSubjectStatus",
  "org.atgrp.internal.listInviteCodes",
  "org.atgrp.internal.listFounders"
];

let sandbox: Sandbox;
let alice: Account;

/** The status of a call of `nsid` whose input is no JSON at all, or whose parameters no lexicon takes. */
const wrongly = async (
  nsid: string,
  method: "GET" | "POST",
  authorization?: string
): Promise<number> => {
  const response = await sandbox.terrarium.fetch(
    new Request(
      `${HOST_URL}/xrpc/${nsid}${method === "GET" ? "?limit=many&cursor=&subject=&did=x" : ""}`,
      {
        method,
        headers: {
          ...(authorization !== undefined && { authorization }),
          ...(method === "POST" && { "content-type": "application/json" })
        },
        ...(method === "POST" && { body: "{" })
      }
    )
  );

  return response.status;
};

describe("who calls is asked before what they sent", () => {
  beforeAll(async () => {
    sandbox = await startSandbox({ accounts: ["alice"] });
    alice = sandbox.accounts["alice"]!;
  }, 60_000);

  afterAll(async () => sandbox?.dispose());

  it.each(PROCEDURES)("%s, of no one, with no JSON", async (nsid) => {
    await expect(wrongly(nsid, "POST")).resolves.toBe(401);
  });

  it.each(QUERIES)("%s, of no one, with bad parameters", async (nsid) => {
    await expect(wrongly(nsid, "GET")).resolves.toBe(401);
  });

  it.each([
    ...OPERATORS.map((nsid) => [nsid, "POST"] as const),
    ...OPERATORS_ASK.map((nsid) => [nsid, "GET"] as const)
  ])("%s, of someone who runs nothing", async (nsid, method) => {
    await expect(wrongly(nsid, method)).resolves.toBe(401);
    await expect(
      wrongly(nsid, method, `Bearer ${await serviceAuth(sandbox, alice, nsid)}`)
    ).resolves.toBe(403);
  });

  // What anyone may ask has no one to ask of first: its lexicon is, so what isn't a name is not looked for.
  it.each([
    ["com.atproto.identity.resolveHandle", "handle=not%20one"],
    ["com.atproto.repo.describeRepo", "repo=not%20one"],
    [
      "com.atproto.repo.getRecord",
      "repo=did:web:x.test&collection=nothing&rkey=self"
    ],
    ["com.atproto.repo.listRecords", "repo=did:web:x.test&collection=nothing"],
    ["com.atproto.sync.getRepo", "did=alice"],
    [
      "com.atproto.sync.getRecord",
      "did=did:web:x.test&collection=nothing&rkey=self"
    ],
    ["com.atproto.sync.getLatestCommit", "did=alice"],
    ["com.atproto.sync.getRepoStatus", "did=alice"],
    ["com.atproto.sync.listRepos", "limit=1001"],
    ["com.atproto.sync.getBlob", "did=did:web:x.test&cid=nothing"],
    ["com.atproto.sync.listBlobs", "did=alice"]
  ])("%s?%s is not as its lexicon has it", async (nsid, query) => {
    const response = await sandbox.terrarium.fetch(
      new Request(`${HOST_URL}/xrpc/${nsid}?${query}`)
    );

    expect(response.status).toBe(400);
    await expect(response.json()).resolves.toMatchObject({
      error: "InvalidRequest",
      message: expect.stringMatching(/^(?:Error: )?Params/u)
    });
  });

  it("still reads the input of someone who may call", async () => {
    for (const [nsid, method] of [
      ["org.atgrp.leaveGroup", "POST"],
      ["org.atgrp.internal.getActorGroups", "GET"]
    ] as const) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- one after the other
      const auth = await serviceAuth(sandbox, alice, nsid);

      // oxlint-disable-next-line eslint/no-await-in-loop -- as above
      await expect(wrongly(nsid, method, `Bearer ${auth}`)).resolves.toBe(400);
    }
  });
});
