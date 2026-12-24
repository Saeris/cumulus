import { setTimeout as sleep } from "node:timers/promises";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import { asGroup, proven } from "./as-group";
import { bytesOf, MOVING, ok, type Session } from "./moving";
import { groupSession } from "./oauth-app";
import { startSandbox, type Sandbox } from "./sandbox";
import { makeGroup, query, type Group } from "./spec/groups";

/**
 * A file is kept in R2 under its CID, so the same bytes uploaded again are the same file. One no record references any more is owed deletion, which may take a while: R2 may fail, or be slow. Bytes uploaded again meanwhile, as when someone puts back a picture they just removed, must be kept: were the deletion to run after all, every call would answer 200 and the record would name a file the host doesn't have.
 */
describe("a file uploaded again while its deletion is owed", () => {
  let sandbox: Sandbox;
  let group: Group;
  let session: Session;

  /** The bytes `text` is, uploaded as a file: the blob the answer names. */
  const upload = async (text: string): Promise<{ ref: { $link: string } }> => {
    const uploaded = await proven(
      sandbox,
      session.key,
      "/xrpc/com.atproto.repo.uploadBlob",
      {
        headers: { "content-type": "text/plain" },
        body: new TextEncoder().encode(text),
        token: session.token
      }
    );

    expect(uploaded.status).toBe(200);

    return (await uploaded.json<{ blob: { ref: { $link: string } } }>()).blob;
  };

  /** A record at `rkey` in the group's public repo, referencing `blob`. */
  const attach = async (rkey: string, blob: unknown): Promise<void> => {
    ok(
      "createRecord",
      await asGroup(sandbox, session, "com.atproto.repo.createRecord", {
        body: {
          repo: group.did,
          collection: "com.example.post",
          rkey,
          record: { $type: "com.example.post", blob }
        }
      })
    );
  };

  const remove = async (rkey: string): Promise<void> => {
    ok(
      "deleteRecord",
      await asGroup(sandbox, session, "com.atproto.repo.deleteRecord", {
        body: { repo: group.did, collection: "com.example.post", rkey }
      })
    );
  };

  /** Fails unless the file at `cid` is served, and is `text`. */
  const serves = async (cid: string, text: string): Promise<void> => {
    const served = await query(sandbox, "com.atproto.sync.getBlob", {
      did: group.did,
      cid
    });

    expect(served.status).toBe(200);
    expect(new TextDecoder().decode(await bytesOf(served))).toBe(text);
  };

  beforeAll(async () => {
    sandbox = await startSandbox({
      accounts: ["alice"],
      entry: "src/__tests__/alarm-host.ts"
    });
    group = await makeGroup(sandbox, "alice", "files");
    session = await groupSession(
      sandbox,
      sandbox.accounts["alice"]!,
      group.did,
      MOVING
    );
  }, 180_000);

  afterAll(async () => {
    await sandbox?.dispose();
  });

  it("is kept, R2 having failed to delete it when its last record went", async () => {
    const blob = await upload("picture");

    await attach("one", blob);
    await sandbox.call("GROUP", group.did, "failNext", "delete");
    await remove("one");
    await expect(upload("picture")).resolves.toEqual(blob);
    await attach("two", blob);
    // What was owed is tried again now, if it is owed still.
    await sandbox.call("GROUP", group.did, "runAlarm");
    await serves(blob.ref.$link, "picture");
  });

  it("is kept, R2 deleting it as the bytes come in again", async () => {
    const blob = await upload("portrait");

    await attach("three", blob);
    await sandbox.call("GROUP", group.did, "holdNext", "delete");

    const removing = remove("three");

    // Long enough for R2 to have been asked, and then for the bytes to have come in.
    await sleep(500);

    const again = upload("portrait");

    await sleep(500);
    await sandbox.call("GROUP", group.did, "letGo");
    await removing;
    await expect(again).resolves.toEqual(blob);
    await attach("four", blob);
    await serves(blob.ref.$link, "portrait");
  });
});
