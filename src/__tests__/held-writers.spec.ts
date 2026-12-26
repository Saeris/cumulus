import * as TID from "@atcute/tid";
import { P256PrivateKeyExportable } from "@atcute/crypto";
import type { Did } from "@atcute/lexicons/syntax";
import type { Account } from "@saeris/terrarium";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import { startSandbox, type Sandbox } from "./sandbox";
import {
  admit,
  call,
  create,
  LABEL,
  labelOn,
  makeGroup,
  manage,
  membersOf,
  remove,
  spaceOf,
  writeAs,
  writeOwn,
  type Answer,
  type Group
} from "./spec/groups";
import { readerFor, refusal, writers } from "./spec/readers";

/**
 * An app reads a space from its writers' own hosts, by the writer set the group's host lists, and many can't read the members space, where an account's `!takedown` is written. So an account a group takes down goes on being read by every app that doesn't know of the label, unless the host holds its repo out of the set, as the reference host does (from v0.16.0): its syncers told it was taken out, and told of it again once the label is taken back or lapses. Nothing it wrote is lost to the group's moderators meanwhile.
 */

const NOTE = "com.example.note";

let sandbox: Sandbox;
let alice: Account;
let bob: Account;
let carol: Account;
let oscar: Account;
let group: Group;

/** What a syncer was told: which repo, and that it wrote or was taken out. */
interface Told {
  readonly repo: string;
  readonly what: string;
}

const told = (update: { $type?: string; repo?: string }): Told => ({
  repo: update.repo ?? "",
  what: update.$type?.split("#")[1] ?? ""
});

const ok = ({ status, body }: Answer): void => {
  expect(body).not.toHaveProperty("error");
  expect(status).toBe(200);
};

/** A space of the group's its members write in and anyone reads, with a syncer registered for it: what that is told, in turn. */
const synced = async (
  skey: string
): Promise<{ space: string; heard: Told[] }> => {
  const spaceType = "com.example.forum";
  const space = spaceOf(group.did, spaceType, skey);

  ok(
    await manage(
      sandbox,
      alice,
      group.did,
      space,
      "com.atproto.space.createSpace",
      {
        spaceType,
        skey,
        policy: {
          $type: "org.atgrp.policy",
          grants: [{ role: "member", read: true, write: true }],
          publicRead: true
        }
      }
    )
  );

  const heard: Told[] = [];

  sandbox.terrarium.mount(`${skey}-syncer.test`, async (request) => {
    const body = await request.json<{
      challenge?: string;
      update?: { $type?: string; repo?: string };
    }>();

    if (request.url.endsWith("com.atproto.space.confirmRegistration")) {
      return Response.json({ challenge: body.challenge });
    }

    heard.push(told(body.update ?? {}));

    return Response.json({});
  });

  const registered = await sandbox.fetch(
    "/xrpc/com.atproto.space.authorizeSpaceSync",
    {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        space,
        credentialKey: await (
          await P256PrivateKeyExportable.createKeypair()
        ).exportPublicKey("did"),
        notify: { endpoint: `https://${skey}-syncer.test`, token: skey }
      })
    }
  );

  expect(registered.status).toBe(200);

  return { space, heard };
};

/** `who` writes a note of their own in `space`, at their own PDS. */
const note = async (who: Account, space: string): Promise<void> => {
  ok(await writeOwn(sandbox, who, space, NOTE, TID.now(), { text: "a note" }));
};

/** The members in the writer set of `space`, as carol lists it: the group, which publishes the space's policy there, left out. */
const wrote = async (space: string): Promise<string[]> =>
  (await writers(sandbox, space, carol)).filter((did) => did !== group.did);

/** The group takes `did` down in every space, by a label in its members space, until `exp` if it says: the label's key. */
const takeDown = async (
  did: string,
  extra: Record<string, unknown> = {}
): Promise<string> => {
  const rkey = TID.now();

  ok(
    await writeAs(sandbox, alice, group.did, membersOf(group.did), [
      create(LABEL, rkey, labelOn(did, "!takedown", extra))
    ])
  );

  return rkey;
};

const putBack = async (rkey: string): Promise<void> => {
  ok(
    await writeAs(sandbox, alice, group.did, membersOf(group.did), [
      remove(LABEL, rkey)
    ])
  );
};

describe("an account a group has taken down, in the writer sets of its spaces", () => {
  beforeAll(async () => {
    sandbox = await startSandbox({
      accounts: ["alice", "bob", "carol", "oscar"],
      admins: ["oscar"],
      entry: "src/__tests__/alarm-host.ts"
    });
    alice = sandbox.accounts["alice"]!;
    bob = sandbox.accounts["bob"]!;
    carol = sandbox.accounts["carol"]!;
    oscar = sandbox.accounts["oscar"]!;
    group = await makeGroup(sandbox, "alice", "holding");
    await admit(sandbox, alice, group.did, [bob, carol]);
  }, 180_000);

  afterAll(async () => {
    await sandbox?.dispose();
  });

  it("is out of the set to every reader and syncer until the label is taken back, and then in it as it last wrote", async () => {
    const { space, heard } = await synced("taken-back");
    const back = { repo: bob.did, what: "repoWrite" };
    const gone = { repo: bob.did, what: "repoRemoved" };

    await note(bob, membersOf(group.did));
    await note(bob, space);
    await note(carol, space);
    await expect.poll(() => heard.length).toBe(2);

    const label = await takeDown(bob.did);

    await expect(wrote(space)).resolves.toEqual([carol.did]);
    await expect.poll(() => heard.slice(2)).toEqual([gone]);

    // What he writes meanwhile is kept, but no syncer is told.
    await note(bob, space);
    await note(carol, space);
    await expect
      .poll(() => heard.slice(3))
      .toEqual([{ repo: carol.did, what: "repoWrite" }]);
    await expect(wrote(space)).resolves.toEqual([carol.did]);

    // The members space keeps him: who reads it reads the label there.
    await expect(
      writers(sandbox, membersOf(group.did), carol)
    ).resolves.toContain(bob.did);

    await putBack(label);
    await expect.poll(() => heard.slice(4)).toEqual([back]);

    const { writers: set } = await readerFor(
      sandbox,
      space,
      carol
    ).getWriterSet();
    const his = await readerFor(sandbox, space, carol).getRepo(
      // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- a DID
      bob.did as Did
    );

    expect(set.find(({ repo }) => repo === bob.did)?.repoRev).toBe(
      his.commit.rev
    );
  }, 60_000);

  it("is never named to a syncer when it first writes while taken down", async () => {
    const label = await takeDown(bob.did);
    const { space, heard } = await synced("unheard");

    await note(bob, space);
    await note(carol, space);
    await expect
      .poll(() => heard)
      .toEqual([{ repo: carol.did, what: "repoWrite" }]);
    await expect(wrote(space)).resolves.toEqual([carol.did]);

    await putBack(label);
    await expect(wrote(space)).resolves.toEqual([carol.did, bob.did]);
  }, 60_000);

  it("is back when the label lapses, with nobody writing anything", async () => {
    const { space } = await synced("lapses");

    await note(bob, space);

    const exp = Date.now() + 3000;

    await takeDown(bob.did, { exp: new Date(exp).toISOString() });
    await expect(wrote(space)).resolves.toEqual([]);
    await expect(
      sandbox.call<number | null>("GROUP", group.did, "alarmAt")
    ).resolves.toBeLessThanOrEqual(exp);
    await expect
      .poll(async () => wrote(space), { timeout: 15_000 })
      .toEqual([bob.did]);
  }, 60_000);

  it("is held out where the host kept it from before it held anyone out", async () => {
    const { space, heard } = await synced("before");

    await note(bob, space);

    const label = await takeDown(bob.did);

    await expect(wrote(space)).resolves.toEqual([]);
    await expect.poll(() => heard.length).toBe(2);
    await sandbox.call("GROUP", group.did, "writersBefore");
    await sandbox.restart(false);
    await expect
      .poll(async () => wrote(space), { timeout: 15_000 })
      .toEqual([]);
    await expect
      .poll(() => heard.slice(2))
      .toEqual([{ repo: bob.did, what: "repoRemoved" }]);
    await putBack(label);
    await expect(wrote(space)).resolves.toEqual([bob.did]);
  }, 60_000);

  it("lists nobody's writers while the group itself is taken down, though the credential was given before", async () => {
    const { space } = await synced("off");
    const read = readerFor(sandbox, space, carol);
    const takedown = async (applied: boolean): Promise<void> => {
      ok(
        await call(sandbox, oscar, "com.atproto.admin.updateSubjectStatus", {
          body: {
            subject: {
              $type: "com.atproto.admin.defs#repoRef",
              did: group.did
            },
            takedown: { applied }
          }
        })
      );
    };

    await read.getWriterSet();
    await takedown(true);
    await expect(read.getWriterSet().catch(refusal)).resolves.toBe(
      "RepoTakendown"
    );
    await takedown(false);
    await expect(read.getWriterSet()).resolves.toMatchObject({
      writers: [{ repo: group.did }]
    });
  }, 60_000);

  it("leaves the group's own repo, which holds its labels, where it is", async () => {
    const { space } = await synced("own");

    const label = await takeDown(group.did);

    await expect(writers(sandbox, space, carol)).resolves.toEqual([group.did]);
    await putBack(label);
  }, 60_000);
});
