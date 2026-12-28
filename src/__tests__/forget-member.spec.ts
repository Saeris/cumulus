import * as TID from "@atcute/tid";
import type { Did } from "@atcute/lexicons/syntax";
import type {
  SpaceReader,
  SpaceRepoHead,
  SyncRepoResult
} from "@atcute/space-client/reader";
import type { Account } from "@saeris/terrarium";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import { asGroup } from "./as-group";
import { groupSession } from "./oauth-app";
import { startSandbox, type Sandbox } from "./sandbox";
import {
  admit,
  call,
  confirm,
  create,
  eventually,
  invite,
  LABEL,
  labelOn,
  makeGroup,
  makeInbox,
  manage,
  membersOf,
  remove,
  requestJoin,
  spaceOf,
  writeAs,
  writeOwn,
  type Answer,
  type Group
} from "./spec/groups";
import { readerFor, writers } from "./spec/readers";

/**
 * Someone who asks a group to forget them is owed more than to be put out: a host keeps who was put out in its moderation history, who did what in its log, and the op that deleted their membership for good. So the group can have its host forget them whole (`test.cumulus.forgetMember`): what the host keeps to itself at once, and what other hosts read three days later, once whoever reads the group's changes has had the time atproto gives them to drop the person too. Nobody who reads the group may be left believing they are in it, before or after.
 */

const LXM = "test.cumulus.forgetMember";
const MOD = "org.atgrp.mod";
const MEMBERSHIP = "org.atgrp.membership";
const NOTE = "com.example.note";

let sandbox: Sandbox;
let alice: Account;
let bob: Account;
let carol: Account;
let dave: Account;
let erin: Account;
let group: Group;
let members: string;

const ok = ({ status, body }: Answer): void => {
  expect(body).not.toHaveProperty("error");
  expect(status).toBe(200);
};

/** `who` has the group forget `did`. */
const forget = async (who: Account, did: string): Promise<Answer> =>
  call(sandbox, who, LXM, { body: { group: group.did, member: did } });

/** The tables of the group's object that name `did`. */
const naming = async (did: string): Promise<string[]> =>
  sandbox.call<string[]>("GROUP", group.did, "saying", did);

const threeDaysOn = async (): Promise<void> =>
  sandbox.call("GROUP", group.did, "threeDaysOn");

/** Whom `who` finds in the group, by their memberships. */
const roster = async (who: Account): Promise<string[]> =>
  (
    await readerFor(sandbox, members, who).listRecords(
      // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- a DID
      group.did as Did,
      { collection: MEMBERSHIP }
    )
  ).records.map(({ rkey }) => rkey);

/** The group's repo in its members space as `read` syncs it, on from `head`: what it got, and where it is then. */
const sync = async (
  read: SpaceReader,
  head?: SpaceRepoHead
): Promise<{ got: SyncRepoResult; head: SpaceRepoHead }> => {
  const got = await read.syncRepo(
    // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- a DID
    group.did as Did,
    head === undefined ? {} : { head }
  );

  if (got.type === "empty") {
    throw new Error("the group's repo is empty");
  }

  return { got, head: { rev: got.commit.rev, state: got.state } };
};

/** A space of the group's its members write in and anyone reads. */
const forum = async (skey: string): Promise<string> => {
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

  return space;
};

const note = async (who: Account, space: string): Promise<void> => {
  ok(await writeOwn(sandbox, who, space, NOTE, TID.now(), { text: "a note" }));
};

const report = async (who: Account, subject: string): Promise<Answer> =>
  call(sandbox, who, `${MOD}.submitReport`, {
    body: {
      group: group.did,
      subject,
      reasonType: `${MOD}.defs#reasonSpam`,
      reason: "for the test"
    }
  });

const history = async (subject: string): Promise<Record<string, unknown>[]> => {
  const { body } = await call(sandbox, alice, `${MOD}.querySubjectHistory`, {
    params: { group: group.did, subject }
  });

  return body["events"] as Record<string, unknown>[];
};

describe("forgetting someone", () => {
  beforeAll(async () => {
    sandbox = await startSandbox({
      accounts: ["alice", "bob", "carol", "dave", "erin"],
      entry: "src/__tests__/alarm-host.ts"
    });
    [alice, bob, carol, dave, erin] = [
      "alice",
      "bob",
      "carol",
      "dave",
      "erin"
    ].map((name) => sandbox.accounts[name]!) as [
      Account,
      Account,
      Account,
      Account,
      Account
    ];
    group = await makeGroup(sandbox, "alice", "forgets", {
      joinPolicy: "approval"
    });
    members = membersOf(group.did);
    await admit(sandbox, alice, group.did, [carol]);
  }, 240_000);

  afterAll(async () => {
    await sandbox?.dispose();
  });

  it("leaves nothing of a member anywhere on the host, and no reader believing they are one, at once or three days on", async () => {
    const space = await forum("whole");
    const read = readerFor(sandbox, members, carol);
    const before = await sync(read);

    await admit(sandbox, alice, group.did, [bob]);

    const during = await sync(read);

    ok(await confirm(sandbox, bob, group.did));
    await note(bob, space);
    await note(carol, space);
    await expect(
      eventually(async () =>
        (await writers(sandbox, space, carol)).includes(bob.did)
      )
    ).resolves.toBe(true);

    // A history of his own: he was reported, reported carol, and signed an app in.
    ok(await report(carol, bob.did));
    ok(await report(bob, carol.did));
    await groupSession(
      sandbox,
      bob,
      group.did,
      "atproto space:org.atgrp.meta?action=read"
    );
    await expect(naming(bob.did)).resolves.toEqual(
      expect.arrayContaining(["activity", "grant_token", "mod_event"])
    );

    const set = await readerFor(sandbox, space, carol).getWriterSet();

    ok(await forget(alice, bob.did));

    // At once: in no list, no queue, no history, and no more than what other hosts must still read.
    await expect(roster(carol)).resolves.not.toContain(bob.did);
    await expect(writers(sandbox, space, carol)).resolves.not.toContain(
      bob.did
    );
    await expect(history(bob.did)).resolves.toEqual([]);

    const queue = await call(sandbox, alice, `${MOD}.querySubjects`, {
      params: { group: group.did }
    });

    expect(JSON.stringify(queue.body)).not.toContain(bob.did);

    const inHost = await call(
      sandbox,
      bob,
      "org.atgrp.internal.getActorGroups",
      { params: { actor: bob.did } }
    );

    expect(JSON.stringify(inHost.body)).not.toContain(group.did);

    const left = await naming(bob.did);

    expect(left).toEqual(
      expect.arrayContaining(["erasure", "space_op", "space_writer"])
    );
    expect(
      left.filter(
        (table) =>
          !["erasure", "notice", "space_op", "space_writer"].includes(table)
      )
    ).toEqual([]);

    // What he said of carol happened to her, so it stays, without who said it.
    const hers = await history(carol.did);

    expect(hers).toHaveLength(1);
    expect(hers[0]).not.toHaveProperty("createdBy");

    // A reader who saw him join is told he is gone, by the op and by the writer set.
    const told = await sync(read, during.head);

    expect(told.got).toMatchObject({
      type: "changes",
      changes: [{ type: "delete", collection: MEMBERSHIP, rkey: bob.did }]
    });

    const after = await readerFor(sandbox, space, carol).getWriterSet({
      checkpoint: set.checkpoint
    });

    expect(after.removed.map(({ repo }) => repo)).toEqual([bob.did]);

    await threeDaysOn();
    await expect(naming(bob.did)).resolves.toEqual([]);

    // A reader who never knew him has nothing to learn of him; one who saw him join and slept through his going finds its copy isn't the group's, and reads the group whole, without him.
    const slept = await sync(read, during.head);

    expect(JSON.stringify((await sync(read, before.head)).got)).not.toContain(
      bob.did
    );
    expect(slept.got.type).toBe("snapshot");
    expect(slept.head).toEqual(told.head);
    await expect(roster(carol)).resolves.not.toContain(bob.did);

    // The writer set doesn't go back to before his going, so a syncer's place in it stays good and the next write is after it.
    await note(carol, space);
    await expect(
      eventually(async () => {
        const next = await readerFor(sandbox, space, carol).getWriterSet({
          checkpoint: after.checkpoint
        });

        return next.writers.some(
          ({ repo, spaceRev }) =>
            repo === carol.did && spaceRev > (after.removed[0]?.spaceRev ?? "")
        );
      })
    ).resolves.toBe(true);
  }, 120_000);

  it("leaves someone who came back in the three days a member, with what they did since", async () => {
    const space = await forum("back");
    const read = readerFor(sandbox, members, carol);

    await admit(sandbox, alice, group.did, [bob]);
    await note(bob, space);
    ok(await forget(alice, bob.did));

    const gone = await sync(read);

    await admit(sandbox, alice, group.did, [bob]);
    await note(bob, space);
    await expect(
      eventually(async () =>
        (await writers(sandbox, space, carol)).includes(bob.did)
      )
    ).resolves.toBe(true);

    await threeDaysOn();
    // The op that let them back in is there to read still: an app that last read while they were gone hears of it without reading the group whole
    expect((await sync(read, gone.head)).got).toMatchObject({
      type: "changes",
      changes: [{ type: "put", collection: MEMBERSHIP, rkey: bob.did }]
    });
    await expect(roster(carol)).resolves.toContain(bob.did);
    await expect(writers(sandbox, space, carol)).resolves.toContain(bob.did);

    ok(await forget(alice, bob.did));
    await threeDaysOn();
    await expect(naming(bob.did)).resolves.toEqual([]);
  }, 120_000);

  it("forgets someone who only asked to join, or was only invited, so nobody need be let in to be forgotten", async () => {
    ok(await requestJoin(sandbox, dave, group.did));
    ok(await forget(alice, dave.did));
    await expect(naming(dave.did)).resolves.toEqual([]);

    ok(await makeInbox(sandbox, erin));
    ok(await invite(sandbox, alice, group.did, erin.did));
    ok(await forget(alice, erin.did));

    const invites = await call(
      sandbox,
      erin,
      "org.atgrp.internal.getActorInvites"
    );

    expect(JSON.stringify(invites.body)).not.toContain(group.did);
    await threeDaysOn();
    await expect(naming(erin.did)).resolves.toEqual([]);
  }, 120_000);

  it("keeps no word that it was asked to forget someone it never knew", async () => {
    const stranger = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa";

    ok(await forget(alice, stranger));
    await expect(naming(stranger)).resolves.toEqual([]);
  }, 60_000);

  it("is refused while the group says something of them itself, so forgetting never lifts a ban or unsays a label", async () => {
    const rkey = TID.now();

    await admit(sandbox, alice, group.did, [dave]);
    ok(
      await writeAs(sandbox, alice, group.did, members, [
        create(LABEL, rkey, labelOn(dave.did, "!takedown"))
      ])
    );
    await expect(forget(alice, dave.did)).resolves.toMatchObject({
      status: 400,
      body: { error: "StillNamed" }
    });
    await expect(roster(carol)).resolves.toContain(dave.did);

    ok(
      await writeAs(sandbox, alice, group.did, members, [remove(LABEL, rkey)])
    );
    ok(await forget(alice, dave.did));
    await expect(roster(carol)).resolves.not.toContain(dave.did);
  }, 60_000);

  it("is for who may decide a report, and of a member, for who may put them out: never for a plain member, nor of the last admin", async () => {
    ok(
      await writeAs(sandbox, alice, group.did, members, [
        create("org.atgrp.role", "decider", {
          permissions: [`rpc:${MOD}.updateSubject?aud=*`]
        })
      ])
    );
    await admit(sandbox, alice, group.did, [erin], ["member", "decider"]);
    await admit(sandbox, alice, group.did, [bob]);
    ok(await requestJoin(sandbox, dave, group.did));

    const forbidden = { status: 403, body: { error: "Forbidden" } };

    await expect(forget(carol, dave.did)).resolves.toMatchObject(forbidden);
    await expect(forget(erin, bob.did)).resolves.toMatchObject(forbidden);
    await expect(roster(carol)).resolves.toContain(bob.did);
    ok(await forget(erin, dave.did));
    await expect(forget(alice, alice.did)).resolves.toMatchObject({
      status: 400,
      body: { error: "LastConfigurer" }
    });
  }, 60_000);

  it("is given to an app signed in as the group by an admin who approved it by name, and to no app a plain member signed in", async () => {
    const scope = `atproto rpc:${LXM}?aud=*`;
    const admins = await groupSession(sandbox, alice, group.did, scope);
    const carols = await groupSession(sandbox, carol, group.did, scope);

    expect(admins.body["scope"]).toBe(scope);
    expect(carols.body["scope"]).toBe("atproto");

    await expect(
      asGroup(sandbox, carols, LXM, { body: { member: bob.did } })
    ).resolves.toMatchObject({ status: 403, body: { error: "ScopeMissing" } });
    ok(await asGroup(sandbox, admins, LXM, { body: { member: bob.did } }));
    await expect(roster(carol)).resolves.not.toContain(bob.did);
  }, 60_000);
});
