// oxlint-disable vitest/valid-title -- each test is titled by the claim it verifies, from spec/claims.ts
import type { Account } from "@saeris/terrarium";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import { asGroup, groupToken } from "../as-group";
import { startSandbox, subscribe, type Sandbox } from "../sandbox";
import { expectSpecOutput, expectSpecRecord } from "./conforms";
import {
  call,
  inboxOf,
  invite,
  inviteRecord,
  makeGroup,
  makeInbox,
  membersOf,
  metaOf,
  query,
  redeem,
  uninvite,
  type Answer,
  type Group
} from "./groups";
import { readRepo, writers } from "./readers";
import { claim } from "./claim";

/**
 * "Invites": an invite must reach someone not yet a member, who can't read the group's spaces, so the group writes it in a space of theirs, their inbox, at their own PDS, which its host tells of the write; the invitee's apps read it there with a credential from that PDS, and the group takes it back by deleting it. Each is shown with people on both PDS engines (Cirrus, and the reference `@atproto/pds`), their inboxes made as the spec has their apps make them, and read with `@atproto/lex-space`'s `SpaceReader`, the spaces beta's own client.
 */

const INVITE = "org.atgrp.invite";

/** Fails the setting up of the file unless `answer` is a success. */
const ok = (what: string, { status, body }: Answer): void => {
  if (status !== 200) {
    throw new Error(`${what} refused: ${JSON.stringify(body)}`);
  }
};

describe('the section "Invites"', () => {
  let sandbox: Sandbox;
  let group: Group;
  let alice: Account;
  let carol: Account;
  let rita: Account;
  let dave: Account;

  /** The group's own records in `person`'s inbox, as they read them there with a credential from their own PDS, each checked against the spec's lexicon. */
  const inInbox = async (
    person: Account
  ): Promise<Map<string, Record<string, unknown>>> => {
    const found = await readRepo(
      sandbox,
      inboxOf(person.did),
      group.did,
      person
    );

    for (const [path, record] of found) {
      expectSpecRecord(path.split("/")[0] ?? "", record);
    }

    return found;
  };

  beforeAll(async () => {
    sandbox = await startSandbox({
      accounts: ["alice", "carol", "dave"],
      reference: ["rita"]
    });
    alice = sandbox.accounts["alice"]!;
    carol = sandbox.accounts["carol"]!;
    rita = sandbox.accounts["rita"]!;
    dave = sandbox.accounts["dave"]!;
    group = await makeGroup(sandbox, "alice", "lodge", {
      joinPolicy: "invite"
    });

    // Each person's app makes their inbox at their own PDS, as the spec has it.
    for (const person of [carol, rita, dave]) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each person's app in turn
      ok(`${person.handle}'s inbox`, await makeInbox(sandbox, person));
    }
  }, 180_000);

  afterAll(async () => {
    await sandbox.dispose();
  });

  it(claim("invites.group-writes-invite"), async () => {
    // Alice's app writes the group's invite into each person's inbox, on either engine, as the group.
    for (const person of [carol, rita]) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each person in turn
      const sent = await invite(
        sandbox,
        alice,
        group.did,
        person.did,
        inviteRecord({ message: "Ride with us on Sunday." })
      );

      expect(sent.status).toBe(200);
      expect(String(sent.body["uri"])).toMatch(
        new RegExp(`^${inboxOf(person.did)}/${group.did}/${INVITE}/`, "u")
      );

      // Their app finds it in their inbox: the group's repo there, read with a credential from their own PDS, vouched for by the group's MAC.
      // oxlint-disable-next-line eslint/no-await-in-loop -- each person in turn
      expect([...(await inInbox(person)).values()]).toMatchObject([
        { $type: INVITE, message: "Ride with us on Sunday." }
      ]);
    }
  });

  it(claim("invites.host-notifies-pds"), async () => {
    // Nobody but the host could have told each PDS of the group's repo in their inbox: the PDS lists it among the space's writers.
    for (const person of [carol, rita]) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each person's PDS in turn
      await expect(
        writers(sandbox, inboxOf(person.did), person)
      ).resolves.toEqual([group.did]);
    }

    // And of each write after: an invite written at Dave's, then taken back, leaves his PDS holding the group's repo as it now is, empty.
    const sent = await invite(sandbox, alice, group.did, dave.did);

    await expect(writers(sandbox, inboxOf(dave.did), dave)).resolves.toEqual([
      group.did
    ]);
    expect(
      (await uninvite(sandbox, alice, group.did, String(sent.body["uri"])))
        .status
    ).toBe(200);
    expect([...(await inInbox(dave))]).toEqual([]);
  });

  it(claim("invites.crud"), async () => {
    const inbox = inboxOf(dave.did);
    const token = await groupToken(sandbox, alice, group.did, inbox);
    const crud = async (nsid: string, body: Record<string, unknown>) =>
      asGroup(sandbox, token, `com.atproto.space.${nsid}`, {
        body: { repo: group.did, space: inbox, collection: INVITE, ...body }
      });

    // Written with `createRecord`, changed with `putRecord` at its key, deleted with `deleteRecord`: the group's own repo, in Dave's inbox.
    const created = await crud("createRecord", { record: inviteRecord() });
    const rkey = String(created.body["uri"]).split("/").pop() ?? "";

    expect(created.status).toBe(200);
    expect(String(created.body["uri"])).toBe(
      `${inbox}/${group.did}/${INVITE}/${rkey}`
    );
    expect(
      (
        await crud("putRecord", {
          rkey,
          record: inviteRecord({ message: "Changed." })
        })
      ).status
    ).toBe(200);
    expect([...(await inInbox(dave)).entries()]).toMatchObject([
      [`${INVITE}/${rkey}`, { message: "Changed." }]
    ]);
    expect((await crud("deleteRecord", { rkey })).status).toBe(200);
    expect([...(await inInbox(dave))]).toEqual([]);

    // And with `applyWrites`, one at a time.
    const applied = await asGroup(
      sandbox,
      token,
      "com.atproto.space.applyWrites",
      {
        body: {
          repo: group.did,
          space: inbox,
          writes: [
            {
              $type: "com.atproto.space.applyWrites#create",
              collection: INVITE,
              value: inviteRecord()
            }
          ]
        }
      }
    );

    expect(applied.status).toBe(200);
    expect((await inInbox(dave)).size).toBe(1);
  });

  it(claim("invites.delete-revokes"), async () => {
    // Dave's invite, waiting from the last test, is deleted: he is let in by it no more, nor by naming it.
    const listed = await call(
      sandbox,
      alice,
      "org.atgrp.internal.listInvites",
      {
        params: { group: group.did }
      }
    );
    const invites = listed.body["invites"] as {
      uri: string;
      invitee: string;
    }[];
    const uri = invites.find(({ invitee }) => invitee === dave.did)?.uri ?? "";

    expect(uri).not.toBe("");
    expect((await uninvite(sandbox, alice, group.did, uri)).status).toBe(200);

    for (const named of [undefined, uri]) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each way of asking in turn
      const refused = await redeem(sandbox, dave, group.did, named);

      expect(refused).toMatchObject({
        status: 400,
        body: { error: named === undefined ? "JoinClosed" : "InvalidInvite" }
      });
    }

    // Carol's, not deleted, still admits her.
    const joined = await redeem(sandbox, carol, group.did);

    expectSpecOutput("org.atgrp.requestJoin", joined.body);
    expect(joined.body).toMatchObject({ status: "admitted" });
  });

  it(claim("invites.not-broadcast"), async () => {
    // A relay following the host's firehose sees nothing of an invite: it is in no repo the network reads.
    const firehose = await subscribe(sandbox);

    try {
      expect((await invite(sandbox, alice, group.did, dave.did)).status).toBe(
        200
      );
      await expect(firehose.quiet(1000)).resolves.toBe(true);
    } finally {
      firehose.close();
    }

    // Nor is it in the group's public repo, or in its own spaces, where its members would read it.
    const repo = await (
      await query(sandbox, "com.atproto.repo.describeRepo", { repo: group.did })
    ).json<{ collections: string[] }>();

    expect(repo.collections).not.toContain(INVITE);

    for (const space of [metaOf(group.did), membersOf(group.did)]) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each space in turn
      const held = await readRepo(sandbox, space, group.did, carol);

      expect([...held.keys()].some((path) => path.startsWith(INVITE))).toBe(
        false
      );
    }

    // Only in Dave's inbox, which only he reads.
    expect((await inInbox(dave)).size).toBe(1);
  });
});
