import type { Account } from "@saeris/terrarium";
import * as TID from "@atcute/tid";
import * as v from "valibot";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import { lexicons } from "../lexicons";
import { asGroup, askGroupAuth, groupToken, prover } from "./as-group";
import { startSandbox, type Sandbox } from "./sandbox";
import { expectSpecOutput, expectSpecRecord } from "./spec/conforms";
import {
  call,
  create,
  inboxOf,
  invite,
  inviteRecord,
  makeGroup,
  makeInbox,
  membersOf,
  membership,
  redeem,
  remove,
  writeAs,
  type Answer,
  type Group
} from "./spec/groups";
import { readRepo, writers } from "./spec/readers";

/**
 * A group invites someone by writing an `org.atgrp.invite` in its own repo in their inbox, a space of theirs at their own PDS, and the host keeps its own list of what it sent, which is what redeems an invite. These drive it as members' apps do, over the network, against people on both PDS engines, and check what the host answers against its lexicons: what the reference host does (`group_invites.rs`, `group_join.rs`, `space.rs`), where the spec leaves it to the host.
 */

let sandbox: Sandbox;
let alice: Account;
let bob: Account;
let carol: Account;
let dave: Account;
let rita: Account;
let gail: Account;
let group: Group;

const INVITE = "org.atgrp.invite";

/** What is wrong with `body` as the answer to `nsid`, by cumulus's lexicon for it (the host's own methods, which the spec doesn't define). */
const outputIssues = (nsid: string, body: unknown): string[] => {
  const def = lexicons[nsid]?.["main"];

  if (def?.kind !== "definition" || !("output" in def)) {
    throw new Error(`no method lexicon for ${nsid}`);
  }

  const schema = def.output?.schema;

  return schema === undefined
    ? []
    : (v.safeParse(schema, body).issues ?? []).map(
        (issue) => `${v.getDotPath(issue) ?? ""}: ${issue.message}`
      );
};

/** `nsid` asked of the host by `who`, its answer checked against its lexicon when it is 200. */
const asked = async (
  who: Account,
  nsid: string,
  input: { params?: Record<string, string>; body?: unknown }
): Promise<Answer> => {
  const answer = await call(sandbox, who, nsid, input);

  if (answer.status === 200) {
    expect(outputIssues(nsid, answer.body)).toEqual([]);
  }

  return answer;
};

const listInvites = async (who: Account): Promise<Answer> =>
  asked(who, "org.atgrp.internal.listInvites", {
    params: { group: group.did }
  });

const actorInvites = async (who: Account): Promise<Answer> =>
  asked(who, "org.atgrp.internal.getActorInvites", { params: {} });

/** The group's records in `person`'s inbox, as they read them there with a credential from their own PDS. */
const inInbox = async (
  person: Account
): Promise<Map<string, Record<string, unknown>>> => {
  const found = await readRepo(sandbox, inboxOf(person.did), group.did, person);

  for (const record of found.values()) {
    expectSpecRecord(INVITE, record);
  }

  return found;
};

/** Waits up to `ms` for `check` to hold. */
const within = async (
  ms: number,
  check: () => Promise<boolean>
): Promise<boolean> => {
  for (const until = Date.now() + ms; Date.now() < until;) {
    // oxlint-disable-next-line eslint/no-await-in-loop -- asked again until it holds
    if (await check()) {
      return true;
    }

    // oxlint-disable-next-line eslint/no-await-in-loop -- a pause between askings
    await new Promise((resolve) => {
      setTimeout(resolve, 250);
    });
  }

  return check();
};

/** Throws unless `answer` is a 200, for what a test's setup needs done. */
const ok = (what: string, answer: Answer): void => {
  if (answer.status !== 200) {
    throw new Error(`${what} failed: ${JSON.stringify(answer.body)}`);
  }
};

/** A create of `applyWrites`, of an invite at `rkey`. */
const creating = (
  rkey: string,
  value: Record<string, unknown>
): Record<string, unknown> => ({
  $type: "com.atproto.space.applyWrites#create",
  collection: INVITE,
  rkey,
  value
});

describe("invites", () => {
  beforeAll(async () => {
    sandbox = await startSandbox({
      accounts: ["alice", "bob", "carol", "dave", "gail"],
      reference: ["rita"]
    });
    alice = sandbox.accounts["alice"]!;
    bob = sandbox.accounts["bob"]!;
    carol = sandbox.accounts["carol"]!;
    dave = sandbox.accounts["dave"]!;
    gail = sandbox.accounts["gail"]!;
    rita = sandbox.accounts["rita"]!;
    group = await makeGroup(sandbox, "alice", "lodge", {
      joinPolicy: "invite"
    });

    // Bob is a member, let in by an invite, with the member role alone, which may invite nobody.
    ok("inviting bob", await invite(sandbox, alice, group.did, bob.did));
    ok("bob's joining", await redeem(sandbox, bob, group.did));

    for (const person of [carol, dave, rita]) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each person's app makes their inbox
      ok(`${person.handle}'s inbox`, await makeInbox(sandbox, person));
    }
  }, 180_000);

  afterAll(async () => {
    await sandbox.dispose();
  });

  describe("a token for someone's inbox", () => {
    it("is given to a member who may invite, to write invites there and nothing else", async () => {
      const key = prover();
      const given = await askGroupAuth(
        sandbox,
        key,
        alice,
        group.did,
        inboxOf(carol.did)
      );
      const body = await given.json<Record<string, unknown>>();

      expect(given.status).toBe(200);
      expect(outputIssues("org.atgrp.internal.getGroupAuth", body)).toEqual([]);
      expect(body).toMatchObject({
        did: group.did,
        scope: `atproto space:org.atgrp.inbox?authority=${carol.did}&skey=self&collection=${INVITE}&action=create&action=update&action=delete`,
        collections: [{ collection: INVITE }],
        repoCollections: []
      });
    });

    it("is refused a member whose roles may not invite", async () => {
      const given = await askGroupAuth(
        sandbox,
        prover(),
        bob,
        group.did,
        inboxOf(carol.did)
      );

      expect(given.status).toBe(403);
      await expect(given.json()).resolves.toMatchObject({ error: "Forbidden" });
    });
  });

  describe("writing an invite", () => {
    it("takes one write at a time, of an invite at a TID, for someone not a member, lapsing later if at all", async () => {
      const token = await groupToken(
        sandbox,
        alice,
        group.did,
        inboxOf(dave.did)
      );
      const write = async (
        writes: unknown[]
      ): Promise<{ status: number; body: Record<string, unknown> }> =>
        asGroup(sandbox, token, "com.atproto.space.applyWrites", {
          body: { repo: group.did, space: inboxOf(dave.did), writes }
        });
      for (const [why, writes] of [
        [
          "two at once",
          [
            creating(TID.now(), inviteRecord()),
            creating(TID.now(), inviteRecord())
          ]
        ],
        [
          "another kind of record",
          [
            {
              ...creating(TID.now(), { $type: "org.atgrp.rule", title: "x" }),
              collection: "org.atgrp.rule"
            }
          ]
        ],
        ["a key that isn't a TID", [creating("dave", inviteRecord())]],
        ["no date", [creating(TID.now(), { $type: INVITE })]],
        [
          "one lapsed already",
          [
            creating(
              TID.now(),
              inviteRecord({
                expiresAt: new Date(Date.now() - 1000).toISOString()
              })
            )
          ]
        ]
      ] as const) {
        // oxlint-disable-next-line eslint/no-await-in-loop -- each refused in turn
        const refused = await write([...writes]);

        expect({ why, refused }).toMatchObject({
          why,
          refused: { status: 400, body: { error: "InvalidRequest" } }
        });
      }

      // Bob is a member already.
      const toBob = await invite(sandbox, alice, group.did, bob.did);

      expect(toBob).toMatchObject({
        status: 400,
        body: { error: "InvalidRequest", message: "they are a member already" }
      });
      // Nothing was written to Dave's inbox.
      expect([...(await inInbox(dave))]).toEqual([]);
    });

    it("while one waits for someone, is that one answered, unless it is written at its key, which replaces it", async () => {
      const first = await invite(
        sandbox,
        alice,
        group.did,
        dave.did,
        inviteRecord({ message: "Come along." })
      );

      expect(first.status).toBe(200);

      const again = await invite(
        sandbox,
        alice,
        group.did,
        dave.did,
        inviteRecord({ message: "Again." })
      );

      expect(again.body["uri"]).toBe(first.body["uri"]);
      expect([...(await inInbox(dave)).values()]).toMatchObject([
        { message: "Come along." }
      ]);

      const rkey = String(first.body["uri"]).split("/").pop() ?? "";
      const token = await groupToken(
        sandbox,
        alice,
        group.did,
        inboxOf(dave.did)
      );
      const replaced = await asGroup(
        sandbox,
        token,
        "com.atproto.space.putRecord",
        {
          body: {
            repo: group.did,
            space: inboxOf(dave.did),
            collection: INVITE,
            rkey,
            record: inviteRecord({ message: "Sunday, then." })
          }
        }
      );

      expect(replaced.body["uri"]).toBe(first.body["uri"]);
      expect([...(await inInbox(dave)).values()]).toMatchObject([
        { message: "Sunday, then." }
      ]);
    });
  });

  describe("the host's own invite methods", () => {
    it("lists the group's invites waiting to whoever may invite, naming whom each invites", async () => {
      const listed = await listInvites(alice);

      expect(listed.status).toBe(200);
      expect(listed.body["invites"]).toMatchObject([
        {
          uri: expect.stringContaining(
            `${inboxOf(dave.did)}/${group.did}/${INVITE}/`
          ),
          invitee: dave.did,
          message: "Sunday, then.",
          actor: { did: dave.did, handle: dave.handle }
        }
      ]);
      await expect(listInvites(bob)).resolves.toMatchObject({ status: 403 });
    });

    it("shows someone the invites waiting for them, and nobody else's", async () => {
      const mine = await actorInvites(dave);

      expect(mine.body).toEqual({
        invites: [
          {
            group: {
              did: group.did,
              handle: group.handle,
              address: group.handle,
              displayName: "lodge"
            },
            message: "Sunday, then.",
            createdAt: expect.any(String)
          }
        ]
      });
      await expect(actorInvites(carol)).resolves.toMatchObject({
        body: { invites: [] }
      });
    });

    it("lets someone decline: the invite goes from the group's list and their inbox, and the group may invite them again", async () => {
      const decline = async (): Promise<Answer> =>
        asked(dave, "org.atgrp.internal.declineInvite", {
          body: { group: group.did }
        });

      await expect(decline()).resolves.toEqual({ status: 200, body: {} });
      expect([...(await inInbox(dave))]).toEqual([]);
      await expect(listInvites(alice)).resolves.toMatchObject({
        body: { invites: [] }
      });
      await expect(actorInvites(dave)).resolves.toMatchObject({
        body: { invites: [] }
      });
      await expect(decline()).resolves.toMatchObject({
        status: 400,
        body: { error: "InviteNotFound" }
      });
      await expect(
        invite(sandbox, alice, group.did, dave.did)
      ).resolves.toMatchObject({ status: 200 });
    });
  });

  describe("an invite's lapse", () => {
    it("takes it back by the group's alarm, out of the invitee's inbox and the host's list", async () => {
      const sent = await invite(
        sandbox,
        alice,
        group.did,
        carol.did,
        inviteRecord({ expiresAt: new Date(Date.now() + 1500).toISOString() })
      );

      expect(sent.status).toBe(200);
      expect((await inInbox(carol)).size).toBe(1);
      // Nothing asks the host of it: its alarm takes it back when it lapses.
      await expect(
        within(6000, async () => (await inInbox(carol)).size === 0)
      ).resolves.toBe(true);
      await expect(listInvites(alice)).resolves.toMatchObject({
        body: { invites: [{ invitee: dave.did }] }
      });
      await expect(redeem(sandbox, carol, group.did)).resolves.toMatchObject({
        status: 400,
        body: { error: "JoinClosed" }
      });
    });
  });

  describe("the invitee's PDS", () => {
    it("is told again by the group's alarm when it could not be told at first", async () => {
      let refused = 0;

      sandbox.intercept = (request) => {
        if (
          request.url.startsWith(rita.endpoint) &&
          request.url.endsWith("/xrpc/com.atproto.space.notifyRepoUpdate") &&
          refused === 0
        ) {
          refused += 1;

          return new Response('{"error":"Unavailable"}', { status: 503 });
        }

        return undefined;
      };

      try {
        expect((await invite(sandbox, alice, group.did, rita.did)).status).toBe(
          200
        );
        expect(refused).toBe(1);
        await expect(
          writers(sandbox, inboxOf(rita.did), rita)
        ).resolves.toEqual([]);
        // The reference's first retry is ten seconds on: the alarm tries then, and the PDS hears of it.
        await expect(
          within(20_000, async () =>
            (await writers(sandbox, inboxOf(rita.did), rita)).includes(
              group.did
            )
          )
        ).resolves.toBe(true);
      } finally {
        sandbox.intercept = undefined;
      }

      expect([...(await inInbox(rita)).values()]).toMatchObject([
        { $type: INVITE }
      ]);
    }, 40_000);

    it("refusing word of an invite to someone with no inbox yet leaves the invite in the host's list, which admits them, as the reference does", async () => {
      const sent = await invite(sandbox, alice, group.did, gail.did);

      expect(sent.status).toBe(200);
      // Made afterwards, her inbox doesn't hold it: her PDS refused word of a space it didn't have, and is not told again.
      expect((await makeInbox(sandbox, gail)).status).toBe(200);
      await expect(writers(sandbox, inboxOf(gail.did), gail)).resolves.toEqual(
        []
      );
      await expect(actorInvites(gail)).resolves.toMatchObject({
        body: { invites: [{ group: { did: group.did } }] }
      });
      const joined = await redeem(sandbox, gail, group.did);

      expectSpecOutput("org.atgrp.requestJoin", joined.body);
      expect(joined).toMatchObject({
        status: 200,
        body: { status: "admitted" }
      });
    });
  });

  describe("the membership an invite leads to", () => {
    /**
     * An invite is approval given before someone is a member, and redeems whatever the join policy. A membership written straight into the members space, approving a request that waited, is the one the invite led to as much as one `requestJoin` writes; left waiting, the invite would let them back in after they were put out, past the approval the group asks of everyone else, on its word from before they were first admitted.
     */
    it("spends the invite, however the membership is written, so someone put out can't walk back in on it", async () => {
      const hall = await makeGroup(sandbox, "alice", "hall", {
        joinPolicy: "approval"
      });
      const members = membersOf(hall.did);

      // Carol asks to join, and is invited while her request waits.
      await expect(redeem(sandbox, carol, hall.did)).resolves.toMatchObject({
        body: { status: "pending" }
      });
      ok("inviting carol", await invite(sandbox, alice, hall.did, carol.did));
      // Alice approves her request by writing her membership.
      ok(
        "carol's membership, written by alice",
        await writeAs(sandbox, alice, hall.did, members, [
          create("org.atgrp.membership", carol.did, {
            $type: "org.atgrp.membership",
            ...membership(["member"])
          })
        ])
      );

      // Spent: off the group's list, and out of her inbox.
      await expect(
        asked(alice, "org.atgrp.internal.listInvites", {
          params: { group: hall.did }
        })
      ).resolves.toMatchObject({ body: { invites: [] } });
      expect([
        ...(await readRepo(sandbox, inboxOf(carol.did), hall.did, carol))
      ]).toEqual([]);

      // Put out, she asks again, as anyone does.
      ok(
        "carol put out",
        await writeAs(sandbox, alice, hall.did, members, [
          remove("org.atgrp.membership", carol.did)
        ])
      );
      await expect(redeem(sandbox, carol, hall.did)).resolves.toMatchObject({
        status: 200,
        body: { status: "pending" }
      });
    });
  });
});
