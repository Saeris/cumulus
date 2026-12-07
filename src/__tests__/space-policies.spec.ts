import * as TID from "@atcute/tid";
import type { Account } from "@saeris/terrarium";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import {
  CompositeDidDocumentResolver,
  PlcDidDocumentResolver,
  WebDidDocumentResolver
} from "@atcute/identity-resolver";
import type { Did, SpaceRef } from "@atcute/lexicons/syntax";
import { XrpcSpaceCredentialResolver } from "@atcute/space-client/credentials";
import { readSpaceMetaStar } from "@atproto/space";
import { asGroup, groupToken, proven } from "./as-group";
import { WRITERS_AT_MOST, WRITES_AT_MOST } from "../public-writes";
import { groupSession } from "./oauth-app";
import { expectSpecPolicy } from "./spec/conforms";
import { serviceAuth, startSandbox, type Sandbox } from "./sandbox";
import {
  admit,
  call,
  create,
  makeGroup,
  makeInbox,
  manage,
  membersOf,
  metaOf,
  spaceOf,
  writeAs,
  writeOwn,
  type Answer,
  type Group
} from "./spec/groups";
import {
  fromPds,
  mayRead,
  reader,
  readRecord,
  readRepo,
  refusal,
  writers
} from "./spec/readers";

/**
 * A group keeps spaces under atproto's own policies as well as its own, as Bluesky's reference host does from v0.14.0: so an app built for accounts' spaces works with a group, and a group keeps an inbox the way a person keeps theirs, under `com.atproto.memberspace.policy` with `publicWrite`, which accounts outside it write in and only its people read. Its roles count there only through the group, as far as their group-wide space permissions reach; the policy's own member list decides who writes, and who reads in their own name.
 */

const MEMBER = "com.atproto.memberspace.policy";
const PERSONAL = "com.atproto.personalspace.policy";
/** An inbox, of an app's own type, and what is written in it. */
const INBOX = "com.example.calendar.inbox";
const REQUEST = "com.example.calendar.request";

/** The digest of a repo that holds something, as a repo host tells it. */
const HOLDING = {
  $bytes: Buffer.alloc(32, 7).toString("base64").replace(/[=]+$/u, "")
};

/** A commit's revision, as an answer has it. */
const rev = (commit: unknown): string =>
  String((commit as { rev?: unknown } | undefined)?.rev);

/** Fails the setting up unless `answer` is a success. */
const ok = (what: string, { status, body }: Answer): void => {
  if (status !== 200) {
    throw new Error(`${what} refused: ${JSON.stringify(body)}`);
  }
};

describe("a group's spaces under atproto's own policies", () => {
  let sandbox: Sandbox;
  let alice: Account;
  let bob: Account;
  let carol: Account;
  let dave: Account;
  let erin: Account;
  let frank: Account;
  let gina: Account;
  let club: Group;
  /** The club's inbox: open to every writer, read by those its list names. */
  let inbox: string;

  /** `nsid` asked as the club with a token `who` buys for `space`. */
  const asClub = async (
    who: Account,
    space: string,
    nsid: string,
    asked: { params?: Record<string, string>; body?: unknown }
  ): Promise<Answer> =>
    asGroup(
      sandbox,
      await groupToken(sandbox, who, club.did, space),
      nsid,
      asked
    );

  /** A space of the club's of the inbox's type at `skey`, under `policy`, made by Alice. */
  const makeSpace = async (
    skey: string,
    policy: Record<string, unknown>
  ): Promise<Answer> =>
    manage(
      sandbox,
      alice,
      club.did,
      spaceOf(club.did, INBOX, skey),
      "com.atproto.space.createSpace",
      { spaceType: INBOX, skey, policy }
    );

  /** `notifyRepoUpdate` of a write of `who`'s in `space`, as their own PDS sends it to the space's authority: the answer. */
  const notify = async (who: Account, space: string): Promise<Answer> => {
    const response = await sandbox.fetch(
      "/xrpc/com.atproto.space.notifyRepoUpdate",
      {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${await serviceAuth(sandbox, who, "com.atproto.space.notifyRepoUpdate", club.did)}`
        },
        body: JSON.stringify({
          space,
          repo: who.did,
          repoRev: TID.now(),
          data: HOLDING
        })
      }
    );
    const text = await response.text();

    return {
      status: response.status,
      // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- an XRPC answer's JSON body
      body: text === "" ? {} : (JSON.parse(text) as Record<string, unknown>)
    };
  };

  /** `putMembers` on `space`, as the club, by Alice. */
  const putMembers = async (
    space: string,
    members: readonly { did: string; read: boolean; write: boolean }[]
  ): Promise<Answer> =>
    asClub(alice, space, "com.atproto.memberspace.putMembers", {
      body: { space, members }
    });

  /** Whether `member` reads `space` through the club, with a session their app signed in as it asking `scope`: `true`, or where it stopped. */
  const readsThroughClub = async (
    member: Account,
    space: string,
    scope: string
  ): Promise<true | string> => {
    const session = await groupSession(sandbox, member, club.did, scope);
    const token = await asGroup(
      sandbox,
      session,
      "com.atproto.space.getDelegationToken",
      { params: { space } }
    );

    if (token.status !== 200) {
      return String(token.body["error"]);
    }

    try {
      await reader(sandbox, space, async () =>
        String(token.body["token"])
      ).authorize();

      return true;
    } catch (cause) {
      return refusal(cause);
    }
  };

  beforeAll(async () => {
    sandbox = await startSandbox({
      accounts: ["alice", "bob", "carol", "dave", "erin", "frank", "gina"]
    });
    [alice, bob, carol, dave, erin, frank, gina] = [
      "alice",
      "bob",
      "carol",
      "dave",
      "erin",
      "frank",
      "gina"
    ].map((name) => sandbox.accounts[name]!) as [
      Account,
      Account,
      Account,
      Account,
      Account,
      Account,
      Account
    ];
    club = await makeGroup(sandbox, "alice", "club");

    // Bob keeps the club's inboxes: his role makes spaces and reads inboxes across the group. Carol and Dave are members and no more.
    ok(
      "the keeper role",
      await writeAs(sandbox, alice, club.did, membersOf(club.did), [
        create("org.atgrp.role", "keeper", {
          displayName: "Inbox keeper",
          permissions: ["space:*?manage=create", `space:${INBOX}?action=read`]
        })
      ])
    );
    await admit(sandbox, alice, club.did, [bob], ["member", "keeper"]);
    await admit(sandbox, alice, club.did, [carol, dave]);

    inbox = spaceOf(club.did, INBOX, "main");
    ok(
      "the inbox",
      await makeSpace("main", { $type: MEMBER, publicWrite: true })
    );
    // Dave, a member and no more, is listed to read it.
    ok(
      "Dave listed to read the inbox",
      await putMembers(inbox, [{ did: dave.did, read: true, write: false }])
    );
  }, 120_000);

  afterAll(async () => {
    await sandbox.dispose();
  });

  it("keeps the group's own two spaces, and each made under its policy, under an org.atgrp.policy as the spec's lexicon describes it", async () => {
    // What the spec's "each space in the group has an `org.atgrp.policy`" still holds of, beside a space under a baseline policy (spec/claims.ts says where it no longer holds).
    const board = spaceOf(club.did, "com.example.board", "main");

    ok(
      "the board",
      await manage(
        sandbox,
        alice,
        club.did,
        board,
        "com.atproto.space.createSpace",
        {
          spaceType: "com.example.board",
          skey: "main",
          policy: {
            $type: "org.atgrp.policy",
            grants: [{ role: "member", read: true }],
            unlisted: true
          }
        }
      )
    );

    for (const space of [metaOf(club.did), membersOf(club.did), board]) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each space in turn
      const { body } = await asClub(
        alice,
        space,
        "com.atproto.space.getSpace",
        {
          params: { space }
        }
      );

      expectSpecPolicy(body["policy"]);
    }
  });

  it("keeps each policy as given, its defaults filled in and nothing else, and refuses those it can't hold anyone to", async () => {
    // What an app asked for is what it reads back: defaults filled in, and what the lexicon doesn't define dropped, as atproto's PDS keeps it.
    await expect(
      asClub(alice, inbox, "com.atproto.space.getSpace", {
        params: { space: inbox }
      })
    ).resolves.toEqual({
      status: 200,
      body: {
        space: inbox,
        policy: {
          $type: MEMBER,
          publicRead: false,
          publicWrite: true,
          publishPolicy: false,
          publishMembers: false
        }
      }
    });
    ok(
      "a personal space",
      await makeSpace("drafts", { $type: PERSONAL, publicRead: true })
    );
    await expect(
      asClub(
        alice,
        spaceOf(club.did, INBOX, "drafts"),
        "com.atproto.space.getSpace",
        {
          params: { space: spaceOf(club.did, INBOX, "drafts") }
        }
      )
    ).resolves.toMatchObject({ body: { policy: { $type: PERSONAL } } });
    expect(
      (
        await asClub(
          alice,
          spaceOf(club.did, INBOX, "drafts"),
          "com.atproto.space.getSpace",
          {
            params: { space: spaceOf(club.did, INBOX, "drafts") }
          }
        )
      ).body["policy"]
    ).toEqual({ $type: PERSONAL });

    // A managing app it would never ask, and apps it would never hold a reader to, would let in those the policy keeps out: refused, as is a policy of no kind it knows.
    for (const policy of [
      {
        $type: "com.atproto.managedspace.policy",
        managingApp: "did:web:app.example#app"
      },
      { $type: MEMBER, allowedApps: ["https://app.example/client.json"] },
      { $type: "com.example.policy" }
    ]) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each in turn
      await expect(makeSpace("refused", policy)).resolves.toMatchObject({
        status: 400,
        body: { error: "UnsupportedPolicy" }
      });
    }

    // The group's own two spaces hold the group itself, under its own policy alone.
    await expect(
      manage(
        sandbox,
        alice,
        club.did,
        metaOf(club.did),
        "com.atproto.space.updateSpace",
        { space: metaOf(club.did), policy: { $type: MEMBER } }
      )
    ).resolves.toMatchObject({
      status: 400,
      body: { error: "UnsupportedPolicy" }
    });
  });

  it("publishes such a policy only if it says so, and keeps such spaces out of the index, shown without a policy the view doesn't describe", async () => {
    // Not published unless it asks to be: Dave, who reads it, finds no policy of the club's there.
    await expect(
      readRecord(
        sandbox,
        inbox,
        club.did,
        "com.atproto.space.policy",
        "self",
        dave
      )
    ).resolves.toBeUndefined();

    const published = spaceOf(club.did, INBOX, "published");

    ok(
      "a published memberspace",
      await makeSpace("published", { $type: MEMBER, publishPolicy: true })
    );
    ok(
      "Alice listed to read it",
      await putMembers(published, [
        { did: alice.did, read: true, write: false }
      ])
    );
    await expect(
      readRecord(
        sandbox,
        published,
        club.did,
        "com.atproto.space.policy",
        "self",
        alice
      )
    ).resolves.toMatchObject({
      policy: { $type: MEMBER, publishPolicy: true }
    });

    // In no index: the club's index lists none of them, and its view shows them to an admin, whose roles reach them, without a policy, and not to Carol, whose roles don't.
    const indexed = await call(sandbox, alice, "org.atgrp.internal.getGroup", {
      params: { group: club.did }
    });
    const spaces = indexed.body["spaces"] as Record<string, unknown>[];

    expect(spaces.find(({ uri }) => uri === inbox)).toEqual({
      uri: inbox,
      spaceType: INBOX
    });
    await expect(
      readRepo(sandbox, membersOf(club.did), club.did, alice).then((records) =>
        [...records].flatMap(([path, record]) =>
          path.startsWith("org.atgrp.space/") ? [record["space"]] : []
        )
      )
    ).resolves.toEqual([]);

    const carols = await call(sandbox, carol, "org.atgrp.internal.getGroup", {
      params: { group: club.did }
    });

    expect(
      (carols.body["spaces"] as { uri: string }[]).map(({ uri }) => uri)
    ).not.toContain(inbox);
  });

  it("takes writes of anyone the policy lets in, as its member list says, and of nobody else", async () => {
    // Erin, outside the club, writes in its inbox from her own PDS, which tells the club; it takes her write.
    ok(
      "Erin's request",
      await writeOwn(sandbox, erin, inbox, REQUEST, TID.now(), {
        message: "May we have the hall?"
      })
    );
    await expect
      .poll(async () => writers(sandbox, inbox, dave), { timeout: 10_000 })
      .toContain(erin.did);

    // A listed entry without write keeps her out even though anyone may write: at once, and for good.
    ok(
      "Erin kept out",
      await putMembers(inbox, [{ did: erin.did, read: false, write: false }])
    );
    await expect(writers(sandbox, inbox, dave)).resolves.not.toContain(
      erin.did
    );
    await expect(notify(erin, inbox)).resolves.toMatchObject({
      status: 403,
      body: { error: "Forbidden" }
    });

    // Closed to every writer but those its list names: Gina, listed, writes; Frank, not listed, doesn't; nor does anyone in a personal space.
    const allowed = spaceOf(club.did, INBOX, "allowed");

    ok("the allow list", await makeSpace("allowed", { $type: MEMBER }));
    ok(
      "Gina listed",
      await putMembers(allowed, [
        { did: gina.did, read: false, write: true },
        { did: dave.did, read: true, write: false }
      ])
    );
    await expect(notify(gina, allowed)).resolves.toEqual({
      status: 200,
      body: {}
    });
    await expect(notify(frank, allowed)).resolves.toMatchObject({
      status: 403
    });
    await expect(
      notify(frank, spaceOf(club.did, INBOX, "drafts"))
    ).resolves.toMatchObject({ status: 403 });
    await expect(writers(sandbox, allowed, dave)).resolves.toEqual([gina.did]);
  });

  it("never prunes such a space's writers with the club's roles", async () => {
    const open = spaceOf(club.did, INBOX, "open");

    ok(
      "an open inbox",
      await makeSpace("open", { $type: MEMBER, publicWrite: true })
    );
    ok(
      "Dave listed to read it",
      await putMembers(open, [{ did: dave.did, read: true, write: false }])
    );
    await expect(notify(carol, open)).resolves.toMatchObject({ status: 200 });

    // Carol's roles change, as an admin changes them: under the club's own policy that prunes who may write no more; here her place is the policy's to say.
    ok(
      "Carol a keeper",
      await writeAs(sandbox, alice, club.did, membersOf(club.did), [
        {
          $type: "com.atproto.space.applyWrites#update",
          collection: "org.atgrp.membership",
          rkey: carol.did,
          value: {
            $type: "org.atgrp.membership",
            roles: ["member", "keeper"],
            createdAt: new Date().toISOString()
          }
        }
      ])
    );
    await expect(writers(sandbox, open, dave)).resolves.toContain(carol.did);
  });

  it("is read through the club as far as its people's roles reach, and in one's own name only as its member list says", async () => {
    const read = `atproto space:${INBOX}?action=read`;

    // Through the club: an admin, whose roles reach every space, and Bob, whose role reads inboxes; not Dave, a member and no more, whose app is given no scope to read it.
    await expect(readsThroughClub(alice, inbox, read)).resolves.toBe(true);
    await expect(readsThroughClub(bob, inbox, read)).resolves.toBe(true);
    await expect(readsThroughClub(dave, inbox, read)).resolves.toBe(
      "ScopeMissing"
    );

    // In their own name: Dave, whom its list lets read; not Alice, an admin it doesn't list, nor Bob, nor Erin, who wrote there, nor Frank.
    await expect(mayRead(sandbox, inbox, dave)).resolves.toBe(true);

    for (const person of [alice, bob, erin, frank]) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each in turn
      await expect(mayRead(sandbox, inbox, person)).resolves.toBe(
        "SpaceNotFound"
      );
    }
  });

  it("keeps its member list as atproto's methods change and list it, published as the policy says", async () => {
    const listed = spaceOf(club.did, INBOX, "listed");

    ok(
      "a memberspace that publishes its members",
      await makeSpace("listed", { $type: MEMBER, publishMembers: true })
    );

    // A DID given twice counts its last; each put is published as the club's record at the member's DID.
    ok(
      "three members",
      await putMembers(listed, [
        { did: carol.did, read: false, write: true },
        { did: dave.did, read: true, write: false },
        { did: erin.did, read: false, write: false },
        { did: carol.did, read: true, write: true }
      ])
    );

    const list = async (params: Record<string, string>) =>
      asClub(alice, listed, "com.atproto.memberspace.listMembers", {
        params: { space: listed, ...params }
      });
    const sorted = [carol, dave, erin].map(({ did }) => did).toSorted();
    const first = await list({ limit: "2" });

    expect(first).toMatchObject({
      status: 200,
      body: {
        members: sorted.slice(0, 2).map((did) => ({ did })),
        cursor: sorted[1]
      }
    });
    await expect(
      list({ cursor: String(first.body["cursor"]) })
    ).resolves.toMatchObject({
      body: { members: [{ did: sorted[2] }], cursor: sorted[2] }
    });
    await expect(list({ cursor: "not-a-did" })).resolves.toMatchObject({
      status: 400,
      body: { error: "InvalidCursor" }
    });
    await expect(
      readRecord(
        sandbox,
        listed,
        club.did,
        "com.atproto.memberspace.member",
        carol.did,
        dave
      )
    ).resolves.toEqual({
      $type: "com.atproto.memberspace.member",
      read: true,
      write: true
    });

    // Taken off, and the record taken back; a DID it doesn't list is left as it is.
    ok(
      "Carol taken off",
      await asClub(alice, listed, "com.atproto.memberspace.removeMembers", {
        body: { space: listed, dids: [carol.did, frank.did] }
      })
    );
    await expect(list({})).resolves.toMatchObject({
      body: {
        members: [dave, erin]
          .map(({ did }) => did)
          .toSorted()
          .map((did) => ({ did }))
      }
    });
    await expect(
      readRecord(
        sandbox,
        listed,
        club.did,
        "com.atproto.memberspace.member",
        carol.did,
        dave
      )
    ).resolves.toBeUndefined();

    // A space under the club's own policy has no member list.
    const forum = spaceOf(club.did, "com.example.forum", "main");

    ok(
      "the forum",
      await manage(
        sandbox,
        alice,
        club.did,
        forum,
        "com.atproto.space.createSpace",
        {
          spaceType: "com.example.forum",
          skey: "main",
          policy: {
            $type: "org.atgrp.policy",
            grants: [{ role: "member", read: true }]
          }
        }
      )
    );
    await expect(
      asClub(alice, forum, "com.atproto.memberspace.putMembers", {
        body: {
          space: forum,
          members: [{ did: erin.did, read: true, write: true }]
        }
      })
    ).resolves.toMatchObject({
      status: 400,
      body: { error: "PolicyMismatch" }
    });

    // Put under the club's own policy, it leaves its list behind: Erin's entry is gone, and the members are taken back.
    ok(
      "under the club's policy",
      await manage(
        sandbox,
        alice,
        club.did,
        listed,
        "com.atproto.space.updateSpace",
        {
          space: listed,
          policy: {
            $type: "org.atgrp.policy",
            grants: [{ role: "member", read: true }]
          }
        }
      )
    );
    await expect(list({})).resolves.toMatchObject({
      status: 400,
      body: { error: "PolicyMismatch" }
    });
    await expect(
      readRecord(
        sandbox,
        listed,
        club.did,
        "com.atproto.memberspace.member",
        dave.did,
        dave
      )
    ).resolves.toBeUndefined();
  });

  it("takes a writer out with removeWriter only until its next write the policy lets in", async () => {
    const open = spaceOf(club.did, INBOX, "open");

    await expect(notify(frank, open)).resolves.toMatchObject({ status: 200 });
    await expect(
      asClub(alice, open, "com.atproto.space.removeWriter", {
        body: { space: open, repo: frank.did }
      })
    ).resolves.toEqual({ status: 200, body: {} });
    await expect(writers(sandbox, open, dave)).resolves.not.toContain(
      frank.did
    );

    // As atproto has it: the lasting way out is the member list's.
    await expect(notify(frank, open)).resolves.toMatchObject({ status: 200 });
    await expect(writers(sandbox, open, dave)).resolves.toContain(frank.did);
  });

  // An inbox is answered in the writer's own, as atproto's inboxes work: the club writes its own repo in an outsider's space, at their PDS, which decides whether to take it.
  it("writes as the club in another account's space for a member whose roles act as it anywhere, as an account on a PDS does, and invites as before", async () => {
    const answer = "com.example.calendar.answer";
    const erins = spaceOf(erin.did, INBOX);
    const scope = `atproto space:${INBOX}?authority=*&collection=${answer}&action=read&action=create`;
    const write = async (
      session: { token: string; key: Parameters<typeof asGroup>[1]["key"] },
      space = erins,
      collection = answer
    ) =>
      asGroup(sandbox, session, "com.atproto.space.createRecord", {
        body: {
          repo: club.did,
          space,
          collection,
          record: { $type: collection, answer: "yes" }
        }
      });

    ok("Erin's own inbox", await makeInbox(sandbox, erin, INBOX));

    // Alice's roles write every collection of the club's repo (`repo:*`), as acting as it anywhere asks: her app is given the scope, and writes there.
    const alices = await groupSession(sandbox, alice, club.did, scope);

    expect(String(alices.body["scope"]).split(" ")).toContain(
      `space:${INBOX}?authority=*&collection=${answer}&action=read&action=create`
    );
    await expect(write(alices)).resolves.toMatchObject({ status: 200 });

    // Erin's PDS was told, and takes the club among the inbox's writers; Erin reads its answer there, in the club's repo at its host, with a credential from her own PDS.
    await expect
      .poll(async () => writers(sandbox, erins, erin), { timeout: 10_000 })
      .toContain(club.did);
    await expect(
      readRepo(sandbox, erins, club.did, erin).then((read) => [
        ...read.values()
      ])
    ).resolves.toMatchObject([{ $type: answer, answer: "yes" }]);

    // The club's session lists the space it writes in, and is given a delegation for it to that space's own host.
    const listed = await asGroup(
      sandbox,
      alices,
      "com.atproto.space.listSpaces",
      {
        params: { spaceDid: erin.did }
      }
    );

    expect(listed.body["spaces"]).toMatchObject([{ space: erins }]);

    const delegation = await asGroup(
      sandbox,
      alices,
      "com.atproto.space.getDelegationToken",
      { params: { space: erins } }
    );
    const [, payload = ""] = String(delegation.body["token"]).split(".");

    expect(
      JSON.parse(Buffer.from(payload, "base64url").toString())
    ).toMatchObject({
      iss: club.did,
      sub: erins,
      aud: `${erin.did}#atproto_pds`
    });

    // Bob, whose roles don't act as the club anywhere, is given no such scope; Dave, made an admin, writes there, and writes no more once he isn't one, his roles asked again at each write.
    const bobs = await groupSession(sandbox, bob, club.did, scope);

    await expect(write(bobs)).resolves.toMatchObject({
      status: 403,
      body: { error: "ScopeMissing" }
    });

    const roles = async (held: string[]) =>
      writeAs(sandbox, alice, club.did, membersOf(club.did), [
        {
          $type: "com.atproto.space.applyWrites#update",
          collection: "org.atgrp.membership",
          rkey: dave.did,
          value: {
            $type: "org.atgrp.membership",
            roles: held,
            createdAt: new Date().toISOString()
          }
        }
      ]);

    ok("Dave an admin", await roles(["member", "admin"]));

    const daves = await groupSession(sandbox, dave, club.did, scope);

    await expect(write(daves)).resolves.toMatchObject({ status: 200 });
    ok("Dave a member again", await roles(["member"]));
    await expect(write(daves)).resolves.toMatchObject({
      status: 403,
      body: { error: "Forbidden" }
    });

    // Invites are as they were: a person's inbox for invites takes nothing of the club's but an invite.
    ok("Erin's inbox for invites", await makeInbox(sandbox, erin));
    await expect(
      write(alices, spaceOf(erin.did, "org.atgrp.inbox"), answer)
    ).resolves.toMatchObject({
      status: 400,
      body: { error: "InvalidRequest" }
    });
  });

  // An app that answers in someone's inbox as the club must find what it wrote there before, or it answers twice: so the club's session reads its own records in another account's space one at a time and listed, as an account's session reads its own repo on its PDS, as the reference host has it from v0.14.0.
  it("reads its own records in another account's space to a session as the club, as far as its scope reads there and its member acts as it anywhere", async () => {
    const answer = "com.example.calendar.answer";
    const franks = spaceOf(frank.did, INBOX);
    const scope = `atproto space:${INBOX}?authority=*&collection=${answer}&action=read&action=create`;
    const read = async (
      session: { token: string; key: Parameters<typeof asGroup>[1]["key"] },
      nsid: string,
      params: Record<string, string> = {}
    ) =>
      asGroup(sandbox, session, `com.atproto.space.${nsid}`, {
        params: { space: franks, repo: club.did, ...params }
      });

    ok("Frank's own inbox", await makeInbox(sandbox, frank, INBOX));

    const alices = await groupSession(sandbox, alice, club.did, scope);
    const written = await asGroup(
      sandbox,
      alices,
      "com.atproto.space.createRecord",
      {
        body: {
          repo: club.did,
          space: franks,
          collection: answer,
          record: { $type: answer, answer: "yes" }
        }
      }
    );

    ok("the club's answer", written);

    const uri = String(written.body["uri"]);
    const rkey = uri.split("/").at(-1) ?? "";

    // Listed and one at a time, with no MAC, which a reader with a credential asks for and the group's own session needn't.
    await expect(read(alices, "listRecords")).resolves.toMatchObject({
      status: 200,
      body: {
        records: [
          { collection: answer, rkey, value: { $type: answer, answer: "yes" } }
        ]
      }
    });
    await expect(
      read(alices, "getRecord", { collection: answer, rkey })
    ).resolves.toMatchObject({
      status: 200,
      body: { uri, value: { answer: "yes" } }
    });

    const latest = await read(alices, "getLatestCommit");

    expect(latest).toMatchObject({
      status: 200,
      body: { commit: { repo: club.did, space: franks } }
    });
    await expect(read(alices, "listRepoOps")).resolves.toMatchObject({
      status: 200,
      body: {
        ops: [{ collection: answer, rkey }],
        commit: latest.body["commit"]
      }
    });

    // And in a space of the club's own, as its member reads it.
    await expect(
      read(alices, "listRecords", { space: inbox })
    ).resolves.toMatchObject({ status: 200, body: { records: [] } });

    // Only the club's own repo there: Frank's is his PDS's to serve.
    await expect(
      read(alices, "listRecords", { repo: frank.did })
    ).resolves.toMatchObject({ status: 400, body: { error: "RepoNotFound" } });

    // A session whose scope only writes there reads nothing of it.
    const writesOnly = await groupSession(
      sandbox,
      alice,
      club.did,
      `atproto space:${INBOX}?authority=*&collection=${answer}&action=create`
    );

    await expect(
      Promise.all([
        read(writesOnly, "listRecords"),
        read(writesOnly, "getRepo")
      ])
    ).resolves.toMatchObject([
      { status: 403, body: { error: "ScopeMissing" } },
      { status: 403, body: { error: "ScopeMissing" } }
    ]);

    // Dave, made an admin, reads it as the club; once he isn't one his roles no longer act as the club anywhere, and the same session reads it no more.
    const roles = async (held: string[]) =>
      writeAs(sandbox, alice, club.did, membersOf(club.did), [
        {
          $type: "com.atproto.space.applyWrites#update",
          collection: "org.atgrp.membership",
          rkey: dave.did,
          value: {
            $type: "org.atgrp.membership",
            roles: held,
            createdAt: new Date().toISOString()
          }
        }
      ]);

    ok("Dave an admin", await roles(["member", "admin"]));

    const daves = await groupSession(sandbox, dave, club.did, scope);

    await expect(read(daves, "listRecords")).resolves.toMatchObject({
      status: 200
    });
    ok("Dave a member again", await roles(["member"]));
    await expect(read(daves, "listRecords")).resolves.toMatchObject({
      status: 403,
      body: { error: "NotAuthorized" }
    });
  });

  // An app clears an account's records in a space with one call, as a PDS answers it, and a syncer reading the repo's log must then read it whole: so the group's are cleared so too, as the reference host does from v0.13.0, its log started over.
  it("clears the club's own records in a space to a session as the club, keeping what the host publishes from its configuration, starting its log over, and all or nothing", async () => {
    const cleared = spaceOf(club.did, INBOX, "cleared");
    const scope = `atproto space:${INBOX}?authority=*&collection=${REQUEST}&action=read&action=create&action=delete`;
    const alices = await groupSession(sandbox, alice, club.did, scope);
    const read = async (nsid: string, space = cleared) =>
      asGroup(sandbox, alices, `com.atproto.space.${nsid}`, {
        params: { space, repo: club.did }
      });

    ok(
      "a space whose policy is published",
      await makeSpace("cleared", { $type: MEMBER, publishPolicy: true })
    );

    for (const answer of ["yes", "no"]) {
      ok(
        `the club's request ${answer}`,
        // oxlint-disable-next-line eslint/no-await-in-loop -- one commit after another
        await asGroup(sandbox, alices, "com.atproto.space.createRecord", {
          body: {
            repo: club.did,
            space: cleared,
            collection: REQUEST,
            record: { $type: REQUEST, answer }
          }
        })
      );
    }

    const before = await read("getLatestCommit");

    await expect(
      asGroup(sandbox, alices, "com.atproto.space.clearRecords", {
        body: { space: cleared, repo: club.did }
      })
    ).resolves.toMatchObject({ status: 200 });

    // Its requests gone, its published policy kept, and no op left to read from before.
    await expect(read("listRecords")).resolves.toMatchObject({
      status: 200,
      body: { records: [{ collection: "com.atproto.space.policy" }] }
    });

    const after = await read("listRepoOps");

    expect(after.body["ops"]).toEqual([]);
    // A revision after the one before the clear, as TIDs sort.
    expect(
      [rev(before.body["commit"]), rev(after.body["commit"])].toSorted()
    ).toEqual([rev(before.body["commit"]), rev(after.body["commit"])]);
    expect(rev(after.body["commit"])).not.toBe(rev(before.body["commit"]));

    // Only the club's own repo.
    await expect(
      asGroup(sandbox, alices, "com.atproto.space.clearRecords", {
        body: { space: cleared, repo: frank.did }
      })
    ).resolves.toMatchObject({ status: 403, body: { error: "Forbidden" } });

    // The members space holds the club itself: clearing it would put out its last admin, so nothing of it is deleted.
    const admins = await groupSession(
      sandbox,
      alice,
      club.did,
      "atproto space:org.atgrp.members?collection=*&action=read&action=delete"
    );
    const roster = async () =>
      (
        await asGroup(sandbox, admins, "com.atproto.space.listRecords", {
          params: { space: membersOf(club.did), repo: club.did }
        })
      ).body["records"];
    const held = await roster();

    await expect(
      asGroup(sandbox, admins, "com.atproto.space.clearRecords", {
        body: { space: membersOf(club.did), repo: club.did }
      })
    ).resolves.toMatchObject({ status: 403 });
    await expect(roster()).resolves.toEqual(held);
  });

  // An invitee's PDS revokes the credentials it issued for their inbox, as when they block someone reading it; the club's repo there, served here, must read to none of those again, or a revoked reader would keep reading the club's writes in it until the credential lapsed.
  it("takes word from another account's space's authority that credentials it issued are revoked, and reads to none of them again", async () => {
    const answer = "com.example.calendar.answer";
    const ginas = spaceOf(gina.did, INBOX);
    const alices = await groupSession(
      sandbox,
      alice,
      club.did,
      `atproto space:${INBOX}?authority=*&collection=${answer}&action=create`
    );
    const fetch: typeof globalThis.fetch = async (input, init) =>
      sandbox.terrarium.fetch(new Request(input, init));
    const didResolver = new CompositeDidDocumentResolver({
      methods: {
        plc: new PlcDidDocumentResolver({ fetch }),
        web: new WebDidDocumentResolver({ fetch })
      }
    });
    ok("Gina's own inbox", await makeInbox(sandbox, gina, INBOX));
    ok(
      "the club's answer there",
      await asGroup(sandbox, alices, "com.atproto.space.createRecord", {
        body: {
          repo: club.did,
          space: ginas,
          collection: answer,
          record: { $type: answer, answer: "yes" }
        }
      })
    );
    // A credential from Gina's own PDS, the inbox's authority, held as a reader holds it.
    const credential = await new XrpcSpaceCredentialResolver({
      didResolver,
      fetch,
      delegationTokenProvider: fromPds(sandbox, gina)
    }).resolve(ginas as SpaceRef);
    /** How many records of the club's Gina's credential reads in her inbox, or the error it is refused with. */
    const records = async (): Promise<number | string> => {
      try {
        const { records: found } = await reader(
          sandbox,
          ginas,
          undefined,
          async () => credential
        ).listRecords(club.did as Did);

        return found.length;
      } catch (cause) {
        return refusal(cause);
      }
    };
    const [, payload = ""] = credential.token.split(".");
    const { jti } = JSON.parse(
      Buffer.from(payload, "base64url").toString()
    ) as { jti: string };
    const revoke = async (by: Account, aud = club.did) =>
      sandbox.fetch("/xrpc/com.atproto.space.notifyCredentialsRevoked", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${await serviceAuth(sandbox, by, "com.atproto.space.notifyCredentialsRevoked", aud)}`
        },
        body: JSON.stringify({ space: ginas, credentials: [jti] })
      });

    await expect(records()).resolves.toBe(1);

    // Only the inbox's authority says so, and only of a repo here.
    expect((await revoke(alice)).status).toBe(403);
    expect((await revoke(gina, "did:plc:nobodyaaaaaaaaaaaaaaaaa")).status).toBe(
      403
    );
    await expect(records()).resolves.toBe(1);

    const revoked = await revoke(gina);

    expect(revoked.status).toBe(200);
    await expect(revoked.text()).resolves.toBe("");
    await expect(records()).resolves.toBe("CredentialRevoked");
  });

  // A group moving to another host carries each space as it is, its members among it, or the space would let in others there.
  it("carries a memberspace's members out with it, as atproto's PDS does", async () => {
    const allowed = spaceOf(club.did, INBOX, "allowed");
    const session = await groupSession(
      sandbox,
      alice,
      club.did,
      `atproto space:${INBOX}?action=read`
    );
    const response = await proven(
      sandbox,
      session.key,
      `/xrpc/com.atproto.space.exportSpaceMeta?${new URLSearchParams({ space: allowed }).toString()}`,
      { method: "GET", token: session.token }
    );
    const meta = await readSpaceMetaStar([
      new Uint8Array(await response.arrayBuffer())
    ]);

    expect(meta.policy).toEqual({
      $type: MEMBER,
      publicRead: false,
      publicWrite: false,
      publishPolicy: false,
      publishMembers: false
    });
    expect(meta.policyState).toEqual(
      [
        { did: dave.did, read: true, write: false },
        { did: gina.did, read: false, write: true }
      ]
        .toSorted((a, b) => (a.did < b.did ? -1 : 1))
        .map(({ did, read, write }) => ({
          key: `com.atproto.memberspace.member/${did}`,
          value: { $type: "com.atproto.memberspace.member", read, write }
        }))
    );
    expect(meta.writers.map(({ did }) => did)).toEqual([gina.did]);
  });

  /** Word of a write of `repo`'s in `space`, its digest `data`, given the club's object as the host gives it once the repo's own PDS has proved who it is: its answer. */
  const told = async (
    space: string,
    repo: string,
    data: Buffer = Buffer.alloc(32, 7)
  ): Promise<unknown> =>
    sandbox.call(
      "GROUP",
      club.did,
      "notifyRepoUpdate",
      space,
      repo,
      TID.now(),
      new Uint8Array(data)
    );

  // Every reader of a space reads every writer's repo at its own host: one anyone may write in would cost its readers without bound.
  it("keeps at most a hundred writers holding something in a space anyone may write in, and never refuses one its list lets in", async () => {
    const busy = spaceOf(club.did, INBOX, "busy");

    ok(
      "a busy inbox",
      await makeSpace("busy", { $type: MEMBER, publicWrite: true })
    );

    for (let writer = 0; writer < WRITERS_AT_MOST; writer++) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each writer in turn
      await expect(
        told(busy, `did:web:writer-${String(writer)}.test`)
      ).resolves.toEqual({});
    }

    // One more is refused, while those it holds write on.
    const refused = {
      refused: {
        status: 403,
        error: "Forbidden",
        message: `the space holds as many writers as it keeps: ${String(WRITERS_AT_MOST)}`
      }
    };

    await expect(told(busy, "did:web:one-more.test")).resolves.toEqual(refused);
    await expect(told(busy, "did:web:writer-0.test")).resolves.toEqual({});

    // A writer whose repo there is empty again holds no place, and the next is let in.
    await expect(
      told(
        busy,
        "did:web:writer-1.test",
        Buffer.from("5aAKqZkayKXuMQmETYSlVYO9IFcq0//NQnkvPDaxg60", "base64")
      )
    ).resolves.toEqual({});
    await expect(told(busy, "did:web:one-more.test")).resolves.toEqual({});
    await expect(told(busy, "did:web:and-another.test")).resolves.toEqual(
      refused
    );

    // One the club names on its list is the club's choice, not a stranger's: let in however full it is.
    ok(
      "a listed writer",
      await putMembers(busy, [
        { did: "did:web:listed.test", read: false, write: true }
      ])
    );
    await expect(told(busy, "did:web:listed.test")).resolves.toEqual({});
  });

  // Nobody outside the club may write in its open spaces without bound, nor wear down one by spreading over many.
  it("takes at most so many writes of one account by publicWrite alone in an hour, across the club's spaces", async () => {
    const eager = spaceOf(club.did, INBOX, "eager");
    const [, most, per] = WRITES_AT_MOST[0]!;

    ok(
      "an eager inbox",
      await makeSpace("eager", { $type: MEMBER, publicWrite: true })
    );

    for (let write = 0; write < most; write++) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each write in turn
      await expect(told(eager, "did:web:eager.test")).resolves.toEqual({});
    }

    await expect(told(eager, "did:web:eager.test")).resolves.toMatchObject({
      refused: {
        status: 429,
        error: "RateLimitExceeded",
        message: expect.stringContaining(
          `took ${String(most)} writes of this repo in the last ${per}: write again after `
        ) as unknown
      }
    });

    // Counted together: the club's main inbox refuses the next too, while anyone else writes on, and the same account listed in a space writes there as its list says.
    await expect(told(inbox, "did:web:eager.test")).resolves.toMatchObject({
      refused: { status: 429 }
    });
    await expect(told(eager, "did:web:patient.test")).resolves.toEqual({});
    ok(
      "the eager account listed",
      await putMembers(eager, [
        { did: "did:web:eager.test", read: false, write: true }
      ])
    );
    await expect(told(eager, "did:web:eager.test")).resolves.toEqual({});
  });
});
