// oxlint-disable vitest/valid-title -- each test is titled by the claim it verifies, from spec/claims.ts
import * as TID from "@atcute/tid";
import type { Account } from "@saeris/terrarium";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import { asGroup } from "../as-group";
import { groupSession } from "../oauth-app";
import { startSandbox, subscribe, type Sandbox } from "../sandbox";
import { expectSpecOutput, expectSpecRecord } from "./conforms";
import {
  admit,
  call,
  create,
  eventually,
  LABEL,
  labelOn,
  makeGroup,
  manage,
  membersOf,
  membership,
  metaOf,
  query,
  recordIn,
  remove,
  spaceOf,
  update,
  writeAs,
  writeOwn,
  type Answer,
  type Group
} from "./groups";
import { mayRead, readRecord, readRepo, writers } from "./readers";
import { claim } from "./claim";

/**
 * "Moderation": each group is a moderation service over everything in it. Reports come in through `org.atgrp.mod.submitReport` from people who can read what they report; the group's labels go out as `com.atproto.label.record` records in its own repo, beside what they label, so exactly its readers read them; and between the two the host keeps a private queue of subjects, open or resolved, tagged by moderators, with the history of what was done to each, which the people moderated may appeal and read their own part of, members or not. Moderators here call with their own service auth, as the reference adds; the spec's own way, a group account session, is shown where a moderator's app signs in as the group, and in "at a glance".
 */

const ROLE = "org.atgrp.role";
const POST = "com.example.forum.post";
const POLICY = "org.atgrp.policy";
const MOD = "org.atgrp.mod";

/** Fails the setting up of the file unless `answer` is a success. */
const ok = (what: string, { status, body }: Answer): void => {
  if (status !== 200) {
    throw new Error(`${what} refused: ${JSON.stringify(body)}`);
  }
};

/** The kinds of the events of a history, in its order: `report`, `label`, `eject`... */
const kinds = (body: Record<string, unknown>): string[] =>
  (body["events"] as { event: { $type: string } }[]).map(
    ({ event }) => event.$type.split("#")[1]?.replace(/Event$/u, "") ?? ""
  );

describe('the section "Moderation"', () => {
  let sandbox: Sandbox;
  let group: Group;
  let alice: Account;
  let bob: Account;
  let carol: Account;
  let dave: Account;
  let erin: Account;
  let frank: Account;
  let gwen: Account;
  let hank: Account;
  let rita: Account;
  /** Who runs the host. */
  let oscar: Account;
  let members: string;
  let meta: string;
  let forum: string;
  let vault: string;
  /** Bob's post in the forum, written at his own PDS. */
  let post: string;

  /** A query of the queue's, asked of the group by `who` with their own service auth. */
  const ask = async (
    who: Account,
    method: string,
    params: Record<string, string> = {}
  ): Promise<Answer> =>
    call(sandbox, who, `${MOD}.${method}`, {
      params: { group: group.did, ...params }
    });

  /** A procedure of the queue's, sent to the group by `who` with their own service auth. */
  const tell = async (
    who: Account,
    method: string,
    body: Record<string, unknown>
  ): Promise<Answer> =>
    call(sandbox, who, `${MOD}.${method}`, {
      body: { group: group.did, ...body }
    });

  /** A label on `uri`, of `val`, written in `space` as the group by `who`'s app: the answer, its key, and its URI. */
  const label = async (
    who: Account,
    space: string,
    uri: string,
    val: string
  ): Promise<Answer & { rkey: string; uri: string }> => {
    const rkey = TID.now();
    const written = await writeAs(sandbox, who, group.did, space, [
      create(LABEL, rkey, labelOn(uri, val))
    ]);

    return { ...written, rkey, uri: recordIn(space, group.did, LABEL, rkey) };
  };

  /** A record of `author`'s in the forum that nobody has labelled or reported yet. */
  const fresh = (author: Account): string =>
    recordIn(forum, author.did, POST, TID.now());

  /** The subject `uri` as the queue lists it to dave, a moderator. */
  const queued = async (
    uri: string,
    params: Record<string, string> = {}
  ): Promise<Record<string, unknown> | undefined> => {
    const { body } = await ask(dave, "querySubjects", {
      limit: "100",
      ...params
    });

    return (body["subjects"] as Record<string, unknown>[]).find(
      ({ subject }) => subject === uri
    );
  };

  beforeAll(async () => {
    sandbox = await startSandbox({
      accounts: [
        "alice",
        "bob",
        "carol",
        "dave",
        "erin",
        "frank",
        "gwen",
        "hank",
        "oscar"
      ],
      reference: ["rita"],
      admins: ["oscar"]
    });
    [alice, bob, carol, dave, erin, frank, gwen, hank, rita, oscar] = [
      "alice",
      "bob",
      "carol",
      "dave",
      "erin",
      "frank",
      "gwen",
      "hank",
      "rita",
      "oscar"
    ].map((name) => sandbox.accounts[name]!) as [
      Account,
      Account,
      Account,
      Account,
      Account,
      Account,
      Account,
      Account,
      Account,
      Account
    ];
    group = await makeGroup(sandbox, "alice", "watch");
    members = membersOf(group.did);
    meta = metaOf(group.did);
    forum = spaceOf(group.did, "com.example.forum", "main");
    vault = spaceOf(group.did, "com.example.vault", "main");

    ok(
      "the roles",
      await writeAs(sandbox, alice, group.did, members, [
        // A moderator, as the spec's moderation set has one: labels in meta and members, ejecting members, and the queue.
        create(ROLE, "moderator", {
          permissions: ["include:org.atgrp.authModerate"],
          canAssign: ["member"]
        }),
        // Someone who reads the queue and nothing more.
        create(ROLE, "triage", {
          permissions: [
            `rpc:${MOD}.querySubjects?aud=*`,
            `rpc:${MOD}.querySubjectHistory?aud=*`
          ]
        }),
        create(ROLE, "keeper", {})
      ])
    );
    ok(
      "the forum",
      await manage(
        sandbox,
        alice,
        group.did,
        forum,
        "com.atproto.space.createSpace",
        {
          spaceType: "com.example.forum",
          skey: "main",
          policy: {
            $type: POLICY,
            grants: [
              { role: "member", read: true, write: true },
              { role: "admin", read: true }
            ]
          }
        }
      )
    );
    ok(
      "the vault",
      await manage(
        sandbox,
        alice,
        group.did,
        vault,
        "com.atproto.space.createSpace",
        {
          spaceType: "com.example.vault",
          skey: "main",
          policy: {
            $type: POLICY,
            grants: [
              { role: "keeper", read: true },
              { role: "admin", read: true }
            ]
          }
        }
      )
    );
    await admit(sandbox, alice, group.did, [bob, carol, gwen, hank, rita]);
    await admit(sandbox, alice, group.did, [dave], ["member", "moderator"]);
    await admit(sandbox, alice, group.did, [erin], ["member", "triage"]);

    const rkey = TID.now();

    ok(
      "bob's post",
      await writeOwn(sandbox, bob, forum, POST, rkey, { text: "Hello." })
    );
    post = recordIn(forum, bob.did, POST, rkey);
  }, 240_000);

  afterAll(async () => {
    await sandbox.dispose();
  });

  it(claim("moderation.service"), async () => {
    // Its authority reaches all content in the group: a member's own post in an app's space, a member's account, and the group's own records.
    for (const [space, uri] of [
      [forum, post],
      [members, carol.did],
      [meta, recordIn(meta, group.did, "org.atgrp.about", "self")]
    ] as const) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each in turn
      const written = await label(alice, space, uri, "!hide");

      expect(written.status).toBe(200);
      // oxlint-disable-next-line eslint/no-await-in-loop -- as above
      await expect(
        readRecord(sandbox, space, group.did, LABEL, written.rkey, alice)
      ).resolves.toMatchObject({ $type: LABEL, uri, val: "!hide" });
    }

    // As a labeler, it says what its labels are and which reports it takes.
    expectSpecRecord(
      "org.atgrp.labeler",
      await readRecord(
        sandbox,
        members,
        group.did,
        "org.atgrp.labeler",
        "self",
        bob
      )
    );

    // And no further: content in another group's space is not this group's to label.
    const other = await makeGroup(sandbox, "frank", "elsewhere");
    const theirs = recordIn(
      spaceOf(other.did, "com.example.forum", "main"),
      bob.did,
      POST,
      TID.now()
    );

    await expect(label(alice, forum, theirs, "!hide")).resolves.toMatchObject({
      status: 400,
      body: { error: "InvalidRequest" }
    });
  });

  it(claim("moderation.reports-and-labels"), async () => {
    // A report comes in, from a member who reads the members space, about another's account.
    const reported = await tell(rita, "submitReport", {
      subject: hank.did,
      reasonType: `${MOD}.defs#reasonRude`,
      reason: "Shouting."
    });

    expect(reported.status).toBe(200);

    // Dave's moderation app, signed in as the group, finds it in the queue, labels the account and resolves the report.
    const app = await groupSession(
      sandbox,
      dave,
      group.did,
      "atproto include:org.atgrp.authModerate"
    );
    const listed = await asGroup(sandbox, app, `${MOD}.querySubjects`, {
      params: { status: "open" }
    });

    expect(listed.body["subjects"]).toContainEqual(
      expect.objectContaining({ subject: hank.did, reportCount: 1 })
    );
    expect(
      (
        await asGroup(sandbox, app, "com.atproto.space.createRecord", {
          body: {
            repo: group.did,
            space: members,
            collection: LABEL,
            record: { $type: LABEL, ...labelOn(hank.did, "!hide") }
          }
        })
      ).status
    ).toBe(200);
    await expect(
      asGroup(sandbox, app, `${MOD}.updateSubject`, {
        body: { subject: hank.did, status: "resolved" }
      })
    ).resolves.toMatchObject({ status: 200, body: { status: "resolved" } });

    // The label comes out the other side: beside the account, where the members read it.
    const read = [...(await readRepo(sandbox, members, group.did, bob))];

    expect(read).toContainEqual([
      expect.stringMatching(/^com\.atproto\.label\.record\//u),
      expect.objectContaining({ uri: hank.did, val: "!hide" })
    ]);
    await expect(
      ask(dave, "querySubjectHistory", { subject: hank.did, sort: "oldest" })
    ).resolves.toSatisfy(({ body }: Answer) =>
      ["report", "label", "status"].every(
        (kind, index) => kind === kinds(body)[index]
      )
    );
  });

  it(claim("moderation.submit-report"), async () => {
    const reported = await tell(carol, "submitReport", {
      subject: post,
      reasonType: `${MOD}.defs#reasonSpam`
    });

    expectSpecOutput(`${MOD}.submitReport`, reported.body);
    expect(reported.status).toBe(200);
    await expect(queued(post)).resolves.toMatchObject({ status: "open" });

    // Not a group here; nothing of this group's: someone outside it, a record in another authority's space, or in a public repo.
    await expect(
      call(sandbox, carol, `${MOD}.submitReport`, {
        body: {
          group: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa",
          subject: post,
          reasonType: `${MOD}.defs#reasonSpam`
        }
      })
    ).resolves.toMatchObject({ status: 400, body: { error: "GroupNotFound" } });

    for (const subject of [
      frank.did,
      recordIn(
        spaceOf(frank.did, "com.example.forum", "main"),
        bob.did,
        POST,
        TID.now()
      ),
      `at://${bob.did}/app.bsky.feed.post/${TID.now()}`
    ]) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each in turn
      await expect(
        tell(carol, "submitReport", {
          subject,
          reasonType: `${MOD}.defs#reasonSpam`
        })
      ).resolves.toMatchObject({
        status: 400,
        body: { error: "InvalidSubject" }
      });
    }
  });

  it(claim("moderation.labels-beside-subject"), async () => {
    const written = await label(alice, forum, post, "!hide");

    // In the group's own repo, in the space the post is in.
    expect(written.status).toBe(200);
    await expect(
      readRecord(sandbox, forum, group.did, LABEL, written.rkey, carol)
    ).resolves.toMatchObject({ $type: LABEL, uri: post });

    // Not in another space than its subject's.
    await expect(label(alice, members, post, "!hide")).resolves.toMatchObject({
      status: 400,
      body: { error: "InvalidRequest" }
    });
  });

  it(claim("moderation.label-scope"), async () => {
    // Any author's record in the space: the group's admin wrote nothing in the vault, yet labels alice's note there.
    const note = recordIn(
      vault,
      alice.did,
      "com.example.vault.note",
      TID.now()
    );
    const inVault = await label(alice, vault, note, "!hide");

    expect(inVault.status).toBe(200);

    // Exactly the vault's readers read it: alice, who reads the vault; not bob, who doesn't.
    await expect(
      readRecord(sandbox, vault, group.did, LABEL, inVault.rkey, alice)
    ).resolves.toMatchObject({ uri: note });
    await expect(mayRead(sandbox, vault, bob)).resolves.toBe("SpaceNotFound");

    // In the forum, bob's post and its label are read alike: carol, a member, reads both; frank, no member, neither.
    const onPost = await label(alice, forum, post, "!hide");

    expect(onPost.status).toBe(200);
    await expect(
      eventually(async () =>
        (await writers(sandbox, forum, alice)).includes(bob.did)
      )
    ).resolves.toBe(true);
    await expect(
      readRecord(
        sandbox,
        forum,
        bob.did,
        POST,
        post.split("/").pop() ?? "",
        carol
      )
    ).resolves.toMatchObject({ text: "Hello." });
    await expect(
      readRecord(sandbox, forum, group.did, LABEL, onPost.rkey, carol)
    ).resolves.toMatchObject({ uri: post });
    await expect(mayRead(sandbox, forum, frank)).resolves.toBe("SpaceNotFound");

    // Not content in another space: the vault's note labelled from the forum.
    await expect(label(alice, forum, note, "!hide")).resolves.toMatchObject({
      status: 400
    });
  });

  it(claim("moderation.account-labels-in-members"), async () => {
    const written = await label(alice, members, bob.did, "!hide");

    expect(written.status).toBe(200);
    // Read by every member, as all of them read the members space.
    await expect(
      readRecord(sandbox, members, group.did, LABEL, written.rkey, gwen)
    ).resolves.toMatchObject({ uri: bob.did });

    // In no other space.
    for (const space of [meta, forum]) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each space in turn
      await expect(
        label(alice, space, bob.did, "!hide")
      ).resolves.toMatchObject({
        status: 400,
        body: { error: "InvalidRequest" }
      });
    }
  });

  it(claim("moderation.delete-negates"), async () => {
    const subject = fresh(gwen);
    const written = await label(alice, forum, subject, "!hide");

    expect(written.status).toBe(200);
    expect(
      (
        await writeAs(sandbox, alice, group.did, forum, [
          remove(LABEL, written.rkey)
        ])
      ).status
    ).toBe(200);

    // Gone from the space, so no reader applies it; the history says it was taken back; and nothing is left to appeal.
    await expect(
      readRecord(sandbox, forum, group.did, LABEL, written.rkey, carol)
    ).resolves.toBeUndefined();

    const { body } = await ask(dave, "querySubjectHistory", {
      subject,
      sort: "oldest"
    });

    expect(body["events"]).toMatchObject([
      { event: { val: "!hide", uri: written.uri, deleted: false } },
      { event: { val: "!hide", uri: written.uri, deleted: true } }
    ]);
    await expect(
      tell(gwen, "submitAppeal", { subject })
    ).resolves.toMatchObject({
      status: 400,
      body: { error: "NotAppealable" }
    });
  });

  it(claim("moderation.takedown"), async () => {
    // The group, the forum's authority, takes bob's post down: a `!takedown` of its own, a value its labeler says it applies, in its own repo in the forum.
    const labeler = await readRecord(
      sandbox,
      members,
      group.did,
      "org.atgrp.labeler",
      "self",
      bob
    );

    expect(labeler).toMatchObject({
      policies: { labelValues: expect.arrayContaining(["!takedown"]) }
    });

    const written = await label(alice, forum, post, "!takedown");

    expect(written.status).toBe(200);

    // Every reader syncing the forum, whatever app it is, finds it beside the post, in the authority's own repo, which the convention has them honour.
    const synced = await readRepo(sandbox, forum, group.did, carol);

    expect(synced.get(`${LABEL}/${written.rkey}`)).toMatchObject({
      uri: post,
      val: "!takedown"
    });
    // Labels by anyone else in the space are no takedown, and the host writes none for them: only the group's repo there holds labels.
    expect(
      [...(await readRepo(sandbox, forum, bob.did, carol)).keys()].filter(
        (path) => path.startsWith(`${LABEL}/`)
      )
    ).toEqual([]);
  });

  it(claim("moderation.history"), async () => {
    const subject = fresh(hank);
    const written = await label(dave, members, gwen.did, "!hide");
    const labelled = await label(alice, forum, subject, "!hide");

    expect([written.status, labelled.status]).toEqual([200, 200]);
    ok(
      "taking the label back",
      await writeAs(sandbox, alice, group.did, forum, [
        remove(LABEL, labelled.rkey)
      ])
    );

    // A label written and deleted, each the act of the member who wrote it.
    const onRecord = await ask(dave, "querySubjectHistory", {
      subject,
      sort: "oldest"
    });

    expectSpecOutput(`${MOD}.querySubjectHistory`, onRecord.body);
    expect(onRecord.body["events"]).toMatchObject([
      { createdBy: alice.did, event: { deleted: false } },
      { createdBy: alice.did, event: { deleted: true } }
    ]);

    // An ejection: dave, a moderator, puts gwen out.
    ok(
      "the ejection",
      await writeAs(sandbox, dave, group.did, members, [
        remove("org.atgrp.membership", gwen.did)
      ])
    );

    const onGwen = await ask(dave, "querySubjectHistory", {
      subject: gwen.did,
      sort: "oldest"
    });

    expect(kinds(onGwen.body)).toEqual(["label", "eject"]);
    expect(onGwen.body["events"]).toMatchObject([
      { createdBy: dave.did },
      { createdBy: dave.did }
    ]);

    // Leaving is no ejection.
    ok(
      "hank leaving",
      await call(sandbox, hank, "org.atgrp.leaveGroup", {
        body: { group: group.did }
      })
    );
    await expect(
      ask(dave, "querySubjectHistory", { subject: hank.did, sort: "oldest" })
    ).resolves.toSatisfy(({ body }: Answer) => !kinds(body).includes("eject"));
  });

  it(claim("moderation.open-or-resolved"), async () => {
    const subject = fresh(bob);
    const spam = { subject, reasonType: `${MOD}.defs#reasonSpam` };

    // A report opens it.
    ok("the report", await tell(carol, "submitReport", spam));
    await expect(queued(subject, { status: "open" })).resolves.toMatchObject({
      status: "open",
      reportCount: 1
    });

    // A moderator resolves it, and the queue's open subjects leave it out.
    await expect(
      tell(dave, "updateSubject", { subject, status: "resolved" })
    ).resolves.toMatchObject({ status: 200, body: { status: "resolved" } });
    await expect(queued(subject, { status: "open" })).resolves.toBeUndefined();
    await expect(
      queued(subject, { status: "resolved" })
    ).resolves.toBeDefined();

    // A label, a moderator's own act, leaves it resolved; another report reopens it.
    expect((await label(alice, forum, subject, "!hide")).status).toBe(200);
    await expect(queued(subject)).resolves.toMatchObject({
      status: "resolved"
    });
    ok("the second report", await tell(rita, "submitReport", spam));
    await expect(queued(subject)).resolves.toMatchObject({
      status: "open",
      reportCount: 2
    });

    // Nothing else.
    await expect(
      tell(dave, "updateSubject", { subject, status: "closed" })
    ).resolves.toMatchObject({ status: 400 });
  });

  it(claim("moderation.tags"), async () => {
    const [one, two] = [fresh(bob), fresh(carol)];

    for (const subject of [one, two]) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each in turn
      const reported = await tell(rita, "submitReport", {
        subject,
        reasonType: `${MOD}.defs#reasonOther`
      });

      ok("a report", reported);
    }

    await expect(
      tell(dave, "updateSubject", { subject: one, addTags: ["escalated"] })
    ).resolves.toMatchObject({ status: 200, body: { tags: ["escalated"] } });

    // The queue filtered by the tag: the escalated subject alone.
    const escalated = await ask(dave, "querySubjects", { tags: "escalated" });

    expectSpecOutput(`${MOD}.querySubjects`, escalated.body);
    expect(
      (escalated.body["subjects"] as { subject: string }[]).map(
        ({ subject }) => subject
      )
    ).toEqual([one]);

    // Taken off again, it is no longer found by it.
    await expect(
      tell(dave, "updateSubject", { subject: one, removeTags: ["escalated"] })
    ).resolves.toMatchObject({ body: { tags: [] } });
    await expect(
      ask(dave, "querySubjects", { tags: "escalated" })
    ).resolves.toMatchObject({ body: { subjects: [] } });

    // A tag is label value syntax.
    await expect(
      tell(dave, "updateSubject", { subject: two, addTags: ["Escalated!"] })
    ).resolves.toMatchObject({
      status: 400,
      body: { error: "InvalidRequest" }
    });
  });

  it(claim("moderation.limited-moderators"), async () => {
    const subject = fresh(carol);

    ok(
      "a report",
      await tell(bob, "submitReport", {
        subject,
        reasonType: `${MOD}.defs#reasonMisleading`
      })
    );

    // Erin may look at the queue, and do nothing to it.
    await expect(queued(subject)).resolves.toBeDefined();
    await expect(
      ask(erin, "querySubjectHistory", { subject })
    ).resolves.toMatchObject({ status: 200 });
    await expect(
      tell(erin, "updateSubject", { subject, status: "resolved" })
    ).resolves.toMatchObject({ status: 403 });
    expect((await label(erin, members, carol.did, "!hide")).status).toBe(403);

    // Dave moderates: he resolves it and labels in the members and meta spaces, but labels nothing in the group's other spaces, and changes neither roles nor what a member holds.
    await expect(
      tell(dave, "updateSubject", { subject, status: "resolved" })
    ).resolves.toMatchObject({ status: 200 });
    expect((await label(dave, members, carol.did, "!hide")).status).toBe(200);
    expect(
      (
        await label(
          dave,
          meta,
          recordIn(meta, group.did, "org.atgrp.about", "self"),
          "!hide"
        )
      ).status
    ).toBe(200);
    expect((await label(dave, forum, subject, "!hide")).status).toBe(403);
    expect(
      (
        await writeAs(sandbox, dave, group.did, members, [
          create(ROLE, "deputy", {}),
          update(
            "org.atgrp.membership",
            carol.did,
            membership(["member", "moderator"])
          )
        ])
      ).status
    ).toBe(403);

    // Nobody else looks at the queue.
    await expect(ask(bob, "querySubjects")).resolves.toMatchObject({
      status: 403
    });
  });

  it(claim("moderation.appeal-and-self-history"), async () => {
    const subject = fresh(bob);

    ok(
      "a report",
      await tell(carol, "submitReport", {
        subject,
        reasonType: `${MOD}.defs#reasonRude`,
        reason: "Carol says so."
      })
    );
    expect((await label(alice, forum, subject, "!hide")).status).toBe(200);
    ok(
      "resolving it",
      await tell(dave, "updateSubject", {
        subject,
        status: "resolved",
        note: "Hidden.",
        addTags: ["checked"]
      })
    );

    // Bob appeals the label on his record, which reopens it.
    const appealed = await tell(bob, "submitAppeal", {
      subject,
      note: "It was a joke."
    });

    expectSpecOutput(`${MOD}.submitAppeal`, appealed.body);
    expect(appealed.status).toBe(200);
    await expect(queued(subject)).resolves.toMatchObject({ status: "open" });

    // His own history: the label, the moderator's status, his appeal; no report, tag or note, and nobody named.
    const own = await ask(bob, "querySelfHistory", { subject, sort: "oldest" });

    expectSpecOutput(`${MOD}.querySelfHistory`, own.body);
    expect(kinds(own.body)).toEqual(["label", "status", "appeal"]);
    expect(JSON.stringify(own.body)).not.toMatch(
      /createdBy|Carol says so|Hidden\.|checked|It was a joke/u
    );

    // A label on himself, appealed too; and his history whole holds both.
    expect((await label(alice, members, bob.did, "!hide")).status).toBe(200);
    await expect(
      tell(bob, "submitAppeal", { subject: bob.did })
    ).resolves.toMatchObject({ status: 200 });

    const whole = await ask(bob, "querySelfHistory", { limit: "100" });
    const subjects = new Set(
      (whole.body["events"] as { subject: string }[]).map(
        ({ subject: one }) => one
      )
    );

    expect([...subjects]).toEqual(
      expect.arrayContaining([subject, post, bob.did])
    );
    // Each his own: his account, or a record he wrote.
    expect(
      [...subjects].filter(
        (one) => one !== bob.did && one.split("/")[4] !== bob.did
      )
    ).toEqual([]);

    // Not someone else's; not what the group never labelled.
    await expect(
      tell(carol, "submitAppeal", { subject })
    ).resolves.toMatchObject({
      status: 400,
      body: { error: "InvalidSubject" }
    });
    await expect(
      ask(carol, "querySelfHistory", { subject })
    ).resolves.toMatchObject({
      status: 400,
      body: { error: "InvalidSubject" }
    });
    await expect(
      tell(bob, "submitAppeal", { subject: fresh(bob) })
    ).resolves.toMatchObject({ status: 400, body: { error: "NotAppealable" } });

    // A label applies until its `exp`, as atproto's label lexicon has it: before then it is his to appeal, after it there is nothing on him to appeal, as there is not once it is deleted.
    const lapsing = fresh(bob);
    const rkey = TID.now();
    const until = async (exp: string) =>
      writeAs(sandbox, alice, group.did, forum, [
        update(LABEL, rkey, labelOn(lapsing, "!hide", { exp }))
      ]);

    expect(
      (
        await writeAs(sandbox, alice, group.did, forum, [
          create(
            LABEL,
            rkey,
            labelOn(lapsing, "!hide", { exp: "2999-01-01T00:00:00.000Z" })
          )
        ])
      ).status
    ).toBe(200);
    await expect(
      tell(bob, "submitAppeal", { subject: lapsing })
    ).resolves.toMatchObject({ status: 200 });
    expect((await until("2000-01-01T00:00:00.000Z")).status).toBe(200);
    await expect(
      tell(bob, "submitAppeal", { subject: lapsing })
    ).resolves.toMatchObject({ status: 400, body: { error: "NotAppealable" } });
  });

  it(claim("moderation.labeler"), async () => {
    const LABELER = "org.atgrp.labeler";
    const before = await readRecord(
      sandbox,
      members,
      group.did,
      LABELER,
      "self",
      bob
    );

    // The group's own values and their definitions, and only some reports: spam about forum posts.
    const defined = {
      policies: {
        labelValues: ["!hide", "!takedown", "spoiler"],
        labelValueDefinitions: [
          {
            identifier: "spoiler",
            severity: "inform",
            blurs: "content",
            locales: [
              { lang: "en", name: "Spoiler", description: "Spoils it." }
            ]
          }
        ]
      },
      reasonTypes: [`${MOD}.defs#reasonSpam`],
      subjectTypes: ["record"],
      subjectCollections: [POST]
    };

    expect(
      (
        await writeAs(sandbox, alice, group.did, members, [
          update(LABELER, "self", defined)
        ])
      ).status
    ).toBe(200);

    const read = await readRecord(
      sandbox,
      members,
      group.did,
      LABELER,
      "self",
      bob
    );

    expectSpecRecord(LABELER, read);
    expect(read).toMatchObject(defined);

    // What it accepts is what the host takes.
    const report = async (subject: string, reason: string) =>
      tell(carol, "submitReport", {
        subject,
        reasonType: `${MOD}.defs#${reason}`
      });

    await expect(report(fresh(bob), "reasonSpam")).resolves.toMatchObject({
      status: 200
    });
    await expect(report(fresh(bob), "reasonRude")).resolves.toMatchObject({
      status: 400,
      body: { error: "InvalidRequest" }
    });
    await expect(report(bob.did, "reasonSpam")).resolves.toMatchObject({
      status: 400,
      body: { error: "InvalidSubject" }
    });
    await expect(
      report(
        recordIn(forum, bob.did, "com.example.forum.pin", TID.now()),
        "reasonSpam"
      )
    ).resolves.toMatchObject({
      status: 400,
      body: { error: "InvalidSubject" }
    });

    // In the members space, at self, as its lexicon has it, and nowhere else.
    for (const [space, write] of [
      [members, create(LABELER, "other", defined)],
      [members, update(LABELER, "self", { reasonTypes: [] })],
      [meta, create(LABELER, "self", defined)]
    ] as const) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each in turn
      const refused = await writeAs(sandbox, alice, group.did, space, [write]);

      expect(refused.status).toBeGreaterThanOrEqual(400);
    }

    ok(
      "the labeler as it was",
      await writeAs(sandbox, alice, group.did, members, [
        update(LABELER, "self", { ...before })
      ])
    );
  });

  it(claim("moderation.former-members"), async () => {
    // Dave, a moderator, puts carol out.
    ok(
      "the ejection",
      await writeAs(sandbox, dave, group.did, members, [
        remove("org.atgrp.membership", carol.did)
      ])
    );
    await expect(mayRead(sandbox, members, carol)).resolves.toBe(
      "SpaceNotFound"
    );

    // No longer a member, she appeals it, and reads what was done to her.
    await expect(
      tell(carol, "submitAppeal", { subject: carol.did, note: "Please." })
    ).resolves.toMatchObject({ status: 200 });

    const own = await ask(carol, "querySelfHistory", { subject: carol.did });

    expectSpecOutput(`${MOD}.querySelfHistory`, own.body);
    expect(kinds(own.body)).toEqual(
      expect.arrayContaining(["eject", "appeal"])
    );
    await expect(queued(carol.did)).resolves.toMatchObject({ status: "open" });
  });
  it(claim("moderation.group-account-subject-to-network"), async () => {
    // A group like any other: its face in its meta space, and an app signed in as it.
    const outcast = await makeGroup(sandbox, "frank", "outcast");
    const itsMeta = metaOf(outcast.did);
    const app = await groupSession(
      sandbox,
      frank,
      outcast.did,
      "atproto include:org.atgrp.authManageBasic"
    );
    const putAbout = async (session: typeof app, displayName: string) =>
      asGroup(sandbox, session, "com.atproto.space.putRecord", {
        body: {
          repo: outcast.did,
          space: itsMeta,
          collection: "org.atgrp.about",
          rkey: "self",
          record: { $type: "org.atgrp.about", displayName }
        }
      });
    const UPDATE = "com.atproto.admin.updateSubjectStatus";
    const subject = {
      $type: "com.atproto.admin.defs#repoRef",
      did: outcast.did
    };
    const takedown = async (by: Account, applied: boolean) =>
      call(sandbox, by, UPDATE, {
        body: {
          subject,
          takedown: { applied, ...(applied && { ref: "case-1" }) }
        }
      });
    const json = async (
      nsid: string,
      params: Record<string, string>
    ): Promise<Answer> => {
      const response = await query(sandbox, nsid, params);

      return {
        status: response.status,
        body: await response.json<Record<string, unknown>>()
      };
    };
    /** The next `#account` event the firehose carries of the group. */
    const accountEvent = async (
      firehose: Awaited<ReturnType<typeof subscribe>>
    ): Promise<Record<string, unknown>> => {
      for (;;) {
        // oxlint-disable-next-line eslint/no-await-in-loop -- each frame in turn, until the group's #account
        const { header, body } = await firehose.next();

        if (header.t === "#account" && body["did"] === outcast.did) {
          return body;
        }
      }
    };

    expect((await putAbout(app, "Outcast")).status).toBe(200);

    // Taking it down is for those who run the host, as an account's takedown is its PDS operator's: not for the group's own admin.
    await expect(takedown(frank, true)).resolves.toMatchObject({
      status: 403
    });

    const firehose = await subscribe(sandbox);

    try {
      await expect(takedown(oscar, true)).resolves.toMatchObject({
        status: 200,
        body: { subject, takedown: { applied: true, ref: "case-1" } }
      });
      // The network is told as it is told of any account taken down: on the firehose, and by the host's account of its repos.
      await expect(accountEvent(firehose)).resolves.toMatchObject({
        did: outcast.did,
        active: false,
        status: "takendown"
      });
    } finally {
      firehose.close();
    }

    await expect(
      json("com.atproto.sync.getRepoStatus", { did: outcast.did })
    ).resolves.toMatchObject({
      body: { did: outcast.did, active: false, status: "takendown" }
    });
    const { body: listed } = await json("com.atproto.sync.listRepos", {
      limit: "1000"
    });

    expect(
      (listed["repos"] as { did: string }[]).find(
        ({ did }) => did === outcast.did
      )
    ).toMatchObject({ active: false, status: "takendown" });
    await expect(
      call(sandbox, oscar, "com.atproto.admin.getSubjectStatus", {
        params: { did: outcast.did }
      })
    ).resolves.toMatchObject({
      body: { subject, takedown: { applied: true, ref: "case-1" } }
    });

    // While it is down the host serves nothing of it, to anyone: not its repo, not its spaces, not its handle.
    for (const nsid of [
      "com.atproto.sync.getRepo",
      "com.atproto.sync.getLatestCommit"
    ]) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each in turn
      await expect(json(nsid, { did: outcast.did })).resolves.toMatchObject({
        status: 400,
        body: { error: "RepoTakendown" }
      });
    }

    await expect(mayRead(sandbox, itsMeta, frank)).resolves.toBe(
      "RepoTakendown"
    );
    await expect(
      call(sandbox, frank, "org.atgrp.internal.listMembers", {
        params: { group: outcast.did }
      })
    ).resolves.toMatchObject({ status: 400, body: { error: "RepoTakendown" } });
    expect(
      (
        await sandbox.miniflare.dispatchFetch(
          `https://${outcast.handle}/.well-known/atproto-did`
        )
      ).status
    ).toBe(404);

    // Nor does anything act as it: the app's session ended with the takedown, and no member is given a token for it.
    expect((await putAbout(app, "Back again")).status).toBe(401);
    await expect(
      call(sandbox, frank, "org.atgrp.internal.getGroupAuth", {
        body: { group: outcast.did, space: itsMeta }
      })
    ).resolves.toMatchObject({ status: 400, body: { error: "RepoTakendown" } });

    // Put back, it is as it was and the network is told so; the session the takedown ended stays ended.
    const again = await subscribe(sandbox);

    try {
      await expect(takedown(oscar, false)).resolves.toMatchObject({
        status: 200,
        body: { takedown: { applied: false } }
      });
      await expect(accountEvent(again)).resolves.toMatchObject({
        did: outcast.did,
        active: true
      });
      // Then who it is and its repo whole, for a relay that dropped what it knew of it meanwhile.
      await expect(again.next()).resolves.toMatchObject({
        header: { t: "#identity" },
        body: { did: outcast.did, handle: outcast.handle }
      });
      await expect(again.next()).resolves.toMatchObject({
        header: { t: "#sync" },
        body: { did: outcast.did }
      });
    } finally {
      again.close();
    }

    await expect(
      json("com.atproto.sync.getRepoStatus", { did: outcast.did })
    ).resolves.toMatchObject({ body: { active: true } });
    await expect(
      readRecord(
        sandbox,
        itsMeta,
        outcast.did,
        "org.atgrp.about",
        "self",
        frank
      )
    ).resolves.toMatchObject({ displayName: "Outcast" });
    expect((await putAbout(app, "Back again")).status).toBe(401);
    expect(
      (
        await writeAs(sandbox, frank, outcast.did, itsMeta, [
          update("org.atgrp.about", "self", { displayName: "Back again" })
        ])
      ).status
    ).toBe(200);
  });
});
