import {
  P256PrivateKeyExportable,
  Secp256k1PrivateKeyExportable
} from "@atcute/crypto";
import type { Did } from "@atcute/lexicons/syntax";
import { membersSpace as membersOf, type Account } from "@saeris/terrarium";
import { SpaceReader } from "@atproto/lex-space";
import { l } from "@atproto/lex-schema";
import { createDelegationToken, spaceHostAud } from "@atproto/space";
import * as v from "valibot";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import { lexicons } from "../lexicons";
import { asDid, asSpace } from "../space-reads";
import { asGroup, groupToken, proven } from "./as-group";
import {
  createGroup,
  ownIdentity,
  serviceAuth,
  startSandbox,
  type Sandbox
} from "./sandbox";
import { allRecords, reader as atcuteReader, refusal } from "./spec/readers";

/**
 * Reading a group's spaces as any reader does, with two readers written apart, not cumulus's code: `@atproto/lex-space`'s own `SpaceReader` (the spaces beta's; the reference's example apps use it, naming the alpha's) and `@atcute/space-client`'s, which the rest of the tests read with: a delegation token from the reader's own PDS (on either engine) or from the group, a credential bought with it from the group as the spaces' authority, each read signed with the credential's key, and each record and commit checked against the MAC the group computed with its KEM key. A non-member buys nothing; a public meta space is read signed out; a member put out has their credential revoked. Each answer is read with both, and what each makes of it must agree: two readers hold the host to the wire, where one could share a mistake with it.
 */

let sandbox: Sandbox;
let alice: Account;
let bob: Account;
let carol: Account;
let dave: Account;
let group: string;
/** Every document the host asked the directory for, from its start. */
const directory: string[] = [];

/** The two spaces every group keeps, as far as these readers read them: declared, as the reference's example app declares them. */
const members = l.space("literal:self", "org.atgrp.members", [
  l.record(
    "any",
    "org.atgrp.membership",
    l.object({ roles: l.array(l.string()), createdAt: l.string() })
  ),
  l.record(
    "literal:self",
    "org.atgrp.confirmation",
    l.object({ createdAt: l.string() })
  )
]);
const meta = l.space("literal:self", "org.atgrp.meta", [
  l.record(
    "literal:self",
    "org.atgrp.about",
    l.object({ displayName: l.string() })
  ),
  l.record(
    "literal:self",
    "org.atgrp.config",
    l.object({ joinPolicy: l.string() })
  )
]);

/** Everything a reader sends goes through the sandbox, which answers for the PLC directory, the PDSes and the host. */
const fetchInSandbox: typeof fetch = async (input, init) =>
  sandbox.terrarium.fetch(
    input instanceof Request && init === undefined
      ? input
      : new Request(input, init)
  );

/** A session at `person`'s own PDS. */
const session = async (person: Account): Promise<string> => {
  const response = await sandbox.terrarium.fetch(
    new Request(`${person.endpoint}/xrpc/com.atproto.server.createSession`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        identifier: person.did,
        password: person.password
      })
    })
  );

  return (await response.json<{ accessJwt: string }>()).accessJwt;
};

/** Delegation tokens from `person`'s own PDS, for whatever space a reader asks: what `delegationTokenProviderFor` does with their session. */
const fromPds =
  (person: Account) =>
  async (space: { toString(): string }): Promise<string> => {
    const response = await sandbox.terrarium.fetch(
      new Request(
        `${person.endpoint}/xrpc/com.atproto.space.getDelegationToken?space=${encodeURIComponent(space.toString())}`,
        { headers: { authorization: `Bearer ${await session(person)}` } }
      )
    );

    if (!response.ok) {
      throw new Error(
        `no delegation from ${person.handle}'s PDS: ${await response.text()}`
      );
    }

    return (await response.json<{ token: string }>()).token;
  };

/** The error names of what the host refused a reader, as it answered them. */
const refusals: string[] = [];

/** What the sandbox answers, each refusal's error name kept. */
const recording: typeof fetch = async (input, init) => {
  const response = await fetchInSandbox(input, init);

  if (!response.ok) {
    refusals.push(
      String((await response.clone().json<{ error?: string }>()).error)
    );
  }

  return response;
};

const reader = (
  space: typeof members | typeof meta,
  delegationTokenProvider?: (space: { toString(): string }) => Promise<string>
) =>
  SpaceReader.openSpace(
    space,
    { authority: group as `did:plc:${string}` },
    {
      fetch: recording,
      ...(delegationTokenProvider !== undefined && { delegationTokenProvider })
    }
  );

/** The space at `uri` read with `@atcute/space-client`'s reader, through the same sandbox. */
const atcute = (
  uri: string,
  delegationTokenProvider?: (space: { toString(): string }) => Promise<string>
) =>
  atcuteReader(
    { terrarium: { fetch: async (request) => recording(request) } },
    uri,
    delegationTokenProvider
  );

const outputIssues = (nsid: string, body: unknown): string[] => {
  const def = lexicons[nsid]?.["main"];
  const schema =
    def?.kind === "definition" && "output" in def
      ? def.output?.schema
      : undefined;

  return schema === undefined
    ? ["no output"]
    : (v.safeParse(schema, body).issues ?? []).map(
        (issue) => `${v.getDotPath(issue) ?? ""}: ${issue.message}`
      );
};

/** `person`'s confirmation, written by their own PDS in the members space. */
const confirm = async (person: Account): Promise<void> => {
  const response = await sandbox.terrarium.fetch(
    new Request(`${person.endpoint}/xrpc/com.atproto.space.putRecord`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${await session(person)}`
      },
      body: JSON.stringify({
        repo: person.did,
        space: membersOf(group),
        collection: "org.atgrp.confirmation",
        rkey: "self",
        record: {
          $type: "org.atgrp.confirmation",
          createdAt: new Date().toISOString()
        }
      })
    })
  );

  if (!response.ok) {
    throw new Error(await response.text());
  }
};

const admit = async (...people: Account[]): Promise<void> => {
  for (const person of people) {
    // oxlint-disable-next-line eslint/no-await-in-loop -- each asks in turn
    const authorization = `Bearer ${await serviceAuth(sandbox, person, "org.atgrp.requestJoin")}`;

    // oxlint-disable-next-line eslint/no-await-in-loop -- each asks in turn
    await sandbox.fetch("/xrpc/org.atgrp.requestJoin", {
      method: "POST",
      headers: { "content-type": "application/json", authorization },
      body: JSON.stringify({ group })
    });
  }

  const steward = await groupToken(sandbox, alice, group, membersOf(group));
  const answer = await asGroup(
    sandbox,
    steward,
    "com.atproto.space.applyWrites",
    {
      body: {
        repo: group,
        space: membersOf(group),
        writes: people.map((person) => ({
          $type: "com.atproto.space.applyWrites#create",
          collection: "org.atgrp.membership",
          rkey: person.did,
          value: {
            $type: "org.atgrp.membership",
            roles: ["member"],
            createdAt: new Date().toISOString()
          }
        }))
      }
    }
  );

  expect(answer.status).toBe(200);
};

describe("reading a group's spaces with a credential", () => {
  beforeAll(async () => {
    sandbox = await startSandbox({
      accounts: ["alice", "carol", "dave"],
      reference: ["bob"]
    });
    sandbox.intercept = (request) => {
      if (request.method === "GET") {
        directory.push(request.url);
      }

      return undefined;
    };
    alice = sandbox.accounts["alice"]!;
    bob = sandbox.accounts["bob"]!;
    carol = sandbox.accounts["carol"]!;
    dave = sandbox.accounts["dave"]!;

    const made = await createGroup(sandbox, alice, {
      handle: "readers.cumulus.test",
      displayName: "Readers"
    });

    if (!made.ok) {
      throw new Error(await made.text());
    }

    group = (await made.json<{ did: string }>()).did;
    await admit(bob, dave);
    await confirm(bob);
    await confirm(dave);
  }, 180_000);

  afterAll(async () => {
    await sandbox?.dispose();
  });

  it("lets a member read the group's own records, each checked against the group's MAC, with a delegation from their own PDS on either engine", async () => {
    for (const person of [alice, bob]) {
      const space = reader(members, fromPds(person));
      // oxlint-disable-next-line eslint/no-await-in-loop -- each reader in turn
      const { body } = await space.getRecord("org.atgrp.membership", dave.did, {
        repo: group as `did:plc:${string}`
      });

      expect(body).toMatchObject({
        uri: `${membersOf(group)}/${group}/org.atgrp.membership/${dave.did}`,
        value: { $type: "org.atgrp.membership", roles: ["member"] }
      });
      expect(outputIssues("com.atproto.space.getRecord", body)).toEqual([]);

      // oxlint-disable-next-line eslint/no-await-in-loop -- each reader in turn
      const commit = await space.getLatestCommit({
        repo: group as `did:plc:${string}`
      });

      expect(commit.body.commit).toMatchObject({
        ver: 1,
        repo: group,
        space: membersOf(group)
      });

      // The other reader makes the same of each answer.
      const other = atcute(membersOf(group), fromPds(person));

      // oxlint-disable-next-line eslint/no-await-in-loop -- as above
      await expect(
        other.getRecord(group as Did, "org.atgrp.membership", dave.did)
      ).resolves.toEqual({ uri: body.uri, cid: body.cid, value: body.value });
      // oxlint-disable-next-line eslint/no-await-in-loop -- as above
      await expect(other.getLatestCommit(group as Did)).resolves.toEqual(
        commit.body.commit
      );
    }
  });

  it("reads the whole members space, the group's repo and each member's own, verified, and lists its writers", async () => {
    const space = reader(members, fromPds(alice));
    const found: { repo: string; collection: string; rkey: string }[] = [];

    for await (const record of space.allRecords()) {
      found.push({
        repo: record.repo,
        collection: record.collection,
        rkey: record.rkey
      });
    }

    expect(found).toEqual(
      expect.arrayContaining([
        { repo: group, collection: "org.atgrp.membership", rkey: bob.did },
        { repo: bob.did, collection: "org.atgrp.confirmation", rkey: "self" },
        { repo: dave.did, collection: "org.atgrp.confirmation", rkey: "self" }
      ])
    );

    const writers = await space.listWriters();

    // The reader checks each answer against its own lexicon as it decodes it.
    expect(
      writers.body.repos.map((repo) => ("repo" in repo ? repo.repo : undefined))
    ).toEqual(expect.arrayContaining([group, bob.did, dave.did]));
    // Each repo's latest state, without the revision before it, as listWriters' lexicon says it is not set: only a syncer told of each change is.
    expect(writers.body.repos.filter((repo) => "prevSpaceRev" in repo)).toEqual(
      []
    );

    // The repo whole, and from its op log, as a syncer pulls it.
    const pulled = await space.pullRepo({ repo: group as `did:plc:${string}` });

    expect(pulled.type).toBe("snapshot");

    // The other reader finds the same records, each repo read whole and checked against its commit's MAC, and the same writers.
    const other = atcute(membersOf(group), fromPds(alice));

    expect(
      (await allRecords(other))
        .map(({ repo, collection, rkey }) => `${repo} ${collection}/${rkey}`)
        .toSorted()
    ).toEqual(
      found
        .map(({ repo, collection, rkey }) => `${repo} ${collection}/${rkey}`)
        .toSorted()
    );
    expect(
      (await other.getWriterSet()).writers.map(({ repo }) => repo).toSorted()
    ).toEqual(
      writers.body.repos
        .map((repo) => ("repo" in repo ? repo.repo : ""))
        .toSorted()
    );
    await expect(other.syncRepo(group as Did)).resolves.toMatchObject({
      type: "snapshot"
    });
  });

  it("gives someone outside the group no credential, as if there were no such space, and reads a public meta space signed out", async () => {
    await expect(
      reader(members, fromPds(carol)).getRecord(
        "org.atgrp.membership",
        dave.did,
        {
          repo: group as `did:plc:${string}`
        }
      )
    ).rejects.toMatchObject({ error: "SpaceNotFound" });
    await expect(
      atcute(membersOf(group), fromPds(carol))
        .getRecord(group as Did, "org.atgrp.membership", dave.did)
        .catch(refusal)
    ).resolves.toBe("SpaceNotFound");

    const about = await reader(meta).getRecord("org.atgrp.about", "self", {
      repo: group as `did:plc:${string}`
    });

    expect(about.body.value).toMatchObject({ displayName: "Readers" });
    await expect(
      atcute(`at:space/${group}/org.atgrp.meta/self`).getRecord(
        group as Did,
        "org.atgrp.about",
        "self"
      )
    ).resolves.toMatchObject({ value: about.body.value });
  });

  it("serves a file the group's records in a public meta space reference to a reader signed out, as an app shows a public group's picture to anyone", async () => {
    const metaSpace = `at:space/${group}/org.atgrp.meta/self`;
    const steward = await groupToken(sandbox, alice, group, metaSpace);
    const png = new Uint8Array([
      0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 5, 6, 7, 8
    ]);
    const uploaded = await proven(
      sandbox,
      steward.key,
      "/xrpc/com.atproto.repo.uploadBlob",
      {
        headers: { "content-type": "image/png" },
        body: png,
        token: steward.token
      }
    );
    const { blob } = await uploaded.json<{
      blob: { ref: { $link: string } };
    }>();
    const avatar = await asGroup(
      sandbox,
      steward,
      "com.atproto.space.putRecord",
      {
        body: {
          repo: group,
          space: metaSpace,
          collection: "org.atgrp.about",
          rkey: "self",
          record: {
            $type: "org.atgrp.about",
            displayName: "Readers",
            avatar: blob
          }
        }
      }
    );

    expect(avatar.status).toBe(200);

    // The reader checks the bytes against the CID the about record names.
    const picture = await reader(meta).getBlob({
      repo: group as `did:plc:${string}`,
      cid: blob.ref.$link
    });

    expect(new Uint8Array(picture.body)).toEqual(png);
    // Served as a download named for its CID, as a PDS serves a space's file, so no browser shows it as a page of the host's.
    expect(picture.headers.get("content-disposition")).toBe(
      `attachment; filename="${blob.ref.$link}"`
    );

    // A file no record of the group's in the space references is not the space's to give.
    await expect(
      reader(meta).getBlob({
        repo: group as `did:plc:${string}`,
        cid: "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"
      })
    ).rejects.toMatchObject({ error: "BlobNotFound" });

    // The other reader checks the same bytes, and finds no such file; a syncer finds them listed, a page at a time, the last naming no cursor.
    const other = atcute(metaSpace);

    await expect(other.listBlobs(group as Did)).resolves.toEqual({
      cids: [blob.ref.$link],
      cursor: undefined
    });
    await expect(other.listBlobs(group as Did, { limit: 1 })).resolves.toEqual({
      cids: [blob.ref.$link],
      cursor: blob.ref.$link
    });
    await expect(
      other.listBlobs(group as Did, { limit: 1, cursor: blob.ref.$link })
    ).resolves.toEqual({ cids: [], cursor: undefined });

    await expect(
      other.getBlob(group as Did, blob.ref.$link)
    ).resolves.toMatchObject({ bytes: png });
    await expect(
      other.getBlob(
        group as Did,
        "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"
      )
    ).resolves.toBeNull();
  });

  it("reads a listRecords cursor as a record's URI in the repo asked, as a PDS reads one", async () => {
    const space = reader(members, fromPds(alice));
    const repo = group as `did:plc:${string}`;
    const prefix = `${membersOf(group)}/${group}`;
    const first = await space.listRecords({ repo, limit: 1 });
    const { cursor: next = "" } = first.body;

    // The cursor the host answered pages on.
    expect(next).toEqual(expect.stringMatching(`^${prefix}/`));
    expect(
      (await space.listRecords({ repo, cursor: next })).body.records
    ).not.toContainEqual(first.body.records[0]);

    // Anything else under the repo that is no record's URI is `InvalidCursor`, as `isAtUriString` refuses it.
    for (const cursor of [
      `${prefix}/org.atgrp.membership/not a key`,
      `${prefix}/not an nsid`
    ]) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each in turn
      await expect(space.listRecords({ repo, cursor })).rejects.toMatchObject({
        error: "InvalidCursor"
      });
      // oxlint-disable-next-line eslint/no-await-in-loop -- as above
      await expect(
        atcute(membersOf(group), fromPds(alice))
          .listRecords(repo, { cursor })
          .catch(refusal)
      ).resolves.toBe("InvalidCursor");
    }

    // The other reader pages on the same cursor.
    const other = atcute(membersOf(group), fromPds(alice));

    await expect(other.listRecords(repo, { limit: 1 })).resolves.toEqual({
      records: first.body.records,
      cursor: next
    });
  });

  /** The delegation and the credential the group signs are checked by its own key, which its object holds: never by asking the directory for its document. */
  it("lets an app with a group token read as the group, by a delegation the group signs, as far as its member reads", async () => {
    const steward = await groupToken(sandbox, alice, group, membersOf(group));
    const delegated = await asGroup(
      sandbox,
      steward,
      "com.atproto.space.getDelegationToken",
      {
        params: { space: membersOf(group) }
      }
    );

    expect(delegated.status).toBe(200);
    expect(
      outputIssues("com.atproto.space.getDelegationToken", delegated.body)
    ).toEqual([]);

    const token = String(delegated.body["token"]);
    const { body } = await reader(members, async () => token).getRecord(
      "org.atgrp.membership",
      bob.did,
      { repo: group as `did:plc:${string}` }
    );

    expect(body).toMatchObject({ value: { roles: ["member"] } });

    // The other reader, with a delegation of its own, as each is spent once.
    const again = await asGroup(
      sandbox,
      steward,
      "com.atproto.space.getDelegationToken",
      { params: { space: membersOf(group) } }
    );

    await expect(
      atcute(membersOf(group), async () =>
        String(again.body["token"])
      ).getRecord(group as Did, "org.atgrp.membership", bob.did)
    ).resolves.toEqual({ uri: body.uri, cid: body.cid, value: body.value });

    const policy = await asGroup(
      sandbox,
      steward,
      "com.atproto.space.getSpace",
      {
        params: { space: membersOf(group) }
      }
    );

    expect(policy.body).toMatchObject({
      space: membersOf(group),
      policy: { $type: "org.atgrp.policy" }
    });
    expect(outputIssues("com.atproto.space.getSpace", policy.body)).toEqual([]);

    // Nor anywhere since the group was made, in the reads before this one.
    expect(
      directory.filter((url) =>
        decodeURIComponent(url).startsWith(`https://plc.directory/${group}`)
      )
    ).toEqual([]);
  });

  /** A delegation the group signs reads for the grant it was signed for, so what it buys ends with that grant. The group signs none but for a grant, and keeps which: one it kept nothing of, as one whose row was cleaned up would be, says of no grant that it lasts, and must not be read as the group itself, which reads everything. Handed to the group's object as the Worker hands one it verified, as nothing signs one for a test. */
  it("takes no delegation the group signed that it kept no grant for", async () => {
    const credentialKey = await (
      await P256PrivateKeyExportable.createKeypair()
    ).exportPublicKey("did");

    await expect(
      sandbox.call("GROUP", group, "authorizeSync", {
        space: membersOf(group),
        credentialKey,
        delegation: {
          iss: group,
          sub: membersOf(group),
          jti: "kept-by-nobody",
          exp: Math.floor(Date.now() / 1000) + 60
        }
      })
    ).resolves.toMatchObject({ refused: { error: "InvalidDelegationToken" } });
  });

  it("tells a syncer registered for the space of each change to its writer set, once it confirms it asked to be", async () => {
    const heard: unknown[] = [];
    const unmount = sandbox.terrarium.mount("syncer.test", async (request) => {
      const body = await request.json<Record<string, unknown>>();

      if (request.url.endsWith("com.atproto.space.confirmRegistration")) {
        return Response.json({ challenge: body["challenge"] });
      }

      heard.push(body);

      return Response.json({});
    });

    try {
      const key = await P256PrivateKeyExportable.createKeypair();
      const authorized = await sandbox.fetch(
        "/xrpc/com.atproto.space.authorizeSpaceSync",
        {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            space: membersOf(group),
            credentialKey: await key.exportPublicKey("did"),
            delegationToken: await fromPds(alice)(membersOf(group)),
            notify: { endpoint: "https://syncer.test", token: "alices-syncer" }
          })
        }
      );
      const answer = await authorized.json<Record<string, unknown>>();

      expect(authorized.status).toBe(200);
      expect(
        outputIssues("com.atproto.space.authorizeSpaceSync", answer)
      ).toEqual([]);

      // A write as the group moves its own place in the writer set.
      await admit(carol);
      await expect
        .poll(() => heard, { timeout: 5000 })
        .toContainEqual({
          space: membersOf(group),
          token: "alices-syncer",
          update: expect.objectContaining({
            $type: "com.atproto.space.defs#repoWrite",
            repo: group
          })
        });
    } finally {
      unmount();
    }
  });

  /**
   * Every commit sends the word owed, and so does the alarm, each without waiting on the others: one sending what another is sending already would tell a syncer of the same change twice, and a syncer that counts or forwards what it is told would count or forward it twice. Word being sent is held by its sender until it is delivered, or its hold lapses.
   */
  it("tells a syncer of each change once, while another commit sends what is owed as the first is still being sent", async () => {
    const heard: unknown[] = [];
    const held = Promise.withResolvers<undefined>();
    const answer = Promise.withResolvers<undefined>();
    const unmount = sandbox.terrarium.mount(
      "slow-syncer.test",
      async (request) => {
        const body = await request.json<Record<string, unknown>>();

        if (request.url.endsWith("com.atproto.space.confirmRegistration")) {
          return Response.json({ challenge: body["challenge"] });
        }

        heard.push(body["update"]);

        // The first word it is told is answered when the test says.
        if (heard.length === 1) {
          held.resolve(undefined);
          await answer.promise;
        }

        return Response.json({});
      }
    );

    try {
      const authorized = await sandbox.fetch(
        "/xrpc/com.atproto.space.authorizeSpaceSync",
        {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            space: membersOf(group),
            credentialKey: await (
              await P256PrivateKeyExportable.createKeypair()
            ).exportPublicKey("did"),
            delegationToken: await fromPds(alice)(membersOf(group)),
            notify: { endpoint: "https://slow-syncer.test", token: "slow" }
          })
        }
      );

      expect(authorized.status).toBe(200);

      const steward = await groupToken(sandbox, alice, group, membersOf(group));
      /** A role written as the group: a commit, of which the syncer is owed word. */
      const role = async (displayName: string) =>
        asGroup(sandbox, steward, "com.atproto.space.putRecord", {
          body: {
            repo: group,
            space: membersOf(group),
            collection: "org.atgrp.role",
            rkey: "greeters",
            record: { $type: "org.atgrp.role", displayName }
          }
        });

      // Answered though the word it sends is not yet.
      expect((await role("Greeters")).status).toBe(200);
      await held.promise;
      // Another commit, while the first's word is being sent: it sends its own.
      expect((await role("Welcomers")).status).toBe(200);
      await expect.poll(() => heard.length).toBe(2);
      answer.resolve(undefined);
      // And a third, sent once the first's word is answered: nothing told before is told again.
      expect((await role("Ushers")).status).toBe(200);
      await expect.poll(() => heard.length).toBe(3);
      expect(new Set(heard.map((update) => JSON.stringify(update))).size).toBe(
        3
      );
    } finally {
      answer.resolve(undefined);
      unmount();
    }
  });

  it("revokes the credential of a member put out: the reader they had reads no more", async () => {
    const bobs = reader(members, fromPds(bob));
    const others = atcute(membersOf(group), fromPds(bob));
    const files = atcute(membersOf(group), fromPds(bob));

    await files.listBlobs(group as Did);
    await bobs.getRecord("org.atgrp.membership", dave.did, {
      repo: group as `did:plc:${string}`
    });
    await others.getRecord(group as Did, "org.atgrp.membership", dave.did);
    refusals.length = 0;

    const steward = await groupToken(sandbox, alice, group, membersOf(group));

    expect(
      (
        await asGroup(sandbox, steward, "com.atproto.space.deleteRecord", {
          body: {
            repo: group,
            space: membersOf(group),
            collection: "org.atgrp.membership",
            rkey: bob.did
          }
        })
      ).status
    ).toBe(200);
    await expect(
      bobs.getRecord("org.atgrp.membership", dave.did, {
        repo: group as `did:plc:${string}`
      })
    ).rejects.toMatchObject({ error: "SpaceNotFound" });
    // Its credential is refused first; a new one it asks for is then refused too, as if there were no such space.
    expect(refusals).toEqual(["CredentialRevoked", "SpaceNotFound"]);
    refusals.length = 0;
    // So is the other reader's.
    await expect(
      others
        .getRecord(group as Did, "org.atgrp.membership", dave.did)
        .catch(refusal)
    ).resolves.toBe("SpaceNotFound");
    expect(refusals).toEqual(["CredentialRevoked", "SpaceNotFound"]);
    refusals.length = 0;
    // And of the files there.
    await expect(files.listBlobs(group as Did).catch(refusal)).resolves.toBe(
      "SpaceNotFound"
    );
    expect(refusals).toEqual(["CredentialRevoked", "SpaceNotFound"]);
  });

  /**
   * A delegation token is the user's word that one app may buy one credential, so it is spent as soon as it is known to be theirs: one refused after that, as for a space not made yet or not its own, can't be traded again once the space is made or for its own, by the app or anyone it leaked to. And one that lasts more than an hour is no token at all, as the reference group host has it, so none stays good for longer.
   */
  it("spends a delegation token as soon as it verifies, whatever is refused after, and takes none that lasts more than an hour", async () => {
    const credentialKey = await (
      await P256PrivateKeyExportable.createKeypair()
    ).exportPublicKey("did");
    /** What the host answers a trade of `delegationToken` for a credential to `space`: its error, or 200. */
    const trade = async (
      space: string,
      delegationToken: string,
      key = credentialKey
    ): Promise<string | number> => {
      const response = await sandbox.fetch(
        "/xrpc/com.atproto.space.authorizeSpaceSync",
        {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ space, credentialKey: key, delegationToken })
        }
      );
      const { error } = await response.json<{ error?: string }>();

      return error ?? response.status;
    };
    const later = `at:space/${group}/com.example.later/main`;
    const early = await fromPds(alice)(later);

    // Refused for a space not made yet, and spent: not taken once it is.
    await expect(trade(later, early)).resolves.toBe("SpaceNotFound");
    expect(
      (
        await asGroup(
          sandbox,
          await groupToken(sandbox, alice, group, later),
          "com.atproto.space.createSpace",
          {
            body: {
              spaceType: "com.example.later",
              skey: "main",
              policy: {
                $type: "org.atgrp.policy",
                grants: [
                  { role: "admin", read: true },
                  { role: "member", read: true }
                ]
              }
            }
          }
        )
      ).status
    ).toBe(200);
    await expect(trade(later, early)).resolves.toBe("InvalidDelegationToken");
    await expect(trade(later, await fromPds(alice)(later))).resolves.toBe(200);

    // Refused for a space not its own, and spent: not taken for its own.
    const forMembers = await fromPds(alice)(membersOf(group));

    await expect(trade(later, forMembers)).resolves.toBe(
      "InvalidDelegationToken"
    );
    await expect(trade(membersOf(group), forMembers)).resolves.toBe(
      "InvalidDelegationToken"
    );

    // Refused before it is read, by a credential key that is no P-256 key: not spent.
    const unread = await fromPds(alice)(membersOf(group));

    await expect(
      trade(
        membersOf(group),
        unread,
        await (
          await Secp256k1PrivateKeyExportable.createKeypair()
        ).exportPublicKey("did")
      )
    ).resolves.toBe("InvalidRequest");
    await expect(trade(membersOf(group), unread)).resolves.toBe(200);

    // Its signer may say it lasts an hour, and no more: an hour is genuine (refused only as someone the space doesn't let read), more is no token.
    const own = await ownIdentity(sandbox);
    const lasting = async (expiresInSec: number): Promise<string> =>
      createDelegationToken({
        iss: asDid(own.did),
        sub: asSpace(membersOf(group)),
        aud: spaceHostAud(asDid(group)),
        keypair: own.key,
        expiresInSec
      });

    await expect(trade(membersOf(group), await lasting(3600))).resolves.toBe(
      "SpaceNotFound"
    );
    await expect(trade(membersOf(group), await lasting(3660))).resolves.toBe(
      "InvalidDelegationToken"
    );
  });

  /**
   * A syncer's endpoint is one the host calls on every change to a space, so whoever may read a space must not make it call anywhere without bound: an endpoint confirms at its origin, where only a server that speaks the protocol answers, and with the challenge as JSON, as a server that reflects whatever it is sent does not; one the host won't ask is answered so and sent nothing; and a space takes 64 at once, one registered already renewing whatever the count.
   */
  it("registers a syncer at its endpoint's origin, by a JSON echo of the challenge, never one it won't ask, and 64 to a space at most", async () => {
    const metaSpace = `at:space/${group}/org.atgrp.meta/self`;
    const asked: { token: unknown; path: string }[] = [];
    const unmount = sandbox.terrarium.mount("syncer.test", async (request) => {
      const url = new URL(request.url);
      const body = await request.json<Record<string, unknown>>();

      asked.push({
        token: body["token"],
        path: `${url.pathname}${url.search}`
      });

      // This one reflects what it is sent, as text.
      return body["token"] === "reflecting"
        ? Response.json(body, { headers: { "content-type": "text/plain" } })
        : Response.json({ challenge: body["challenge"] });
    });
    const credentialKey = await (
      await P256PrivateKeyExportable.createKeypair()
    ).exportPublicKey("did");
    /** What the host answers a syncer registering for the public meta space: its error, or 200. */
    const register = async (
      endpoint: string,
      token: string
    ): Promise<string | number> => {
      const response = await sandbox.fetch(
        "/xrpc/com.atproto.space.authorizeSpaceSync",
        {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            space: metaSpace,
            credentialKey,
            notify: { endpoint, token }
          })
        }
      );
      const { error } = await response.json<{ error?: string }>();

      return error ?? response.status;
    };
    const sentTo = (token: string): string[] =>
      asked.filter((one) => one.token === token).map(({ path }) => path);

    try {
      // Confirmed at its origin, its path and query unused, and told there.
      await expect(
        register("https://syncer.test/base?x=", "pathed")
      ).resolves.toBe(200);
      expect(sentTo("pathed")).toEqual([
        "/xrpc/com.atproto.space.confirmRegistration"
      ]);
      expect(
        (
          await asGroup(
            sandbox,
            await groupToken(sandbox, alice, group, metaSpace),
            "com.atproto.space.putRecord",
            {
              body: {
                repo: group,
                space: metaSpace,
                collection: "org.atgrp.about",
                rkey: "self",
                record: { $type: "org.atgrp.about", displayName: "Readers" }
              }
            }
          )
        ).status
      ).toBe(200);
      await expect
        .poll(() => sentTo("pathed"), { timeout: 5000 })
        .toContain("/xrpc/com.atproto.space.notifySpaceUpdate");

      // An echo that isn't JSON confirms nothing.
      await expect(register("https://syncer.test", "reflecting")).resolves.toBe(
        "RegistrationNotConfirmed"
      );

      // One the host won't ask, plain http while it is on https or one naming a user, is never confirmed, and sent nothing.
      for (const endpoint of [
        "http://syncer.test",
        "https://someone:secret@syncer.test"
      ]) {
        // oxlint-disable-next-line eslint/no-await-in-loop -- each in turn
        await expect(register(endpoint, "unasked")).resolves.toBe(
          "RegistrationNotConfirmed"
        );
      }

      expect(sentTo("unasked")).toEqual([]);

      // 64 at once: the 65th is refused and sent nothing, and one active renews.
      for (let n = 2; n <= 64; n++) {
        // oxlint-disable-next-line eslint/no-await-in-loop -- each in turn, as the count grows
        await expect(
          register("https://syncer.test", `syncer-${String(n)}`)
        ).resolves.toBe(200);
      }

      await expect(
        register("https://syncer.test", "one-too-many")
      ).resolves.toBe("TooManyRegistrations");
      expect(sentTo("one-too-many")).toEqual([]);
      await expect(
        register("https://syncer.test/base?x=", "pathed")
      ).resolves.toBe(200);
    } finally {
      unmount();
    }
  });

  /**
   * Asking a syncer's endpoint to confirm waits on a server its owner chose, up to ten seconds, which they may spend as they like. A member put out meanwhile reads the space no more: a credential issued to them after that wait would read it for an hour, and nothing would revoke it, as their credentials were revoked when they were put out. So whether they read it is asked again once the endpoint answers.
   */
  it("issues no credential to a member put out while their syncer's endpoint is asked to confirm", async () => {
    const asked = Promise.withResolvers<undefined>();
    const answer = Promise.withResolvers<undefined>();
    const unmount = sandbox.terrarium.mount(
      "late-syncer.test",
      async (request) => {
        const { challenge } = await request.json<{ challenge?: string }>();

        // The endpoint answers when the test says.
        asked.resolve(undefined);
        await answer.promise;

        return Response.json({ challenge });
      }
    );

    try {
      const authorizing = sandbox.fetch(
        "/xrpc/com.atproto.space.authorizeSpaceSync",
        {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            space: membersOf(group),
            credentialKey: await (
              await P256PrivateKeyExportable.createKeypair()
            ).exportPublicKey("did"),
            delegationToken: await fromPds(dave)(membersOf(group)),
            notify: { endpoint: "https://late-syncer.test", token: "daves" }
          })
        }
      );

      await asked.promise;

      // Dave is put out while his endpoint is being asked.
      const steward = await groupToken(sandbox, alice, group, membersOf(group));

      expect(
        (
          await asGroup(sandbox, steward, "com.atproto.space.deleteRecord", {
            body: {
              repo: group,
              space: membersOf(group),
              collection: "org.atgrp.membership",
              rkey: dave.did
            }
          })
        ).status
      ).toBe(200);
      answer.resolve(undefined);

      const authorized = await authorizing;

      expect(authorized.status).toBe(400);
      await expect(authorized.json()).resolves.toMatchObject({
        error: "SpaceNotFound"
      });
    } finally {
      answer.resolve(undefined);
      unmount();
    }
  });
});
