import { P256PrivateKeyExportable } from "@atcute/crypto";
import { membersSpace as membersOf, type Account } from "@saeris/terrarium";
import { SpaceReader } from "@atproto/lex-space";
import { l } from "@atproto/lex-schema";
import * as v from "valibot";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import { lexicons } from "../lexicons";
import { asGroup, groupToken, proven } from "./as-group";
import {
  createGroup,
  serviceAuth,
  startSandbox,
  type Sandbox
} from "./sandbox";

/**
 * Reading a group's spaces as any reader does, with `@atproto/lex-space`'s own `SpaceReader` (the spaces beta's; the reference's example apps use it, naming the alpha's), not cumulus's code: a delegation token from the reader's own PDS (on either engine) or from the group, a credential bought with it from the group as the spaces' authority, each read signed with the credential's key, and each record and commit checked against the MAC the group computed with its KEM key. A non-member buys nothing; a public meta space is read signed out; a member put out has their credential revoked.
 */

let sandbox: Sandbox;
let alice: Account;
let bob: Account;
let carol: Account;
let dave: Account;
let group: string;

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

const reader = (
  space: typeof members | typeof meta,
  delegationTokenProvider?: (space: { toString(): string }) => Promise<string>
) =>
  SpaceReader.openSpace(
    space,
    { authority: group as `did:plc:${string}` },
    {
      fetch: async (input, init) => {
        const response = await fetchInSandbox(input, init);

        if (!response.ok) {
          refusals.push(
            String((await response.clone().json<{ error?: string }>()).error)
          );
        }

        return response;
      },
      ...(delegationTokenProvider !== undefined && { delegationTokenProvider })
    }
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

    // The repo whole, and from its op log, as a syncer pulls it.
    const pulled = await space.pullRepo({ repo: group as `did:plc:${string}` });

    expect(pulled.type).toBe("snapshot");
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

    const about = await reader(meta).getRecord("org.atgrp.about", "self", {
      repo: group as `did:plc:${string}`
    });

    expect(about.body.value).toMatchObject({ displayName: "Readers" });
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

    // A file no record of the group's in the space references is not the space's to give.
    await expect(
      reader(meta).getBlob({
        repo: group as `did:plc:${string}`,
        cid: "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"
      })
    ).rejects.toMatchObject({ error: "BlobNotFound" });
  });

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

  it("revokes the credential of a member put out: the reader they had reads no more", async () => {
    const bobs = reader(members, fromPds(bob));

    await bobs.getRecord("org.atgrp.membership", dave.did, {
      repo: group as `did:plc:${string}`
    });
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
  });
});
