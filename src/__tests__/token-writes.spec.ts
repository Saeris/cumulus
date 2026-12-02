import type { Account } from "@saeris/terrarium";
import * as v from "valibot";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import { lexicons } from "../lexicons";
import { expectSpecRecord } from "./spec/conforms";
import { asGroup, askGroupAuth, groupToken, prover, proven } from "./as-group";
import {
  createGroup,
  serviceAuth,
  startSandbox,
  type Sandbox
} from "./sandbox";

/**
 * Writing as the group over HTTP, as a member's app does it (the same calls Terrarium's `admit` and `confirm` make): a steward admits, changes roles and ejects with a group token; each write is asked again of the member's roles as they are then, so a token outlives no demotion; and a member's own PDS, on either engine, tells the host of their confirmation. Every answer is checked against the standard's lexicon, and every record of the group's own against the spec's.
 */

let sandbox: Sandbox;
let alice: Account;
let bob: Account;
let carol: Account;
let dave: Account;
let erin: Account;
let group: string;

const membersOf = (did: string): string =>
  `at:space/${did}/org.atgrp.members/self`;
const metaOf = (did: string): string => `at:space/${did}/org.atgrp.meta/self`;

/** Fails unless `body` is what `nsid`'s lexicon (the standard's, for `com.atproto.*`) says it answers. */
const expectOutput = (nsid: string, body: unknown): void => {
  const def = lexicons[nsid]?.["main"];
  const schema =
    def?.kind === "definition" && "output" in def
      ? def.output?.schema
      : undefined;

  if (schema === undefined) {
    throw new Error(`no output for ${nsid}`);
  }

  expect(
    (v.safeParse(schema, body).issues ?? []).map(
      (issue) => `${v.getDotPath(issue) ?? ""}: ${issue.message}`
    )
  ).toEqual([]);
};

const membership = (
  action: "create" | "update" | "delete",
  member: string,
  roles: readonly string[] = ["member"]
): Record<string, unknown> => ({
  $type: `com.atproto.space.applyWrites#${action}`,
  collection: "org.atgrp.membership",
  rkey: member,
  ...(action !== "delete" && {
    value: {
      $type: "org.atgrp.membership",
      roles: [...roles],
      createdAt: new Date().toISOString()
    }
  })
});

/** `writes` in the members space as `member` with a token of theirs for it: the answer. */
const membersWrite = async (
  held: Awaited<ReturnType<typeof groupToken>>,
  writes: readonly Record<string, unknown>[]
): Promise<{ status: number; body: Record<string, unknown> }> => {
  const answer = await asGroup(sandbox, held, "com.atproto.space.applyWrites", {
    body: { repo: group, space: membersOf(group), writes }
  });

  if (answer.status === 200) {
    expectOutput("com.atproto.space.applyWrites", answer.body);
  }

  return answer;
};

/** The service-auth methods, as a person's app calls them. */
const call = async (
  who: Account,
  lxm: string,
  { params, body }: { params?: Record<string, string>; body?: unknown }
): Promise<{ status: number; body: Record<string, unknown> }> => {
  const authorization = `Bearer ${await serviceAuth(sandbox, who, lxm)}`;
  const response =
    body === undefined
      ? await sandbox.fetch(
          `/xrpc/${lxm}?${new URLSearchParams(params).toString()}`,
          { headers: { authorization } }
        )
      : await sandbox.fetch(`/xrpc/${lxm}`, {
          method: "POST",
          headers: { authorization, "content-type": "application/json" },
          body: JSON.stringify(body)
        });

  return { status: response.status, body: await response.json() };
};

const viewer = async (who: Account): Promise<Record<string, unknown>> => {
  const { body } = await call(who, "org.atgrp.internal.getGroup", {
    params: { group }
  });

  return (body["group"] as { viewer: Record<string, unknown> }).viewer;
};

/** `person`'s confirmation, written by their own PDS in the group's members space, as Terrarium's `confirm` writes it. */
const confirm = async (person: Account): Promise<Response> => {
  const signedIn = await sandbox.terrarium.fetch(
    new Request(`${person.endpoint}/xrpc/com.atproto.server.createSession`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        identifier: person.did,
        password: person.password
      })
    })
  );
  const { accessJwt } = await signedIn.json<{ accessJwt: string }>();

  return sandbox.terrarium.fetch(
    new Request(`${person.endpoint}/xrpc/com.atproto.space.putRecord`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${accessJwt}`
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
};

/** Waits up to five seconds for `check` to hold: what a PDS tells the host it tells in its own time. */
const eventually = async (check: () => Promise<boolean>): Promise<boolean> => {
  for (let tries = 0; tries < 50; tries++) {
    // oxlint-disable-next-line eslint/no-await-in-loop -- asked again until it holds
    if (await check()) {
      return true;
    }

    // oxlint-disable-next-line eslint/no-await-in-loop -- a pause between askings
    await new Promise((resolve) => {
      setTimeout(resolve, 100);
    });
  }

  return false;
};

describe("writing as the group with a token", () => {
  beforeAll(async () => {
    sandbox = await startSandbox({
      accounts: ["alice", "carol", "dave", "erin"],
      reference: ["bob"]
    });
    alice = sandbox.accounts["alice"]!;
    bob = sandbox.accounts["bob"]!;
    carol = sandbox.accounts["carol"]!;
    dave = sandbox.accounts["dave"]!;
    erin = sandbox.accounts["erin"]!;

    const made = await createGroup(sandbox, alice, {
      handle: "writers.cumulus.test",
      displayName: "Writers",
      stewards: [{ did: carol.did }]
    });

    if (!made.ok) {
      throw new Error(await made.text());
    }

    group = (await made.json<{ did: string }>()).did;
  }, 180_000);

  afterAll(async () => {
    await sandbox?.dispose();
  });

  it("admits someone waiting, whose own PDS then confirms them, on either engine, and they are accepted", async () => {
    for (const person of [bob, dave]) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each asks in turn
      await expect(
        call(person, "org.atgrp.requestJoin", { body: { group } })
      ).resolves.toMatchObject({ status: 200, body: { status: "pending" } });
    }

    const steward = await groupToken(sandbox, alice, group, membersOf(group));
    const admitted = await membersWrite(steward, [
      membership("create", bob.did),
      membership("create", dave.did)
    ]);

    expect(admitted.status).toBe(200);
    expect(admitted.body["results"]).toEqual([
      {
        $type: "com.atproto.space.applyWrites#createResult",
        uri: `${membersOf(group)}/${group}/org.atgrp.membership/${bob.did}`,
        cid: expect.any(String),
        validationStatus: "valid"
      },
      expect.objectContaining({ validationStatus: "valid" })
    ]);
    // Nobody is admitted twice: a membership written is a request decided.
    await expect(
      call(alice, "org.atgrp.listJoinRequests", { params: { group } })
    ).resolves.toMatchObject({ body: { requests: [] } });

    for (const person of [bob, dave]) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each in turn
      const before = await viewer(person);

      expect(before).toMatchObject({ member: true, accepted: false });

      // oxlint-disable-next-line eslint/no-await-in-loop -- each in turn
      const confirmed = await confirm(person);

      expect(confirmed.status).toBe(200);
      // oxlint-disable-next-line eslint/no-await-in-loop -- each in turn
      await expect(
        eventually(async () => (await viewer(person))["accepted"] === true)
      ).resolves.toBe(true);
    }
  });

  it("changes a member's roles and makes roles, as the writer's canAssign lets them, and records are what the spec says", async () => {
    const steward = await groupToken(sandbox, alice, group, membersOf(group));
    const made = await asGroup(
      sandbox,
      steward,
      "com.atproto.space.putRecord",
      {
        body: {
          repo: group,
          space: membersOf(group),
          collection: "org.atgrp.role",
          rkey: "moderator",
          record: {
            $type: "org.atgrp.role",
            displayName: "Moderator",
            permissions: [
              "space:org.atgrp.members?skey=self&collection=org.atgrp.membership&action=delete"
            ],
            canAssign: ["member"]
          }
        }
      }
    );

    expect(made).toMatchObject({
      status: 200,
      body: {
        uri: `${membersOf(group)}/${group}/org.atgrp.role/moderator`,
        validationStatus: "valid"
      }
    });
    expectOutput("com.atproto.space.putRecord", made.body);

    // Erin asks, and is let in as a moderator.
    await call(erin, "org.atgrp.requestJoin", { body: { group } });
    expect(
      (
        await membersWrite(steward, [
          membership("create", erin.did, ["member", "moderator"])
        ])
      ).status
    ).toBe(200);

    const role = await sandbox.call<unknown>(
      "GROUP",
      group,
      "spaceRecord",
      membersOf(group),
      "org.atgrp.role",
      "moderator"
    );

    expectSpecRecord("org.atgrp.role", role);
    await expect(viewer(erin)).resolves.toMatchObject({
      roles: [{ role: "member" }, { role: "moderator" }],
      actions: ["eject"]
    });
  });

  it("narrows a moderator's token to ejecting, refusing the rest by name, and ends the tokens of whom it puts out", async () => {
    const moderator = await groupToken(sandbox, erin, group, membersOf(group));

    expect(moderator.scope.split(" ")).toContain(
      `space:org.atgrp.members?authority=${group}&skey=self&collection=org.atgrp.membership&action=read&action=delete`
    );
    // Admitting is no part of the token.
    await expect(
      membersWrite(moderator, [
        membership("create", "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa")
      ])
    ).resolves.toEqual({
      status: 403,
      body: {
        error: "ScopeMissing",
        message:
          "the token's scope does not hold space:org.atgrp.members?collection=org.atgrp.membership&action=create"
      }
    });

    // A plain member's roles act as the group nowhere.
    const plain = await askGroupAuth(
      sandbox,
      prover(),
      dave,
      group,
      membersOf(group)
    );

    expect(plain.status).toBe(403);
    await expect(plain.json()).resolves.toMatchObject({ error: "Forbidden" });

    // Dave's own token, of his own accord, for the meta space where members write nothing as the group: none.
    const daves = await askGroupAuth(
      sandbox,
      prover(),
      dave,
      group,
      metaOf(group)
    );

    expect(daves.status).toBe(403);

    // Erin puts Dave out, as her canAssign covers his one role.
    expect(
      (await membersWrite(moderator, [membership("delete", dave.did)])).status
    ).toBe(200);
    await expect(viewer(dave)).resolves.toMatchObject({ member: false });

    // A token of Erin's, then Erin put out by Alice: it ends with her membership.
    const doomed = await groupToken(sandbox, erin, group, membersOf(group));
    const steward = await groupToken(sandbox, alice, group, membersOf(group));

    expect(
      (await membersWrite(steward, [membership("delete", erin.did)])).status
    ).toBe(200);
    await expect(
      asGroup(sandbox, doomed, "com.atproto.server.getSession", { params: {} })
    ).resolves.toEqual({
      status: 401,
      body: { error: "invalid_token", message: "an unknown or lapsed token" }
    });
  });

  it("stops a token issued before its member's demotion from doing what they no longer may", async () => {
    const carols = await groupToken(sandbox, carol, group, membersOf(group));

    // Carol, an admin when her token was issued, may admit; then Alice takes her admin role away.
    const steward = await groupToken(sandbox, alice, group, membersOf(group));

    expect(
      (
        await membersWrite(steward, [
          membership("update", carol.did, ["member"])
        ])
      ).status
    ).toBe(200);

    await call(dave, "org.atgrp.requestJoin", { body: { group } });
    await expect(
      membersWrite(carols, [membership("create", dave.did)])
    ).resolves.toEqual({
      status: 403,
      body: {
        error: "Forbidden",
        message:
          "the member who signed this app in may no longer write org.atgrp.membership as the group"
      }
    });
  });

  it("refuses a write to another repo, and records the host keeps for itself", async () => {
    const steward = await groupToken(sandbox, alice, group, membersOf(group));

    await expect(
      asGroup(sandbox, steward, "com.atproto.space.createRecord", {
        body: {
          repo: alice.did,
          space: membersOf(group),
          collection: "org.atgrp.rule",
          record: { $type: "org.atgrp.rule", title: "Be kind" }
        }
      })
    ).resolves.toEqual({
      status: 403,
      body: {
        error: "Forbidden",
        message: "a token writes only its own group's repo"
      }
    });

    for (const [collection, rkey] of [
      ["org.atgrp.space", "3mabcdefghij2"],
      ["com.atproto.space.policy", "self"]
    ] as const) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each in turn
      const refused = await asGroup(
        sandbox,
        steward,
        "com.atproto.space.putRecord",
        {
          body: {
            repo: group,
            space: membersOf(group),
            collection,
            rkey,
            record: { $type: collection }
          }
        }
      );

      expect(refused).toMatchObject({
        status: 403,
        body: { error: "ScopeMissing" }
      });
    }

    // A rule, as an admin's token writes one, at a TID, without saying where.
    const rule = await asGroup(
      sandbox,
      steward,
      "com.atproto.space.createRecord",
      {
        body: {
          repo: group,
          space: membersOf(group),
          collection: "org.atgrp.rule",
          record: {
            $type: "org.atgrp.rule",
            title: "Be kind",
            text: "To each other."
          }
        }
      }
    );

    expect(rule.status).toBe(200);
    expectOutput("com.atproto.space.createRecord", rule.body);

    // Deleting what isn't there changes nothing, and is no refusal.
    await expect(
      asGroup(sandbox, steward, "com.atproto.space.deleteRecord", {
        body: {
          repo: group,
          space: membersOf(group),
          collection: "org.atgrp.rule",
          rkey: "3mabcdefghij2"
        }
      })
    ).resolves.toEqual({ status: 200, body: {} });
  });

  it("takes an image for the group's avatar, of a type the token holds, linked only once uploaded, and serves no file a record doesn't reference publicly", async () => {
    const steward = await groupToken(sandbox, alice, group, metaOf(group));
    const png = new Uint8Array([
      0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3, 4
    ]);
    const upload = async (type: string): Promise<Response> =>
      proven(sandbox, steward.key, "/xrpc/com.atproto.repo.uploadBlob", {
        headers: { "content-type": type },
        body: png,
        token: steward.token
      });

    // A group token takes images: not anything else.
    const text = await upload("text/plain");

    expect(text.status).toBe(403);
    await expect(text.json()).resolves.toEqual({
      error: "ScopeMissing",
      message: "the token's scope does not hold blob:text/plain"
    });

    const uploaded = await upload("image/png");
    const { blob } = await uploaded.json<{ blob: Record<string, unknown> }>();

    expect(uploaded.status).toBe(200);
    expect(blob).toEqual({
      $type: "blob",
      ref: { $link: expect.stringMatching(/^bafkrei/u) },
      mimeType: "image/png",
      size: png.length
    });

    const cid = (blob["ref"] as { $link: string }).$link;
    const about = async (
      avatar: unknown
    ): Promise<{ status: number; body: Record<string, unknown> }> =>
      asGroup(sandbox, steward, "com.atproto.space.putRecord", {
        body: {
          repo: group,
          space: metaOf(group),
          collection: "org.atgrp.about",
          rkey: "self",
          record: { $type: "org.atgrp.about", displayName: "Writers", avatar }
        }
      });

    // As the upload answered it, or not at all.
    expect((await about({ ...blob, size: 1 })).status).toBe(400);
    expect((await about(blob)).status).toBe(200);
    expectSpecRecord(
      "org.atgrp.about",
      await sandbox.call(
        "GROUP",
        group,
        "spaceRecord",
        metaOf(group),
        "org.atgrp.about",
        "self"
      )
    );

    // In a space, not the public repo: sync.getBlob serves none of it.
    const served = await sandbox.fetch(
      `/xrpc/com.atproto.sync.getBlob?did=${group}&cid=${cid}`
    );

    expect(served.status).toBe(400);
    await expect(served.json()).resolves.toMatchObject({
      error: "BlobNotFound"
    });
  });
});
