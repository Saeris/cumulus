// oxlint-disable vitest/valid-title -- each test is titled by the claim it verifies, from spec/claims.ts
import type { CidLink } from "@atcute/cbor";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import { startSandbox, subscribe, type Sandbox } from "../sandbox";
import { expectSpecRecord } from "./conforms";
import {
  call,
  makeGroup,
  membersOf,
  metaOf,
  query,
  requestJoin,
  spaceOf,
  update,
  writeAs,
  type Group
} from "./groups";
import { mayRead, readRecord } from "./readers";
import { claim } from "./claim";

/**
 * "Presence & Discoverability": a group shows itself by its `about` and `config` records in its meta space, which may be open to anyone while the rest of the group is not, and a group that wants to be found publishes an empty `org.atgrp.declaration` where the whole network reads, its public repo and so the firehose, from which an app goes to its meta space at `org.atgrp.meta/self`.
 */

describe('the section "Presence & Discoverability"', () => {
  let sandbox: Sandbox;
  let group: Group;

  beforeAll(async () => {
    sandbox = await startSandbox({ accounts: ["alice", "bob", "carol"] });

    group = await makeGroup(sandbox, "alice", "riders");
  }, 120_000);

  afterAll(async () => {
    await sandbox.dispose();
  });

  it(claim("presence.declaration-broadcast"), async () => {
    // A relay reading the host's firehose from its start sees the group's declaration made.
    const firehose = await subscribe(sandbox, "?cursor=0");

    try {
      const made = async (): Promise<boolean> => {
        const { header, body } = await firehose.next();
        const ops = (body["ops"] ?? []) as {
          action: string;
          path: string;
          cid: CidLink | null;
        }[];

        return (
          header.t === "#commit" &&
          body["repo"] === group.did &&
          ops.some(
            ({ action, path }) =>
              action === "create" && path === "org.atgrp.declaration/self"
          )
        );
      };
      let found = false;

      // The group's identity, account and commits are the first few events: its declaration is among them.
      for (let read = 0; read < 10 && !found; read += 1) {
        // oxlint-disable-next-line eslint/no-await-in-loop -- the firehose is read in order
        found = await made();
      }

      expect(found).toBe(true);
    } finally {
      firehose.close();
    }
  });

  it(claim("presence.declaration-empty"), async () => {
    const { value } = await (
      await query(sandbox, "com.atproto.repo.getRecord", {
        repo: group.did,
        collection: "org.atgrp.declaration",
        rkey: "self"
      })
    ).json<{ value: unknown }>();

    // Nothing but its type, and a record the spec's own lexicon takes.
    expect(value).toEqual({ $type: "org.atgrp.declaration" });
    expectSpecRecord("org.atgrp.declaration", value);
  });

  it(claim("presence.about"), async () => {
    // In the group's meta space, in the group's own repo there, as the spec's lexicon has it; read by anyone while its meta is public...
    const about = await readRecord(
      sandbox,
      metaOf(group.did),
      group.did,
      "org.atgrp.about",
      "self"
    );

    expect(about).toEqual({ $type: "org.atgrp.about", displayName: "riders" });
    expectSpecRecord("org.atgrp.about", about);

    // ...and by its members alone while it isn't.
    const alice = sandbox.accounts["alice"]!;
    const closed = await makeGroup(sandbox, "alice", "closed", {
      metaPublicRead: false
    });

    await expect(mayRead(sandbox, metaOf(closed.did))).resolves.toBe(
      "SpaceNotFound"
    );
    await expect(
      readRecord(
        sandbox,
        metaOf(closed.did),
        closed.did,
        "org.atgrp.about",
        "self",
        alice
      )
    ).resolves.toMatchObject({ displayName: "closed" });
  });

  it(claim("presence.config"), async () => {
    const meta = metaOf(group.did);
    const config = await readRecord(
      sandbox,
      meta,
      group.did,
      "org.atgrp.config",
      "self"
    );

    expect(config).toEqual({
      $type: "org.atgrp.config",
      joinPolicy: "approval"
    });
    expectSpecRecord("org.atgrp.config", config);

    // It is the group's join policy: asking waits under approval, and admits at once once the config says open.
    await expect(
      requestJoin(sandbox, sandbox.accounts["bob"]!, group.did)
    ).resolves.toMatchObject({ body: { status: "pending" } });
    expect(
      (
        await writeAs(sandbox, sandbox.accounts["alice"]!, group.did, meta, [
          update("org.atgrp.config", "self", { joinPolicy: "open" })
        ])
      ).status
    ).toBe(200);
    await expect(
      requestJoin(sandbox, sandbox.accounts["carol"]!, group.did)
    ).resolves.toMatchObject({ body: { status: "admitted" } });
  });

  it(claim("presence.public-meta-is-a-space"), async () => {
    // Read signed out, with a credential for the space as anyone gets one, not from the public repo, which holds none of it.
    await expect(mayRead(sandbox, metaOf(group.did))).resolves.toBe(true);
    await expect(
      readRecord(
        sandbox,
        metaOf(group.did),
        group.did,
        "org.atgrp.about",
        "self"
      )
    ).resolves.toMatchObject({ displayName: "riders" });

    for (const collection of ["org.atgrp.about", "org.atgrp.config"]) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each collection in turn
      const listed = await query(sandbox, "com.atproto.repo.listRecords", {
        repo: group.did,
        collection
      });

      // oxlint-disable-next-line eslint/no-await-in-loop -- as above
      await expect(listed.json()).resolves.toEqual({ records: [] });
    }

    // And its members space stays closed to the same reader.
    await expect(mayRead(sandbox, membersOf(group.did))).resolves.toBe(
      "SpaceNotFound"
    );
  });

  it(claim("presence.declaration-meta-at-self"), async () => {
    const declared = await query(sandbox, "com.atproto.repo.getRecord", {
      repo: group.did,
      collection: "org.atgrp.declaration",
      rkey: "self"
    });

    expect(declared.status).toBe(200);

    // From the declaration, an app goes to org.atgrp.meta/self under the group's DID, and finds the group's face there.
    const meta = spaceOf(group.did, "org.atgrp.meta", "self");

    await expect(mayRead(sandbox, meta)).resolves.toBe(true);
    await expect(
      readRecord(sandbox, meta, group.did, "org.atgrp.about", "self")
    ).resolves.toMatchObject({ displayName: "riders" });
    // There is no other meta space to find.
    await expect(
      call(sandbox, sandbox.accounts["alice"]!, "org.atgrp.internal.getGroup", {
        params: { group: group.did }
      })
    ).resolves.toMatchObject({ body: { group: { meta } } });
  });
});
