// oxlint-disable vitest/valid-title -- each test is titled by the claim it verifies, from spec/claims.ts
import type { CidLink } from "@atcute/cbor";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import { startSandbox, subscribe, type Sandbox } from "../sandbox";
import { expectSpecRecord } from "./conforms";
import { makeGroup, query, type Group } from "./groups";
import { claim } from "./claim";

/**
 * "Presence & Discoverability": a group that wants to be found publishes an empty `org.atgrp.declaration` where the whole network reads, its public repo and so the firehose, and an indexer finds groups by it. The about and config records in its meta space are pending in the register.
 */

describe('the section "Presence & Discoverability"', () => {
  let sandbox: Sandbox;
  let group: Group;

  beforeAll(async () => {
    sandbox = await startSandbox({ accounts: ["alice"] });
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
});
