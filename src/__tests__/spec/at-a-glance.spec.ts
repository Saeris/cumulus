// oxlint-disable vitest/valid-title -- each test is titled by the claim it verifies, from spec/claims.ts
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import { startSandbox, type Sandbox } from "../sandbox";
import { expectSpecRecord } from "./conforms";
import { makeGroup, query, type Group } from "./groups";
import { claim } from "./claim";

/**
 * "Spaces, records, and methods: at a glance": the spec's tables of where each record lives, who writes it and at what key. An app reads a record where the table says it is, so the host must put it there. Only the declaration's row can hold today; the rest are pending in the register.
 */

describe('the section "Spaces, records, and methods: at a glance"', () => {
  let sandbox: Sandbox;
  let group: Group;

  beforeAll(async () => {
    sandbox = await startSandbox({ accounts: ["alice"] });
    group = await makeGroup(sandbox, "alice", "riders");
  }, 120_000);

  afterAll(async () => {
    await sandbox.dispose();
  });

  it(claim("glance.record-declaration"), async () => {
    // In the public repo: an at:// record, not one in a space. Written by the authority: the group's own repo. At `self`, and only there.
    const { records } = await (
      await query(sandbox, "com.atproto.repo.listRecords", {
        repo: group.did,
        collection: "org.atgrp.declaration"
      })
    ).json<{ records: { uri: string; value: unknown }[] }>();

    expect(records.map(({ uri }) => uri)).toEqual([
      `at://${group.did}/org.atgrp.declaration/self`
    ]);
    expectSpecRecord("org.atgrp.declaration", records[0]?.value);
    await expect(
      (
        await query(sandbox, "com.atproto.repo.describeRepo", {
          repo: group.did
        })
      ).json()
    ).resolves.toMatchObject({ collections: ["org.atgrp.declaration"] });
  });
});
