import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import { startSandbox, type Sandbox } from "./sandbox";

/**
 * A group's tables outlive the version of the host that made them: a group's object made before a column was checked starts again under one that checks it, and must keep what it holds. These make an object's tables again as an older version kept them, in a group's object on the real `workerd`, whose SQLite is the one a deployed group's is, and start them under this version.
 */

let sandbox: Sandbox;

describe("a group's tables kept by an older version of the host", () => {
  beforeAll(async () => {
    sandbox = await startSandbox({
      accounts: [],
      entry: "src/__tests__/alarm-host.ts"
    });
  }, 180_000);

  afterAll(async () => {
    await sandbox?.dispose();
  });

  /**
   * Word owed had no state, so two senders at once sent the same notice; and a kind no code wrote was read as `notifySpaceUpdate` and sent as one. Each notice kept is owed again, as nothing can be sending it while its object starts; one of a kind that never was is dropped, as it could never be sent as anything. A subject in the moderation queue whose status was neither `open` nor `resolved` was read as `open`: it is kept as `open`, so none that may want a moderator's look is hidden, and no other status is taken after.
   */
  it("keeps each notice owed, with its tries, and each subject's status, and takes no kind or status but those after", async () => {
    const now = Date.now();
    const kept = await sandbox.call<{
      notices: Record<string, unknown>[];
      claimed: number[];
      subjects: Record<string, unknown>[];
      refused: string;
    }>(
      "GROUP",
      "kept-before",
      "keptBefore",
      [
        { kind: "notifyRepoUpdate", nextAt: now - 1000 },
        { kind: "notifyEveryone", nextAt: now - 1000 },
        { kind: "notifySpaceUpdate", nextAt: now + 60_000 }
      ],
      [
        { subject: "did:plc:a", status: "open" },
        { subject: "did:plc:b", status: "resolved" },
        { subject: "did:plc:c", status: "escalated" }
      ]
    );

    expect(kept.notices).toEqual([
      {
        id: 1,
        kind: "notifyRepoUpdate",
        attempts: 2,
        next_at: now - 1000,
        state: "sending",
        lease_until: expect.any(Number) as unknown
      },
      {
        id: 3,
        kind: "notifySpaceUpdate",
        attempts: 2,
        next_at: now + 60_000,
        state: "owed",
        lease_until: null
      }
    ]);
    // The one due is claimed, once; the other waits for its time.
    expect(kept.claimed).toEqual([1]);
    expect(kept.subjects).toMatchObject([
      { subject: "did:plc:a", status: "open", createdAt: 1, updatedAt: 2 },
      { subject: "did:plc:b", status: "resolved", createdAt: 1, updatedAt: 2 },
      { subject: "did:plc:c", status: "open", createdAt: 1, updatedAt: 2 }
    ]);
    expect(kept.refused).toMatch(/CHECK constraint failed/u);
  });

  /**
   * Every DPoP proof is spent (`Grants.spend`), and each spending first forgets what lapsed, by when it lapses: with no index on that, each request read the whole table. A table kept before the index keeps all it holds, is indexed as its object starts, and forgets what lapsed by the index.
   */
  it("keeps what was spent, and indexes it by when it lapses", async () => {
    const kept = await sandbox.call<{
      spent: Record<string, unknown>[];
      indexes: Record<string, unknown>[];
      plan: { detail: string }[];
    }>("GROUP", "spent-before", "spentBefore", [
      { key: "a", until: 1 },
      { key: "b", until: 2 }
    ]);

    expect(kept.spent).toEqual([
      { key: "a", until: 1 },
      { key: "b", until: 2 }
    ]);
    expect(kept.indexes).toEqual([{ name: "spent_until" }]);
    expect(kept.plan.map(({ detail }) => detail).join("; ")).toMatch(
      /USING (?:COVERING )?INDEX spent_until/u
    );
  });
});
