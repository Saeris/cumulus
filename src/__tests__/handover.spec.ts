import { setTimeout as sleep } from "node:timers/promises";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import type { Committed } from "../repo/engine";
import {
  createGroup,
  HANDLE_DOMAIN,
  HOST_URL,
  serviceAuth,
  startSandbox,
  subscribe,
  type Sandbox
} from "./sandbox";

/**
 * A commit and its event live in the group's object, the firehose and the index of members in the host's: if the hand-over between them fails, nothing may be lost, and once it succeeds, nothing may arrive twice. Here the hand-over fails as a host object that can't be reached would (a test-only entry, `flaky-host.ts`), and the alarm hands the outbox over again once it can.
 */

let sandbox: Sandbox;
let did: string;

/** Makes every hand-over to the host fail, or lets them through again. */
const failing = async (fail: boolean): Promise<void> => {
  const response = await sandbox.miniflare.dispatchFetch(
    `${HOST_URL}/__handover?failing=${String(fail)}`
  );

  await expect(response.text()).resolves.toBe(String(fail));
};

/** The head the host's registry, and so its firehose and `listRepos`, has for the group. */
const listed = async (): Promise<string | undefined> => {
  const { repos } = await (
    await sandbox.fetch("/xrpc/com.atproto.sync.listRepos")
  ).json<{ repos: { did: string; head: string }[] }>();

  return repos.find((repo) => repo.did === did)?.head;
};

/** The alarm hands the outbox over again five seconds after a failed one: a little longer, to be sure it has. */
const ALARM_MS = 7000;

describe("handing a group's events to the host", () => {
  beforeAll(async () => {
    sandbox = await startSandbox({
      accounts: ["alice", "bob"],
      entry: "src/__tests__/flaky-host.ts"
    });

    const response = await createGroup(sandbox, sandbox.accounts["alice"]!, {
      handle: `riders${HANDLE_DOMAIN}`,
      displayName: "Riders",
      joinPolicy: "open"
    });

    ({ did } = await response.json<{ did: string }>());
  }, 180_000);

  afterAll(async () => {
    await failing(false);
    await sandbox.dispose();
  });

  it("sends a commit's event once the alarm hands it over, after a hand-over that failed, and only once", async () => {
    const subscription = await subscribe(sandbox);
    const before = await listed();

    await failing(true);

    const committed = await sandbox.call<Committed>("GROUP", did, "write", [
      {
        action: "create",
        collection: "com.example.note",
        rkey: "kept",
        value: { $type: "com.example.note", text: "kept" }
      }
    ]);

    // Made, but not handed over: no event, and the host still has the head before it.
    await expect(subscription.quiet(1000)).resolves.toBe(true);
    await expect(listed()).resolves.toBe(before);

    await failing(false);
    await sleep(ALARM_MS);

    const frame = await subscription.next();

    expect(frame.header.t).toBe("#commit");
    expect(frame.body).toMatchObject({ repo: did, rev: committed.rev });
    // Once: nothing more arrives, though the alarm and the write both tried.
    await expect(subscription.quiet(1500)).resolves.toBe(true);
    subscription.close();
    await expect(listed()).resolves.toBe(committed.cid);
  }, 30_000);

  it("keeps the index of members by the same hand-over: a member admitted while it fails is listed once it succeeds", async () => {
    const bob = sandbox.accounts["bob"]!;
    const groups = async (): Promise<unknown> =>
      (
        await (
          await sandbox.fetch(
            `/xrpc/org.atgrp.internal.getActorGroups?actor=${bob.did}`,
            {
              headers: {
                authorization: `Bearer ${await serviceAuth(sandbox, bob, "org.atgrp.internal.getActorGroups")}`
              }
            }
          )
        ).json<{ groups: { did: string }[] }>()
      ).groups.map((group) => group.did);

    await failing(true);

    const joined = await sandbox.fetch("/xrpc/org.atgrp.requestJoin", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${await serviceAuth(sandbox, bob, "org.atgrp.requestJoin")}`
      },
      body: JSON.stringify({ group: did })
    });

    // In the group as its records have it, at once; not yet in the host's index of members.
    await expect(joined.json()).resolves.toMatchObject({ status: "admitted" });
    await expect(groups()).resolves.toEqual([]);

    await failing(false);
    await sleep(ALARM_MS);
    await expect(groups()).resolves.toEqual([did]);
  }, 30_000);
});
