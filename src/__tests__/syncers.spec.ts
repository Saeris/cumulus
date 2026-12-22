import { setTimeout as sleep } from "node:timers/promises";
import { P256PrivateKeyExportable } from "@atcute/crypto";
import type { Account } from "@saeris/terrarium";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import { startSandbox, type Sandbox } from "./sandbox";
import {
  makeGroup,
  manage,
  metaOf,
  spaceOf,
  update,
  writeAs,
  type Answer,
  type Group
} from "./spec/groups";

/**
 * A space's syncers are servers anyone who reads it may name, and each is told of every change to it. Were a write to wait on them, whoever runs one could hold up every member's writes for as long as a request may take, so a write is answered once it is kept, as the reference group host answers it, and its syncers are told beside it. What a write promises must not change by that: it is kept, after those before it, when it is answered; and the word owed is kept with it, until it lands or is given up, whatever becomes of the object sending it.
 */
describe("a write in a space whose syncer does not answer", () => {
  let sandbox: Sandbox;
  let alice: Account;
  let group: Group;

  /** Registers the syncer at `https://<name>.test` for `space`, which anyone may read: what it is told goes to `heard`, which answers it; the unmounting of it. */
  const register = async (
    name: string,
    space: string,
    heard: () => Promise<Response>
  ): Promise<() => void> => {
    const unmount = sandbox.terrarium.mount(`${name}.test`, async (request) => {
      if (request.url.endsWith("com.atproto.space.confirmRegistration")) {
        const { challenge } = await request.json<{ challenge: string }>();

        return Response.json({ challenge });
      }

      return heard();
    });
    const registered = await sandbox.fetch(
      "/xrpc/com.atproto.space.authorizeSpaceSync",
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          space,
          credentialKey: await (
            await P256PrivateKeyExportable.createKeypair()
          ).exportPublicKey("did"),
          notify: { endpoint: `https://${name}.test`, token: name }
        })
      }
    );

    expect(registered.status).toBe(200);

    return unmount;
  };

  /** The group's name, written in its meta space: the answer, or `undefined` if there is none within five seconds, half as long as a syncer is given. */
  const rename = async (displayName: string): Promise<Answer | undefined> =>
    Promise.race([
      writeAs(sandbox, alice, group.did, metaOf(group.did), [
        update("org.atgrp.about", "self", { displayName })
      ]),
      sleep(5000, undefined)
    ]);

  const about = async (): Promise<unknown> =>
    sandbox.call(
      "GROUP",
      group.did,
      "spaceRecord",
      metaOf(group.did),
      "org.atgrp.about",
      "self"
    );

  const owed = async (): Promise<Record<string, unknown>[]> =>
    sandbox.call("GROUP", group.did, "owed");

  beforeAll(async () => {
    sandbox = await startSandbox({
      accounts: ["alice"],
      entry: "src/__tests__/alarm-host.ts"
    });
    alice = sandbox.accounts["alice"]!;
    group = await makeGroup(sandbox, "alice", "tellers");
  }, 180_000);

  afterAll(async () => {
    await sandbox?.dispose();
  });

  it("keeps word that may land later owed, to be sent again by the alarm, as ever", async () => {
    const type = "com.example.forum";
    const space = spaceOf(group.did, type, "gone");
    const made = await manage(
      sandbox,
      alice,
      group.did,
      space,
      "com.atproto.space.createSpace",
      {
        spaceType: type,
        skey: "gone",
        policy: { $type: "com.atproto.memberspace.policy", publicRead: true }
      }
    );

    expect(made).toMatchObject({ status: 200 });

    const unmount = await register(
      "failing-syncer",
      space,
      async () => new Response("", { status: 503 })
    );

    try {
      await expect(
        manage(
          sandbox,
          alice,
          group.did,
          space,
          "com.atproto.space.deleteSpace",
          { space }
        )
      ).resolves.toMatchObject({ status: 200 });
      await expect.poll(owed, { timeout: 5000 }).toEqual([
        {
          kind: "notifySpaceUpdate",
          target: "https://failing-syncer.test",
          state: "owed",
          attempts: 1,
          next_at: expect.any(Number) as unknown
        }
      ]);

      // Set to be tried again in a minute, the first wait there is.
      const alarm = await sandbox.call<number | null>(
        "GROUP",
        group.did,
        "alarmAt"
      );

      expect(alarm).not.toBeNull();
      expect(alarm).toBeLessThanOrEqual(Date.now() + 60_000);
    } finally {
      unmount();
    }
  }, 30_000);

  it("is answered once it is kept, in its order, and is there, with the word it owes, though the object stops while that is being sent", async () => {
    const unmount = await register(
      "silent-syncer",
      metaOf(group.did),
      async () => Promise.withResolvers<Response>().promise
    );

    try {
      // Each is there once it is answered, the second over the first.
      for (const displayName of ["First", "Second"]) {
        // oxlint-disable-next-line eslint/no-await-in-loop -- each after the one before
        expect((await rename(displayName))?.status).toBe(200);
        // oxlint-disable-next-line eslint/no-await-in-loop -- as the last was answered
        await expect(about()).resolves.toMatchObject({ displayName });
      }

      // The objects stopped, and started again from what they keep.
      await sandbox.restart(false);
      await expect(about()).resolves.toMatchObject({ displayName: "Second" });

      const word = {
        kind: "notifySpaceUpdate",
        target: "https://silent-syncer.test",
        state: "sending"
      };
      const kept = await owed();

      expect(kept.filter(({ target }) => target === word.target)).toMatchObject(
        [word, word]
      );
      // And the alarm is set to take it up again, once the hold of the one that was sending it lapses.
      await expect(
        sandbox.call<number | null>("GROUP", group.did, "alarmAt")
      ).resolves.toBeLessThanOrEqual(Date.now() + 60_000);
    } finally {
      unmount();
    }
  }, 60_000);
});
