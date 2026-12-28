import { setTimeout as sleep } from "node:timers/promises";
import { Secp256k1PrivateKeyExportable } from "@atcute/crypto";
import type { Account } from "@saeris/terrarium";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import { asGroup } from "./as-group";
import { groupSession } from "./oauth-app";
import {
  answerOf,
  arriving,
  move,
  MOVING,
  ok,
  sessionPost,
  type Hosts
} from "./moving";
import {
  startSandbox,
  terrariumHost,
  type HostReach,
  type Sandbox
} from "./sandbox";
import {
  admit,
  makeGroup,
  membersOf,
  membership,
  requestJoin,
  update,
  writeAs,
  type Group
} from "./spec/groups";
import { WORKER } from "./worker-host";

/**
 * A PLC operation this host signs for a group to move (`signPlcOperation`) is handed to whoever drove the move, and the directory takes it from anyone. Left unsent, it would stay good until the group's next operation: whoever holds it, the member who asked for it even after they lose the role that let them, could later point the group's identity at keys of their choosing. So the host keeps the one it handed out and withdraws it, by an operation of its own on top of the group's latest, signed by the same rotation key, which the directory never lets the handed-out one displace: a day after it was signed, once another is signed, once the group is switched on here again, and once the member it was signed for no longer holds `identity:*`. It never withdraws one the directory has taken (the group has moved, and its identity is no longer this host's), asks the directory first, and keeps trying while the directory can't be reached. Asking for signatures again and again is refused before it spends what the directory takes of a DID.
 *
 * The day passing is set up by asking the group's object to sign as if a day ago, the time the host's own call would pass it; its alarm is then run as the runtime runs it, by a test-only entry (`alarm-host.ts`), as `alarm` is not callable over RPC. Nothing is waited for, but where the test is that the runtime fires it.
 */

const DAY_MS = 24 * 60 * 60 * 1000;

interface Audited {
  cid: string;
  nullified: boolean;
  operation: Record<string, unknown>;
}

/** What a hostile holder would ask: the group's identity under a rotation key of their own. */
const takeover = async (): Promise<Record<string, unknown>> => ({
  rotationKeys: [
    await (
      await Secp256k1PrivateKeyExportable.createKeypair()
    ).exportPublicKey("did")
  ]
});

/** Rotation keys others hold, `count` of them, as `did:key`s. */
const others = async (count: number): Promise<string[]> =>
  Promise.all(
    Array.from({ length: count }, async () =>
      (await Secp256k1PrivateKeyExportable.createKeypair()).exportPublicKey(
        "did"
      )
    )
  );

describe("a PLC operation the host signed for a group", () => {
  let sandbox: Sandbox;
  let alice: Account;
  let bob: Account;
  let elsewhere: HostReach;

  /** `did`'s operations, as the sandbox's directory logs them. */
  const audit = async (did: string): Promise<Audited[]> =>
    (
      await sandbox.terrarium.fetch(
        new Request(`https://plc.directory/${did}/log/audit`)
      )
    ).json<Audited[]>();

  /** The rotation keys `did` lists, the highest rank first, as the directory has them. */
  const lists = async (did: string): Promise<unknown> =>
    (await audit(did)).at(-1)?.operation["rotationKeys"];

  /** `operation` posted to the directory by whoever holds it, as anyone may: its status and what it says. */
  const post = async (
    did: string,
    operation: unknown
  ): Promise<{ status: number; text: string }> => {
    const sent = await sandbox.terrarium.fetch(
      new Request(`https://plc.directory/${did}`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(operation)
      })
    );

    return { status: sent.status, text: await sent.text() };
  };

  /** The group's alarm, run as the runtime runs it: after anything running in the group's object, which it waits on. */
  const alarm = async (group: Group): Promise<void> => {
    await sandbox.call("GROUP", group.did, "runAlarm");
  };

  /** An operation signed by `member`'s app, as `signPlcOperation` answers it. */
  const signed = async (
    session: Awaited<ReturnType<typeof groupSession>>,
    input: Record<string, unknown>
  ): Promise<Record<string, unknown>> => {
    const answer = await asGroup(
      sandbox,
      session,
      "com.atproto.identity.signPlcOperation",
      { body: input }
    );

    ok("signPlcOperation", answer);

    return answer.body["operation"] as Record<string, unknown>;
  };

  /** An operation the group's object signs for `member` as if at `at`. */
  const signedAt = async (
    group: Group,
    member: Account,
    input: Record<string, unknown>,
    at: number
  ): Promise<Record<string, unknown>> => {
    const got = await sandbox.call<
      { value: Record<string, unknown> } | { refused: { message: string } }
    >("GROUP", group.did, "signPlcOperation", member.did, input, at);

    if ("refused" in got) {
      throw new Error(got.refused.message);
    }

    return got.value;
  };

  /** A group listing `keys`, and a session as it. */
  const listing = async (
    handle: string,
    keys: string[]
  ): Promise<{
    group: Group;
    session: Awaited<ReturnType<typeof groupSession>>;
  }> => {
    const group = await makeGroup(sandbox, "alice", handle);
    const session = await groupSession(sandbox, alice, group.did, MOVING);

    // An operation that stays here is signed exactly as asked: the keys named, in the order named.
    expect(
      (await post(group.did, await signed(session, { rotationKeys: keys })))
        .status
    ).toBe(200);
    await expect(lists(group.did)).resolves.toEqual(keys);

    return { group, session };
  };

  const services = {
    atproto_pds: {
      type: "AtprotoPersonalDataServer",
      endpoint: "https://elsewhere.test"
    }
  };

  beforeAll(async () => {
    sandbox = await startSandbox({
      accounts: ["alice", "bob"],
      entry: "src/__tests__/alarm-host.ts",
      groupHost: { worker: WORKER }
    });
    alice = sandbox.accounts["alice"]!;
    bob = sandbox.accounts["bob"]!;
    elsewhere = terrariumHost(sandbox.terrarium, sandbox.accounts, "groups");
  }, 180_000);

  afterAll(async () => {
    await sandbox?.dispose();
  });

  it("is withdrawn by the group's alarm a day after it was signed, unsent, so the directory refuses it for good", async () => {
    const group = await makeGroup(sandbox, "alice", "dawdlers");
    const [genesis] = await audit(group.did);
    const operation = await signedAt(
      group,
      alice,
      await takeover(),
      Date.now() - DAY_MS - 1000
    );

    await alarm(group);

    // The host put an operation of its own after the group's genesis, saying again what the genesis says, signed by the same key...
    const log = await audit(group.did);

    expect(log).toHaveLength(2);
    expect(log[1]?.operation).toEqual({
      ...genesis?.operation,
      prev: genesis?.cid,
      sig: expect.any(String) as unknown
    });

    // ...so the operation handed out, built on the genesis, would displace an operation signed by a key of the same priority as its own, which the directory refuses.
    const sent = await post(group.did, operation);

    expect(sent.status).toBe(400);
    await expect(audit(group.did)).resolves.toEqual(log);
  });

  /**
   * One alarm of the group's does all it does later, and every change sets it, to hand its events over should this object stop. Were a change to put it back, a former admin holding an operation could keep it good for as long as they liked, from any account, by asking to join every few seconds; and a busy group would do the same by itself. Here the runtime fires the alarm, as nothing else would show that it is let to.
   */
  it.each([
    {
      name: "besieged",
      what: "a stranger asks to join it again and again",
      change: async (group: Group): Promise<void> => {
        await requestJoin(sandbox, bob, group.did);
      }
    },
    {
      name: "unheard",
      what: "it is written to again and again, the host not to be reached",
      change: async (group: Group): Promise<void> => {
        await sandbox.call("GROUP", group.did, "failNext", "ingest");
        await sandbox.call("GROUP", group.did, "write", [
          {
            action: "create",
            collection: "com.example.note",
            rkey: crypto.randomUUID(),
            value: { $type: "com.example.note" }
          }
        ]);
      }
    }
  ])(
    "is withdrawn on its day though $what, which can't put the group's alarm off",
    async ({ name, change }) => {
      const group = await makeGroup(sandbox, "alice", name);
      const due = Date.now() + 3000;

      await signedAt(group, alice, await takeover(), due - DAY_MS);

      let withdrawn = false;

      // Changes no more than half a second apart, where each would put the alarm five seconds off.
      while (!withdrawn && Date.now() < due + 10_000) {
        // oxlint-disable-next-line eslint/no-await-in-loop -- one change after another
        await change(group);
        // oxlint-disable-next-line eslint/no-await-in-loop -- one change after another
        await sleep(500);
        // oxlint-disable-next-line eslint/no-await-in-loop -- looked at between changes
        withdrawn = (await audit(group.did)).length === 2;
      }

      expect(withdrawn).toBe(true);
    },
    30_000
  );

  it("is left alone until then: an alarm before the day passes withdraws nothing, and the operation still moves the group's identity", async () => {
    const group = await makeGroup(sandbox, "alice", "keepers");
    const session = await groupSession(sandbox, alice, group.did, MOVING);
    const operation = await signed(session, await takeover());

    await alarm(group);
    await expect(audit(group.did)).resolves.toHaveLength(1);

    // Whoever holds it sends it in time: the directory takes it...
    expect((await post(group.did, operation)).status).toBe(200);

    // ...and the host, at its alarm, sends nothing after it.
    await alarm(group);
    expect((await audit(group.did)).map(({ operation: op }) => op)).toEqual([
      expect.anything(),
      operation
    ]);
  });

  it("still moves the group when it is sent in time by the host it moves to, and is not withdrawn after", async () => {
    const group = await makeGroup(sandbox, "alice", "travellers");
    const hosts: Hosts = { from: sandbox, to: elsewhere };
    const moved = await move(
      hosts,
      group,
      await groupSession(sandbox, alice, group.did, MOVING),
      `travellers${elsewhere.handleDomain}`,
      "activated"
    );

    await alarm(group);

    const log = await audit(group.did);

    expect(log.map(({ operation }) => operation)).toEqual([
      expect.anything(),
      moved.operation
    ]);
    expect(log.every(({ nullified }) => !nullified)).toBe(true);
  });

  it("is never withdrawn once the directory has taken it, even past the day, the directory unreachable at first, and kept to be looked at again till it answers", async () => {
    const group = await makeGroup(sandbox, "alice", "latecomers");
    const hosts: Hosts = { from: sandbox, to: elsewhere };
    const moving = await move(
      hosts,
      group,
      await groupSession(sandbox, alice, group.did, MOVING),
      `latecomers${elsewhere.handleDomain}`,
      "imported"
    );
    const recommended = await (
      await arriving(
        elsewhere,
        moving.token,
        "com.atproto.identity.getRecommendedDidCredentials"
      )
    ).json<Record<string, unknown>>();
    let reads = 0;

    // The directory answers this host's first read of the group's log (signing builds on it), and none after, until it is reachable again.
    sandbox.intercept = (request) => {
      if (!request.url.endsWith(`/${group.did}/log/audit`)) {
        return undefined;
      }

      reads++;

      return reads > 1 ? new Response("", { status: 503 }) : undefined;
    };

    try {
      const operation = await signedAt(
        group,
        alice,
        recommended,
        Date.now() - DAY_MS - 1000
      );

      // Due, but the directory can't be asked: nothing is sent, and the obligation is kept.
      await alarm(group);
      expect(reads).toBeGreaterThan(1);
      await expect(audit(group.did)).resolves.toHaveLength(1);

      // The host the group moves to sends it now, and switches the group on there.
      ok(
        "submitPlcOperation",
        await answerOf(
          await arriving(
            elsewhere,
            moving.token,
            "com.atproto.identity.submitPlcOperation",
            { json: { operation } }
          )
        )
      );
      ok(
        "activateAccount",
        await answerOf(
          await arriving(
            elsewhere,
            moving.token,
            "com.atproto.server.activateAccount",
            { json: {} }
          )
        )
      );
    } finally {
      sandbox.intercept = undefined;
    }

    // Reachable again, the directory shows the operation taken: the host sends nothing.
    await alarm(group);
    await expect(audit(group.did)).resolves.toHaveLength(2);
    await expect(
      (
        await elsewhere.fetch(
          `/xrpc/com.atproto.sync.getRepoStatus?did=${group.did}`
        )
      ).json()
    ).resolves.toMatchObject({ active: true });
  });

  it("is withdrawn once another is signed, only one being handed out at a time, which the directory then takes", async () => {
    const group = await makeGroup(sandbox, "alice", "doubters");
    const session = await groupSession(sandbox, alice, group.did, MOVING);
    const first = await signed(session, await takeover());
    const second = await signed(session, await takeover());

    expect((await post(group.did, first)).status).toBe(400);
    expect((await post(group.did, second)).status).toBe(200);
    // The genesis, the host's own withdrawing the first, and the second, built on it.
    await expect(audit(group.did)).resolves.toHaveLength(3);
  });

  it("is withdrawn once the group is switched on here again, the move abandoned", async () => {
    const group = await makeGroup(sandbox, "alice", "returners");
    const session = await groupSession(sandbox, alice, group.did, MOVING);
    const operation = await signed(session, await takeover());

    ok(
      "deactivateAccount",
      await asGroup(sandbox, session, "com.atproto.server.deactivateAccount", {
        body: {}
      })
    );
    // Switched off, it is not yet withdrawn: the move may be finishing.
    await alarm(group);
    await expect(audit(group.did)).resolves.toHaveLength(1);

    ok(
      "activateAccount",
      await sessionPost(sandbox, session, "com.atproto.server.activateAccount")
    );
    await alarm(group);

    await expect(audit(group.did)).resolves.toHaveLength(2);
    expect((await post(group.did, operation)).status).toBe(400);
  });

  it("is withdrawn once the member it was signed for no longer holds identity:*, and not for a change that leaves them holding it", async () => {
    const group = await makeGroup(sandbox, "alice", "demoted");

    await admit(sandbox, alice, group.did, [bob], ["admin", "member"]);

    const operation = await signed(
      await groupSession(sandbox, bob, group.did, MOVING),
      await takeover()
    );

    // Another change to bob's membership, his roles the same: nothing is withdrawn.
    ok(
      "bob's membership written again",
      await writeAs(sandbox, alice, group.did, membersOf(group.did), [
        update("org.atgrp.membership", bob.did, membership(["member", "admin"]))
      ])
    );
    await alarm(group);
    await expect(audit(group.did)).resolves.toHaveLength(1);

    // Made a member alone, he no longer holds what let him ask for it.
    ok(
      "bob made a member",
      await writeAs(sandbox, alice, group.did, membersOf(group.did), [
        update("org.atgrp.membership", bob.did, membership(["member"]))
      ])
    );
    await alarm(group);

    await expect(audit(group.did)).resolves.toHaveLength(2);
    expect((await post(group.did, operation)).status).toBe(400);
  });

  it("is refused once signed three times in an hour, saying when to ask again, so asking again and again cannot spend what the directory takes of the group", async () => {
    const group = await makeGroup(sandbox, "alice", "hasty");
    const session = await groupSession(sandbox, alice, group.did, MOVING);

    for (let times = 0; times < 3; times++) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- one signing after another
      await signed(session, await takeover());
    }

    const refused = await asGroup(
      sandbox,
      session,
      "com.atproto.identity.signPlcOperation",
      { body: await takeover() }
    );

    expect(refused).toMatchObject({
      status: 429,
      body: {
        error: "RateLimitExceeded",
        message: expect.stringMatching(
          /signed 3 times in the last hour.*sign it again after \d{4}-/u
        ) as unknown
      }
    });
    // Two withdrawn, by the host's own two operations; the third still handed out, so nothing else was sent.
    await expect(audit(group.did)).resolves.toHaveLength(3);
  });

  it("of a group others hold rotation keys to, keeps them as it moves by the standard flow, above its new host's, though that names its own alone, so its stewards can take it back from there as from here", async () => {
    const steward = await Secp256k1PrivateKeyExportable.createKeypair();
    const above = await steward.exportPublicKey("did");
    const [below = ""] = await others(1);
    const { group, session } = await listing("keyholders", [
      above,
      sandbox.rotationKey,
      below
    ]);
    const moved = await move(
      { from: sandbox, to: elsewhere },
      group,
      session,
      `keyholders${elsewhere.handleDomain}`,
      "activated"
    );
    const { rotationKeys } = moved.answers.get(
      "com.atproto.identity.getRecommendedDidCredentials"
    ) as { rotationKeys: string[] };

    expect(rotationKeys).toHaveLength(1);
    expect(rotationKeys).not.toContain(sandbox.rotationKey);
    await expect(lists(group.did)).resolves.toEqual([
      above,
      below,
      ...rotationKeys
    ]);
  });

  it("of a group others hold rotation keys to that stays here, is signed as asked, a key it leaves out taken off", async () => {
    const [gone = "", stays = ""] = await others(2);
    const { group, session } = await listing("leavers", [
      gone,
      stays,
      sandbox.rotationKey
    ]);
    const [first] = await audit(group.did);

    // Its services named, as they are, is staying too.
    expect(
      (
        await post(
          group.did,
          await signed(session, {
            rotationKeys: [stays, sandbox.rotationKey],
            services: first?.operation["services"]
          })
        )
      ).status
    ).toBe(200);
    await expect(lists(group.did)).resolves.toEqual([
      stays,
      sandbox.rotationKey
    ]);
  });

  it("of a group others hold rotation keys to, lists a key the mover names once, where they named it, those left out ahead in the rank they had, and this host's gone", async () => {
    const [first = "", second = "", third = "", next = ""] = await others(4);
    const { session } = await listing("orderly", [
      first,
      second,
      sandbox.rotationKey,
      third
    ]);

    await expect(
      signed(session, { services, rotationKeys: [next, second] })
    ).resolves.toMatchObject({
      rotationKeys: [first, third, next, second]
    });
    // One that names no PDS at all is no more here than one that names another.
    await expect(
      signed(session, { services: {}, rotationKeys: [next] })
    ).resolves.toMatchObject({
      rotationKeys: [first, second, third, next]
    });
  });

  it("of a group others hold rotation keys to, is refused where keeping them makes more than the directory takes, none dropped, until some are taken off", async () => {
    const held = await others(9);
    const named = await others(2);
    const { session } = await listing("crowded", [
      ...held,
      sandbox.rotationKey
    ]);
    const answer = await asGroup(
      sandbox,
      session,
      "com.atproto.identity.signPlcOperation",
      { body: { services, rotationKeys: named } }
    );

    expect(answer).toMatchObject({
      status: 400,
      body: {
        error: "InvalidRequest",
        message: expect.stringContaining(
          "names 2 rotation keys, and 9 more that others hold"
        ) as unknown
      }
    });
    // Ten, the most it takes, are kept whole.
    await expect(
      signed(session, { services, rotationKeys: named.slice(0, 1) })
    ).resolves.toMatchObject({ rotationKeys: [...held, named[0]] });
  });
});
