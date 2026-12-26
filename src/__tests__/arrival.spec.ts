import { setTimeout as sleep } from "node:timers/promises";
import {
  P256PrivateKeyExportable,
  Secp256k1PrivateKeyExportable
} from "@atcute/crypto";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import { sha256 } from "../dpop";
import { groupSession } from "./oauth-app";
import {
  answerOf,
  arriving,
  bytesOf,
  consent,
  CREATE_ACCOUNT,
  move,
  ok,
  MOVING,
  sessionGet,
  type Hosts,
  type Moved
} from "./moving";
import {
  createGroup,
  startSandbox,
  terrariumHost,
  type HostReach,
  type Sandbox
} from "./sandbox";
import { call, eventually, makeGroup, query } from "./spec/groups";
import { WORKER } from "./worker-host";

/**
 * A group arriving at this host from another, where this host is the sandbox's own (`sandbox.ts`), so its settings can be chosen and its objects reached, and the other is a Terrarium group host running the same bundle with keys and storage of its own: who may bring a group here (`GROUP_FOUNDERS`), what clears an arrival left unfinished, what `createAccount` refuses, and a group whose public repo holds nothing. The whole move, between two hosts Terrarium runs, is `spec/migration.spec.ts`'s.
 */

/** `did`'s document data, as the sandbox's directory serves it now. */
const plcData = async (
  sandbox: Sandbox,
  did: string
): Promise<Record<string, unknown>> =>
  (
    await sandbox.terrarium.fetch(
      new Request(`https://plc.directory/${did}/data`)
    )
  ).json<Record<string, unknown>>();

describe("a group arriving here from another host", () => {
  let sandbox: Sandbox;
  let source: HostReach;
  let hosts: Hosts;

  beforeAll(async () => {
    // This host starts groups for alice alone; the other starts them for anyone.
    sandbox = await startSandbox({
      accounts: ["alice", "bob"],
      founders: ["alice"],
      admins: ["alice"],
      entry: "src/__tests__/alarm-host.ts",
      groupHost: { worker: WORKER }
    });
    source = terrariumHost(sandbox.terrarium, sandbox.accounts, "groups");
    hosts = { from: source, to: sandbox };
  }, 180_000);

  afterAll(async () => {
    await sandbox?.dispose();
  });

  it("takes in only a group one of whose stewards it would start groups for, asked before its identity moves here", async () => {
    const bob = sandbox.accounts["bob"]!;
    const alice = sandbox.accounts["alice"]!;
    // Bob, whom this host starts no groups for, founded this one at the other host: he is its only steward.
    const outsiders = await makeGroup(source, "bob", "outsiders");
    const moving = await move(
      hosts,
      outsiders,
      await groupSession(source, bob, outsiders.did, MOVING),
      "outsiders.cumulus.test",
      "signed"
    );

    // Its PLC operation is not sent to the directory: once it names this host the old host cannot take the group back, so the group would be stranded.
    await expect(
      answerOf(
        await arriving(
          sandbox,
          moving.token,
          "com.atproto.identity.submitPlcOperation",
          { json: { operation: moving.operation } }
        )
      )
    ).resolves.toMatchObject({ status: 403, body: { error: "NotAllowed" } });
    await expect(plcData(sandbox, outsiders.did)).resolves.toMatchObject({
      services: { atproto_pds: { endpoint: source.url } }
    });

    // One whose stewards include alice, who could have founded it here, is taken in.
    const insiders = await makeGroup(source, "alice", "insiders");

    await move(
      hosts,
      insiders,
      await groupSession(source, alice, insiders.did, MOVING),
      "insiders.cumulus.test",
      "activated"
    );
    await expect(
      query(sandbox, "com.atproto.sync.getRepoStatus", {
        did: insiders.did
      }).then(async (answer) => answer.json())
    ).resolves.toMatchObject({ active: true });
  });

  it("clears an arrival left unfinished once a day passes, so it holds no DID and no handle", async () => {
    const alice = sandbox.accounts["alice"]!;
    const stray = await makeGroup(source, "alice", "stray");
    const handle = "stray.cumulus.test";
    const { token } = await move(
      hosts,
      stray,
      await groupSession(source, alice, stray.did, MOVING),
      handle,
      "imported"
    );
    const make = async (): Promise<Response> =>
      createGroup(sandbox, alice, { handle, displayName: "Stray" });

    // While the move is under way, its handle is held for it.
    await expect(
      make().then(async (answer) => answer.json())
    ).resolves.toMatchObject({ error: "HandleTaken" });

    // The day passing, set up by reaching into the group's object: its arrival made again as createAccount made it, under the same session, but a day old. Nothing else is done by hand.
    await sandbox.call("GROUP", stray.did, "arrive", {
      account: {
        did: stray.did,
        handle,
        signingKey: await (
          await Secp256k1PrivateKeyExportable.createKeypair()
        ).exportPrivateKey("raw"),
        kemKey: await (
          await P256PrivateKeyExportable.createKeypair()
        ).exportPrivateKey("raw")
      },
      tokenHash: await sha256(token),
      lapsesAt: Date.now() - 1
    });

    // Its alarm forgets it: the session that brought it is refused, and its handle is free for a group made here.
    await expect(eventually(async () => (await make()).ok)).resolves.toBe(true);
    await expect(
      answerOf(
        await arriving(sandbox, token, "com.atproto.server.checkAccountStatus")
      )
    ).resolves.toMatchObject({ status: 401, body: { error: "InvalidToken" } });
    // The group goes on where it was.
    await expect(
      query(source, "com.atproto.sync.getRepoStatus", { did: stray.did }).then(
        async (answer) => answer.json()
      )
    ).resolves.toMatchObject({ active: true });
  });

  it("frees an abandoned arrival's handle though the host can't be told of it at first: the arrival is kept until it is, to be tried again", async () => {
    const alice = sandbox.accounts["alice"]!;
    const stray = await makeGroup(source, "alice", "unheard");
    const handle = "unheard.cumulus.test";

    await move(
      hosts,
      stray,
      await groupSession(source, alice, stray.did, MOVING),
      handle,
      "created"
    );
    await sandbox.call("GROUP", stray.did, "failNext", "forgetArrival");
    await sandbox.call("GROUP", stray.did, "lapse");
    await sandbox.call("GROUP", stray.did, "lapsed");

    // Set to look again by itself, within the minute a directory that can't be reached is given...
    const next = await sandbox.call<number | null>(
      "GROUP",
      stray.did,
      "alarmAt"
    );

    expect(next).not.toBeNull();
    expect(next).toBeLessThanOrEqual(Date.now() + 60_000);

    // ...when the handle is free: held by an arrival nothing remembers, it would be for good.
    await sandbox.call("GROUP", stray.did, "runAlarm");
    expect(
      (await createGroup(sandbox, alice, { handle, displayName: "Heard" }))
        .status
    ).toBe(200);
  });

  /**
   * A migration tool that asks again under another handle may be refused it. Were the first arrival's place in the registry given up by asking, its move would go on to the end, the directory naming a host that answers for no such group, and its handle open to anyone.
   */
  it("keeps an arrival's place when createAccount is asked again and refused, so the move under way still ends in a group found here", async () => {
    const alice = sandbox.accounts["alice"]!;
    const mover = await makeGroup(source, "alice", "mover");
    const session = await groupSession(source, alice, mover.did, MOVING);
    const moving = await move(
      hosts,
      mover,
      session,
      "mover.cumulus.test",
      "signed"
    );

    await makeGroup(sandbox, "alice", "settled");
    await expect(
      answerOf(
        await arriving(sandbox, await consent(hosts, session), CREATE_ACCOUNT, {
          json: { handle: "settled.cumulus.test", did: mover.did }
        })
      )
    ).resolves.toMatchObject({
      status: 400,
      body: { error: "HandleNotAvailable" }
    });

    // Its handle is still held for it...
    await expect(
      createGroup(sandbox, alice, {
        handle: "mover.cumulus.test",
        displayName: "Squatters"
      }).then(async (answer) => answer.json())
    ).resolves.toMatchObject({ error: "HandleTaken" });

    // ...and the move it was asked in the middle of goes on.
    ok(
      "submitPlcOperation",
      await answerOf(
        await arriving(
          sandbox,
          moving.token,
          "com.atproto.identity.submitPlcOperation",
          { json: { operation: moving.operation } }
        )
      )
    );
    ok(
      "activateAccount",
      await answerOf(
        await arriving(
          sandbox,
          moving.token,
          "com.atproto.server.activateAccount",
          { json: {} }
        )
      )
    );
    await expect(
      query(sandbox, "com.atproto.sync.getRepoStatus", { did: mover.did }).then(
        async (answer) => answer.json()
      )
    ).resolves.toMatchObject({ active: true });
  });

  /**
   * `createAccount` again starts a move over, everything the first brought and the keys made for it forgotten. Once the directory names those keys, forgetting them would leave the group an identity nobody holds a key to: the old host's rotation key is listed no more, so no operation could repair it. A client that only tries its first request again, its service auth still good, must not be able to do that.
   */
  it.each([
    {
      name: "resent",
      when: "once this host has sent its operation to the directory",
      send: async (moving: Moved): Promise<void> => {
        ok(
          "submitPlcOperation",
          await answerOf(
            await arriving(
              sandbox,
              moving.token,
              "com.atproto.identity.submitPlcOperation",
              { json: { operation: moving.operation } }
            )
          )
        );
      }
    },
    {
      name: "direct",
      when: "once whoever holds its operation has sent it to the directory themselves",
      send: async (moving: Moved, did: string): Promise<void> => {
        const sent = await sandbox.terrarium.fetch(
          new Request(`https://plc.directory/${did}`, {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify(moving.operation)
          })
        );

        expect(sent.status).toBe(200);
      }
    }
  ])(
    "never starts an arrival over $when, so the keys its identity names are never lost",
    async ({ name, send }) => {
      const alice = sandbox.accounts["alice"]!;
      const group = await makeGroup(source, "alice", name);
      const session = await groupSession(source, alice, group.did, MOVING);
      const auth = await consent(hosts, session);
      const handle = `${name}.cumulus.test`;
      const moving = await move(hosts, group, session, handle, "signed");

      await send(moving, group.did);
      await expect(
        answerOf(
          await arriving(sandbox, auth, CREATE_ACCOUNT, {
            json: { handle, did: group.did }
          })
        )
      ).resolves.toMatchObject({
        status: 400,
        body: { error: "AlreadyExists" }
      });

      // The move it was asked in the middle of ends as it would have.
      ok(
        "activateAccount",
        await answerOf(
          await arriving(
            sandbox,
            moving.token,
            "com.atproto.server.activateAccount",
            { json: {} }
          )
        )
      );
      await expect(
        query(sandbox, "com.atproto.sync.getRepoStatus", {
          did: group.did
        }).then(async (answer) => answer.json())
      ).resolves.toMatchObject({ active: true });
    }
  );

  it("never starts an arrival over while the directory has its operation and has not answered, as it may take it", async () => {
    const alice = sandbox.accounts["alice"]!;
    const group = await makeGroup(source, "alice", "hasty");
    const session = await groupSession(source, alice, group.did, MOVING);
    const auth = await consent(hosts, session);
    const handle = "hasty.cumulus.test";
    const moving = await move(hosts, group, session, handle, "signed");
    const sent = Promise.withResolvers<undefined>();
    const taken = Promise.withResolvers<undefined>();

    sandbox.intercept = async (request) => {
      if (request.method === "POST" && request.url.endsWith(`/${group.did}`)) {
        sent.resolve(undefined);
        await taken.promise;
      }

      return undefined;
    };

    try {
      const submitting = arriving(
        sandbox,
        moving.token,
        "com.atproto.identity.submitPlcOperation",
        { json: { operation: moving.operation } }
      );

      await sent.promise;

      const again = arriving(sandbox, auth, CREATE_ACCOUNT, {
        json: { handle, did: group.did }
      });

      // Long enough for it to be waiting on the group's object, behind the operation in flight.
      await sleep(500);
      taken.resolve(undefined);
      ok("submitPlcOperation", await answerOf(await submitting));
      await expect(answerOf(await again)).resolves.toMatchObject({
        status: 400,
        body: { error: "AlreadyExists" }
      });
    } finally {
      taken.resolve(undefined);
      sandbox.intercept = undefined;
    }

    ok(
      "activateAccount",
      await answerOf(
        await arriving(
          sandbox,
          moving.token,
          "com.atproto.server.activateAccount",
          { json: {} }
        )
      )
    );
  });

  it("starts an arrival over while the directory names its old host, what it brought before forgotten", async () => {
    const alice = sandbox.accounts["alice"]!;
    const group = await makeGroup(source, "alice", "again");
    const session = await groupSession(source, alice, group.did, MOVING);
    const first = await move(
      hosts,
      group,
      session,
      "again.cumulus.test",
      "signed"
    );

    // Under another handle this time, all the way.
    await move(hosts, group, session, "anew.cumulus.test", "activated");
    await expect(
      answerOf(
        await arriving(
          sandbox,
          first.token,
          "com.atproto.server.checkAccountStatus"
        )
      )
    ).resolves.toMatchObject({ status: 401, body: { error: "InvalidToken" } });
    // The handle it had first is free again.
    expect(
      (
        await createGroup(sandbox, alice, {
          handle: "again.cumulus.test",
          displayName: "Again"
        })
      ).status
    ).toBe(200);
  });

  /**
   * An arrival lapses only while the directory does not name this host: once it does, forgetting the group, its keys and its place in the host's registry would leave the directory naming a host that has none of it, and nobody could act for the group. Its operation may be at the directory as it lapses, and taken a moment later.
   */
  it("keeps an arrival whose operation the directory takes as it lapses, so the directory never names a host that forgot the group", async () => {
    const alice = sandbox.accounts["alice"]!;
    const late = await makeGroup(source, "alice", "late");
    const moving = await move(
      hosts,
      late,
      await groupSession(source, alice, late.did, MOVING),
      "late.cumulus.test",
      "signed"
    );
    const sent = Promise.withResolvers<undefined>();
    const taken = Promise.withResolvers<undefined>();

    // The directory takes the group's operation when the test says.
    sandbox.intercept = async (request) => {
      if (request.method === "POST" && request.url.endsWith(`/${late.did}`)) {
        sent.resolve(undefined);
        await taken.promise;
      }

      return undefined;
    };

    try {
      const submitting = arriving(
        sandbox,
        moving.token,
        "com.atproto.identity.submitPlcOperation",
        { json: { operation: moving.operation } }
      );

      await sent.promise;
      // The day passes while the directory has the operation, and the alarm runs.
      await sandbox.call("GROUP", late.did, "lapse");
      taken.resolve(undefined);
      ok("submitPlcOperation", await answerOf(await submitting));
      await sandbox.call("GROUP", late.did, "lapsed");
    } finally {
      taken.resolve(undefined);
      sandbox.intercept = undefined;
    }

    // The directory names this host, which still holds the group: it is switched on here.
    await expect(plcData(sandbox, late.did)).resolves.toMatchObject({
      services: { atproto_pds: { endpoint: sandbox.url } }
    });
    ok(
      "activateAccount",
      await answerOf(
        await arriving(
          sandbox,
          moving.token,
          "com.atproto.server.activateAccount",
          { json: {} }
        )
      )
    );
    await expect(
      query(sandbox, "com.atproto.sync.getRepoStatus", { did: late.did }).then(
        async (answer) => answer.json()
      )
    ).resolves.toMatchObject({ active: true });
  });

  it("refuses createAccount but for a DID not here, by the group's own service auth for this host", async () => {
    const alice = sandbox.accounts["alice"]!;
    const one = await makeGroup(source, "alice", "one");
    const other = await makeGroup(source, "alice", "other");
    const mover = await groupSession(source, alice, one.did, MOVING);
    const creating = async (
      auth: string,
      input: Record<string, unknown>
    ): Promise<unknown> =>
      answerOf(await arriving(sandbox, auth, CREATE_ACCOUNT, { json: input }));

    // A group is made here by createGroup: createAccount takes one in, by its DID.
    await expect(
      creating(await consent(hosts, mover), { handle: "one.cumulus.test" })
    ).resolves.toMatchObject({
      status: 400,
      body: { error: "InvalidRequest" }
    });
    // Its service auth is for its own DID alone.
    await expect(
      creating(await consent(hosts, mover), {
        handle: "other.cumulus.test",
        did: other.did
      })
    ).resolves.toMatchObject({
      status: 401,
      body: { error: "AuthenticationRequired" }
    });
    // And for this host alone.
    const elsewhere = await sessionGet(
      source,
      mover,
      "com.atproto.server.getServiceAuth",
      { aud: "did:web:elsewhere.test", lxm: CREATE_ACCOUNT }
    );

    await expect(
      creating((await elsewhere.json<{ token: string }>()).token, {
        handle: "one.cumulus.test",
        did: one.did
      })
    ).resolves.toMatchObject({
      status: 401,
      body: { error: "BadJwtAudience" }
    });

    // A group here already is not taken in again: its word signed by its own object, as this host gives no session any for itself.
    const home = await makeGroup(sandbox, "alice", "home");
    const auth = await sandbox.call<{ value: string }>(
      "GROUP",
      home.did,
      "serviceAuth",
      { member: alice.did, aud: sandbox.did, lxm: CREATE_ACCOUNT }
    );

    await expect(
      creating(auth.value, {
        handle: "home2.cumulus.test",
        did: home.did
      })
    ).resolves.toMatchObject({ status: 400, body: { error: "AlreadyExists" } });
  });

  it("is no group here for an operator to take down until it is switched on, so none is taken down as it arrives and then told to be active", async () => {
    const alice = sandbox.accounts["alice"]!;
    const caught = await makeGroup(source, "alice", "caught");
    const { token } = await move(
      hosts,
      caught,
      await groupSession(source, alice, caught.did, MOVING),
      "caught.cumulus.test",
      "submitted"
    );
    const takeDown = async (): Promise<unknown> =>
      call(sandbox, alice, "org.atgrp.internal.takeDownGroup", {
        body: { group: caught.did }
      });

    await expect(takeDown()).resolves.toMatchObject({
      status: 400,
      body: { error: "GroupNotFound" }
    });
    await expect(
      answerOf(
        await arriving(sandbox, token, "com.atproto.server.activateAccount", {
          json: {}
        })
      )
    ).resolves.toMatchObject({ status: 200 });
    await expect(takeDown()).resolves.toMatchObject({ status: 200 });
    await expect(
      query(sandbox, "com.atproto.sync.getRepoStatus", {
        did: caught.did
      }).then(async (answer) => answer.json())
    ).resolves.toMatchObject({ active: false, status: "takendown" });
  });

  it("takes in a public repo holding nothing, as a group whose face is private has, the same tree and commit", async () => {
    const alice = sandbox.accounts["alice"]!;
    // No declaration is published for a group whose meta space only its members read, so its public repo is a tree of no height.
    const hidden = await makeGroup(source, "alice", "hidden", {
      metaPublicRead: false
    });
    const car = await bytesOf(
      await query(source, "com.atproto.sync.getRepo", { did: hidden.did })
    );

    await move(
      hosts,
      hidden,
      await groupSession(source, alice, hidden.did, MOVING),
      "hidden.cumulus.test",
      "activated"
    );
    await expect(
      bytesOf(
        await query(sandbox, "com.atproto.sync.getRepo", { did: hidden.did })
      )
    ).resolves.toEqual(car);
    await expect(
      query(sandbox, "com.atproto.repo.describeRepo", {
        repo: hidden.did
      }).then(async (answer) => answer.json())
    ).resolves.toMatchObject({ collections: [] });
  });
});
