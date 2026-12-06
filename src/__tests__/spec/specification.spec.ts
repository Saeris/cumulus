// oxlint-disable vitest/valid-title -- each test is titled by the claim it verifies, from spec/claims.ts
import { getAtprotoHandle } from "@atcute/identity";
import * as TID from "@atcute/tid";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import { asGroup, groupToken } from "../as-group";
import {
  createGroup,
  serviceAuth,
  startSandbox,
  type Sandbox
} from "../sandbox";
import { expectPublishedPolicy } from "./conforms";
import {
  admit,
  didDocument,
  makeGroup,
  manage,
  membersOf,
  metaOf,
  query,
  spaceOf,
  type Group
} from "./groups";
import { mayRead, readRecord } from "./readers";
import { claim } from "./claim";

/**
 * "Atmosphere Groups specification", the spec's opening: what a group is. Everything an app does with a group starts from its DID, so a group must be one, and one only, with permissioned spaces under it; and its host keeps those spaces under the group's own policy, `org.atgrp.policy`, a peer of atproto's baseline policies and no layer on them.
 */

/** Each of atproto's baseline policies, as its lexicon takes one. */
const BASELINE = [
  { $type: "com.atproto.memberspace.policy" },
  {
    $type: "com.atproto.managedspace.policy",
    managingApp: "did:web:app.test#app"
  },
  { $type: "com.atproto.personalspace.policy" }
];

describe('the spec\'s opening, "Atmosphere Groups specification"', () => {
  let sandbox: Sandbox;
  let riders: Group;
  let cyclists: Group;

  beforeAll(async () => {
    sandbox = await startSandbox({ accounts: ["alice", "bob", "carol"] });
    riders = await makeGroup(sandbox, "alice", "riders");
    cyclists = await makeGroup(sandbox, "bob", "cyclists");
    await admit(sandbox, sandbox.accounts["alice"]!, riders.did, [
      sandbox.accounts["carol"]!
    ]);
  }, 120_000);

  afterAll(async () => {
    await sandbox.dispose();
  });

  it(claim("spec.group-is-a-did"), async () => {
    // The group is named by a DID anyone resolves, and the host knows the group by it.
    expect(riders.did).toMatch(/^did:plc:[a-z2-7]{24}$/u);
    expect((await didDocument(sandbox, riders.did)).id).toBe(riders.did);
    await expect(
      (
        await query(sandbox, "com.atproto.repo.describeRepo", {
          repo: riders.did
        })
      ).json()
    ).resolves.toMatchObject({ did: riders.did, handle: riders.handle });
  });

  it(claim("spec.one-to-one"), async () => {
    // Two groups are two DIDs.
    expect(riders.did).not.toBe(cyclists.did);

    for (const { did, handle } of [riders, cyclists]) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- one group, then the other
      const resolved = await query(
        sandbox,
        "com.atproto.identity.resolveHandle",
        {
          handle
        }
      );

      // oxlint-disable-next-line eslint/no-await-in-loop -- as above
      await expect(resolved.json()).resolves.toEqual({ did });
      // oxlint-disable-next-line eslint/no-await-in-loop -- as above
      expect(getAtprotoHandle(await didDocument(sandbox, did))).toBe(handle);
    }

    // Asking for the same group again makes no second DID for it.
    const again = await createGroup(sandbox, sandbox.accounts["alice"]!, {
      handle: riders.handle,
      displayName: "Riders again"
    });

    expect(again.status).toBe(400);
    await expect(again.json()).resolves.toMatchObject({ error: "HandleTaken" });

    const { repos } = await (
      await query(sandbox, "com.atproto.sync.listRepos")
    ).json<{ repos: { did: string }[] }>();

    expect(repos.map(({ did }) => did).toSorted()).toEqual(
      [riders.did, cyclists.did].toSorted()
    );
  });

  it(claim("spec.group-has-spaces"), async () => {
    const [alice, bob, carol] = ["alice", "bob", "carol"].map(
      (name) => sandbox.accounts[name]!
    );

    // Spaces under the group's own DID, as their authority...
    for (const space of [metaOf(riders.did), membersOf(riders.did)]) {
      expect(space.startsWith(`at:space/${riders.did}/`)).toBe(true);
      // oxlint-disable-next-line eslint/no-await-in-loop -- one space, then the other
      await expect(mayRead(sandbox, space, alice)).resolves.toBe(true);
    }

    // ...and permissioned: its members space is its members' (carol's), not the founder of another group's (bob's).
    await expect(mayRead(sandbox, membersOf(riders.did), carol)).resolves.toBe(
      true
    );
    await expect(mayRead(sandbox, membersOf(riders.did), bob)).resolves.toBe(
      "SpaceNotFound"
    );
  });

  it(claim("spec.hosts-implement-policy"), async () => {
    const [alice, bob, carol] = ["alice", "bob", "carol"].map(
      (name) => sandbox.accounts[name]!
    );
    const space = spaceOf(riders.did, "com.example.forum", "main");
    const policy = {
      $type: "org.atgrp.policy",
      grants: [{ role: "admin", read: true }]
    };

    // A space made under the group's policy, which the host keeps, publishes and holds readers to.
    expect(
      (
        await manage(
          sandbox,
          alice!,
          riders.did,
          space,
          "com.atproto.space.createSpace",
          { spaceType: "com.example.forum", skey: "main", policy }
        )
      ).status
    ).toBe(200);
    expectPublishedPolicy(
      await readRecord(
        sandbox,
        space,
        riders.did,
        "com.atproto.space.policy",
        "self",
        alice
      )
    );
    await expect(mayRead(sandbox, space, alice)).resolves.toBe(true);
    await expect(mayRead(sandbox, space, carol)).resolves.toBe("SpaceNotFound");

    // Changed, it holds them to the new grants at once.
    expect(
      (
        await manage(
          sandbox,
          alice!,
          riders.did,
          space,
          "com.atproto.space.updateSpace",
          {
            space,
            policy: {
              ...policy,
              grants: [...policy.grants, { role: "member", read: true }]
            }
          }
        )
      ).status
    ).toBe(200);
    await expect(mayRead(sandbox, space, carol)).resolves.toBe(true);
    await expect(mayRead(sandbox, space, bob)).resolves.toBe("SpaceNotFound");
  });

  it(claim("spec.policy-not-layered"), async () => {
    const alice = sandbox.accounts["alice"]!;
    const bob = sandbox.accounts["bob"]!;
    const space = spaceOf(riders.did, "com.example.chat", "main");
    const board = spaceOf(riders.did, "com.example.board", "main");

    // A peer of the baseline policies, not a layer on them: a space the group keeps under a baseline policy (as the reference host does from v0.14.0) is under that policy alone, nothing of the group's policy beside it...
    expect(
      (
        await manage(
          sandbox,
          alice,
          riders.did,
          space,
          "com.atproto.space.createSpace",
          {
            spaceType: "com.example.chat",
            skey: "main",
            policy: { $type: "com.atproto.memberspace.policy" }
          }
        )
      ).status
    ).toBe(200);
    expect(
      (
        await asGroup(
          sandbox,
          await groupToken(sandbox, alice, riders.did, space),
          "com.atproto.space.getSpace",
          { params: { space } }
        )
      ).body["policy"]
    ).toEqual({
      $type: "com.atproto.memberspace.policy",
      publicRead: false,
      publicWrite: false,
      publishPolicy: false,
      publishMembers: false
    });

    // ...and a space under the group's policy is under it alone: a baseline policy's `publicWrite` beside it lets nobody write.
    expect(
      (
        await manage(
          sandbox,
          alice,
          riders.did,
          board,
          "com.atproto.space.createSpace",
          {
            spaceType: "com.example.board",
            skey: "main",
            policy: {
              $type: "org.atgrp.policy",
              grants: [{ role: "admin", read: true }],
              publicWrite: true
            }
          }
        )
      ).status
    ).toBe(200);
    await expect(
      sandbox
        .fetch("/xrpc/com.atproto.space.notifyRepoUpdate", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${await serviceAuth(sandbox, bob, "com.atproto.space.notifyRepoUpdate", riders.did)}`
          },
          body: JSON.stringify({
            space: board,
            repo: bob.did,
            repoRev: TID.now(),
            data: { $bytes: "5aAKqZkayKXuMQmETYSlVYO9IFcq0//NQnkvPDaxg60" }
          })
        })
        .then((response) => response.status)
    ).resolves.toBe(403);

    // The group's own two spaces hold the group itself, under its policy alone: none of the baseline policies.
    for (const policy of BASELINE) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each policy in turn
      await expect(
        manage(
          sandbox,
          alice,
          riders.did,
          membersOf(riders.did),
          "com.atproto.space.updateSpace",
          { space: membersOf(riders.did), policy }
        )
      ).resolves.toMatchObject({
        status: 400,
        body: { error: "UnsupportedPolicy" }
      });
    }

    // What each space publishes is the group's policy itself, not a baseline policy that holds or wraps it.
    for (const each of [metaOf(riders.did), membersOf(riders.did)]) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each space in turn
      const published = await readRecord(
        sandbox,
        each,
        riders.did,
        "com.atproto.space.policy",
        "self",
        alice
      );

      expect(published?.["policy"]).toMatchObject({
        $type: "org.atgrp.policy"
      });
      expect(JSON.stringify(published)).not.toMatch(
        /com\.atproto\.(?:member|managed|personal)space/u
      );
    }
  });
});
