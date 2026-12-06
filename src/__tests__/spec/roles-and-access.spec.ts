// oxlint-disable vitest/valid-title -- each test is titled by the claim it verifies, from spec/claims.ts
import type { Account } from "@saeris/terrarium";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import { asGroup, askGroupAuth, groupToken, prover } from "../as-group";
import { concrete } from "../../scopes";
import { groupSession } from "../oauth-app";
import { startSandbox, type Sandbox } from "../sandbox";
import {
  expectPublishedPolicy,
  expectSpecPolicy,
  expectSpecRecord
} from "./conforms";
import {
  admit,
  call,
  create,
  eventually,
  makeGroup,
  manage,
  membersOf,
  membership,
  metaOf,
  spaceOf,
  update,
  writeAs,
  writeOwn,
  type Group
} from "./groups";
import { mayRead, readRecord, readRepo, writers } from "./readers";
import { claim } from "./claim";

/**
 * "Roles & Access": who may do what in a group is flat RBAC, read from the group's own records: a membership gives a member roles, each space's `org.atgrp.policy` grants each role reading, writing in its own name and acting as the group there, each role record grants what spans spaces, and a member holds the union of their roles' grants. An app works out what a member may do from the same records, so the host must hold everyone to exactly what they say: no more, no less, and nothing by a role's name or its place in a list.
 */

const POLICY = "org.atgrp.policy";
const MEMBERSHIP = "org.atgrp.membership";
const ROLE = "org.atgrp.role";
const POST = "com.example.forum.post";

/** Fails the setting up of a file's group unless `answer` is a success. */
const ok = ({ status, body }: { status: number; body: unknown }): void => {
  if (status !== 200) {
    throw new Error(`refused: ${JSON.stringify(body)}`);
  }
};

/** A moment for a PDS to have told the host of a write it would refuse, before asking that it did not take it. */
const settle = async (): Promise<void> =>
  new Promise((resolve) => {
    setTimeout(resolve, 1500);
  });

describe('the section "Roles & Access"', () => {
  let sandbox: Sandbox;
  let group: Group;
  let alice: Account;
  let bob: Account;
  let carol: Account;
  let dave: Account;
  let erin: Account;
  let frank: Account;
  let gina: Account;
  let members: string;

  const at = (type: string, skey = "main"): string =>
    spaceOf(group.did, type, skey);
  const vault = (): string => at("com.example.vault");
  const forum = (): string => at("com.example.forum");
  const attic = (): string => at("com.example.attic");

  /** `person`'s roles, rewritten by alice, the group's admin. */
  const give = async (person: Account, roles: readonly string[]) => {
    const answer = await writeAs(sandbox, alice, group.did, members, [
      update(MEMBERSHIP, person.did, membership(roles))
    ]);

    expect(answer.status).toBe(200);
  };

  /** A space alice makes under `policy`. */
  const make = async (
    space: string,
    policy: Record<string, unknown>
  ): Promise<void> => {
    const [, type = "", skey = ""] = space.replace("at:space/", "").split("/");
    const made = await manage(
      sandbox,
      alice,
      group.did,
      space,
      "com.atproto.space.createSpace",
      { spaceType: type, skey, policy: { $type: POLICY, ...policy } }
    );

    expect(made.status).toBe(200);
  };

  /** A post of `person`'s own in the forum, and whether the forum's writer set then holds them, as alice lists it. */
  const posts = async (person: Account, rkey: string): Promise<void> => {
    expect(
      (await writeOwn(sandbox, person, forum(), POST, rkey, { text: rkey }))
        .status
    ).toBe(200);
  };
  const writes = async (space: string, person: Account): Promise<boolean> =>
    (await writers(sandbox, space, alice)).includes(person.did);

  /** The vault's policy once its grants are reordered (roles.no-order). */
  const vaultPolicy = {
    grants: [
      { role: "warden", read: true },
      { role: "keyholder", read: true }
    ]
  };
  const forumPolicy = {
    grants: [
      { role: "member", read: true },
      { role: "poster", read: true, write: true },
      {
        role: "admin",
        read: true,
        permissions: ["space:com.example.forum?collection=*"]
      }
    ]
  };

  beforeAll(async () => {
    sandbox = await startSandbox({
      accounts: ["alice", "bob", "carol", "dave", "erin", "frank", "gina"]
    });
    const named = (name: string): Account => sandbox.accounts[name]!;

    [alice, bob, carol, dave, erin, frank, gina] = [
      "alice",
      "bob",
      "carol",
      "dave",
      "erin",
      "frank",
      "gina"
    ].map(named) as [
      Account,
      Account,
      Account,
      Account,
      Account,
      Account,
      Account
    ];
    group = await makeGroup(sandbox, "alice", "guild");
    members = membersOf(group.did);

    const roles = await writeAs(sandbox, alice, group.did, members, [
      create(ROLE, "keyholder", { displayName: "Key holder" }),
      create(ROLE, "gatekeeper", { displayName: "porter" }),
      create(ROLE, "poster", {}),
      create(ROLE, "builder", { permissions: ["space:*?manage=create"] }),
      create(ROLE, "curator", { permissions: ["space:*?manage=update"] }),
      create(ROLE, "warden", {
        permissions: [
          "space:org.atgrp.members?skey=self&collection=org.atgrp.membership&action=create"
        ],
        canAssign: ["member"]
      })
    ]);

    ok(roles);
    await make(vault(), {
      grants: [
        { role: "keyholder", read: true },
        { role: "warden", read: true }
      ]
    });
    await make(forum(), forumPolicy);
    await make(attic(), { grants: [{ role: "admin", read: true }] });
    await admit(sandbox, alice, group.did, [bob, dave, gina]);
    await admit(
      sandbox,
      alice,
      group.did,
      [carol, frank],
      ["member", "poster"]
    );
  }, 240_000);

  afterAll(async () => {
    await sandbox.dispose();
  });

  it(claim("roles.flat-rbac"), async () => {
    // Access is a role's grant and nothing else: the admin, though it holds every permission as the group, reads no space whose policy grants it nothing, and a plain member reads the vault only once given the role it grants.
    await expect(mayRead(sandbox, vault(), alice)).resolves.toBe(
      "SpaceNotFound"
    );
    await expect(mayRead(sandbox, vault(), bob)).resolves.toBe("SpaceNotFound");
    await give(bob, ["member", "keyholder"]);
    await expect(mayRead(sandbox, vault(), bob)).resolves.toBe(true);
    await give(bob, ["member"]);
    await expect(mayRead(sandbox, vault(), bob)).resolves.toBe("SpaceNotFound");
  });

  it(claim("roles.several-per-member"), async () => {
    await give(dave, ["member", "keyholder", "builder"]);

    // One membership, three roles, each of which counts.
    const held = await readRecord(
      sandbox,
      members,
      group.did,
      MEMBERSHIP,
      dave.did,
      dave
    );

    expect(held).toMatchObject({ roles: ["member", "keyholder", "builder"] });
    await expect(mayRead(sandbox, members, dave)).resolves.toBe(true);
    await expect(mayRead(sandbox, vault(), dave)).resolves.toBe(true);
    expect(
      (await groupToken(sandbox, dave, group.did, at("com.example.dave", "x")))
        .scope
    ).toContain("manage=create");
    await give(dave, ["member"]);
  });

  it(claim("roles.grant-access-and-permissions"), async () => {
    // The warden role grants both: access to the vault, by its policy, and a permission on the group account, admitting, by its record.
    await give(bob, ["member", "warden"]);
    await expect(mayRead(sandbox, vault(), bob)).resolves.toBe(true);
    await call(sandbox, erin, "org.atgrp.requestJoin", {
      body: { group: group.did }
    });

    const admitted = await writeAs(sandbox, bob, group.did, members, [
      create(MEMBERSHIP, erin.did, membership(["member"]))
    ]);

    expect(admitted.status).toBe(200);
    // Put out again, by the admin, so erin stays outside the group for what follows.
    expect(
      (
        await writeAs(sandbox, alice, group.did, members, [
          {
            $type: "com.atproto.space.applyWrites#delete",
            collection: MEMBERSHIP,
            rkey: erin.did
          }
        ])
      ).status
    ).toBe(200);
    await give(bob, ["member"]);
  });

  it(claim("roles.union"), async () => {
    await give(bob, ["member", "keyholder", "warden", "builder"]);

    // Each role's grant, all at once: the members space by member, the vault by keyholder (and warden), admitting by warden, making spaces by builder.
    await expect(mayRead(sandbox, members, bob)).resolves.toBe(true);
    await expect(mayRead(sandbox, vault(), bob)).resolves.toBe(true);
    expect((await groupToken(sandbox, bob, group.did, members)).scope).toMatch(
      /collection=org\.atgrp\.membership&action=read&action=create/u
    );
    expect(
      (await groupToken(sandbox, bob, group.did, at("com.example.bob", "x")))
        .scope
    ).toContain("manage=create");

    // Taking one role away takes only what no other role grants: warden still reads the vault.
    await give(bob, ["member", "warden", "builder"]);
    await expect(mayRead(sandbox, vault(), bob)).resolves.toBe(true);
    await give(bob, ["member"]);
  });

  it(claim("roles.no-order"), async () => {
    const standing = async (): Promise<unknown> => [
      await mayRead(sandbox, members, dave),
      await mayRead(sandbox, vault(), dave),
      await mayRead(sandbox, attic(), dave),
      (await groupToken(sandbox, dave, group.did, members)).scope
    ];

    await give(dave, ["member", "keyholder", "warden"]);

    const one = await standing();

    await give(dave, ["warden", "keyholder", "member"]);
    await expect(standing()).resolves.toEqual(one);
    // And the policy's grants in another order change nothing either.
    expect(
      (
        await manage(
          sandbox,
          alice,
          group.did,
          vault(),
          "com.atproto.space.updateSpace",
          {
            space: vault(),
            policy: { $type: POLICY, ...vaultPolicy }
          }
        )
      ).status
    ).toBe(200);
    await expect(standing()).resolves.toEqual(one);
    await give(dave, ["member"]);
  });

  it(claim("roles.group-writes-membership"), async () => {
    // In the members space, in the group's own repo, at the member's DID: the group wrote it.
    const held = await readRecord(
      sandbox,
      members,
      group.did,
      MEMBERSHIP,
      bob.did,
      bob
    );

    expect(held).toMatchObject({ roles: ["member"] });
    expectSpecRecord(MEMBERSHIP, held);
  });

  it(claim("roles.granted-in-membership"), async () => {
    // The role record names nobody: rewriting the membership alone gives and takes the role.
    const role = await readRecord(
      sandbox,
      members,
      group.did,
      ROLE,
      "keyholder",
      bob
    );

    expect(JSON.stringify(role)).not.toContain(bob.did);
    await give(bob, ["member", "keyholder"]);
    await expect(mayRead(sandbox, vault(), bob)).resolves.toBe(true);
    await give(bob, ["member"]);
    await expect(mayRead(sandbox, vault(), bob)).resolves.toBe("SpaceNotFound");
  });

  it(claim("roles.group-needs-no-membership"), async () => {
    const records = await readRepo(sandbox, members, group.did, bob);

    // No membership, confirmation or roles of its own...
    expect([...records.keys()]).not.toContain(`${MEMBERSHIP}/${group.did}`);
    expect(
      [...(await readRepo(sandbox, members, group.did, bob)).keys()].some(
        (path) => path.startsWith("org.atgrp.confirmation/")
      )
    ).toBe(false);

    // ...yet its repo is in the writer set of every space it has, though no policy grants it writing, as its own records sync to readers.
    for (const space of [members, metaOf(group.did), forum(), attic()]) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each space in turn
      await expect(writers(sandbox, space, alice)).resolves.toContain(
        group.did
      );
    }
  });

  it(claim("roles.can-assign-star"), async () => {
    // A role made after the admin role, which names no role but `*`, is the admin's to give.
    const admin = await readRecord(
      sandbox,
      members,
      group.did,
      ROLE,
      "admin",
      alice
    );

    expect(admin).toMatchObject({ canAssign: ["*"] });
    expect(
      (
        await writeAs(sandbox, alice, group.did, members, [
          create(ROLE, "latecomer", {})
        ])
      ).status
    ).toBe(200);
    await give(bob, ["member", "latecomer"]);
    await expect(
      readRecord(sandbox, members, group.did, MEMBERSHIP, bob.did, bob)
    ).resolves.toMatchObject({ roles: ["member", "latecomer"] });
    await give(bob, ["member"]);
  });

  it(claim("roles.keyed-by-id"), async () => {
    const roles = [...(await readRepo(sandbox, members, group.did, bob)).keys()]
      .filter((path) => path.startsWith(`${ROLE}/`))
      .toSorted();

    // Each at its ID, and named by it: the gatekeeper, whose display name is porter, by `gatekeeper`, never `porter`.
    expect(roles).toEqual(
      expect.arrayContaining([`${ROLE}/gatekeeper`, `${ROLE}/admin`])
    );

    const byName = await writeAs(sandbox, alice, group.did, members, [
      update(MEMBERSHIP, bob.did, membership(["member", "porter"]))
    ]);

    expect(byName.status).toBe(400);
    await give(bob, ["member", "gatekeeper"]);
    await give(bob, ["member"]);
  });

  it(claim("roles.id-syntax"), async () => {
    // Lowercase letters and `-`, three at least.
    for (const id of ["ab", "Mods", "mod_team", "mod2", "mods!"]) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each in turn
      const refused = await writeAs(sandbox, alice, group.did, members, [
        create(ROLE, id, {})
      ]);

      expect({ id, status: refused.status }).toEqual({ id, status: 400 });
    }

    expect(
      (
        await writeAs(sandbox, alice, group.did, members, [
          create(ROLE, "mod-team", {}),
          create(ROLE, "abc", {})
        ])
      ).status
    ).toBe(200);
  });

  it(claim("roles.admin-and-member-by-default"), async () => {
    const fresh = await makeGroup(sandbox, "alice", "newcomers");
    const roles = [
      ...(await readRepo(sandbox, membersOf(fresh.did), fresh.did, alice))
    ].filter(([path]) => path.startsWith(`${ROLE}/`));

    expect(roles.map(([path]) => path).toSorted()).toEqual([
      `${ROLE}/admin`,
      `${ROLE}/member`
    ]);
    roles.forEach(([, role]) => {
      expectSpecRecord(ROLE, role);
    });
  });

  it(claim("roles.every-space-has-policy"), async () => {
    for (const space of [
      metaOf(group.did),
      members,
      vault(),
      forum(),
      attic()
    ]) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each space in turn
      const { body } = await asGroup(
        sandbox,
        // oxlint-disable-next-line eslint/no-await-in-loop -- as above
        await groupToken(sandbox, alice, group.did, space),
        "com.atproto.space.getSpace",
        { params: { space } }
      );

      expectSpecPolicy(body["policy"]);
    }
  });

  it(claim("roles.policy-grants"), async () => {
    // read, for members as themselves: a member reads the forum.
    await expect(mayRead(sandbox, forum(), bob)).resolves.toBe(true);

    // write, for members as themselves: a poster's own post is in the writer set; a member's who may only read is not.
    await posts(carol, "carols");
    await posts(bob, "bobs");
    await expect(eventually(async () => writes(forum(), carol))).resolves.toBe(
      true
    );
    await settle();
    await expect(writes(forum(), bob)).resolves.toBe(false);

    // permissions, for acting as the group there: the admin pins a post as the group; a member, granted none, gets no token to.
    expect(
      (
        await writeAs(sandbox, alice, group.did, forum(), [
          create("com.example.forum.pin", "top", { post: "carols" })
        ])
      ).status
    ).toBe(200);
    expect(
      (await askGroupAuth(sandbox, prover(), bob, group.did, forum())).status
    ).toBe(403);
  });

  it(claim("roles.policy-grants-local"), async () => {
    const second = at("com.example.forum", "second");

    // The same forum app's other space, whose policy grants the admin nothing as the group: the forum's grant doesn't reach it.
    await make(second, { grants: [{ role: "admin", read: true }] });

    for (const space of [second, attic()]) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each space in turn
      const refused = await writeAs(sandbox, alice, group.did, space, [
        create("com.example.forum.pin", "top", { post: "carols" })
      ]);

      expect(refused.status).toBe(403);
    }

    // Nor does the vault's read reach the attic.
    await give(bob, ["member", "keyholder"]);
    await expect(mayRead(sandbox, attic(), bob)).resolves.toBe("SpaceNotFound");
    await give(bob, ["member"]);
  });

  it(claim("roles.policy-public-or-unlisted"), async () => {
    const notice = at("com.example.notice");
    const hideout = at("com.example.hideout");

    await make(notice, { grants: [], publicRead: true });
    await make(hideout, {
      grants: [{ role: "member", read: true }],
      unlisted: true
    });
    await expect(mayRead(sandbox, notice)).resolves.toBe(true);
    await expect(mayRead(sandbox, notice, erin)).resolves.toBe(true);

    const listed = [
      ...(await readRepo(sandbox, members, group.did, bob)).values()
    ]
      .filter((value) => value["$type"] === "org.atgrp.space")
      .map((value) => value["space"]);

    expect(listed).toContain(notice);
    expect(listed).not.toContain(hideout);
  });

  it(claim("roles.policy-update-and-publish"), async () => {
    // The attic, which the admin reads, opened to keyholders too.
    const policy = {
      $type: POLICY,
      grants: [
        { role: "admin", read: true },
        { role: "keyholder", read: true }
      ]
    };

    expect(
      (
        await manage(
          sandbox,
          alice,
          group.did,
          attic(),
          "com.atproto.space.updateSpace",
          { space: attic(), policy }
        )
      ).status
    ).toBe(200);

    // A member it now lets read the attic reads its policy, as changed, published in the space by the group.
    await give(bob, ["member", "keyholder"]);

    const published = await readRecord(
      sandbox,
      attic(),
      group.did,
      "com.atproto.space.policy",
      "self",
      bob
    );

    await give(bob, ["member"]);
    expectPublishedPolicy(published);
    expect(published).toEqual({ $type: "com.atproto.space.policy", policy });
  });

  it(claim("roles.role-record-grants"), async () => {
    const space = at("com.example.workshop");
    const ask = async () =>
      manage(sandbox, bob, group.did, space, "com.atproto.space.createSpace", {
        spaceType: "com.example.workshop",
        skey: "main",
        policy: { $type: POLICY, grants: [] }
      });

    // Making a space is no single space's to grant: only a role record's `manage=create` lets bob.
    expect((await ask()).status).toBe(403);
    await give(bob, ["member", "builder"]);
    await expect(ask()).resolves.toEqual({ status: 200, body: { space } });
    await give(bob, ["member"]);
  });

  it(claim("roles.role-record-grants-rpc"), async () => {
    const LIST = "org.atgrp.listJoinRequests";
    const DENY = "org.atgrp.denyJoinRequest";
    const list = async () =>
      call(sandbox, gina, LIST, { params: { group: group.did } });

    // A plain member may not see who asks to join.
    await expect(list()).resolves.toMatchObject({ status: 403 });
    ok(
      await writeAs(sandbox, alice, group.did, members, [
        create(ROLE, "lister", { permissions: [`rpc:${LIST}?aud=*`] })
      ])
    );
    await give(gina, ["member", "lister"]);

    // The role's rpc: permission for the method lets her call it, though she can't admit anyone; and only that method.
    await expect(list()).resolves.toEqual({
      status: 200,
      body: { requests: [] }
    });
    await expect(
      call(sandbox, gina, DENY, {
        body: { group: group.did, member: erin.did }
      })
    ).resolves.toMatchObject({ status: 403 });

    // She may give it to an app signed in as the group, which calls it as the group; the other method it asked for is withheld.
    const session = await groupSession(
      sandbox,
      gina,
      group.did,
      `atproto rpc:${LIST}?aud=* rpc:${DENY}?aud=*`
    );

    expect(session.body["scope"]).toBe(`atproto rpc:${LIST}?aud=*`);
    await expect(asGroup(sandbox, session, LIST, {})).resolves.toEqual({
      status: 200,
      body: { requests: [] }
    });

    // It is hers through the role alone: without it, her app is refused too.
    await give(gina, ["member"]);
    await expect(asGroup(sandbox, session, LIST, {})).resolves.toMatchObject({
      status: 403
    });
  });

  it(claim("roles.role-record-grants-across-spaces"), async () => {
    // The curator's `space:*?manage=update`, in its role record, reaches every space, none of whose policies names the curator.
    await give(dave, ["member", "curator"]);

    for (const [space, policy] of [
      [forum(), forumPolicy],
      [vault(), vaultPolicy]
    ] as const) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each space in turn
      const changed = await manage(
        sandbox,
        dave,
        group.did,
        space,
        "com.atproto.space.updateSpace",
        { space, policy: { $type: POLICY, ...policy, unlisted: true } }
      );

      expect(changed.status).toBe(200);
    }

    await give(dave, ["member"]);
  });

  it(claim("roles.read-gives-credentials"), async () => {
    // A credential for whoever's roles grant read, and none for anyone else.
    await expect(mayRead(sandbox, forum(), bob)).resolves.toBe(true);
    await expect(mayRead(sandbox, forum(), erin)).resolves.toBe(
      "SpaceNotFound"
    );
    await expect(mayRead(sandbox, vault(), bob)).resolves.toBe("SpaceNotFound");
    await give(bob, ["member", "keyholder"]);
    await expect(mayRead(sandbox, vault(), bob)).resolves.toBe(true);
    await give(bob, ["member"]);
  });

  it(claim("roles.write-gives-writer-set"), async () => {
    // Both write their own post in the forum, from their own PDSes: only the poster's syncs.
    await posts(frank, "franks");
    await posts(dave, "daves");
    await expect(eventually(async () => writes(forum(), frank))).resolves.toBe(
      true
    );
    await settle();
    await expect(writes(forum(), dave)).resolves.toBe(false);

    // A member's own repo in the forum is read by whom the space lets; dave's is not in the space at all.
    const synced = await writers(sandbox, forum(), bob);

    expect(synced).toContain(carol.did);
    expect(synced).not.toContain(dave.did);
  });

  it(claim("roles.public-is-not-open-writing"), async () => {
    const notice = at("com.example.notice");

    // Anyone reads the notice board; nobody but the group writes in it, not erin from outside the group, nor bob, a member it grants no writing.
    await writeOwn(sandbox, erin, notice, POST, "erins", { text: "hi" });
    await writeOwn(sandbox, bob, notice, POST, "bobs", { text: "hi" });
    await writeOwn(sandbox, erin, metaOf(group.did), POST, "erins", {
      text: "hi"
    });
    await settle();

    await expect(writers(sandbox, notice, alice)).resolves.toEqual([group.did]);
    await expect(writers(sandbox, metaOf(group.did), alice)).resolves.toEqual([
      group.did
    ]);
  });

  it(claim("roles.leave-deletes-membership"), async () => {
    await expect(mayRead(sandbox, members, gina)).resolves.toBe(true);
    await expect(
      call(sandbox, gina, "org.atgrp.leaveGroup", {
        body: { group: group.did }
      })
    ).resolves.toEqual({ status: 200, body: {} });
    await expect(
      readRecord(sandbox, members, group.did, MEMBERSHIP, gina.did, alice)
    ).resolves.toBeUndefined();
    await expect(mayRead(sandbox, members, gina)).resolves.toBe(
      "SpaceNotFound"
    );
  });

  it(claim("roles.losing-write"), async () => {
    // Three posters, each in the forum's writer set...
    await give(dave, ["member", "poster"]);
    await posts(dave, "daves-again");

    for (const person of [carol, dave, frank]) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each in turn
      await expect(
        eventually(async () => writes(forum(), person))
      ).resolves.toBe(true);
    }

    // ...one by a role change, one ejected, one leaving: each is taken out.
    await give(carol, ["member"]);
    expect(
      (
        await writeAs(sandbox, alice, group.did, members, [
          {
            $type: "com.atproto.space.applyWrites#delete",
            collection: MEMBERSHIP,
            rkey: dave.did
          }
        ])
      ).status
    ).toBe(200);
    expect(
      (
        await call(sandbox, frank, "org.atgrp.leaveGroup", {
          body: { group: group.did }
        })
      ).status
    ).toBe(200);

    const left = await writers(sandbox, forum(), alice);

    expect(left).not.toContain(carol.did);
    expect(left).not.toContain(dave.did);
    expect(left).not.toContain(frank.did);
    expect(left).toContain(group.did);
  });

  it(claim("roles.can-assign"), async () => {
    // Bob admits, by a role that assigns nothing, and is trusted, by a role that assigns member and admits no one: the union across his roles is member.
    ok(
      await writeAs(sandbox, alice, group.did, members, [
        create(ROLE, "admitter", {
          permissions: [
            `space:org.atgrp.members?skey=self&collection=${MEMBERSHIP}&action=create`
          ],
          canAssign: []
        }),
        create(ROLE, "trusted", { canAssign: ["member"] })
      ])
    );
    await give(bob, ["member", "admitter", "trusted"]);
    await call(sandbox, erin, "org.atgrp.requestJoin", {
      body: { group: group.did }
    });
    // A role outside the union is still refused.
    await expect(
      writeAs(sandbox, bob, group.did, members, [
        create(MEMBERSHIP, erin.did, membership(["member", "poster"]))
      ])
    ).resolves.toMatchObject({ status: 400, body: { error: "NotAssignable" } });
    await expect(
      writeAs(sandbox, bob, group.did, members, [
        create(MEMBERSHIP, erin.did, membership(["member"]))
      ])
    ).resolves.toMatchObject({ status: 200 });
  });

  it(claim("roles.admin-and-member-changeable"), async () => {
    const fresh = await makeGroup(sandbox, "alice", "changeable");
    const theirs = membersOf(fresh.did);

    // The member role changed, a membership leaving it out, and then, once nobody holds it, the role deleted.
    await expect(
      writeAs(sandbox, alice, fresh.did, theirs, [
        update(ROLE, "member", { displayName: "Member", canAssign: [] }),
        update(MEMBERSHIP, alice.did, membership(["admin"]))
      ])
    ).resolves.toMatchObject({ status: 200 });
    await expect(
      writeAs(sandbox, alice, fresh.did, theirs, [
        {
          $type: "com.atproto.space.applyWrites#delete",
          collection: ROLE,
          rkey: "member"
        }
      ])
    ).resolves.toMatchObject({ status: 200 });
    // Gone: a membership can't give it any more.
    await expect(
      writeAs(sandbox, alice, fresh.did, theirs, [
        update(MEMBERSHIP, alice.did, membership(["admin", "member"]))
      ])
    ).resolves.toMatchObject({
      status: 400,
      body: { error: "InvalidRequest", message: 'no such roles: ["member"]' }
    });
  });

  it(claim("roles.permission-sets"), async () => {
    const set = "include:org.atgrp.authManageMembers";

    // A role holds the set by name: bob, holding it alone, holds every permission the spec's lexicon lists of it.
    ok(
      await writeAs(sandbox, alice, group.did, members, [
        create(ROLE, "doorman", { permissions: [set] })
      ])
    );
    await give(bob, ["member", "doorman"]);

    // And an app asks for it by name, and gets it, as the spec lists it, made concrete for this group.
    const session = await groupSession(
      sandbox,
      bob,
      group.did,
      `atproto ${set}`
    );

    expect(String(session.body["scope"]).split(" ").toSorted()).toEqual(
      ["atproto", ...concrete([set], group.did)].toSorted()
    );
    expect(session.body["scope"]).not.toContain("org.atgrp.internal.");
  });
});
