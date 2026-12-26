import {
  AccountPermission,
  BlobPermission,
  IdentityPermission,
  IncludeScope,
  RepoPermission,
  RpcPermission,
  SpacePermission
} from "@atproto/oauth-scopes";
import { describe, expect, it } from "vite-plus/test";
import {
  accountPermission,
  blobPermission,
  concrete,
  covers,
  coversIn,
  expanded,
  identityPermission,
  includeScope,
  once,
  Permissions,
  READ_KEPT,
  repoPermission,
  rpcPermission,
  scopesOf,
  separated,
  setOf,
  spacePermission,
  type SpaceAt
} from "../core/scopes";

/**
 * Whether a member's roles hold a permission decides what they may give to a role, so a reading that is too wide lets a member give away more than they have, and one too narrow stops an admin running their own group. These read scopes as the reference host reads them.
 */

const GROUP = "did:plc:riders";
const members = {
  authority: GROUP,
  spaceType: "org.atgrp.members",
  skey: "self"
};

describe("the group's permission sets", () => {
  // The standard's own lexicons, not the reference host's copies, which add its `org.atgrp.internal.*` methods: a set is the spec's upper bound on what an app may be given, and an internal method is never part of it.
  it("are read as the permissions the spec's lexicons list", () => {
    expect(setOf("include:org.atgrp.authManageMembers")).toBeDefined();
    // Another app's set isn't the host's to read here, nor one with an audience.
    expect(setOf("include:com.example.authFull")).toBeUndefined();
    expect(
      setOf("include:org.atgrp.authManageMembers?aud=did:web:x.test%23svc")
    ).toBeUndefined();
    expect(expanded("include:org.atgrp.authManageMembers")).toEqual([
      "space:org.atgrp.members?authority=self&skey=self&collection=org.atgrp.membership&action=read&action=create&action=update&action=delete",
      "space:org.atgrp.inbox?authority=*&skey=self&collection=org.atgrp.invite&action=read_self&action=create&action=update&action=delete",
      "rpc:org.atgrp.listJoinRequests?aud=*",
      "rpc:org.atgrp.denyJoinRequest?aud=*"
    ]);
    // authParticipate is the spec's too, for a person's own sessions.
    expect(setOf("include:org.atgrp.authParticipate")).toBeDefined();
  });

  it("list a permission that both writes and manages as two, the second only reading and managing", () => {
    const admin = scopesOf(setOf("include:org.atgrp.authManageAdmin")!);

    expect(admin).toContain(
      "space:org.atgrp.meta?authority=self&skey=self&collection=org.atgrp.about&collection=org.atgrp.config&collection=com.atproto.label.record&action=read&action=create&action=update&action=delete"
    );
    expect(admin).toContain(
      "space:org.atgrp.meta?authority=self&skey=self&action=read&manage=update"
    );
  });
});

describe("a scope made concrete", () => {
  it("is the group's where it says self, and writes every collection where it names none", () => {
    expect(
      concrete(["space:com.example.calendar", "space:*?manage=create"], GROUP)
    ).toEqual([
      "space:com.example.calendar?collection=*",
      "space:*?manage=create"
    ]);
    // Reading names no collection: it reads them all already.
    expect(concrete(["space:com.example.calendar?action=read"], GROUP)).toEqual(
      ["space:com.example.calendar?action=read"]
    );
    expect(concrete(["include:org.atgrp.authManageBasic"], GROUP)[0]).toContain(
      `authority=${GROUP}`
    );
  });
});

describe("permissions", () => {
  it("write in a space as a scope for it lets them, of the collection it names", () => {
    const held = new Permissions(
      ["space:org.atgrp.members?collection=org.atgrp.membership&action=create"],
      GROUP
    );

    expect(held.space(members, "org.atgrp.membership", "create")).toBe(true);
    expect(held.space(members, "org.atgrp.membership", "delete")).toBe(false);
    expect(held.space(members, "org.atgrp.role", "create")).toBe(false);
    // `self` is the group's own: another's members space is out of reach.
    expect(
      held.space(
        { ...members, authority: "did:plc:other" },
        "org.atgrp.membership",
        "create"
      )
    ).toBe(false);
  });
});

describe("whether roles hold a scope", () => {
  const held = expanded("include:org.atgrp.authManageMembers");

  it("is so for the same scope, or a narrower one", () => {
    expect(covers(held, held[0]!, GROUP)).toBe(true);
    expect(
      covers(
        held,
        "space:org.atgrp.members?skey=self&collection=org.atgrp.membership&action=delete",
        GROUP
      )
    ).toBe(true);
    expect(covers(held, "rpc:org.atgrp.listJoinRequests?aud=*", GROUP)).toBe(
      true
    );
  });

  it("is not for a wider one, or another kind of thing", () => {
    expect(covers(held, "space:org.atgrp.members?collection=*", GROUP)).toBe(
      false
    );
    expect(covers(held, "space:*?manage=create", GROUP)).toBe(false);
    expect(covers(held, "rpc:org.atgrp.mod.querySubjects?aud=*", GROUP)).toBe(
      false
    );
    expect(covers(held, "repo:com.example.post", GROUP)).toBe(false);
  });

  it("asks a scope that manages spaces only of scopes that manage them", () => {
    expect(
      covers(
        ["space:*?manage=create&manage=delete"],
        "space:com.example.calendar?manage=create",
        GROUP
      )
    ).toBe(true);
    expect(
      covers(
        ["space:*?collection=*"],
        "space:com.example.calendar?manage=create",
        GROUP
      )
    ).toBe(false);
    // And one that manages writes no records by it.
    expect(
      covers(
        ["space:*?collection=*&manage=update"],
        "space:com.example.calendar?collection=com.example.event",
        GROUP
      )
    ).toBe(false);
  });

  // Asked of its type alone, a role that ends one calendar could have given another role the ending of them all.
  it("asks a scope that manages spaces of the same spaces, not others of their type", () => {
    const one = ["space:com.example.calendar?skey=rides&manage=delete"];

    expect(covers(one, one[0]!, GROUP)).toBe(true);
    for (const wider of [
      "space:com.example.calendar?manage=delete",
      "space:com.example.calendar?skey=laps&manage=delete",
      "space:com.example.calendar?authority=*&skey=rides&manage=delete",
      "space:com.example.calendar?skey=rides&manage=update&manage=delete",
      // Naming records besides, it is made into two before it is asked.
      "space:com.example.calendar?skey=rides&collection=com.example.event&manage=delete"
    ]) {
      expect([wider, covers(one, wider, GROUP)]).toEqual([wider, false]);
    }
  });

  it("is asked of a policy's permission in its own space alone", () => {
    const rides = {
      authority: GROUP,
      spaceType: "com.example.calendar",
      skey: "rides"
    };
    const mine = ["space:com.example.calendar?skey=rides&collection=*"];

    // Whatever else it names, it gives nothing outside the space whose policy it is in.
    expect(coversIn(mine, "space:*?collection=com.example.event", rides)).toBe(
      true
    );
    expect(
      coversIn(mine, "space:*?collection=com.example.event", {
        ...rides,
        skey: "laps"
      })
    ).toBe(false);
    expect(coversIn(mine, "space:*?manage=update", rides)).toBe(false);
    // One of another space gives nothing here, so nobody holds it to give.
    expect(
      coversIn(["space:*?collection=*"], "space:com.example.forum", rides)
    ).toBe(false);
  });

  it("reads a scope naming records and managing as the two it is", () => {
    expect(
      separated(
        "space:com.example.calendar?skey=rides&collection=com.example.event&action=create&manage=update"
      )
    ).toEqual([
      "space:com.example.calendar?skey=rides&collection=com.example.event&action=create",
      "space:com.example.calendar?skey=rides&action=create&manage=update"
    ]);
    for (const whole of [
      "space:*?manage=update",
      "space:*?collection=*",
      "repo:*"
    ]) {
      expect(separated(whole)).toEqual([whole]);
    }
  });

  it("is so for repo and blob scopes a wider one holds", () => {
    expect(
      covers(["repo:*"], "repo:com.example.post?action=create", GROUP)
    ).toBe(true);
    expect(
      covers(["repo:com.example.like"], "repo:com.example.post", GROUP)
    ).toBe(false);
    expect(covers(["blob:image/*"], "blob:image/png", GROUP)).toBe(true);
    expect(covers(["blob:image/png"], "blob:image/*", GROUP)).toBe(false);
  });
});

/** A seeded generator, so a failure repeats. */
const seeded = (start: number): (() => number) => {
  let seed = start;

  return () => {
    seed = (seed * 1_103_515_245 + 12_345) & 0x7f_ff_ff_ff;

    return seed / 0x7f_ff_ff_ff;
  };
};

/**
 * Each scope string is read once and kept (`once`), so a decision no longer reads the same few strings over and over. Keeping them must change no answer: a kept reading is the reading of the string alone, the same whichever group or caller asks next, and a string let go and read again reads as it did. Scope strings come from clients, so only so many are kept.
 */
describe("a scope string read once", () => {
  it("is read again only once more than so many others are read after it", () => {
    const reads: string[] = [];
    const read = once((scope) => {
      reads.push(scope);

      return scope.length;
    });

    for (let i = 0; i <= READ_KEPT; i++) {
      read(`repo:com.example.n${i}`);
      read("repo:com.example.n0");
    }

    // The first, asked again and again, was read twice: once, and once more after READ_KEPT others pushed it out.
    expect(
      reads.filter((scope) => scope === "repo:com.example.n0")
    ).toHaveLength(2);
    expect(reads).toHaveLength(READ_KEPT + 2);
  });

  it("answers every check as reading it afresh does, for any group, past the strings it keeps", () => {
    const random = seeded(7);
    const pick = <T>(of: readonly T[]): T =>
      of[Math.floor(random() * of.length)] as T;
    const some = <T>(of: readonly T[]): T[] => of.filter(() => random() < 0.4);
    const groups = ["did:plc:riders", "did:plc:walkers"];
    const types = [
      "*",
      "com.example.chat",
      "org.atgrp.members",
      "org.atgrp.inbox",
      "not a type"
    ];
    const collections = [
      "*",
      "com.example.chat.message",
      "org.atgrp.membership",
      "com.atproto.label.record"
    ];
    const actions = [
      "read",
      "read_self",
      "create",
      "update",
      "delete",
      "bogus"
    ];
    const ops = ["create", "update", "delete", "bogus"];
    const skeys = ["*", "self", "3jzfcijpj2z2a"];
    // Each scope unique by a key of its own, so more strings are read than are kept, and those read early are read again after they were let go.
    let n = 0;
    const scope = (): string => {
      n++;

      switch (Math.floor(random() * 7)) {
        case 0:
        case 1:
        case 2: {
          const query = [
            ...(random() < 0.5
              ? [`authority=${pick(["self", "*", ...groups])}`]
              : []),
            `skey=${random() < 0.8 ? pick(skeys) : `k${n % 1500}`}`,
            ...some(collections).map((one) => `collection=${one}`),
            ...some(actions).map((one) => `action=${one}`),
            ...(random() < 0.3 ? some(ops).map((one) => `manage=${one}`) : [])
          ];

          return `space:${pick(types)}?${query.join("&")}`;
        }
        case 3: {
          return `repo:${pick(collections)}?action=${pick(actions)}`;
        }
        case 4: {
          return `rpc:org.atgrp.n${n % 1500}?aud=${pick(["*", "did:web:host.test"])}`;
        }
        case 5: {
          return pick([
            "blob:image/*",
            "blob:*/*",
            "blob:text/plain",
            "identity:handle",
            "identity:*",
            "account:status?action=manage"
          ]);
        }
        default: {
          return pick([
            "include:org.atgrp.authManageAdmin",
            "include:com.example.authFull",
            "atproto",
            "transition:generic"
          ]);
        }
      }
    };

    for (let check = 0; check < 3000; check++) {
      const group = pick(groups);
      const held = Array.from({ length: 1 + Math.floor(random() * 4) }, scope);
      const space: SpaceAt = {
        authority: pick(groups),
        spaceType: pick(types.slice(1, 4)),
        skey: pick(skeys.slice(1))
      };
      const action = pick(actions);
      const collection = pick(collections);
      const op = pick(ops);
      // The answers as `@atproto/oauth-scopes` gives them, each scope read afresh, its target as the host made one before; but a scope that manages spaces writes nothing in them.
      const afresh = held.flatMap(
        (one) =>
          // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- a group is a DID
          SpacePermission.fromString(one)?.withResolvedAuthority(
            group as `did:${string}:${string}`
          ) ?? []
      );
      const permissions = new Permissions(held, group);

      const reads = action === "read" || action === "read_self";

      expect(permissions.space(space, collection, action)).toBe(
        afresh.some(
          (one) =>
            (reads || one.manage === undefined) &&
            one.matches(
              // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- as the host asked it
              {
                ...space,
                action,
                ...(reads ? {} : { collection })
              } as never
            )
        )
      );
      expect(permissions.manages(space, op)).toBe(
        // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- as the host asked it
        afresh.some((one) => one.matches({ ...space, manage: op } as never))
      );

      // And each reading kept is the string's own reading.
      for (const one of held) {
        expect(String(spacePermission(one))).toBe(
          String(SpacePermission.fromString(one))
        );
        expect(String(repoPermission(one))).toBe(
          String(RepoPermission.fromString(one))
        );
        expect(String(rpcPermission(one))).toBe(
          String(RpcPermission.fromString(one))
        );
        expect(String(blobPermission(one))).toBe(
          String(BlobPermission.fromString(one))
        );
        expect(String(identityPermission(one))).toBe(
          String(IdentityPermission.fromString(one))
        );
        expect(String(accountPermission(one))).toBe(
          String(AccountPermission.fromString(one))
        );
        expect(String(includeScope(one))).toBe(
          String(IncludeScope.fromString(one))
        );
      }
    }

    // More strings were read than are kept: some were let go and read again.
    expect(n).toBeGreaterThan(2 * READ_KEPT);
  });
});
