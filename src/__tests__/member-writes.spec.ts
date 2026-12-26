import { describe, expect, it } from "vite-plus/test";
import {
  bookOf,
  canAssign,
  didRkey,
  keepsAConfigurer,
  membersRules,
  membersWrites,
  rkeyDid,
  type Book,
  type MemberWrite
} from "../core/member-writes";
import { grants, type Grant } from "../core/rbac";
import type { XrpcError } from "../core/xrpc-error";

/**
 * A group's roles and memberships are written as the group by its own members, so these rules are all that stops a member giving themselves, or anyone, more than they hold, or leaving the group with nobody able to run it. Each test says which rule it holds and why; each refusal is named as the reference host names it, so an app can tell them apart.
 */

const GROUP = "did:plc:riders";
const ALICE = "did:plc:alice";
const BOB = "did:plc:bob";
const CAROL = "did:plc:carol";
const DAVE = "did:plc:dave";

const ADMIN = {
  displayName: "Admin",
  permissions: [
    "include:org.atgrp.authManageAdmin",
    "space:*?collection=com.atproto.label.record",
    "space:*?manage=update",
    "space:*?manage=create&manage=delete",
    "space:*?collection=*",
    "repo:*"
  ],
  canAssign: ["*"]
};
const MEMBER = { displayName: "Member", default: true };
/** Lets people in and gives them `member`, and nothing more. */
const DOORKEEPER = {
  permissions: ["include:org.atgrp.authManageMembers"],
  canAssign: ["member"]
};
/** Puts people out, of `member` alone. */
const BOUNCER = {
  permissions: ["include:org.atgrp.authModerate"],
  canAssign: ["member"]
};

const roleRecords = [
  ["admin", ADMIN],
  ["member", MEMBER],
  ["doorkeeper", DOORKEEPER],
  ["bouncer", BOUNCER]
] as const;
const granted: Grant[] = grants(roleRecords);

const membership = (...roles: string[]): Record<string, unknown> => ({
  $type: "org.atgrp.membership",
  roles,
  createdAt: "2026-12-02T00:00:00.000Z"
});

/** The members space: alice runs it, bob keeps the door, carol is a bouncer, and dave has asked to join. */
const book = (
  memberships: readonly (readonly [string, readonly string[]])[] = [
    [ALICE, ["admin", "member"]],
    [BOB, ["doorkeeper", "member"]],
    [CAROL, ["bouncer", "member"]]
  ]
): Book =>
  bookOf(
    roleRecords,
    memberships.map(([did, roles]) => [didRkey(did), membership(...roles)])
  );

const asked = new Set([DAVE]);

/** The writes, by `who` holding `roles`, refused with the name it is, or `undefined` if allowed. */
const refusal = (
  roles: readonly string[],
  writes: readonly MemberWrite[],
  before: Book = book()
): { error: string; message: string } | undefined => {
  try {
    membersRules({
      group: GROUP,
      roles,
      granted,
      before,
      writes,
      asked: (did) => asked.has(did)
    });

    return undefined;
  } catch (cause) {
    const { error, message } = cause as XrpcError;

    return { error, message };
  }
};

const admit = (did: string, ...roles: string[]): MemberWrite => ({
  action: "create",
  collection: "org.atgrp.membership",
  rkey: didRkey(did),
  value: membership(...roles)
});
const change = (did: string, ...roles: string[]): MemberWrite => ({
  action: "update",
  collection: "org.atgrp.membership",
  rkey: didRkey(did),
  value: membership(...roles)
});
const eject = (did: string): MemberWrite => ({
  action: "delete",
  collection: "org.atgrp.membership",
  rkey: didRkey(did)
});
const putRole = (
  key: string,
  record: Record<string, unknown>,
  action: "create" | "update" = "create"
): MemberWrite => ({
  action,
  collection: "org.atgrp.role",
  rkey: key,
  value: { $type: "org.atgrp.role", ...record }
});
const dropRole = (key: string): MemberWrite => ({
  action: "delete",
  collection: "org.atgrp.role",
  rkey: key
});

describe("admitting someone", () => {
  it("takes their asking first: a group can't write someone in who never asked", () => {
    expect(refusal(["admin"], [admit(DAVE, "member")])).toBeUndefined();
    expect(refusal(["admin"], [admit("did:plc:erin", "member")])).toEqual({
      error: "JoinRequestNotFound",
      message:
        "did:plc:erin has not asked to join: a membership admits one who has"
    });
  });

  it("gives only roles the writer's canAssign union covers", () => {
    // Bob keeps the door, which lets him give `member` alone.
    expect(
      refusal(["doorkeeper", "member"], [admit(DAVE, "member")])
    ).toBeUndefined();
    expect(
      refusal(["doorkeeper", "member"], [admit(DAVE, "member", "admin")])
    ).toEqual({
      error: "NotAssignable",
      message: 'not yours to give or take: ["admin"]'
    });
    // The union is across all their roles (the spec's "across the user's roles"): a bouncer's `canAssign` covers `member` too, though the bouncer role admits no one. Whether a writer may admit at all is their permissions', asked before these rules (`membersWrites`).
    expect(
      refusal(["bouncer", "member"], [admit(DAVE, "member")])
    ).toBeUndefined();
  });

  // The spec has hosts make a `member` role, but "a group can change or delete either role": a membership needn't hold it.
  it("admits someone with whatever roles the writer may give, member among them or not", () => {
    expect(refusal(["admin"], [admit(DAVE, "admin")])).toBeUndefined();
  });

  it("gives only roles the group has", () => {
    expect(refusal(["admin"], [admit(DAVE, "member", "nope")])).toEqual({
      error: "InvalidRequest",
      message: 'no such roles: ["nope"]'
    });
  });

  it("keeps a membership at its member's DID, so it names them", () => {
    expect(
      refusal(
        ["admin"],
        [
          {
            action: "create",
            collection: "org.atgrp.membership",
            rkey: "dave",
            value: membership("member")
          }
        ]
      )
    ).toEqual({
      error: "InvalidRequest",
      message: "a membership is kept at its member's DID"
    });
  });
});

describe("changing someone's roles", () => {
  it("takes the writer's role.assign over each role added or taken away", () => {
    expect(
      refusal(["admin"], [change(CAROL, "member", "doorkeeper")])
    ).toBeUndefined();
    // Bob may give `member` alone: not take Alice's admin, nor give his own role.
    expect(
      refusal(["doorkeeper", "member"], [change(ALICE, "member")])
    ).toEqual({
      error: "NotAssignable",
      message: 'not yours to give or take: ["admin"]'
    });
    expect(
      refusal(
        ["doorkeeper", "member"],
        [change(CAROL, "member", "bouncer", "doorkeeper")]
      )
    ).toEqual({
      error: "NotAssignable",
      message: 'not yours to give or take: ["doorkeeper"]'
    });
  });

  it("asks nothing of a membership written as it is: no role changes hands", () => {
    expect(
      refusal(["doorkeeper", "member"], [change(ALICE, "admin", "member")])
    ).toBeUndefined();
  });

  it("takes member away as any role, leaving them in the group with the roles they keep", () => {
    expect(refusal(["admin"], [change(CAROL, "bouncer")])).toBeUndefined();
    // Taking it is assigning it, as any role: the doorkeeper may, as their canAssign names member.
    expect(
      refusal(["doorkeeper", "member"], [change(CAROL, "bouncer")])
    ).toBeUndefined();
  });
});

describe("putting someone out", () => {
  it("takes the writer's eject over each role they hold", () => {
    // Carol may take `member`, not Bob's `doorkeeper`.
    expect(refusal(["bouncer", "member"], [eject(BOB)])).toEqual({
      error: "NotAssignable",
      message: 'not yours to give or take: ["doorkeeper"]'
    });
    // Several blocked are each named, as the reference lists them.
    expect(
      refusal(
        ["doorkeeper", "member"],
        [change(ALICE, "doorkeeper", "member", "bouncer")]
      )
    ).toEqual({
      error: "NotAssignable",
      message: 'not yours to give or take: ["doorkeeper", "bouncer", "admin"]'
    });
    // Carol puts out a plain member, but not the one who runs the group.
    expect(
      refusal(
        ["bouncer", "member"],
        [eject(BOB)],
        book([
          [ALICE, ["admin", "member"]],
          [BOB, ["member"]],
          [CAROL, ["bouncer", "member"]]
        ])
      )
    ).toBeUndefined();
    expect(refusal(["bouncer", "member"], [eject(ALICE)])).toMatchObject({
      error: "NotAssignable"
    });
  });
});

describe("the group's last configurer", () => {
  const LAST = {
    error: "LastConfigurer",
    message:
      "That would leave the group with no admin. Make someone else an admin first."
  };

  it("can't be removed, however it's done: nobody could run the group again", () => {
    expect(refusal(["admin"], [change(ALICE, "member")])).toEqual(LAST);
    expect(refusal(["admin"], [eject(ALICE)])).toEqual(LAST);
  });

  it("can step down once someone else configures it, in the same batch", () => {
    expect(
      refusal(
        ["admin"],
        [change(BOB, "admin", "member"), change(ALICE, "member")]
      )
    ).toBeUndefined();
  });

  it("can't take the configuring away from the role itself either", () => {
    expect(
      refusal(
        ["admin"],
        [putRole("admin", { ...ADMIN, permissions: ["repo:*"] }, "update")]
      )
    ).toEqual(LAST);
  });

  it("is only held to a group someone could configure before", () => {
    const nobody = book([[BOB, ["doorkeeper", "member"]]]);

    expect(
      refusal(["doorkeeper", "member"], [admit(DAVE, "member")], nobody)
    ).toBeUndefined();
  });

  it("may not leave the group either, though anyone else may", () => {
    const leave = (who: string, before = book()): string | undefined => {
      try {
        keepsAConfigurer(before, who, GROUP);

        return undefined;
      } catch (cause) {
        return (cause as XrpcError).error;
      }
    };

    expect(leave(ALICE)).toBe("LastConfigurer");
    expect(leave(BOB)).toBeUndefined();
    expect(
      leave(
        ALICE,
        book([
          [ALICE, ["admin", "member"]],
          [BOB, ["admin", "member"]]
        ])
      )
    ).toBeUndefined();
  });
});

describe("roles", () => {
  it("are named as label values are: 3 to 64 lowercase letters and -", () => {
    expect(refusal(["admin"], [putRole("Mo", {})])).toEqual({
      error: "InvalidRequest",
      message: "a role ID is 3 to 64 lowercase letters and -, not Mo"
    });
    expect(refusal(["admin"], [putRole("ride-leader", {})])).toBeUndefined();
  });

  it("go only once nobody holds them", () => {
    expect(refusal(["admin"], [dropRole("bouncer")])).toEqual({
      error: "RoleInUse",
      message: "bouncer stays while someone holds it"
    });
    // The writes of a batch see the records as those before them left them.
    expect(
      refusal(["admin"], [change(CAROL, "member"), dropRole("bouncer")])
    ).toBeUndefined();
  });

  // The spec: "the user may change grants only for roles in their canAssign union". Making a role gives it its grants, so a role the batch makes is held to it too (the reference exempts one).
  it("are changed, or made, only by one who may assign them", () => {
    // Bob may assign `member` alone: not change what `bouncer` grants.
    expect(
      refusal(
        ["doorkeeper", "member"],
        [putRole("bouncer", { permissions: [] }, "update")]
      )
    ).toEqual({
      error: "NotAssignable",
      message: "not yours to change: bouncer's grant"
    });
    expect(
      refusal(
        ["doorkeeper", "member"],
        [
          putRole("greeter", {
            permissions: ["include:org.atgrp.authManageMembers"]
          })
        ]
      )
    ).toEqual({
      error: "NotAssignable",
      message: "not yours to change: greeter's grant"
    });
    // One whose union covers every role may make it.
    expect(
      refusal(
        ["admin"],
        [
          putRole("greeter", {
            permissions: ["include:org.atgrp.authManageMembers"]
          })
        ]
      )
    ).toBeUndefined();
    // Words alone are not a grant: renaming changes nothing anyone may do.
    expect(
      refusal(
        ["doorkeeper", "member"],
        [putRole("bouncer", { ...BOUNCER, displayName: "Bouncer" }, "update")]
      )
    ).toBeUndefined();
  });

  it("give no permission the writer's own roles don't hold", () => {
    expect(
      refusal(
        ["doorkeeper", "member"],
        [
          putRole("member", {
            permissions: ["include:org.atgrp.authModerate"]
          })
        ]
      )
    ).toEqual({
      error: "ScopeNotHeld",
      message:
        "your roles do not hold include:org.atgrp.authModerate, to give it"
    });
    // Narrower than what they hold is held: a part of a set they hold.
    expect(
      refusal(
        ["doorkeeper", "member"],
        [
          putRole("member", {
            permissions: [
              "space:org.atgrp.members?skey=self&collection=org.atgrp.membership&action=create"
            ]
          })
        ]
      )
    ).toBeUndefined();
    expect(
      refusal(
        ["admin"],
        [putRole("publisher", { permissions: ["repo:com.example.post"] })]
      )
    ).toBeUndefined();
    // Bob may change `member`, which his canAssign names: what he may give it is asked of what his roles hold.
    expect(
      refusal(
        ["doorkeeper", "member"],
        [
          putRole(
            "member",
            { permissions: ["repo:com.example.post"] },
            "update"
          )
        ]
      )
    ).toMatchObject({ error: "ScopeNotHeld" });
  });

  it("assign only roles the writer may assign, and every role only from one who may assign every role", () => {
    expect(
      refusal(
        ["doorkeeper", "member"],
        [putRole("member", { canAssign: ["admin"] }, "update")]
      )
    ).toEqual({ error: "NotAssignable", message: "not yours to give: admin" });
    expect(
      refusal(
        ["doorkeeper", "member"],
        [putRole("member", { canAssign: ["*"] }, "update")]
      )
    ).toEqual({ error: "NotAssignable", message: "not yours to give: *" });
    expect(
      refusal(["admin"], [putRole("greeter", { canAssign: ["*"] })])
    ).toBeUndefined();
  });

  it("assign only roles the group has, once the batch is done", () => {
    expect(
      refusal(["admin"], [putRole("greeter", { canAssign: ["helper"] })])
    ).toEqual({
      error: "InvalidRequest",
      message: 'no such roles: ["helper"]'
    });
    expect(
      refusal(
        ["admin"],
        [putRole("greeter", { canAssign: ["helper"] }), putRole("helper", {})]
      )
    ).toBeUndefined();
  });

  it("are asked of the writer's roles as they were before the batch", () => {
    // Alice gives up admin first, but the batch is still hers to write: Bob is made admin in it.
    expect(
      refusal(
        ["admin", "member"],
        [
          change(BOB, "admin", "member"),
          change(ALICE, "member"),
          putRole("greeter", { canAssign: ["member"] })
        ]
      )
    ).toBeUndefined();
  });
});

describe("what a member may write in the members space", () => {
  it("is memberships as they may admit, assign and eject, and the group's other records as their permissions write them", () => {
    expect(membersWrites(granted, ["admin"], GROUP)).toEqual(
      new Map([
        ["org.atgrp.rule", new Set(["create", "update", "delete"])],
        ["org.atgrp.labeler", new Set(["create", "update", "delete"])],
        ["org.atgrp.role", new Set(["create", "update", "delete"])],
        ["org.atgrp.membership", new Set(["create", "update", "delete"])]
      ])
    );
    expect(membersWrites(granted, ["bouncer", "member"], GROUP)).toEqual(
      new Map([["org.atgrp.membership", new Set(["delete"])]])
    );
    expect(membersWrites(granted, ["member"], GROUP)).toEqual(new Map());
  });

  // The spec's union is "across the user's roles": all of them, not only those whose permissions grant the write, as the reference takes it.
  it("assigns by the union of canAssign across all the writer's roles", () => {
    expect(canAssign(granted, ["bouncer", "doorkeeper"])).toEqual(
      new Set(["member"])
    );
    expect(canAssign(granted, ["bouncer"])).toEqual(new Set(["member"]));
    expect(canAssign(granted, ["member"])).toEqual(new Set());
  });
});

describe("a member's DID as a record key", () => {
  it("writes a did:web's port plain, a record key holding no %, and reads it back", () => {
    expect(didRkey("did:web:localhost%3A2583")).toBe("did:web:localhost:2583");
    expect(rkeyDid("did:web:localhost:2583")).toBe("did:web:localhost%3A2583");
    expect(rkeyDid(didRkey(ALICE))).toBe(ALICE);
    expect(rkeyDid("did:web:example.com")).toBe("did:web:example.com");
  });
});
