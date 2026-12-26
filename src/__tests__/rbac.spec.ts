import { describe, expect, it } from "vite-plus/test";
import {
  ACTIONS,
  LABEL,
  Policy,
  actionsFor,
  actionsOf,
  assigns,
  grants,
  labelWrites,
  labelWritesIn,
  membersRecordsWrites,
  membersSpace,
  metaSpace,
  metaWrites,
  repoCollectionsFor,
  rolesOf,
  scopeOf,
  spaceAt,
  writesIn,
  type Grant
} from "../core/rbac";

/**
 * Who may do what in a group is read from its records alone, the same way every time it is asked, so a member sees in the console exactly what the host will let them do. These pin each rule to why it is there: each action answered by one permission, roles adding up and never taking away, and a policy's grants counting only in its own space.
 */

const GROUP = "did:plc:riders";
const OTHER = "did:plc:cyclists";

/** The admin role every group starts with, as `createGroup` writes it. */
const ADMIN_PERMISSIONS = [
  "include:org.atgrp.authManageAdmin",
  "space:*?collection=com.atproto.label.record",
  "space:*?manage=update",
  "space:*?manage=create&manage=delete",
  "space:*?collection=*",
  "repo:*"
];

const granted: Grant[] = grants([
  ["admin", { permissions: ADMIN_PERMISSIONS, canAssign: ["*"] }],
  ["member", { default: true }],
  [
    "mod",
    {
      permissions: ["include:org.atgrp.authManageMembers"],
      canAssign: ["member"]
    }
  ],
  ["moderator", { permissions: ["include:org.atgrp.authModerate"] }],
  ["editor", { permissions: ["include:org.atgrp.authManageBasic"] }],
  ["poster", { permissions: ["repo:com.example.post"] }]
]);

const meta = spaceAt(metaSpace(GROUP))!;
const members = spaceAt(membersSpace(GROUP))!;
const calendar = spaceAt(`at:space/${GROUP}/com.example.calendar/rides`)!;

describe("the actions", () => {
  it("are each granted by the one permission the host names for it, and that permission grants no other", () => {
    // A role's editor offers each action as its permission: what it offers must be what the host then allows, nothing more.
    for (const action of ACTIONS) {
      expect(actionsOf([scopeOf(action)!], GROUP)).toContain(action);
    }

    expect(actionsOf([scopeOf("admit")!], GROUP)).toEqual(["admit"]);
    expect(actionsOf([scopeOf("role.assign")!], GROUP)).toEqual([
      "role.assign"
    ]);
    expect(actionsOf([scopeOf("eject")!], GROUP)).toEqual(["eject"]);
    expect(actionsOf([scopeOf("label")!], GROUP)).toEqual(["label"]);
    expect(actionsOf([scopeOf("space.create")!], GROUP)).toEqual([
      "space.create"
    ]);
    expect(scopeOf("fly")).toBeUndefined();
  });

  it("are read from each of the admin role's permissions as the reference reads them", () => {
    // As the reference's getGroup lists them for a group's starting admin role.
    expect(
      ADMIN_PERMISSIONS.map((scope) => [scope, actionsOf([scope], GROUP)])
    ).toEqual([
      [
        "include:org.atgrp.authManageAdmin",
        [
          "admit",
          "eject",
          "group.configure",
          "invite",
          "mod.read",
          "mod.resolve",
          "role.assign"
        ]
      ],
      ["space:*?collection=com.atproto.label.record", ["label"]],
      ["space:*?manage=update", ["space.configure"]],
      ["space:*?manage=create&manage=delete", ["space.create", "space.delete"]],
      ["space:*?collection=*", ["admit", "eject", "label", "role.assign"]],
      ["repo:*", []]
    ]);
    // So a group's founders may do everything.
    expect(actionsFor(granted, ["admin"], GROUP)).toEqual(
      [...ACTIONS].toSorted()
    );
  });

  it("are given by the group's permission sets as the permissions they list", () => {
    expect(actionsOf(["include:org.atgrp.authManageMembers"], GROUP)).toEqual([
      "admit",
      "eject",
      "invite",
      "role.assign"
    ]);
    // Moderators label in the meta and members spaces alone, so they hold no `label`, which is labelling in every space.
    expect(actionsOf(["include:org.atgrp.authModerate"], GROUP)).toEqual([
      "eject",
      "mod.read",
      "mod.resolve"
    ]);
    // Editing the group's face is no action the host's methods ask about.
    expect(actionsOf(["include:org.atgrp.authManageBasic"], GROUP)).toEqual([]);
    // Only the admin set configures the group.
    expect(actionsOf(["include:org.atgrp.authManageAdmin"], GROUP)).toContain(
      "group.configure"
    );
    expect(
      actionsOf(
        [
          "include:org.atgrp.authManageMembers",
          "include:org.atgrp.authModerate"
        ],
        GROUP
      )
    ).not.toContain("group.configure");
  });

  it("are granted by a permission that reaches them, and by nothing else", () => {
    // Writing memberships in every space of every type writes them in the members space.
    expect(
      actionsOf(
        ["space:*?collection=org.atgrp.membership&action=delete"],
        GROUP
      )
    ).toEqual(["eject"]);
    // A members-space scope naming no collection writes every one there.
    expect(actionsOf(["space:org.atgrp.members"], GROUP)).toEqual([
      "admit",
      "eject",
      "role.assign"
    ]);
    // Reading memberships, or writing another collection, puts nobody in or out.
    expect(
      actionsOf(
        [
          "space:org.atgrp.members?collection=org.atgrp.membership&action=read",
          "space:org.atgrp.members?collection=org.atgrp.rule"
        ],
        GROUP
      )
    ).toEqual([]);
    // A scope that manages spaces writes no records.
    expect(
      actionsOf(["space:org.atgrp.members?collection=*&manage=update"], GROUP)
    ).toEqual([]);
    // One that makes, changes or ends some spaces doesn't do so to every one: what it does do is asked of the space itself.
    for (const some of [
      "space:*?skey=mine&manage=create",
      `space:*?authority=${OTHER}&manage=delete`,
      "space:com.example.calendar?manage=update"
    ]) {
      expect([some, actionsOf([some], GROUP)]).toEqual([some, []]);
    }

    expect(
      actionsOf([`space:*?authority=${GROUP}&manage=delete`], GROUP)
    ).toEqual(["space.delete"]);
    expect(
      actionsOf(["rpc:org.atgrp.mod.querySubjectHistory?aud=*"], GROUP)
    ).toEqual(["mod.read"]);
    // What isn't a permission, or is one of the host's methods no action asks about, grants nothing.
    expect(
      actionsOf(
        [
          "repo:*",
          "rpc:org.atgrp.requestJoin?aud=*",
          "include:com.example.authFull",
          "space:not a type",
          "admin please"
        ],
        GROUP
      )
    ).toEqual([]);
  });
});

describe("roles", () => {
  it("add up, and none takes away what another gives", () => {
    expect(actionsFor(granted, ["member"], GROUP)).toEqual([]);
    expect(actionsFor(granted, ["member", "mod", "moderator"], GROUP)).toEqual([
      "admit",
      "eject",
      "invite",
      "mod.read",
      "mod.resolve",
      "role.assign"
    ]);
    // A role the group doesn't define grants nothing.
    expect(actionsFor(granted, ["root"], GROUP)).toEqual([]);
  });

  it("are read from a membership's list of names", () => {
    expect(rolesOf({ roles: ["member", "admin", 7, null] })).toEqual([
      "member",
      "admin"
    ]);
    expect(rolesOf({})).toEqual([]);
    expect(rolesOf(null)).toEqual([]);
  });

  it("assign a role their canAssign names, or every role with *", () => {
    expect(assigns(new Set(["member"]), "member")).toBe(true);
    expect(assigns(new Set(["member"]), "admin")).toBe(false);
    // `*` is every role, those made later too.
    expect(assigns(new Set(["*"]), "made-tomorrow")).toBe(true);
  });

  it("write the public repo's collections their repo permissions name", () => {
    expect(repoCollectionsFor(granted, ["admin"])).toEqual(["*"]);
    expect(repoCollectionsFor(granted, ["poster", "member"])).toEqual([
      "com.example.post"
    ]);
    expect(repoCollectionsFor(granted, ["mod"])).toEqual([]);
  });

  it("write the group's own records as their permissions across the group reach them", () => {
    // The admin set writes the about record and config; the basic set the about record alone.
    expect(metaWrites(granted, ["admin"], GROUP)).toEqual(
      new Map([
        ["org.atgrp.about", new Set(["create", "update", "delete"])],
        ["org.atgrp.config", new Set(["create", "update", "delete"])]
      ])
    );
    expect(metaWrites(granted, ["editor"], GROUP)).toEqual(
      new Map([["org.atgrp.about", new Set(["create", "update", "delete"])]])
    );
    expect(metaWrites(granted, ["mod", "member"], GROUP)).toEqual(new Map());
    expect([
      ...membersRecordsWrites(granted, ["editor"], GROUP).keys()
    ]).toEqual(["org.atgrp.rule"]);
    expect([...membersRecordsWrites(granted, ["admin"], GROUP).keys()]).toEqual(
      ["org.atgrp.rule", "org.atgrp.labeler", "org.atgrp.role"]
    );
  });

  it("reach only the group's own spaces: a permission naming no authority is the group's", () => {
    const elsewhere = spaceAt(`at:space/${OTHER}/com.example.calendar/rides`)!;

    expect(
      writesIn(granted, ["admin"], GROUP, calendar, "com.example.event")
    ).toEqual(new Set(["create", "update", "delete"]));
    expect(
      writesIn(granted, ["admin"], GROUP, elsewhere, "com.example.event")
    ).toEqual(new Set());
  });

  it("label in the meta and members spaces as moderators, and everywhere as admins", () => {
    expect(labelWrites(granted, ["moderator"], GROUP, meta)).toEqual(
      new Set(["create", "update", "delete"])
    );
    expect(labelWrites(granted, ["moderator"], GROUP, calendar)).toEqual(
      new Set()
    );
    expect(labelWrites(granted, ["admin"], GROUP, calendar)).toEqual(
      new Set(["create", "update", "delete"])
    );
    expect(labelWrites(granted, ["member"], GROUP, members)).toEqual(new Set());
  });
});

describe("a space's policy", () => {
  const policy = new Policy(
    {
      $type: "org.atgrp.policy",
      grants: [
        { role: "member", read: true },
        { role: "poster", read: true, write: true },
        {
          role: "mod",
          read: true,
          permissions: [
            `space:com.example.calendar?collection=${LABEL}&action=create`,
            "space:com.example.calendar?collection=com.example.event",
            "space:com.example.other?collection=com.example.thing",
            "space:com.example.calendar?manage=update"
          ]
        }
      ]
    },
    calendar
  );

  it("lets read whoever a grant lets, or anyone when it is public", () => {
    expect(policy.canRead(["member"])).toBe(true);
    expect(policy.canRead([])).toBe(false);
    expect(
      new Policy({ grants: [], publicRead: true }, calendar).canRead([])
    ).toBe(true);
  });

  it("puts in its writer set only those a grant lets write in their own name", () => {
    expect(policy.writesOwn(["poster"])).toBe(true);
    // Reading isn't writing, and acting as the group isn't writing as yourself.
    expect(policy.writesOwn(["member", "mod"])).toBe(false);
  });

  it("grants what it lets a role do as the group in its own space, and nowhere else", () => {
    expect(policy.writes(["mod"])).toEqual(
      new Map([
        [LABEL, new Set(["create"])],
        ["com.example.event", new Set(["create", "update", "delete"])]
      ])
    );
    expect(policy.manages(["mod"], "update")).toBe(true);
    expect(policy.manages(["mod"], "delete")).toBe(false);
    expect(policy.writes(["member"])).toEqual(new Map());
    // The same grant read as another space's policy reaches nothing there.
    const elsewhere = new Policy(
      { grants: policy.grants },
      spaceAt(`at:space/${GROUP}/com.example.forum/talk`)!
    );

    expect(elsewhere.writes(["mod"])).toEqual(new Map());
  });

  it("adds its label grants to those a role holds across the group", () => {
    expect(labelWritesIn(granted, ["mod"], policy)).toEqual(
      new Set(["create"])
    );
    expect(labelWritesIn(granted, ["admin"], policy)).toEqual(
      new Set(["create", "update", "delete"])
    );
  });
});

describe("spaces", () => {
  it("are named by their authority, type and key", () => {
    expect(metaSpace(GROUP)).toBe(`at:space/${GROUP}/org.atgrp.meta/self`);
    expect(spaceAt(membersSpace(GROUP))).toEqual({
      authority: GROUP,
      spaceType: "org.atgrp.members",
      skey: "self"
    });
    expect(spaceAt(`at://${GROUP}/space/org.atgrp.meta/self`)).toBeUndefined();
    expect(spaceAt(`${membersSpace(GROUP)}/${GROUP}/x/y`)).toBeUndefined();
  });
});
