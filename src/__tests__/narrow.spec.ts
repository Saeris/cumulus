import { describe, expect, it } from "vite-plus/test";
import { narrow, type Holding, type Room } from "../core/narrow";
import type { Action } from "../core/rbac";
import type { OtherSet } from "../core/scopes";

/**
 * Narrowing is the first of the spec's two checks: "A user can authorize a permission only if their roles grant it." What an app asks for is an upper bound, and it gets the parts the approving member's roles hold, never more and never a refusal for asking: these pin what each kind of scope gives to whom, as the reference host (`oauth_scope.rs`) gives it.
 */

const GROUP = "did:plc:club";
const crud = (): Set<string> => new Set(["create", "update", "delete"]);

const room = (
  kind: string,
  writable: [string, Set<string>][] = [],
  manages: string[] = []
): Room => ({
  kind,
  skey: "self",
  readable: true,
  writable: new Map(writable),
  manages: new Set(manages)
});

const holding = (
  actions: readonly Action[],
  rooms: readonly Room[],
  repo: readonly string[] = [],
  calls: readonly string[] = [],
  permissions: readonly string[] = [],
  uploads: readonly string[] = ["blob:*/*"]
): Holding => ({
  group: GROUP,
  actions: new Set(actions),
  calls: new Set(calls),
  repo: new Map(repo.map((collection) => [collection, crud()])),
  rooms,
  permissions,
  uploads,
  forHost: (aud) =>
    aud === "did:web:cumulus.test" || aud.startsWith("did:web:cumulus.test#")
});

const LABEL = "com.atproto.label.record";

/** What an admin holds of a fresh group: every action, every own record in both spaces. */
const admin = holding(
  [
    "admit",
    "eject",
    "group.configure",
    "invite",
    "label",
    "mod.read",
    "mod.resolve",
    "role.assign",
    "space.configure",
    "space.create",
    "space.delete"
  ],
  [
    room(
      "org.atgrp.meta",
      [
        ["org.atgrp.about", crud()],
        ["org.atgrp.config", crud()],
        [LABEL, crud()]
      ],
      ["update", "delete"]
    ),
    room(
      "org.atgrp.members",
      [
        ["org.atgrp.rule", crud()],
        ["org.atgrp.labeler", crud()],
        ["org.atgrp.role", crud()],
        ["org.atgrp.membership", crud()],
        [LABEL, crud()]
      ],
      ["update", "delete"]
    )
  ],
  ["*"],
  [],
  [
    "repo:*",
    "space:*?collection=*",
    "space:*?manage=update",
    "space:*?manage=create&manage=delete"
  ]
);

/** A moderator: labels in both spaces, ejecting members, and the moderation queue. */
const moderator = holding(
  ["eject", "mod.read", "mod.resolve"],
  [
    room("org.atgrp.meta", [[LABEL, crud()]]),
    room("org.atgrp.members", [
      [LABEL, crud()],
      ["org.atgrp.membership", new Set(["delete"])]
    ])
  ]
);

/** A plain member: reads both spaces, writes nothing as the group. */
const member = holding([], [room("org.atgrp.meta"), room("org.atgrp.members")]);

const none: ReadonlyMap<string, OtherSet> = new Map();

describe("narrowing what an app asks for to what the approving member holds", () => {
  it("keeps atproto always, and gives a set whole only to roles that hold all of it", () => {
    const asked = ["atproto", "include:org.atgrp.authManageAdmin"];

    expect(narrow(admin, asked, none)).toEqual(asked);
    // All a moderator holds of the admin set is the moderation set, so that is what they give, by name.
    expect(narrow(moderator, asked, none)).toEqual([
      "atproto",
      "include:org.atgrp.authModerate"
    ]);
    expect(narrow(member, asked, none)).toEqual(["atproto"]);
  });

  it("gives the spec's methods only to roles holding the action each asks or a permission for the method itself, and never a host's own", () => {
    const asked = [
      "atproto",
      "rpc:org.atgrp.listJoinRequests?aud=*",
      "rpc:org.atgrp.mod.querySubjects?aud=did:web:cumulus.test%23atgrp",
      "rpc:org.atgrp.mod.querySubjects?aud=did:web:elsewhere.test%23atgrp",
      "rpc:org.atgrp.internal.getGroup?aud=*"
    ];

    expect(narrow(admin, asked, none)).toEqual(asked.slice(0, 3));
    expect(narrow(moderator, asked, none)).toEqual(["atproto", asked[2]]);

    // Forgetting someone, a method of this host's own, asks what deciding a report asks: nobody else gives an app it, and nobody for another host.
    const forgetting = [
      "rpc:test.cumulus.forgetMember?aud=did:web:cumulus.test%23atgrp",
      "rpc:test.cumulus.forgetMember?aud=did:web:elsewhere.test%23atgrp"
    ];

    expect(narrow(admin, forgetting, none)).toEqual(forgetting.slice(0, 1));
    expect(narrow(moderator, forgetting, none)).toEqual(forgetting.slice(0, 1));
    expect(narrow(member, forgetting, none)).toEqual([]);

    // A role whose record grants rpc:org.atgrp.listJoinRequests gives that method, and no other, without admit; of the members set, that method alone.
    const lister = holding([], [], [], ["org.atgrp.listJoinRequests"]);

    expect(
      narrow(lister, [...asked, "rpc:org.atgrp.denyJoinRequest?aud=*"], none)
    ).toEqual(["atproto", asked[1]]);
    expect(
      narrow(lister, ["atproto", "include:org.atgrp.authManageMembers"], none)
    ).toEqual(["atproto", "rpc:org.atgrp.listJoinRequests?aud=*"]);
  });

  it("gives reads of a space the roles read, writes only as far as they write, and files only beside a write", () => {
    const asked = [
      "atproto",
      "space:org.atgrp.meta?action=read",
      "space:org.atgrp.members?collection=org.atgrp.rule",
      "space:com.example.forum?action=read",
      "blob:image/*"
    ];

    expect(narrow(admin, asked, none)).toEqual(asked);
    // A member reads both spaces; a space the group hasn't made yet is read only as each credential later allows. They write nothing, so they give no files.
    expect(narrow(member, asked, none)).toEqual([
      "atproto",
      "space:org.atgrp.meta?action=read",
      "space:com.example.forum?action=read"
    ]);
  });

  it("gives the group's repo, other services and the account only to roles that may write all of the repo", () => {
    const asked = [
      "atproto",
      "repo:com.example.post",
      "rpc:app.bsky.feed.getTimeline?aud=did:web:api.bsky.app%23bsky_appview",
      "transition:generic",
      "identity:*",
      "account:email"
    ];
    const poster = holding([], [], ["com.example.post"]);

    expect(narrow(admin, asked, none)).toEqual(asked.slice(0, 4));
    expect(narrow(poster, asked, none)).toEqual([
      "atproto",
      "repo:com.example.post"
    ]);
  });

  it("gives every method of a service only for one named outside the host and the group, to roles that write all of the repo", () => {
    const external = "rpc:*?aud=did:web:example.com%23app";
    const asked = [
      "atproto",
      external,
      // This host's and the group's own methods each ask a permission of their own, and an audience with no service, or any, is no one service.
      "rpc:*?aud=did:web:cumulus.test%23atgrp",
      `rpc:*?aud=${GROUP}%23atproto_pds`
    ];

    expect(narrow(admin, asked, none)).toEqual(["atproto", external]);
    expect(narrow(holding([], [], ["com.example.post"]), asked, none)).toEqual([
      "atproto"
    ]);
  });

  it("gives the account's identity and status only to roles whose own permissions grant them, as moving the group asks", () => {
    // What the standard migration flow asks of the session moving an account (its PLC operation, switching it off and on), and what it doesn't (a group has no email).
    const asked = [
      "atproto",
      "identity:*",
      "identity:handle",
      "account:status?action=manage",
      "account:status?action=read",
      "account:email",
      "account:repo?action=manage"
    ];
    const mover = holding(
      [],
      [],
      [],
      [],
      ["identity:*", "account:status?action=manage"]
    );
    const renamer = holding([], [], [], [], ["identity:handle"]);

    expect(narrow(mover, asked, none)).toEqual(asked.slice(0, 5));
    // Changing the handle is not changing everything: it gives no PLC operation.
    expect(narrow(renamer, asked, none)).toEqual([
      "atproto",
      "identity:handle"
    ]);
    // Writing all of the group's repo is not moving it: without the permissions themselves, the admin of the fixtures above gives neither.
    expect(narrow(admin, asked, none)).toEqual(["atproto"]);
  });

  it("makes space scopes of every type one for each space the roles read", () => {
    expect(narrow(member, ["atproto", "space:*?action=read"], none)).toEqual([
      "atproto",
      `space:org.atgrp.meta?authority=${GROUP}&skey=self&action=read`,
      `space:org.atgrp.members?authority=${GROUP}&skey=self&action=read`
    ]);
  });

  it("gives another app's set whole to roles that write all its collections, and its parts to those that write some", () => {
    const scope = "include:com.example.authPosts";
    const sets = new Map<string, OtherSet>([
      [
        scope,
        {
          type: "permission-set",
          permissions: [
            {
              type: "permission",
              resource: "repo",
              collection: ["com.example.post", "com.example.like"]
            }
          ]
        } as unknown as OtherSet
      ]
    ]);
    const poster = holding([], [], ["com.example.post"]);

    expect(narrow(admin, ["atproto", scope], sets)).toEqual(["atproto", scope]);
    expect(narrow(poster, ["atproto", scope], sets)).toEqual([
      "atproto",
      "repo:com.example.post"
    ]);
    expect(narrow(member, ["atproto", scope], sets)).toEqual(["atproto"]);
  });

  // An app built for accounts' spaces, as the chat app Colibri is, asks for them through its own permission set: were its space parts dropped, a group signed in to it could make no space and post in none, as the reference host found (v0.14.0).
  it("gives another app's set its space parts as far as the roles reach, each judged as the same scope asked for alone", () => {
    const scope = "include:social.colibri.permissionAccount";
    const sets = new Map<string, OtherSet>([
      [
        scope,
        {
          type: "permission-set",
          permissions: [
            {
              type: "permission",
              resource: "space",
              spaceType: "social.colibri.channel",
              collection: ["social.colibri.message"],
              action: ["read", "create"]
            },
            {
              type: "permission",
              resource: "space",
              spaceType: "social.colibri.channel",
              manage: ["create"]
            },
            {
              type: "permission",
              resource: "space",
              spaceType: "social.colibri.channel",
              action: ["read"]
            }
          ]
        } as unknown as OtherSet
      ]
    ]);
    // Roles that make spaces and write any collection of the group's spaces across it, as the admin role every group starts with does: the whole set, though the group has no channel yet.
    const founder = holding(
      ["space.create"],
      [],
      [],
      [],
      ["space:*?collection=*", "space:*?manage=create&manage=delete"]
    );

    expect(narrow(founder, ["atproto", scope], sets)).toEqual([
      "atproto",
      scope
    ]);
    // A plain member writes nowhere and makes nothing: only the part that reads, which each credential asks of the space again.
    expect(narrow(member, ["atproto", scope], sets)).toEqual([
      "atproto",
      "space:social.colibri.channel?action=read"
    ]);
  });

  it("gives a scope that writes in a space of a type the group has none of yet only to roles whose own permissions across the group hold it", () => {
    const asked = [
      "atproto",
      "space:com.example.forum?collection=com.example.post&action=create",
      "space:com.example.forum?action=read",
      "blob:image/*"
    ];
    const writer = holding([], [], [], [], ["space:*?collection=*"]);
    const labeller = holding(
      [],
      [],
      [],
      [],
      ["space:*?collection=com.atproto.label.record"]
    );

    expect(narrow(writer, asked, none)).toEqual(asked);
    expect(narrow(labeller, asked, none)).toEqual([
      "atproto",
      "space:com.example.forum?action=read"
    ]);
  });
});
