import { describe, expect, it } from "vite-plus/test";
import {
  concrete,
  covers,
  expanded,
  Permissions,
  scopesOf,
  setOf
} from "../scopes";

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
