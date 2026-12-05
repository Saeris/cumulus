import { membersSpace as members, type Account } from "@saeris/terrarium";
import * as TID from "@atcute/tid";
import * as v from "valibot";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import { lexicons } from "../lexicons";
import { serviceJwt } from "../notices";
import type { Write } from "../repo/records";
import type { Answer } from "../xrpc";
import {
  createGroup,
  HANDLE_DOMAIN,
  ownIdentity,
  SERVICE_DID,
  serviceAuth,
  startSandbox,
  subscribe,
  type Sandbox
} from "./sandbox";
import { confirm, eventually } from "./spec/groups";

/**
 * A group's members are who its records say they are, and what each may do is what their roles grant: these read and change a group as its people's apps do, over the network, with service auth from each person's own PDS, and check every answer against the lexicons. The shapes asserted are the reference host's, as it answered the same calls (0.8.0, run beside this slice).
 */

let sandbox: Sandbox;
let alice: Account;
let bob: Account;
let carol: Account;
let dave: Account;
let erin: Account;

/** The output schema of `nsid`, as its lexicon describes it: none for a method that declares no output. */
const output = (nsid: string): v.GenericSchema | undefined => {
  const def = lexicons[nsid]?.["main"];

  if (def?.kind !== "definition") {
    throw new Error(`no method lexicon for ${nsid}`);
  }

  return "output" in def ? def.output?.schema : undefined;
};

/** Each answer, checked against its method's lexicon: where it isn't what the lexicon says, which issues. */
const issues = (nsid: string, body: unknown): string[] => {
  const schema = output(nsid);

  // A method that declares no output answers an empty object, as the reference does.
  if (schema === undefined) {
    return JSON.stringify(body) === "{}"
      ? []
      : ["an answer where none is declared"];
  }

  return (v.safeParse(schema, body).issues ?? []).map(
    (issue) => `${v.getDotPath(issue) ?? ""}: ${issue.message}`
  );
};

/** A record of the group's, checked against its lexicon. */
const recordIssues = (collection: string, record: unknown): string[] => {
  const schema = lexicons[collection]?.["main"];

  if (schema?.kind !== "schema") {
    throw new Error(`no record lexicon for ${collection}`);
  }

  return (v.safeParse(schema, record).issues ?? []).map(
    (issue) => issue.message
  );
};

/** `lxm` asked as `who` (or no one), by GET with `params` or POST with `body`; its status and body, checked against the lexicon when it answers 200. */
const ask = async (
  who: Account | undefined,
  lxm: string,
  { params, body }: { params?: Record<string, string>; body?: unknown }
): Promise<{ status: number; body: Record<string, unknown> }> => {
  const headers: Record<string, string> =
    who === undefined
      ? {}
      : { authorization: `Bearer ${await serviceAuth(sandbox, who, lxm)}` };
  const response =
    body === undefined
      ? await sandbox.fetch(
          `/xrpc/${lxm}?${new URLSearchParams(params).toString()}`,
          { headers }
        )
      : await sandbox.fetch(`/xrpc/${lxm}`, {
          method: "POST",
          headers: { ...headers, "content-type": "application/json" },
          body: JSON.stringify(body)
        });
  const text = await response.text();
  // A procedure whose lexicon declares no output answers nothing: read as `{}`, as `asGroup` reads it.
  const answer =
    text === "" ? {} : (JSON.parse(text) as Record<string, unknown>);

  if (response.status === 200 && text !== "") {
    expect(issues(lxm, answer)).toEqual([]);
  }

  return { status: response.status, body: answer };
};

const refusal = (
  error: string,
  message?: string
): { status: number; body: Record<string, unknown> } => ({
  status: error === "Forbidden" ? 403 : error === "AuthMissing" ? 401 : 400,
  body:
    message === undefined
      ? { error, message: expect.any(String) }
      : { error, message }
});

const meta = (group: string): string => `at:space/${group}/org.atgrp.meta/self`;

/** A group made by `founder`, its DID. */
const made = async (
  founder: Account,
  input: Record<string, unknown>
): Promise<string> => {
  const response = await createGroup(sandbox, founder, input);

  if (!response.ok) {
    throw new Error(await response.text());
  }

  return (await response.json<{ did: string }>()).did;
};

/** Writes as `group` in `space`, as `member` may: the writes as made, or the refusal. */
const writeAs = async (
  group: string,
  member: Account,
  space: string,
  writes: Write[]
): Promise<Answer<unknown[]>> =>
  sandbox.call("GROUP", group, "writeAs", member.did, space, writes);

/** A write that puts a record. */
type Put = Extract<Write, { value: unknown }>;

const membership = (did: string, ...roles: string[]): Put => ({
  action: "create",
  collection: "org.atgrp.membership",
  rkey: did,
  value: {
    $type: "org.atgrp.membership",
    roles,
    createdAt: "2026-12-02T00:00:00.000Z"
  }
});

/** An update of the group's about record. */
const aboutUpdate = (value: Record<string, unknown>): Write => ({
  action: "update",
  collection: "org.atgrp.about",
  rkey: "self",
  value: { $type: "org.atgrp.about", ...value }
});

const record = async (
  group: string,
  space: string,
  collection: string,
  rkey: string
): Promise<unknown> =>
  sandbox.call("GROUP", group, "spaceRecord", space, collection, rkey);

describe("a group's members and roles", () => {
  beforeAll(async () => {
    sandbox = await startSandbox({
      accounts: ["alice", "bob", "carol", "dave", "erin"]
    });
    alice = sandbox.accounts["alice"]!;
    bob = sandbox.accounts["bob"]!;
    carol = sandbox.accounts["carol"]!;
    dave = sandbox.accounts["dave"]!;
    erin = sandbox.accounts["erin"]!;
  }, 180_000);

  afterAll(async () => {
    await sandbox.dispose();
  });

  describe("a group made with stewards", () => {
    let riders: string;

    beforeAll(async () => {
      riders = await made(alice, {
        handle: `riders${HANDLE_DOMAIN}`,
        displayName: "Riders",
        description: "Bikes",
        stewards: [{ did: bob.did }, { did: alice.did }],
        joinPolicy: "approval"
      });
    }, 60_000);

    it("holds what the reference's groups hold from their first day, each record as its lexicon describes it", async () => {
      const about = await record(
        riders,
        meta(riders),
        "org.atgrp.about",
        "self"
      );
      const config = await record(
        riders,
        meta(riders),
        "org.atgrp.config",
        "self"
      );
      const admin = await record(
        riders,
        members(riders),
        "org.atgrp.role",
        "admin"
      );
      const member = await record(
        riders,
        members(riders),
        "org.atgrp.role",
        "member"
      );
      const labeler = await record(
        riders,
        members(riders),
        "org.atgrp.labeler",
        "self"
      );

      expect(about).toEqual({
        $type: "org.atgrp.about",
        displayName: "Riders",
        description: "Bikes"
      });
      expect(config).toEqual({
        $type: "org.atgrp.config",
        joinPolicy: "approval"
      });
      // Its founders run everything: every action, every role theirs to give, and moving the group by the standard account migration flow.
      expect(admin).toEqual({
        $type: "org.atgrp.role",
        displayName: "Admin",
        description: "Runs the group.",
        permissions: [
          "include:org.atgrp.authManageAdmin",
          "space:*?collection=com.atproto.label.record",
          "space:*?manage=update",
          "space:*?manage=create&manage=delete",
          "space:*?collection=*",
          "repo:*",
          "identity:*",
          "account:status?action=manage"
        ],
        canAssign: ["*"]
      });
      expect(member).toEqual({
        $type: "org.atgrp.role",
        displayName: "Member",
        default: true
      });
      expect(labeler).toMatchObject({
        $type: "org.atgrp.labeler",
        policies: { labelValues: ["!hide", "!takedown"] },
        subjectTypes: ["account", "record"]
      });

      for (const [collection, value] of [
        ["org.atgrp.about", about],
        ["org.atgrp.config", config],
        ["org.atgrp.role", admin],
        ["org.atgrp.role", member],
        ["org.atgrp.labeler", labeler]
      ] as const) {
        expect(recordIssues(collection, value)).toEqual([]);
      }
    });

    it("gives each steward, its founder first, the admin and member roles, once each", async () => {
      for (const steward of [alice, bob]) {
        // oxlint-disable-next-line eslint/no-await-in-loop -- each in turn
        const held = await record(
          riders,
          members(riders),
          "org.atgrp.membership",
          steward.did
        );

        expect(held).toMatchObject({
          $type: "org.atgrp.membership",
          roles: ["admin", "member"]
        });
        expect(recordIssues("org.atgrp.membership", held)).toEqual([]);
      }

      const listed = await ask(alice, "org.atgrp.internal.listMembers", {
        params: { group: riders }
      });

      // In the order of their DIDs, each named by their DID document; neither has confirmed yet, which alice, who may change memberships, is shown.
      expect(listed.body).toEqual({
        members: [alice, bob]
          .toSorted((a, b) => (a.did < b.did ? -1 : 1))
          .map(({ did, handle }) => ({
            actor: { did, handle },
            roles: [{ role: "admin" }, { role: "member" }],
            accepted: false
          }))
      });
    });

    it("publishes each space's policy in it, so its members may read who may do what", async () => {
      await expect(
        record(riders, meta(riders), "com.atproto.space.policy", "self")
      ).resolves.toEqual({
        $type: "com.atproto.space.policy",
        policy: {
          $type: "org.atgrp.policy",
          grants: [
            { role: "member", read: true },
            { role: "admin", read: true }
          ],
          publicRead: true
        }
      });
      // Its members read the members space, and write their confirmations there.
      await expect(
        record(riders, members(riders), "com.atproto.space.policy", "self")
      ).resolves.toEqual({
        $type: "com.atproto.space.policy",
        policy: {
          $type: "org.atgrp.policy",
          grants: [{ role: "member", read: true, write: true }]
        }
      });
    });

    it("shows its admins everything they may do, as the reference's getGroup does", async () => {
      const { status, body } = await ask(alice, "org.atgrp.internal.getGroup", {
        params: { group: riders }
      });
      const everything = [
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
      ];

      expect(status).toBe(200);
      expect(body).toEqual({
        group: {
          did: riders,
          handle: `riders${HANDLE_DOMAIN}`,
          address: `riders${HANDLE_DOMAIN}`,
          meta: meta(riders),
          members: members(riders),
          displayName: "Riders",
          description: "Bikes",
          joinPolicy: "approval",
          rules: [],
          labels: [],
          // Its roster: its two stewards have memberships, and neither has confirmed yet.
          memberCount: 0,
          viewer: {
            member: true,
            roles: [{ role: "admin" }, { role: "member" }],
            actions: everything,
            accepted: false,
            grantable: [
              "rpc:org.atgrp.mod.querySubjects?aud=*",
              "rpc:org.atgrp.mod.updateSubject?aud=*",
              "space:*?collection=com.atproto.label.record",
              "space:org.atgrp.inbox?authority=*&skey=self&collection=org.atgrp.invite&action=read_self&action=create&action=update&action=delete",
              "space:org.atgrp.members?skey=self&collection=org.atgrp.membership&action=create",
              "space:org.atgrp.members?skey=self&collection=org.atgrp.membership&action=delete",
              "space:org.atgrp.members?skey=self&collection=org.atgrp.membership&action=update",
              "space:*?manage=create",
              "space:*?manage=update",
              "space:*?manage=delete",
              "include:org.atgrp.authManageAdmin",
              "include:org.atgrp.authManageBasic",
              "include:org.atgrp.authManageMembers",
              "include:org.atgrp.authModerate"
            ].map((scope) => ({ scope })),
            labelSpaces: [{ space: members(riders) }, { space: meta(riders) }]
          }
        },
        roles: [
          { key: "admin", name: "Admin", description: "Runs the group." },
          { key: "member", name: "Member", default: true }
        ],
        bindings: [
          {
            role: "admin",
            actions: everything,
            canAssign: [{ role: "*" }],
            repoCollections: [{ collection: "*" }],
            permissions: [
              {
                scope: "include:org.atgrp.authManageAdmin",
                actions: [
                  "admit",
                  "eject",
                  "group.configure",
                  "invite",
                  "mod.read",
                  "mod.resolve",
                  "role.assign"
                ]
              },
              {
                scope: "space:*?collection=com.atproto.label.record",
                actions: ["label"]
              },
              { scope: "space:*?manage=update", actions: ["space.configure"] },
              {
                scope: "space:*?manage=create&manage=delete",
                actions: ["space.create", "space.delete"]
              },
              {
                scope: "space:*?collection=*",
                actions: ["admit", "eject", "label", "role.assign"]
              },
              { scope: "repo:*", actions: [] },
              { scope: "identity:*", actions: [] },
              { scope: "account:status?action=manage", actions: [] }
            ]
          },
          {
            role: "member",
            actions: [],
            canAssign: [],
            repoCollections: [],
            permissions: []
          }
        ],
        spaces: [
          {
            uri: meta(riders),
            spaceType: "org.atgrp.meta",
            policy: {
              $type: "org.atgrp.policy",
              grants: [
                { role: "member", read: true },
                { role: "admin", read: true }
              ],
              publicRead: true
            }
          },
          {
            uri: members(riders),
            spaceType: "org.atgrp.members",
            policy: {
              $type: "org.atgrp.policy",
              grants: [{ role: "member", read: true, write: true }]
            }
          }
        ],
        joinRequests: []
      });
    });

    it("shows someone not in it its face alone, and no one signed in its name alone", async () => {
      await expect(
        ask(carol, "org.atgrp.internal.getGroup", { params: { group: riders } })
      ).resolves.toEqual({
        status: 200,
        body: {
          group: {
            did: riders,
            handle: `riders${HANDLE_DOMAIN}`,
            address: `riders${HANDLE_DOMAIN}`,
            meta: meta(riders),
            members: members(riders),
            displayName: "Riders",
            description: "Bikes",
            joinPolicy: "approval",
            viewer: { member: false, roles: [], actions: [] }
          }
        }
      });
      await expect(
        ask(undefined, "org.atgrp.internal.getGroup", {
          params: { group: riders }
        })
      ).resolves.toEqual({
        status: 200,
        body: { group: { did: riders, handle: `riders${HANDLE_DOMAIN}` } }
      });
    });

    it("lists its members to whoever reads its members space, a page at a time, and to nobody else", async () => {
      const [first, second] = [alice, bob].toSorted((a, b) =>
        a.did < b.did ? -1 : 1
      );
      const page = await ask(alice, "org.atgrp.internal.listMembers", {
        params: { group: riders, limit: "1" }
      });

      expect(page.body).toEqual({
        members: [
          {
            actor: { did: first!.did, handle: first!.handle },
            roles: [{ role: "admin" }, { role: "member" }],
            accepted: false
          }
        ],
        cursor: first!.did
      });
      await expect(
        ask(alice, "org.atgrp.internal.listMembers", {
          params: { group: riders, cursor: first!.did }
        })
      ).resolves.toMatchObject({
        body: { members: [{ actor: { did: second!.did } }] }
      });
      await expect(
        ask(alice, "org.atgrp.internal.listMembers", {
          params: { group: riders, q: bob.handle.toUpperCase() }
        })
      ).resolves.toMatchObject({
        body: { members: [{ actor: { did: bob.did } }] }
      });
      await expect(
        ask(carol, "org.atgrp.internal.listMembers", {
          params: { group: riders }
        })
      ).resolves.toEqual(
        refusal(
          "Forbidden",
          "only those who may read its members space see them"
        )
      );
      await expect(
        ask(undefined, "org.atgrp.internal.listMembers", {
          params: { group: riders }
        })
      ).resolves.toEqual(refusal("AuthMissing", "service auth is required"));
    });

    it("refuses parameters its lexicon doesn't describe, and a group that isn't here", async () => {
      await expect(
        ask(alice, "org.atgrp.internal.getGroup", { params: {} })
      ).resolves.toEqual(
        refusal(
          "InvalidRequest",
          'Error: Params must have the property "group"'
        )
      );
      await expect(
        ask(alice, "org.atgrp.internal.listMembers", {
          params: { group: riders, limit: "500" }
        })
      ).resolves.toMatchObject(refusal("InvalidRequest"));
      await expect(
        ask(alice, "org.atgrp.internal.getGroup", {
          params: { group: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa" }
        })
      ).resolves.toEqual(refusal("GroupNotFound", "no such group here"));
    });
  });

  describe("a group half made", () => {
    it("is undone: its DID ended, its account gone, its handle free again", async () => {
      const subscription = await subscribe(sandbox);
      // A steward whose DID is too long to be a record's key: the founder's account is made, its set-up isn't.
      const response = await createGroup(sandbox, alice, {
        handle: `undone${HANDLE_DOMAIN}`,
        displayName: "Undone",
        stewards: [{ did: `did:web:${"a".repeat(600)}.com` }]
      });
      const refused = await response.json<{ error: string; message: string }>();

      expect(response.status).toBe(400);
      expect(refused.error).toBe("InvalidRequest");
      expect(refused.message).toMatch(/is not a record's path$/u);

      // Its events: its identity, its account, its first commit, then its account deleted.
      const frames = [];

      for (let index = 0; index < 4; index++) {
        // oxlint-disable-next-line eslint/no-await-in-loop -- in order
        frames.push(await subscription.next());
      }

      subscription.close();

      const undone = String(frames[0]?.body["did"]);

      expect(frames.map(({ header }) => header.t)).toEqual([
        "#identity",
        "#account",
        "#commit",
        "#account"
      ]);
      expect(frames[3]?.body).toMatchObject({
        did: undone,
        active: false,
        status: "deleted"
      });

      // Ended in the directory with the host's key.
      const log = await (
        await sandbox.terrarium.fetch(
          new Request(`https://plc.directory/${undone}/log`)
        )
      ).json<{ type: string }[]>();

      expect(log.at(-1)?.type).toBe("plc_tombstone");

      // Gone from the host.
      for (const nsid of [
        "com.atproto.sync.getRepoStatus",
        "com.atproto.repo.describeRepo"
      ]) {
        // oxlint-disable-next-line eslint/no-await-in-loop -- each in turn
        const read = await sandbox.fetch(
          `/xrpc/${nsid}?${new URLSearchParams({ did: undone, repo: undone }).toString()}`
        );

        expect(read.status).toBe(400);
        // oxlint-disable-next-line eslint/no-await-in-loop -- each in turn
        await expect(read.json()).resolves.toMatchObject({
          error: "RepoNotFound"
        });
      }

      // And its handle is anyone's again.
      const again = await made(alice, {
        handle: `undone${HANDLE_DOMAIN}`,
        displayName: "Undone"
      });

      expect(again).not.toBe(undone);
    });
  });

  describe("joining", () => {
    let approval: string;
    let open: string;
    let closed: string;

    beforeAll(async () => {
      approval = await made(alice, {
        handle: `approval${HANDLE_DOMAIN}`,
        displayName: "Approval"
      });
      open = await made(alice, {
        handle: `open${HANDLE_DOMAIN}`,
        displayName: "Open",
        joinPolicy: "open"
      });
      closed = await made(alice, {
        handle: `closed${HANDLE_DOMAIN}`,
        displayName: "Closed",
        joinPolicy: "invite"
      });
    }, 60_000);

    it("a group that approves its members queues a request, and answers it again as it was", async () => {
      const asked = await ask(carol, "org.atgrp.requestJoin", {
        body: { group: approval, message: "hi" }
      });

      expect(asked).toEqual({
        status: 200,
        body: {
          status: "pending",
          request: {
            member: carol.did,
            createdAt: expect.stringMatching(/Z$/u),
            message: "hi"
          }
        }
      });
      // Asking again changes nothing: the same request, its first message.
      await expect(
        ask(carol, "org.atgrp.requestJoin", {
          body: { group: approval, message: "other" }
        })
      ).resolves.toEqual(asked);
      await expect(
        ask(carol, "org.atgrp.internal.getJoinRequest", {
          params: { group: approval }
        })
      ).resolves.toEqual({
        status: 200,
        body: { request: asked.body["request"] }
      });
      // The asker sees their own request; an admin sees the queue, each asker named.
      await expect(
        ask(carol, "org.atgrp.internal.getGroup", {
          params: { group: approval }
        })
      ).resolves.toMatchObject({
        body: {
          group: { viewer: { member: false, request: asked.body["request"] } }
        }
      });
      await expect(
        ask(alice, "org.atgrp.internal.getGroup", {
          params: { group: approval }
        })
      ).resolves.toMatchObject({
        body: {
          joinRequests: [
            {
              ...(asked.body["request"] as object),
              actor: { did: carol.did, handle: carol.handle }
            }
          ]
        }
      });
      await expect(
        ask(alice, "org.atgrp.listJoinRequests", {
          params: { group: approval }
        })
      ).resolves.toEqual({
        status: 200,
        body: { requests: [asked.body["request"]] }
      });
    });

    it("lets only one who may admit see or turn down the queue, and a request turned down looks like none made", async () => {
      await expect(
        ask(carol, "org.atgrp.listJoinRequests", {
          params: { group: approval }
        })
      ).resolves.toEqual(refusal("Forbidden", "missing admit"));
      await expect(
        ask(alice, "org.atgrp.listJoinRequests", { params: {} })
      ).resolves.toEqual(refusal("InvalidRequest", "group is required"));
      await expect(
        ask(carol, "org.atgrp.denyJoinRequest", {
          body: { group: approval, member: carol.did }
        })
      ).resolves.toEqual(refusal("Forbidden", "missing admit"));
      await expect(
        ask(alice, "org.atgrp.denyJoinRequest", {
          body: { group: approval, member: carol.did }
        })
      ).resolves.toEqual({ status: 200, body: {} });
      await expect(
        ask(alice, "org.atgrp.denyJoinRequest", {
          body: { group: approval, member: carol.did }
        })
      ).resolves.toEqual(
        refusal("JoinRequestNotFound", "no request from them is waiting")
      );
      // Nothing tells the asker they were turned down: they may ask again.
      await expect(
        ask(carol, "org.atgrp.internal.getJoinRequest", {
          params: { group: approval }
        })
      ).resolves.toEqual({ status: 200, body: {} });
      await expect(
        ask(carol, "org.atgrp.cancelJoinRequest", { body: { group: approval } })
      ).resolves.toEqual(
        refusal("JoinRequestNotFound", "no request from them is waiting")
      );
      await expect(
        ask(carol, "org.atgrp.requestJoin", { body: { group: approval } })
      ).resolves.toMatchObject({ body: { status: "pending" } });
      await expect(
        ask(carol, "org.atgrp.cancelJoinRequest", { body: { group: approval } })
      ).resolves.toEqual({ status: 200, body: {} });
      await expect(
        ask(alice, "org.atgrp.listJoinRequests", {
          params: { group: approval }
        })
      ).resolves.toEqual({ status: 200, body: { requests: [] } });
    });

    it("a group open to all lets them in at once, as members, and answers again with that membership", async () => {
      const joined = await ask(dave, "org.atgrp.requestJoin", {
        body: { group: open }
      });

      expect(joined).toEqual({
        status: 200,
        body: {
          status: "admitted",
          membership: {
            uri: `${members(open)}/${open}/org.atgrp.membership/${dave.did}`,
            cid: expect.stringMatching(/^bafyrei/u)
          }
        }
      });
      await expect(
        ask(dave, "org.atgrp.requestJoin", { body: { group: open } })
      ).resolves.toEqual(joined);
      await expect(
        record(open, members(open), "org.atgrp.membership", dave.did)
      ).resolves.toMatchObject({ roles: ["member"] });
      await expect(
        ask(dave, "org.atgrp.internal.getGroup", { params: { group: open } })
      ).resolves.toMatchObject({
        body: {
          group: {
            // A member, not yet in its roster: neither he nor its founder has confirmed.
            memberCount: 0,
            viewer: {
              member: true,
              roles: [{ role: "member" }],
              actions: [],
              accepted: false,
              grantable: [],
              labelSpaces: []
            }
          }
        }
      });
    });

    it("a group that joins by invite takes nobody without one, and no invite is anyone's yet", async () => {
      await expect(
        ask(erin, "org.atgrp.requestJoin", { body: { group: closed } })
      ).resolves.toEqual(refusal("JoinClosed", "this group joins by invite"));
      await expect(
        ask(erin, "org.atgrp.requestJoin", {
          body: {
            group: closed,
            invite: `at://${alice.did}/org.atgrp.invite/abc`
          }
        })
      ).resolves.toEqual(
        refusal(
          "InvalidInvite",
          "that invite is not one from this group to you, waiting"
        )
      );
    });

    it("answers a member asking with their membership, and someone asking of no group here that it isn't", async () => {
      await expect(
        ask(alice, "org.atgrp.requestJoin", { body: { group: approval } })
      ).resolves.toMatchObject({ body: { status: "admitted" } });
      await expect(
        ask(erin, "org.atgrp.requestJoin", {
          body: { group: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa" }
        })
      ).resolves.toEqual(refusal("GroupNotFound", "no such group here"));
      await expect(
        ask(undefined, "org.atgrp.requestJoin", { body: { group: approval } })
      ).resolves.toEqual(refusal("AuthMissing", "service auth is required"));
    });

    it("leaving takes a member out, but never the last who could run the group", async () => {
      await expect(
        ask(carol, "org.atgrp.leaveGroup", { body: { group: open } })
      ).resolves.toEqual(refusal("NotAMember", "you are not a member"));
      await expect(
        ask(alice, "org.atgrp.leaveGroup", { body: { group: open } })
      ).resolves.toEqual(
        refusal(
          "LastConfigurer",
          "You're the group's only admin. Make someone else an admin first."
        )
      );

      const joined = await ask(erin, "org.atgrp.requestJoin", {
        body: { group: open }
      });

      expect(joined.body["status"]).toBe("admitted");
      await expect(
        ask(erin, "org.atgrp.leaveGroup", { body: { group: open } })
      ).resolves.toEqual({ status: 200, body: {} });
      await expect(
        record(open, members(open), "org.atgrp.membership", erin.did)
      ).resolves.toBeNull();
    });
  });

  describe("writing as the group", () => {
    let crew: string;

    beforeAll(async () => {
      crew = await made(alice, {
        handle: `crew${HANDLE_DOMAIN}`,
        displayName: "Crew",
        stewards: [{ did: bob.did }]
      });
    }, 60_000);

    it("admits only one who asked, with roles the group has", async () => {
      await expect(
        writeAs(crew, alice, members(crew), [membership(carol.did, "member")])
      ).resolves.toEqual({
        refused: {
          status: 400,
          error: "JoinRequestNotFound",
          message: `${carol.did} has not asked to join: a membership admits one who has`
        }
      });
      await ask(carol, "org.atgrp.requestJoin", { body: { group: crew } });
      await expect(
        writeAs(crew, alice, members(crew), [
          membership(carol.did, "member", "nope")
        ])
      ).resolves.toEqual({
        refused: {
          status: 400,
          error: "InvalidRequest",
          message: 'no such roles: ["nope"]'
        }
      });
      await expect(
        writeAs(crew, alice, members(crew), [membership(carol.did, "member")])
      ).resolves.toEqual({ value: [membership(carol.did, "member")] });
      // Admitted, their request is decided.
      await expect(
        ask(carol, "org.atgrp.internal.getJoinRequest", {
          params: { group: crew }
        })
      ).resolves.toEqual({ status: 200, body: {} });
    });

    it("changes roles only as the writer's roles may give them, and never removes the last admin", async () => {
      const mod: Write = {
        action: "create",
        collection: "org.atgrp.role",
        rkey: "mod",
        value: {
          $type: "org.atgrp.role",
          displayName: "Mod",
          permissions: ["include:org.atgrp.authManageMembers"],
          canAssign: ["member"]
        }
      };

      await expect(
        writeAs(crew, alice, members(crew), [mod])
      ).resolves.toHaveProperty("value");
      await expect(
        writeAs(crew, alice, members(crew), [
          { ...membership(carol.did, "member", "mod"), action: "update" }
        ])
      ).resolves.toHaveProperty("value");
      await expect(
        ask(carol, "org.atgrp.internal.getGroup", { params: { group: crew } })
      ).resolves.toMatchObject({
        body: {
          group: {
            viewer: {
              roles: [{ role: "member" }, { role: "mod" }],
              actions: ["admit", "eject", "invite", "role.assign"]
            }
          }
        }
      });
      // Carol may give and take `member` alone: not Bob's admin.
      await expect(
        writeAs(crew, carol, members(crew), [
          { ...membership(bob.did, "member"), action: "update" }
        ])
      ).resolves.toEqual({
        refused: {
          status: 400,
          error: "NotAssignable",
          message: 'not yours to give or take: ["admin"]'
        }
      });
      // Nor write roles at all: her roles write memberships alone.
      await expect(
        writeAs(crew, carol, members(crew), [{ ...mod, rkey: "helper" }])
      ).resolves.toEqual({
        refused: {
          status: 403,
          error: "Forbidden",
          message: `${carol.did} may not write org.atgrp.role as the group`
        }
      });
      await expect(
        writeAs(crew, alice, members(crew), [
          { ...membership(bob.did, "member"), action: "update" }
        ])
      ).resolves.toHaveProperty("value");
      await expect(
        writeAs(crew, alice, members(crew), [
          { ...membership(alice.did, "member"), action: "update" }
        ])
      ).resolves.toEqual({
        refused: {
          status: 400,
          error: "LastConfigurer",
          message:
            "That would leave the group with no admin. Make someone else an admin first."
        }
      });
      await expect(
        writeAs(crew, alice, members(crew), [
          {
            action: "delete",
            collection: "org.atgrp.membership",
            rkey: alice.did
          }
        ])
      ).resolves.toMatchObject({ refused: { error: "LastConfigurer" } });
    });

    it("keeps what the host keeps, as the reference keeps it", async () => {
      await expect(
        writeAs(crew, alice, meta(crew), [aboutUpdate({ displayName: "  " })])
      ).resolves.toMatchObject({
        refused: { message: "displayName is required" }
      });
      await expect(
        writeAs(crew, alice, meta(crew), [
          aboutUpdate({ displayName: "Crew", website: "ftp://x" })
        ])
      ).resolves.toMatchObject({
        refused: { message: "website is an http or https address" }
      });
      await expect(
        writeAs(crew, alice, meta(crew), [
          { action: "delete", collection: "org.atgrp.about", rkey: "self" }
        ])
      ).resolves.toMatchObject({
        refused: { message: "the group keeps its org.atgrp.about" }
      });
      await expect(
        writeAs(crew, alice, members(crew), [
          {
            action: "update",
            collection: "com.atproto.space.policy",
            rkey: "self",
            value: { $type: "com.atproto.space.policy", policy: {} }
          }
        ])
      ).resolves.toMatchObject({
        refused: { status: 403, error: "Forbidden" }
      });
      // What its lexicon doesn't describe, it doesn't keep.
      await expect(
        writeAs(crew, alice, members(crew), [
          {
            action: "create",
            collection: "org.atgrp.role",
            rkey: "helper",
            value: { $type: "org.atgrp.role", displayName: 5 }
          }
        ])
      ).resolves.toMatchObject({
        refused: {
          error: "InvalidRequest",
          message: expect.stringMatching(/^Record\/displayName /u)
        }
      });
      await expect(
        writeAs(crew, alice, members(crew), [
          {
            action: "create",
            collection: "org.atgrp.rule",
            rkey: TID.now(),
            value: {
              $type: "org.atgrp.rule",
              title: "Be kind",
              text: "Always",
              createdAt: "2026-12-01T00:00:00.000Z"
            }
          }
        ])
      ).resolves.toHaveProperty("value");
      await expect(
        ask(alice, "org.atgrp.internal.getGroup", { params: { group: crew } })
      ).resolves.toMatchObject({
        body: {
          group: {
            rules: [
              {
                title: "Be kind",
                text: "Always",
                createdAt: "2026-12-01T00:00:00.000Z"
              }
            ]
          }
        }
      });
    });

    it("puts someone ejected out of the group, its index of members and its writer sets", async () => {
      await expect(
        ask(carol, "org.atgrp.internal.getActorGroups", {
          params: { actor: carol.did }
        })
      ).resolves.toMatchObject({ body: { groups: [{ did: crew }] } });
      await expect(
        writeAs(crew, alice, members(crew), [
          {
            action: "delete",
            collection: "org.atgrp.membership",
            rkey: carol.did
          }
        ])
      ).resolves.toEqual({
        value: [
          {
            action: "delete",
            collection: "org.atgrp.membership",
            rkey: carol.did
          }
        ]
      });
      await expect(
        ask(carol, "org.atgrp.internal.getActorGroups", {
          params: { actor: carol.did }
        })
      ).resolves.toEqual({ status: 200, body: { groups: [] } });
      await expect(
        ask(carol, "org.atgrp.internal.getGroup", { params: { group: crew } })
      ).resolves.toMatchObject({
        body: { group: { viewer: { member: false, roles: [] } } }
      });
    });
  });

  describe("the groups someone is in", () => {
    let first: string;
    let second: string;

    beforeAll(async () => {
      first = await made(bob, {
        handle: `first${HANDLE_DOMAIN}`,
        displayName: "First",
        joinPolicy: "open"
      });
      second = await made(bob, {
        handle: `second${HANDLE_DOMAIN}`,
        displayName: "Second",
        joinPolicy: "open"
      });
      await ask(erin, "org.atgrp.requestJoin", { body: { group: first } });
      await ask(erin, "org.atgrp.requestJoin", { body: { group: second } });
    }, 60_000);

    it("are all theirs to them, and to anyone else only those they share, by DID", async () => {
      const shared = [first, second].toSorted();
      const roster = async (group: string): Promise<unknown> =>
        (
          (
            await ask(erin, "org.atgrp.internal.getActorGroups", {
              params: { actor: erin.did }
            })
          ).body["groups"] as { did: string; memberCount: unknown }[]
        ).find(({ did }) => did === group)?.memberCount;

      // Erin confirms her membership of the first at her own PDS; nobody has confirmed in the second, so its roster counts no one.
      expect((await confirm(sandbox, erin, first)).status).toBe(200);
      await expect(
        eventually(async () => (await roster(first)) === 1)
      ).resolves.toBe(true);

      const mine = await ask(erin, "org.atgrp.internal.getActorGroups", {
        params: { actor: erin.did }
      });

      expect(mine.body).toEqual({
        groups: shared.map((did) => ({
          did,
          handle:
            did === first ? `first${HANDLE_DOMAIN}` : `second${HANDLE_DOMAIN}`,
          address:
            did === first ? `first${HANDLE_DOMAIN}` : `second${HANDLE_DOMAIN}`,
          displayName: did === first ? "First" : "Second",
          memberCount: did === first ? 1 : 0
        }))
      });
      // Bob is in many groups; Erin sees only the two she is in too, by his handle as well as his DID.
      for (const actor of [bob.did, bob.handle]) {
        // oxlint-disable-next-line eslint/no-await-in-loop -- each in turn
        await expect(
          ask(erin, "org.atgrp.internal.getActorGroups", { params: { actor } })
        ).resolves.toEqual(mine);
      }

      await expect(
        ask(erin, "org.atgrp.internal.getActorGroups", {
          params: { actor: erin.did, limit: "1" }
        })
      ).resolves.toEqual({
        status: 200,
        body: {
          groups: (mine.body["groups"] as unknown[]).slice(0, 1),
          cursor: shared[0]
        }
      });
      await expect(
        ask(erin, "org.atgrp.internal.getActorGroups", {
          params: { actor: "nobody.invalid" }
        })
      ).resolves.toEqual(refusal("ActorNotFound", "no such actor"));
    });
  });

  describe("a member's own repo in the members space", () => {
    let club: string;

    beforeAll(async () => {
      club = await made(alice, {
        handle: `club${HANDLE_DOMAIN}`,
        displayName: "Club",
        joinPolicy: "open"
      });
      await ask(dave, "org.atgrp.requestJoin", { body: { group: club } });
    }, 60_000);

    /** Dave's standing in the club, as he sees it. */
    const accepted = async (): Promise<unknown> =>
      (
        (
          await ask(dave, "org.atgrp.internal.getGroup", {
            params: { group: club }
          })
        ).body["group"] as { viewer: { accepted?: boolean } }
      ).viewer.accepted;

    it("is accepted once their own PDS writes their confirmation there and tells the host", async () => {
      await expect(accepted()).resolves.toBe(false);

      const session = await (
        await sandbox.terrarium.fetch(
          new Request(
            `${dave.endpoint}/xrpc/com.atproto.server.createSession`,
            {
              method: "POST",
              headers: { "content-type": "application/json" },
              body: JSON.stringify({
                identifier: dave.did,
                password: dave.password
              })
            }
          )
        )
      ).json<{ accessJwt: string }>();
      const confirmed = await sandbox.terrarium.fetch(
        new Request(`${dave.endpoint}/xrpc/com.atproto.space.putRecord`, {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${session.accessJwt}`
          },
          body: JSON.stringify({
            repo: dave.did,
            space: members(club),
            collection: "org.atgrp.confirmation",
            rkey: "self",
            record: {
              $type: "org.atgrp.confirmation",
              createdAt: new Date().toISOString()
            }
          })
        })
      );

      expect(confirmed.status).toBe(200);
      // Dave's PDS told the host, by notifyRepoUpdate, as it wrote.
      await expect.poll(accepted, { timeout: 10_000 }).toBe(true);
    });

    /** notifyRepoUpdate as `who`'s PDS would send it, for `aud`. */
    const notify = async (
      who: Account,
      body: Record<string, unknown>,
      aud = `${club}#atproto_pds`
    ): Promise<{ status: number; body: unknown }> => {
      const token = await serviceAuth(
        sandbox,
        who,
        "com.atproto.space.notifyRepoUpdate",
        aud
      );
      const response = await sandbox.fetch(
        "/xrpc/com.atproto.space.notifyRepoUpdate",
        {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${token}`
          },
          body: JSON.stringify(body)
        }
      );

      const text = await response.text();

      return {
        status: response.status,
        body: text === "" ? {} : (JSON.parse(text) as unknown)
      };
    };
    const bytes = {
      $bytes: Buffer.alloc(32, 7).toString("base64").replace(/[=]+$/u, "")
    };

    it("is told only by its own repo's host, for the space's authority, of a space it may write in", async () => {
      const update = {
        space: members(club),
        repo: dave.did,
        repoRev: TID.now(),
        data: bytes
      };

      await expect(notify(dave, update, SERVICE_DID)).resolves.toEqual({
        status: 403,
        body: {
          error: "Forbidden",
          message: "notifyRepoUpdate is not for this space's authority"
        }
      });
      await expect(notify(erin, update)).resolves.toEqual({
        status: 403,
        body: {
          error: "Forbidden",
          message: "notifyRepoUpdate's issuer is not the repo"
        }
      });
      await expect(
        notify(erin, { ...update, repo: erin.did })
      ).resolves.toEqual({
        status: 403,
        body: {
          error: "Forbidden",
          message: "the repo may not write in this space"
        }
      });
      // The meta space lets nobody but the group write.
      await expect(
        notify(dave, { ...update, space: meta(club) })
      ).resolves.toMatchObject({ status: 403 });
      await expect(
        notify(dave, {
          ...update,
          space: `at:space/${club}/com.example.none/self`
        })
      ).resolves.toEqual({
        status: 400,
        body: { error: "SpaceNotFound", message: "space not found" }
      });
      await expect(
        notify(dave, {
          ...update,
          repoRev: TID.create((Date.now() + 3_600_000) * 1000, 0)
        })
      ).resolves.toEqual({
        status: 400,
        body: { error: "FutureRev", message: "repoRev is in the future" }
      });
      await expect(
        notify(dave, { ...update, repoRev: "nope" })
      ).resolves.toEqual({
        status: 400,
        body: { error: "InvalidRequest", message: "repoRev is a TID" }
      });
      await expect(notify(dave, { ...update, data: "x" })).resolves.toEqual({
        status: 400,
        body: { error: "InvalidRequest", message: "data is bytes" }
      });
      await expect(notify(dave, { ...update, space: "nope" })).resolves.toEqual(
        {
          status: 400,
          body: { error: "InvalidRequest", message: "not a space: nope" }
        }
      );

      // In the reference PDS's order: the token before the input, its issuer before its audience, and a revision too far ahead before whether the space was ever made.
      const unsigned = await sandbox.fetch(
        "/xrpc/com.atproto.space.notifyRepoUpdate",
        {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ ...update, space: "nope" })
        }
      );

      expect(unsigned.status).toBe(401);
      await expect(unsigned.json()).resolves.toMatchObject({
        error: "MissingJwt"
      });
      await expect(notify(erin, update, SERVICE_DID)).resolves.toMatchObject({
        status: 403,
        body: { message: "notifyRepoUpdate's issuer is not the repo" }
      });
      await expect(
        notify(dave, {
          ...update,
          space: `at:space/${club}/com.example.none/self`,
          repoRev: TID.create((Date.now() + 3_600_000) * 1000, 0)
        })
      ).resolves.toMatchObject({ status: 400, body: { error: "FutureRev" } });
    });

    it("is not accepted once their repo there is empty again, as the digest they last told says", async () => {
      // The digest of an empty repo: their confirmation deleted.
      const empty = { $bytes: "5aAKqZkayKXuMQmETYSlVYO9IFcq0//NQnkvPDaxg60" };

      await expect(
        notify(
          dave,
          {
            space: members(club),
            repo: dave.did,
            repoRev: TID.now(),
            data: empty
          },
          club
        )
      ).resolves.toEqual({ status: 200, body: {} });
      await expect(accepted()).resolves.toBe(false);
    });

    /**
     * Word of a write is the account's own to give: a token from a service of the account (its labeler, `did#atproto_labeler`) is not the account saying its repo was written, so it moves nothing in a space's writer set, as the reference PDS and group host refuse it. The methods a person calls for themselves take a service of theirs as them, as the reference group host takes it.
     */
    it("is told only by the account itself, not by a service of it, which joins as the account all the same", async () => {
      const own = await ownIdentity(sandbox);
      const labeler = `${own.did}#atproto_labeler`;
      const signed = async (iss: string, lxm: string, aud: string) =>
        `Bearer ${await serviceJwt(own.key, { iss, aud, lxm })}`;
      const notifying = async (iss: string): Promise<unknown> => {
        const lxm = "com.atproto.space.notifyRepoUpdate";
        const response = await sandbox.fetch(`/xrpc/${lxm}`, {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: await signed(iss, lxm, `${club}#atproto_pds`)
          },
          body: JSON.stringify({
            space: members(club),
            repo: own.did,
            repoRev: TID.now(),
            data: bytes
          })
        });

        const text = await response.text();

        return {
          status: response.status,
          body: text === "" ? {} : (JSON.parse(text) as unknown)
        };
      };
      const standing = async (): Promise<unknown> => {
        const lxm = "org.atgrp.internal.getGroup";
        const response = await sandbox.fetch(`/xrpc/${lxm}?group=${club}`, {
          headers: { authorization: await signed(own.did, lxm, SERVICE_DID) }
        });

        return (
          (await response.json<Record<string, unknown>>())["group"] as {
            viewer: { accepted?: boolean };
          }
        ).viewer.accepted;
      };

      expect(
        (
          await sandbox.fetch("/xrpc/org.atgrp.requestJoin", {
            method: "POST",
            headers: {
              "content-type": "application/json",
              authorization: await signed(
                labeler,
                "org.atgrp.requestJoin",
                SERVICE_DID
              )
            },
            body: JSON.stringify({ group: club })
          })
        ).status
      ).toBe(200);
      await expect(standing()).resolves.toBe(false);
      await expect(notifying(labeler)).resolves.toEqual({
        status: 403,
        body: {
          error: "Forbidden",
          message: "notifyRepoUpdate's issuer is not the repo"
        }
      });
      await expect(standing()).resolves.toBe(false);
      await expect(notifying(own.did)).resolves.toEqual({
        status: 200,
        body: {}
      });
      await expect(standing()).resolves.toBe(true);
    });
  });
});
