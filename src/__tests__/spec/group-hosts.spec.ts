// oxlint-disable vitest/valid-title -- each test is titled by the claim it verifies, from spec/claims.ts
import {
  getPublicKeyFromDidController,
  Secp256k1PublicKey
} from "@atcute/crypto";
import {
  getAtprotoVerificationMaterial,
  getPdsEndpoint,
  type DidDocument
} from "@atcute/identity";
import { verifyRecord } from "@atcute/repo";
import type { Account } from "@saeris/terrarium";
import * as v from "valibot";

import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import { chromium } from "playwright-core";
import { asGroup } from "../as-group";
import { consoleSignIn } from "../console-browser";
import { groupSession } from "../oauth-app";
import {
  CONSOLE_URL,
  HANDLE_DOMAIN,
  HOST_URL,
  SERVICE_DID,
  startSandbox,
  type Sandbox
} from "../sandbox";
import {
  admit,
  didDocument,
  makeGroup,
  membersOf,
  metaOf,
  query,
  writeOwn,
  type Group
} from "./groups";
import { mayRead, readerFor, readRecord, writers } from "./readers";
import { compiledWorking } from "./lexicons";
import { claim } from "./claim";

/**
 * "Group hosts": a host is to a group what a PDS is to a person. Apps and relays reach a group as they reach any account, so its identity, its public repo and the host's answers about it must be a PDS's, and the host must keep no one's repo but the groups'. It is also the authority and repo host of the group's spaces, giving credentials to read them as their policies allow.
 */

describe('the section "Group hosts"', () => {
  let sandbox: Sandbox;
  let group: Group;
  let doc: DidDocument;

  beforeAll(async () => {
    sandbox = await startSandbox({
      accounts: ["alice", "bob", "carol"],
      reference: ["dave"]
    });
    group = await makeGroup(sandbox, "alice", "riders");
    doc = await didDocument(sandbox, group.did);
    await admit(sandbox, sandbox.accounts["alice"]!, group.did, [
      sandbox.accounts["bob"]!
    ]);
  }, 120_000);

  afterAll(async () => {
    await sandbox.dispose();
  });

  it(claim("hosts.like-a-pds"), async () => {
    // The group's DID document names the host as its PDS, where apps and relays go for its repo.
    expect(getPdsEndpoint(doc)).toBe(HOST_URL);
    expect(doc.service).toContainEqual(
      expect.objectContaining({ type: "AtprotoPersonalDataServer" })
    );

    // And the host answers there as a PDS does, by atproto's lexicons.
    const server = await (
      await query(sandbox, "com.atproto.server.describeServer")
    ).json();
    const main = compiledWorking["com.atproto.server.describeServer"]?.["main"];

    expect(server).toMatchObject({
      did: SERVICE_DID,
      availableUserDomains: [HANDLE_DOMAIN]
    });
    expect(
      main?.kind === "definition" &&
        "output" in main &&
        main.output?.schema !== undefined &&
        v.safeParse(main.output.schema, server).success
    ).toBe(true);
    await expect(
      (
        await query(sandbox, "com.atproto.repo.describeRepo", {
          repo: group.did
        })
      ).json()
    ).resolves.toMatchObject({
      did: group.did,
      handle: group.handle,
      handleIsCorrect: true
    });
    expect(
      (
        await query(sandbox, "com.atproto.sync.getLatestCommit", {
          did: group.did
        })
      ).status
    ).toBe(200);
  });

  it(claim("hosts.manages-identity"), async () => {
    const log = await (
      await sandbox.terrarium.fetch(
        new Request(`https://plc.directory/${group.did}/log`)
      )
    ).json<Record<string, unknown>[]>();

    // The directory took the group's genesis from the host, and only the host's rotation key may change it.
    expect(log).toHaveLength(1);
    expect(log[0]).toMatchObject({
      type: "plc_operation",
      prev: null,
      rotationKeys: [sandbox.rotationKey],
      alsoKnownAs: [`at://${group.handle}`],
      services: {
        atproto_pds: {
          type: "AtprotoPersonalDataServer",
          endpoint: HOST_URL
        }
      }
    });
    expect(getAtprotoVerificationMaterial(doc)).toBeDefined();
  });

  it(claim("hosts.signs-public-repo"), async () => {
    const car = new Uint8Array(
      await (
        await query(sandbox, "com.atproto.sync.getRepo", { did: group.did })
      ).arrayBuffer()
    );
    const { publicKeyBytes } = getPublicKeyFromDidController(
      getAtprotoVerificationMaterial(doc)!
    );

    // The repo's commit verifies against the key the group's DID document names: the host signed it as the group.
    await expect(
      verifyRecord({
        did: group.did as `did:plc:${string}`,
        collection: "org.atgrp.declaration",
        rkey: "self",
        publicKey: await Secp256k1PublicKey.importRaw(publicKeyBytes),
        carBytes: car
      })
    ).resolves.toBeDefined();
  });

  it(claim("hosts.members-repos-elsewhere"), async () => {
    const alice = sandbox.accounts["alice"]!;

    // The founder's repo is at her own PDS, not here.
    expect(getPdsEndpoint(await didDocument(sandbox, alice.did))).toBe(
      alice.endpoint
    );
    expect(alice.endpoint).not.toBe(HOST_URL);

    for (const [nsid, params] of [
      ["com.atproto.repo.describeRepo", { repo: alice.did }],
      ["com.atproto.sync.getRepo", { did: alice.did }],
      ["com.atproto.sync.getLatestCommit", { did: alice.did }]
    ] as const) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- one method at a time
      const answer = await query(sandbox, nsid, params);

      expect(answer.status).toBe(400);
      // oxlint-disable-next-line eslint/no-await-in-loop -- as above
      await expect(answer.json()).resolves.toMatchObject({
        error: "RepoNotFound"
      });
    }

    const { repos } = await (
      await query(sandbox, "com.atproto.sync.listRepos")
    ).json<{ repos: { did: string }[] }>();

    expect(repos.map(({ did }) => did)).toEqual([group.did]);
    // Bob, a member, wrote in the group's members space: his records are at his own PDS, which the host only hears of.
    expect(
      (
        await writeOwn(
          sandbox,
          sandbox.accounts["bob"]!,
          membersOf(group.did),
          "org.atgrp.confirmation",
          "self",
          { createdAt: new Date().toISOString() }
        )
      ).status
    ).toBe(200);
    await expect(
      query(sandbox, "com.atproto.sync.getRepo", {
        did: sandbox.accounts["bob"]!.did
      }).then(async (answer) => answer.json())
    ).resolves.toMatchObject({ error: "RepoNotFound" });
  });

  it(claim("hosts.space-host"), async () => {
    const bob = sandbox.accounts["bob"]!;
    const space = readerFor(sandbox, membersOf(group.did), bob);

    // The space's authority, at the host: it gives the credential...
    const credential = await space.authorize();

    expect(credential).toBeDefined();

    // ...answers for the group's repo in the space, each commit vouched for by the group's MAC, which the reader checks...
    await expect(
      // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- a DID
      space.getLatestCommit(group.did as `did:plc:${string}`)
    ).resolves.toMatchObject({
      repo: group.did,
      space: membersOf(group.did)
    });

    // ...and keeps the space's writer set.
    await expect(
      writers(sandbox, membersOf(group.did), bob)
    ).resolves.toContain(group.did);
  });

  it(claim("hosts.enforces-policies"), async () => {
    const [alice, bob, carol] = ["alice", "bob", "carol"].map(
      (name) => sandbox.accounts[name]!
    ) as [Account, Account, Account];

    // Reading: the members space for its members alone; the meta space, public, for anyone.
    await expect(mayRead(sandbox, membersOf(group.did), bob)).resolves.toBe(
      true
    );
    await expect(mayRead(sandbox, membersOf(group.did), carol)).resolves.toBe(
      "SpaceNotFound"
    );
    await expect(mayRead(sandbox, membersOf(group.did))).resolves.toBe(
      "SpaceNotFound"
    );
    await expect(mayRead(sandbox, metaOf(group.did))).resolves.toBe(true);

    // Writing: carol, outside the group, writes in its members space from her own PDS; her repo never joins its writer set.
    await writeOwn(
      sandbox,
      carol,
      membersOf(group.did),
      "org.atgrp.confirmation",
      "self",
      { createdAt: new Date().toISOString() }
    );
    await new Promise((resolve) => {
      setTimeout(resolve, 1500);
    });
    await expect(
      writers(sandbox, membersOf(group.did), alice)
    ).resolves.not.toContain(carol.did);
  });

  it(claim("hosts.repo-host-for-group-records"), async () => {
    const bob = sandbox.accounts["bob"]!;

    // The group's own records, in its spaces and in its public repo, are served here.
    await expect(
      readRecord(
        sandbox,
        membersOf(group.did),
        group.did,
        "org.atgrp.role",
        "admin",
        bob
      )
    ).resolves.toMatchObject({ canAssign: ["*"] });
    await expect(
      readRecord(
        sandbox,
        metaOf(group.did),
        group.did,
        "org.atgrp.about",
        "self"
      )
    ).resolves.toMatchObject({ displayName: "riders" });

    const declared = await query(sandbox, "com.atproto.repo.getRecord", {
      repo: group.did,
      collection: "org.atgrp.declaration",
      rkey: "self"
    });

    expect(declared.status).toBe(200);
  });

  // ── The host as the group's authorization server ────────────────

  it(claim("hosts.oauth-server"), async () => {
    // An app finds the group's authorization server as it finds anyone's: the PDS its DID document names, whose resource metadata names the host.
    const resource = await (
      await sandbox.fetch("/.well-known/oauth-protected-resource")
    ).json<{ authorization_servers: string[] }>();
    const server = await (
      await sandbox.fetch("/.well-known/oauth-authorization-server")
    ).json<{ issuer: string }>();

    expect(doc.service?.find(({ id }) => id === "#atproto_pds")).toMatchObject({
      serviceEndpoint: HOST_URL
    });
    expect(resource.authorization_servers).toEqual([HOST_URL]);
    expect(server.issuer).toBe(HOST_URL);

    const session = await groupSession(
      sandbox,
      sandbox.accounts["alice"]!,
      group.did,
      "atproto"
    );

    expect(session.body).toMatchObject({ sub: group.did, token_type: "DPoP" });
  });

  it(claim("hosts.authorization-service"), async () => {
    // What it issues acts as the group, here and nowhere else.
    const session = await groupSession(
      sandbox,
      sandbox.accounts["alice"]!,
      group.did,
      "atproto"
    );

    await expect(
      asGroup(sandbox, session, "com.atproto.server.getSession", {})
    ).resolves.toMatchObject({ status: 200, body: { did: group.did } });
  });

  it(claim("hosts.checks-roles"), async () => {
    const asked = "atproto include:org.atgrp.authManageAdmin";
    const admin = await groupSession(
      sandbox,
      sandbox.accounts["alice"]!,
      group.did,
      asked
    );
    const member = await groupSession(
      sandbox,
      sandbox.accounts["bob"]!,
      group.did,
      asked
    );

    expect(String(admin.body["scope"]).split(" ").length).toBeGreaterThan(1);
    expect(member.body["scope"]).toBe("atproto");
    // One with no role in the group authorizes nothing.
    await expect(
      groupSession(sandbox, sandbox.accounts["carol"]!, group.did, asked)
    ).rejects.toThrow("you hold no role in this group");
  });

  it(
    claim("hosts.users-authenticate-with-own-account"),
    async () => {
      // Bob signs in at his own PDS, and his roles decide what he may authorize.
      const browser = await chromium.launch();

      try {
        const { cookie } = await consoleSignIn(
          browser,
          sandbox,
          sandbox.accounts["bob"]!
        );
        const viewer = await sandbox.terrarium.fetch(
          new Request(`${CONSOLE_URL}/xrpc/org.atgrp.internal.getViewer`, {
            headers: { cookie }
          })
        );

        await expect(viewer.json()).resolves.toMatchObject({
          actor: { did: sandbox.accounts["bob"]!.did }
        });
      } finally {
        await browser.close();
      }
    },
    60_000
  );

  it(
    claim("hosts.standard-oauth-only"),
    async () => {
      // Alice's PDS is Cirrus, dave's the reference PDS: each signs them in to the host by standard atproto OAuth alone.
      const browser = await chromium.launch();

      try {
        for (const name of ["alice", "dave"]) {
          const person = sandbox.accounts[name]!;
          // oxlint-disable-next-line eslint/no-await-in-loop -- one, then the other
          const { cookie } = await consoleSignIn(browser, sandbox, person);
          // oxlint-disable-next-line eslint/no-await-in-loop -- as above
          const viewer = await sandbox.terrarium.fetch(
            new Request(`${CONSOLE_URL}/xrpc/org.atgrp.internal.getViewer`, {
              headers: { cookie }
            })
          );

          // oxlint-disable-next-line eslint/no-await-in-loop -- as above
          await expect(viewer.json()).resolves.toMatchObject({
            actor: { did: person.did }
          });
        }
      } finally {
        await browser.close();
      }
    },
    90_000
  );
});
