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
import * as v from "valibot";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import {
  HANDLE_DOMAIN,
  HOST_URL,
  SERVICE_DID,
  startSandbox,
  type Sandbox
} from "../sandbox";
import { didDocument, makeGroup, query, type Group } from "./groups";
import { compiledWorking } from "./lexicons";
import { claim } from "./claim";

/**
 * "Group hosts": a host is to a group what a PDS is to a person. Apps and relays reach a group as they reach any account, so its identity, its public repo and the host's answers about it must be a PDS's, and the host must keep no one's repo but the groups'.
 */

describe('the section "Group hosts"', () => {
  let sandbox: Sandbox;
  let group: Group;
  let doc: DidDocument;

  beforeAll(async () => {
    sandbox = await startSandbox({ accounts: ["alice"] });
    group = await makeGroup(sandbox, "alice", "riders");
    doc = await didDocument(sandbox, group.did);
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
  });
});
