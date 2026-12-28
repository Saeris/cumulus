import {
  Secp256k1PublicKey,
  parseDidKey,
  getPublicKeyFromDidController
} from "@atcute/crypto";
import type { DidDocument } from "@atcute/identity";
import {
  getAtprotoHandle,
  getAtprotoKemVerificationMaterial,
  getAtprotoVerificationMaterial,
  getPdsEndpoint
} from "@atcute/identity";
import { WellKnownHandleResolver } from "@atcute/identity-resolver";
import { fromUint8Array, verifyRecord } from "@atcute/repo";
import { compileLexicons } from "@saeris/valicon";
import { mount } from "@saeris/terrarium/miniflare";
import * as v from "valibot";
import {
  afterAll,
  beforeAll,
  describe,
  expect,
  inject,
  it
} from "vite-plus/test";
import { accountEvent } from "../events";
import { STORAGE } from "../storage";
import manifest from "../../package.json";
import createGroupLexicon from "../../lexicons/org/atgrp/internal/createGroup.json";
import internalDefs from "../../lexicons/org/atgrp/internal/defs.json";
import describeServerLexicon from "../../lexicons/upstream/com/atproto/server/describeServer.json";
import resolveHandleLexicon from "../../lexicons/upstream/com/atproto/identity/resolveHandle.json";
import {
  createGroup,
  HANDLE_DOMAIN,
  HOST,
  HOST_URL,
  RELAY,
  SERVICE_DID,
  serviceAuth,
  startSandbox,
  type Sandbox
} from "./sandbox";

/**
 * A group is an atproto account like any other, held by this host: its DID must be in the directory with its keys, its handle and this host as its PDS, its handle must resolve back to it, and its repo must be readable and verifiable by anyone, as any PDS's is. These read the host as the network does, through the sandbox: a real PLC directory, a founder's real PDS minting the service auth, and the reference's lexicons checking what the host answers.
 */

const lexicons = compileLexicons([
  createGroupLexicon,
  internalDefs,
  describeServerLexicon,
  resolveHandleLexicon
]);

/** The output schema of the query or procedure `nsid`, as its lexicon describes it. */
const output = (nsid: string): v.GenericSchema => {
  const def = lexicons[nsid]?.["main"];

  if (
    def?.kind !== "definition" ||
    !("output" in def) ||
    def.output?.schema === undefined
  ) {
    throw new Error(`no output for ${nsid}`);
  }

  return def.output.schema;
};

const xrpc = async (
  sandbox: Sandbox,
  nsid: string,
  params: Record<string, string> = {}
): Promise<Response> =>
  sandbox.fetch(`/xrpc/${nsid}?${new URLSearchParams(params).toString()}`);

describe("the host", () => {
  let sandbox: Sandbox;

  beforeAll(async () => {
    sandbox = await startSandbox({
      accounts: ["alice", "bob", "carol"],
      founders: ["alice", "bob"]
    });
  }, 120_000);

  afterAll(async () => {
    await sandbox.dispose();
  });

  describe("a group made", () => {
    let did: string;
    let doc: DidDocument;
    /** The proof of the group's declaration at `rkey`, or of its absence there. */
    const proof = async (rkey: string): Promise<Uint8Array> =>
      new Uint8Array(
        await (
          await xrpc(sandbox, "com.atproto.sync.getRecord", {
            did,
            collection: "org.atgrp.declaration",
            rkey
          })
        ).arrayBuffer()
      );

    beforeAll(async () => {
      const response = await createGroup(sandbox, sandbox.accounts["alice"]!, {
        handle: `Riders${HANDLE_DOMAIN}`,
        displayName: "Riders"
      });

      if (!response.ok) {
        throw new Error(await response.text());
      }

      ({ did } = await response.json<{ did: string }>());
      doc = await (
        await sandbox.terrarium.fetch(
          new Request(`https://plc.directory/${did}`)
        )
      ).json<DidDocument>();
    }, 60_000);

    it("answers its DID and its two spaces, as the lexicon describes the answer", async () => {
      const response = await createGroup(sandbox, sandbox.accounts["bob"]!, {
        handle: `cyclists${HANDLE_DOMAIN}`,
        displayName: "Cyclists"
      });
      const body = await response.json<Record<string, unknown>>();
      const made = String(body["did"]);

      expect(made).toMatch(/^did:plc:[a-z2-7]{24}$/u);
      // As the reference answers: the spaces a client reads the group's face and members from.
      expect(body).toEqual({
        did: made,
        meta: `at:space/${made}/org.atgrp.meta/self`,
        members: `at:space/${made}/org.atgrp.members/self`
      });
      expect(
        v.safeParse(output("org.atgrp.internal.createGroup"), body).success
      ).toBe(true);
    });

    it("is in the directory, named by its handle, with this host as its PDS", () => {
      expect(doc.id).toBe(did);
      // Kept in lower case, however it was asked for.
      expect(getAtprotoHandle(doc)).toBe(`riders${HANDLE_DOMAIN}`);
      expect(getPdsEndpoint(doc)).toBe(HOST_URL);
      // Its signing key, and the P-256 key a space's syncer agrees a secret with.
      expect(
        parseDidKey(
          `did:key:${getAtprotoVerificationMaterial(doc)!.publicKeyMultibase}`
        ).type
      ).toBe("secp256k1");
      expect(getAtprotoKemVerificationMaterial(doc)).toBeDefined();
      expect(
        getPublicKeyFromDidController(getAtprotoKemVerificationMaterial(doc)!)
          .type
      ).toBe("p256");
    });

    it("is the host's to change: its rotation key alone signed its genesis", async () => {
      const log = await (
        await sandbox.terrarium.fetch(
          new Request(`https://plc.directory/${did}/log`)
        )
      ).json<{ rotationKeys: string[]; prev: null | string }[]>();

      expect(log).toHaveLength(1);
      expect(log[0]).toMatchObject({
        prev: null,
        rotationKeys: [sandbox.rotationKey]
      });
    });

    it("resolves from its handle, at its own address, as anyone resolves one", async () => {
      // The host answers the group's address in the sandbox; what a resolver asks there is the host's.
      const unmount = mount(
        sandbox.terrarium,
        `riders${HANDLE_DOMAIN}`,
        sandbox.miniflare
      );

      try {
        const resolver = new WellKnownHandleResolver({
          fetch: async (input, init) =>
            sandbox.terrarium.fetch(new Request(input, init))
        });

        await expect(resolver.resolve(`riders${HANDLE_DOMAIN}`)).resolves.toBe(
          did
        );
      } finally {
        unmount();
      }
    });

    it("is named by the Host a request asks for, whatever its case or port", async () => {
      // A Worker reads the Host it was asked for in its request's URL.
      const answer = await sandbox.miniflare.dispatchFetch(
        `https://RIDERS${HANDLE_DOMAIN}:8443/.well-known/atproto-did`
      );

      await expect(answer.text()).resolves.toBe(did);
      // The host's own name is no group's.
      expect((await sandbox.fetch("/.well-known/atproto-did")).status).toBe(
        404
      );
    });

    it("resolves by resolveHandle, as the lexicon says", async () => {
      const response = await xrpc(
        sandbox,
        "com.atproto.identity.resolveHandle",
        {
          handle: `RIDERS${HANDLE_DOMAIN}`
        }
      );
      const body: unknown = await response.json();

      expect(body).toEqual({ did });
      expect(
        v.safeParse(output("com.atproto.identity.resolveHandle"), body).success
      ).toBe(true);

      const nobody = await xrpc(sandbox, "com.atproto.identity.resolveHandle", {
        handle: `nobody${HANDLE_DOMAIN}`
      });

      expect(nobody.status).toBe(400);
      await expect(nobody.json()).resolves.toMatchObject({
        error: "HandleNotFound"
      });
    });

    it("has a repo whose commit verifies against the key in its DID document", async () => {
      const response = await xrpc(sandbox, "com.atproto.sync.getRepo", { did });

      expect(response.headers.get("content-type")).toBe(
        "application/vnd.ipld.car"
      );

      const car = new Uint8Array(await response.arrayBuffer());
      const material = getPublicKeyFromDidController(
        getAtprotoVerificationMaterial(doc)!
      );
      const publicKey = await Secp256k1PublicKey.importRaw(
        material.publicKeyBytes
      );
      // A group anyone may read the meta of is listed: its declaration, in its public repo.
      const declaration = await verifyRecord({
        did: did as `did:plc:${string}`,
        collection: "org.atgrp.declaration",
        rkey: "self",
        publicKey,
        carBytes: car
      });

      expect(declaration.record).toEqual({ $type: "org.atgrp.declaration" });
      expect(
        [...fromUint8Array(car)].map(
          ({ collection, rkey }) => `${collection}/${rkey}`
        )
      ).toEqual(["org.atgrp.declaration/self"]);
    });

    it("is described and read as a PDS describes and reads a repo", async () => {
      const described = await (
        await xrpc(sandbox, "com.atproto.repo.describeRepo", { repo: did })
      ).json<Record<string, unknown>>();

      expect(described).toMatchObject({
        handle: `riders${HANDLE_DOMAIN}`,
        did,
        collections: ["org.atgrp.declaration"],
        handleIsCorrect: true
      });
      expect(described["didDoc"]).toEqual(doc);

      const record = await xrpc(sandbox, "com.atproto.repo.getRecord", {
        repo: `riders${HANDLE_DOMAIN}`,
        collection: "org.atgrp.declaration",
        rkey: "self"
      });
      const read = await record.json<{
        uri: string;
        cid: string;
        value: unknown;
      }>();

      expect(read).toMatchObject({
        uri: `at://${did}/org.atgrp.declaration/self`,
        value: { $type: "org.atgrp.declaration" }
      });

      const listed = await xrpc(sandbox, "com.atproto.repo.listRecords", {
        repo: did,
        collection: "org.atgrp.declaration"
      });

      await expect(listed.json()).resolves.toEqual({ records: [read] });

      const missing = await xrpc(sandbox, "com.atproto.repo.getRecord", {
        repo: did,
        collection: "org.atgrp.declaration",
        rkey: "other"
      });

      expect(missing.status).toBe(400);
      await expect(missing.json()).resolves.toEqual({
        error: "RecordNotFound",
        message: "no record org.atgrp.declaration/other"
      });
    });

    it("is listed among the host's repos at the head it serves", async () => {
      const latest = await (
        await xrpc(sandbox, "com.atproto.sync.getLatestCommit", { did })
      ).json<{
        cid: string;
        rev: string;
      }>();
      const { repos } = await (
        await xrpc(sandbox, "com.atproto.sync.listRepos")
      ).json<{
        repos: { did: string }[];
      }>();

      expect(repos).toContainEqual({
        did,
        head: latest.cid,
        rev: latest.rev,
        active: true
      });
      await expect(
        (await xrpc(sandbox, "com.atproto.sync.getRepoStatus", { did })).json()
      ).resolves.toEqual({
        did,
        active: true,
        rev: latest.rev
      });
    });

    it("proves a record, and a record's absence, from its signed commit", async () => {
      const material = getPublicKeyFromDidController(
        getAtprotoVerificationMaterial(doc)!
      );
      const publicKey = await Secp256k1PublicKey.importRaw(
        material.publicKeyBytes
      );

      await expect(
        verifyRecord({
          collection: "org.atgrp.declaration",
          rkey: "self",
          publicKey,
          carBytes: await proof("self")
        })
      ).resolves.toMatchObject({ record: { $type: "org.atgrp.declaration" } });
      await expect(
        verifyRecord({
          collection: "org.atgrp.declaration",
          rkey: "other",
          publicKey,
          carBytes: await proof("other")
        })
      ).rejects.toThrow();
    });

    it("isn't listed when its meta is private", async () => {
      const response = await createGroup(sandbox, sandbox.accounts["alice"]!, {
        handle: `quiet${HANDLE_DOMAIN}`,
        displayName: "Quiet",
        metaPublicRead: false
      });
      const { did: quiet } = await response.json<{ did: string }>();
      const described = await (
        await xrpc(sandbox, "com.atproto.repo.describeRepo", { repo: quiet })
      ).json<{
        collections: string[];
      }>();

      expect(described.collections).toEqual([]);
    });
  });

  describe("making a group", () => {
    it("refuses a handle already taken, in any case", async () => {
      const response = await createGroup(sandbox, sandbox.accounts["alice"]!, {
        handle: `RIDERS${HANDLE_DOMAIN}`,
        displayName: "Riders again"
      });

      expect(response.status).toBe(400);
      await expect(response.json()).resolves.toEqual({
        error: "HandleTaken",
        message: `riders${HANDLE_DOMAIN} is taken`
      });
    });

    it("refuses a handle it can't give", async () => {
      const response = await createGroup(sandbox, sandbox.accounts["alice"]!, {
        handle: "riders.example.com",
        displayName: "Riders"
      });

      await expect(response.json()).resolves.toEqual({
        error: "InvalidHandle",
        message: `a group's handle is one label under ${HANDLE_DOMAIN}`
      });
    });

    it("refuses whoever the host doesn't start groups for", async () => {
      const response = await createGroup(sandbox, sandbox.accounts["carol"]!, {
        handle: `carols${HANDLE_DOMAIN}`,
        displayName: "Carol's"
      });

      expect(response.status).toBe(403);
      await expect(response.json()).resolves.toMatchObject({
        error: "NotAllowed"
      });
    });

    it("refuses a join policy that isn't one", async () => {
      const response = await createGroup(sandbox, sandbox.accounts["alice"]!, {
        handle: `odd${HANDLE_DOMAIN}`,
        displayName: "Odd",
        joinPolicy: "lottery"
      });

      await expect(response.json()).resolves.toEqual({
        error: "InvalidRequest",
        message: "joinPolicy is open, approval or invite, not lottery"
      });
    });

    it("refuses an input its lexicon doesn't describe, once it knows who calls", async () => {
      const alice = sandbox.accounts["alice"]!;
      const response = await sandbox.fetch(
        "/xrpc/org.atgrp.internal.createGroup",
        {
          method: "POST",
          headers: {
            authorization: `Bearer ${await serviceAuth(sandbox, alice, "org.atgrp.internal.createGroup")}`,
            "content-type": "application/json"
          },
          body: JSON.stringify({ handle: `x${HANDLE_DOMAIN}` })
        }
      );

      expect(response.status).toBe(400);
      await expect(response.json()).resolves.toMatchObject({
        error: "InvalidRequest",
        message: expect.stringMatching(/^Input\/displayName /u)
      });
    });

    it("asks for service auth, and for one made for it", async () => {
      const input = JSON.stringify({
        handle: `y${HANDLE_DOMAIN}`,
        displayName: "Y"
      });
      const ask = async (authorization?: string): Promise<unknown> =>
        (
          await sandbox.fetch("/xrpc/org.atgrp.internal.createGroup", {
            method: "POST",
            headers: {
              "content-type": "application/json",
              ...(authorization !== undefined && { authorization })
            },
            body: input
          })
        ).json();
      const alice = sandbox.accounts["alice"]!;

      await expect(ask()).resolves.toMatchObject({ error: "AuthMissing" });
      await expect(
        ask(
          `Bearer ${await serviceAuth(sandbox, alice, "org.atgrp.internal.deleteGroup")}`
        )
      ).resolves.toMatchObject({ error: "BadJwtLexiconMethod" });
      await expect(
        ask(
          `Bearer ${await serviceAuth(sandbox, alice, "org.atgrp.internal.createGroup", "did:web:elsewhere.test")}`
        )
      ).resolves.toMatchObject({ error: "BadJwtAudience" });
      // As a PDS proxying to the host's #atgrp service names it.
      await expect(
        ask(
          `Bearer ${await serviceAuth(sandbox, alice, "org.atgrp.internal.createGroup", `${SERVICE_DID}#atgrp`)}`
        )
      ).resolves.toMatchObject({ did: expect.stringMatching(/^did:plc:/u) });
    });

    it("says the directory refused it, and leaves the handle free to try again", async () => {
      sandbox.intercept = (request) =>
        new URL(request.url).host === "plc.directory" &&
        request.method === "POST"
          ? new Response("refused for the test", { status: 400 })
          : undefined;

      try {
        const refused = await createGroup(sandbox, sandbox.accounts["alice"]!, {
          handle: `again${HANDLE_DOMAIN}`,
          displayName: "Again"
        });

        expect(refused.status).toBe(502);
        await expect(refused.json()).resolves.toMatchObject({
          error: "AccountCreationFailed",
          message: expect.stringContaining(
            "the PLC directory refused it (400): refused for the test"
          )
        });
      } finally {
        sandbox.intercept = undefined;
      }

      const made = await createGroup(sandbox, sandbox.accounts["alice"]!, {
        handle: `again${HANDLE_DOMAIN}`,
        displayName: "Again"
      });

      expect(made.status).toBe(200);
    });
  });

  describe("a group switched off", () => {
    it("is read as switched off until it is on again, as its #account events say", async () => {
      const response = await createGroup(sandbox, sandbox.accounts["alice"]!, {
        handle: `paused${HANDLE_DOMAIN}`,
        displayName: "Paused"
      });
      const { did } = await response.json<{ did: string }>();
      /** Hands the host an event of the group's, as its object would: past any id it has handed over. */
      const status = async (id: number, to?: "deactivated"): Promise<void> => {
        const { kind, body } = accountEvent(did, new Date().toISOString(), to);

        await sandbox.call("HOST", "host", "ingest", did, [{ id, kind, body }]);
      };
      const read = async (nsid: string, params: Record<string, string>) => {
        const answer = await xrpc(sandbox, nsid, params);

        return {
          status: answer.status,
          body: await answer.json<Record<string, unknown>>()
        };
      };

      // Nothing switches a group off yet (deactivateGroup is a later slice's): the event it will hand over, by hand.
      await status(1_000_000, "deactivated");
      await expect(
        read("com.atproto.repo.getRecord", {
          repo: did,
          collection: "org.atgrp.declaration",
          rkey: "self"
        })
      ).resolves.toEqual({
        status: 400,
        body: { error: "RepoDeactivated", message: `${did} is deactivated` }
      });
      await expect(
        read("com.atproto.sync.getRepo", { did })
      ).resolves.toMatchObject({ body: { error: "RepoDeactivated" } });
      // Its status is still said, for a relay to know why.
      await expect(
        read("com.atproto.sync.getRepoStatus", { did })
      ).resolves.toEqual({
        status: 200,
        body: { did, active: false, status: "deactivated" }
      });

      const { repos } = (await read("com.atproto.sync.listRepos", {})).body as {
        repos: { did: string }[];
      };

      expect(repos.find((repo) => repo.did === did)).toMatchObject({
        active: false,
        status: "deactivated"
      });

      await status(1_000_001);
      await expect(
        read("com.atproto.sync.getRepoStatus", { did })
      ).resolves.toMatchObject({ body: { did, active: true } });
    });
  });

  describe("its own", () => {
    it("serves its own DID document, naming its key and its #atgrp service", async () => {
      const doc = await (
        await sandbox.fetch("/.well-known/did.json")
      ).json<DidDocument>();

      expect(doc.id).toBe(SERVICE_DID);
      expect(
        `did:key:${getAtprotoVerificationMaterial(doc)!.publicKeyMultibase}`
      ).toBe(sandbox.signingKey);
      expect(doc.service).toEqual([
        {
          id: "#atproto_pds",
          type: "AtprotoPersonalDataServer",
          serviceEndpoint: HOST_URL
        },
        { id: "#atgrp", type: "AtgrpGroupHost", serviceEndpoint: HOST_URL }
      ]);
    });

    it("describes itself as the lexicon describes a server, and says which build it is and the commit it was built from, by which a deploy knows it from the version before", async () => {
      const { COMMIT: commit, BUILD: build } = inject("worker").env ?? {};
      const body: unknown = await (
        await xrpc(sandbox, "com.atproto.server.describeServer")
      ).json();

      expect(body).toMatchObject({
        did: SERVICE_DID,
        availableUserDomains: [HANDLE_DOMAIN],
        inviteCodeRequired: true
      });
      expect(
        v.safeParse(output("com.atproto.server.describeServer"), body).success
      ).toBe(true);
      await expect((await xrpc(sandbox, "_health")).json()).resolves.toEqual({
        version: manifest.version,
        // As it was built: null where there was no git to ask.
        commit: commit?.type === "text" ? commit.value : null,
        build: build?.type === "text" ? build.value : "none",
        // Said by the code itself, as it is what reads what is stored.
        storage: STORAGE
      });
    });

    it("refuses a method it doesn't answer, and one asked the wrong way, by the reference's names", async () => {
      for (const init of [{}, { method: "POST" }]) {
        // oxlint-disable-next-line eslint/no-await-in-loop -- each asks in turn
        const response = await sandbox.fetch(
          "/xrpc/org.atgrp.noSuchMethod",
          init
        );

        expect(response.status).toBe(501);
        // oxlint-disable-next-line eslint/no-await-in-loop -- each asks in turn
        await expect(response.json()).resolves.toEqual({
          error: "MethodNotImplemented",
          message: "Method Not Implemented"
        });
      }

      const wrong = await sandbox.fetch("/xrpc/org.atgrp.internal.createGroup");

      expect(wrong.status).toBe(400);
      await expect(wrong.json()).resolves.toMatchObject({
        error: "InvalidRequest"
      });
    });

    it("says no more than that it failed when something inside it does", async () => {
      const { did } = await (
        await xrpc(sandbox, "com.atproto.identity.resolveHandle", {
          handle: `riders${HANDLE_DOMAIN}`
        })
      ).json<{ did: string }>();

      // The directory failing: describeRepo can't read the group's document. Why is the log's, not the caller's.
      sandbox.intercept = (request) =>
        new URL(request.url).host === "plc.directory"
          ? new Response("SQLITE_BUSY at the directory", { status: 500 })
          : undefined;

      try {
        const response = await xrpc(sandbox, "com.atproto.repo.describeRepo", {
          repo: did
        });

        expect(response.status).toBe(500);
        await expect(response.json()).resolves.toEqual({
          error: "InternalServerError",
          message: "Internal Server Error"
        });
      } finally {
        sandbox.intercept = undefined;
      }
    });

    it("lets a page anywhere call it, a refusal among its answers", async () => {
      const preflight = await sandbox.fetch(
        "/xrpc/org.atgrp.internal.createGroup",
        {
          method: "OPTIONS",
          headers: {
            "access-control-request-headers": "authorization, content-type"
          }
        }
      );

      expect(preflight.status).toBe(204);
      expect(preflight.headers.get("access-control-allow-origin")).toBe("*");
      expect(preflight.headers.get("access-control-allow-headers")).toBe(
        "authorization, content-type"
      );

      const refused = await xrpc(sandbox, "com.atproto.repo.getRecord");

      expect(refused.status).toBe(400);
      expect(refused.headers.get("access-control-allow-origin")).toBe("*");
      expect(refused.headers.get("access-control-expose-headers")).toContain(
        "atproto-repo-rev"
      );
    });

    it("sends a reader at a group's address to its page in the console", async () => {
      const answer = await sandbox.miniflare.dispatchFetch(
        `https://riders${HANDLE_DOMAIN}/`,
        {
          redirect: "manual"
        }
      );

      expect(answer.status).toBe(302);
      expect(answer.headers.get("location")).toBe(
        `https://console.internal/g/riders${HANDLE_DOMAIN}`
      );
      expect(
        (
          await sandbox.miniflare.dispatchFetch(
            `https://riders${HANDLE_DOMAIN}/elsewhere`
          )
        ).status
      ).toBe(404);
    });

    it("asks the relays it is given to crawl it", async () => {
      await expect
        .poll(() => sandbox.crawls, { timeout: 5000 })
        .toContainEqual({
          path: "/xrpc/com.atproto.sync.requestCrawl",
          body: { hostname: HOST }
        });
      expect(RELAY).toBe("https://relay.test");
    });
  });
});
