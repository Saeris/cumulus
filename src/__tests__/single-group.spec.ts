import type { Account } from "@saeris/terrarium";
import { chromium, type Browser } from "playwright-core";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import { consoleSignIn } from "./console-browser";
import {
  answerOf,
  arriving,
  consent,
  CREATE_ACCOUNT,
  move,
  MOVING,
  type Hosts,
  type Session
} from "./moving";
import { groupSession, loopbackClient, push } from "./oauth-app";
import {
  CONSOLE_URL,
  createGroup,
  HANDLE_DOMAIN,
  HOST,
  HOST_URL,
  SERVICE_DID,
  startSandbox,
  terrariumHost,
  type Sandbox
} from "./sandbox";
import {
  call,
  didDocument,
  eventually,
  makeGroup,
  query,
  type Group
} from "./spec/groups";
import { WORKER } from "./worker-host";

/**
 * A host set to hold one group (`SINGLE_GROUP`), as an organisation deploys its own Worker for its own group: the group's handle is the host's own name, and the host holds one group at most. What matters is that the limit holds however a group is started or arrives, two at once among them, since a second group could take nothing back from the first; that the one name the host and its group share still answers each as itself, so the host's own document and routes never answer as the group; and that the setting off leaves a host for many groups as it was.
 */

/** `nsid` asked of the host as anyone asks it: its status and body. */
const ask = async (
  sandbox: Sandbox,
  nsid: string,
  params: Record<string, string> = {}
): Promise<{ status: number; body: Record<string, unknown> }> =>
  answerOf(await query(sandbox, nsid, params));

/** `path` at `name`, as a reader on the network asks it there, not followed if it redirects. */
const at = async (
  sandbox: Sandbox,
  name: string,
  path: string
): ReturnType<Sandbox["miniflare"]["dispatchFetch"]> =>
  sandbox.miniflare.dispatchFetch(`https://${name}${path}`, {
    redirect: "manual"
  });

/** A group made at the host's own name by `founder`'s app, by service auth: its answer. */
const startAtHost = async (
  sandbox: Sandbox,
  founder: Account
): Promise<{ status: number; body: Record<string, unknown> }> =>
  answerOf(
    await createGroup(sandbox, founder, { handle: HOST, displayName: "Club" })
  );

describe("a host that holds one group (SINGLE_GROUP)", () => {
  let sandbox: Sandbox;
  let browser: Browser;
  let hosts: Hosts;
  let alice: Account;
  let bob: Account;
  let group: string;
  let travellers: Group;
  let mover: Session;

  beforeAll(async () => {
    // Alice and Bob are its founders, Carol runs it, and a Terrarium host for many groups is where a group arrives from.
    sandbox = await startSandbox({
      accounts: ["alice", "bob", "carol"],
      founders: ["alice", "bob"],
      admins: ["carol"],
      singleGroup: true,
      groupHost: { worker: WORKER }
    });
    hosts = {
      from: terrariumHost(sandbox.terrarium, sandbox.accounts, "groups"),
      to: sandbox
    };
    alice = sandbox.accounts["alice"]!;
    bob = sandbox.accounts["bob"]!;
    browser = await chromium.launch();
  }, 180_000);

  afterAll(async () => {
    await browser?.close();
    await sandbox?.dispose();
  });

  it("answers for no group at its own name before it holds one, and offers no domain to make one under", async () => {
    expect((await at(sandbox, HOST, "/.well-known/atproto-did")).status).toBe(
      404
    );
    await expect(
      ask(sandbox, "com.atproto.identity.resolveHandle", { handle: HOST })
    ).resolves.toMatchObject({
      status: 400,
      body: { error: "HandleNotFound" }
    });
    // Its one group is named by the host's own name, under no domain.
    await expect(
      ask(sandbox, "com.atproto.server.describeServer")
    ).resolves.toMatchObject({
      body: { did: SERVICE_DID, availableUserDomains: [] }
    });
    // The one address a group may have here is free, and no other is an address here.
    await expect(
      ask(sandbox, "org.atgrp.internal.checkAddress", { address: HOST })
    ).resolves.toMatchObject({ body: { address: HOST, available: true } });
    await expect(
      ask(sandbox, "org.atgrp.internal.checkAddress", {
        address: `club.${HOST}`
      })
    ).resolves.toMatchObject({
      status: 400,
      body: { error: "InvalidRequest" }
    });
  });

  it("refuses a group any handle but the host's own name, as the reference's console would ask for one", async () => {
    const refused = await Promise.all(
      [`club.${HOST}`, "club.example.com"].map(async (handle) =>
        answerOf(
          await createGroup(sandbox, alice, { handle, displayName: "Club" })
        )
      )
    );
    const invalid = {
      status: 400,
      body: {
        error: "InvalidHandle",
        message: `a group's handle on this host is the host's own name, ${HOST}`
      }
    };

    expect(refused).toEqual([invalid, invalid]);

    // The console's form puts the label typed before the first domain describeServer offers, of which there is none (`club` and `undefined`): no handle at all, which the lexicon refuses before the host reads it.
    await expect(
      answerOf(
        await createGroup(sandbox, alice, {
          handle: "clubundefined",
          displayName: "Club"
        })
      )
    ).resolves.toMatchObject({
      status: 400,
      body: { error: "InvalidRequest" }
    });
  });

  it("starts one group of two asked for at once, the other refused before it has a DID", async () => {
    const answers = await Promise.all(
      [alice, bob].map(async (founder) => startAtHost(sandbox, founder))
    );
    const made = answers.find((answer) => answer.status === 200);

    expect(
      answers.map((answer) => answer.status).toSorted((a, b) => a - b)
    ).toEqual([200, 400]);
    expect(answers.find((answer) => answer.status === 400)?.body).toEqual({
      error: "GroupLimitReached",
      message: "this host holds one group, and holds it already"
    });
    group = String(made?.body["did"]);
    await expect(
      ask(sandbox, "com.atproto.sync.listRepos")
    ).resolves.toMatchObject({ body: { repos: [{ did: group }] } });
    expect(
      (await ask(sandbox, "com.atproto.sync.listRepos")).body["repos"]
    ).toHaveLength(1);
  });

  it("names its group by the host's own name both ways, and keeps that name's document and routes the host's", async () => {
    const atName = await at(sandbox, HOST, "/.well-known/atproto-did");

    await expect(atName.text()).resolves.toBe(group);
    await expect(
      ask(sandbox, "com.atproto.identity.resolveHandle", {
        handle: HOST.toUpperCase()
      })
    ).resolves.toEqual({ status: 200, body: { did: group } });
    await expect(didDocument(sandbox, group)).resolves.toMatchObject({
      alsoKnownAs: [`at://${HOST}`],
      service: expect.arrayContaining([
        expect.objectContaining({ serviceEndpoint: HOST_URL })
      ])
    });
    await expect(
      ask(sandbox, "com.atproto.repo.describeRepo", { repo: HOST })
    ).resolves.toMatchObject({ body: { did: group, handle: HOST } });

    // The host's did:web document is still the host's, not the group's.
    const own = await at(sandbox, HOST, "/.well-known/did.json");

    await expect(own.json()).resolves.toMatchObject({
      id: SERVICE_DID,
      service: [
        { id: "#atproto_pds", serviceEndpoint: HOST_URL },
        { id: "#atgrp", serviceEndpoint: HOST_URL }
      ]
    });
    // And its own routes still answer as the host's: a group's address answers nothing but /.well-known/ and /xrpc/, and sends its front page to the console.
    expect(
      (await at(sandbox, HOST, "/console/client-metadata.json")).status
    ).toBe(200);

    const front = await at(sandbox, HOST, "/");

    expect(front.status).toBe(404);
    expect(front.headers.get("location")).toBeNull();
  });

  it("refuses a second group by each way of starting one, and one arriving from another host", async () => {
    // By a founder's service auth.
    await expect(startAtHost(sandbox, bob)).resolves.toMatchObject({
      status: 400,
      body: { error: "GroupLimitReached" }
    });
    await expect(
      ask(sandbox, "org.atgrp.internal.checkAddress", { address: HOST })
    ).resolves.toMatchObject({ body: { available: false } });

    // By the console's cookie, as the approval page makes one for an app that asked to make one (prompt=create): the app is given no group.
    const { context, cookie } = await consoleSignIn(browser, sandbox, bob);

    await context.close();

    const scope = "atproto include:org.atgrp.authManageAdmin";
    const callback = "http://127.0.0.1/callback";
    const started = await push(sandbox, loopbackClient(scope, callback), {
      redirect_uri: callback,
      scope,
      prompt: "create"
    });
    const byCookie = async (
      nsid: string,
      init: RequestInit = {},
      params = ""
    ): Promise<{ status: number; body: Record<string, unknown> }> =>
      answerOf(
        await sandbox.terrarium.fetch(
          new Request(`${CONSOLE_URL}/xrpc/${nsid}${params}`, {
            ...init,
            headers: {
              cookie,
              origin: CONSOLE_URL,
              "content-type": "application/json"
            }
          })
        )
      );

    await expect(
      byCookie("org.atgrp.internal.createGroup", {
        method: "POST",
        body: JSON.stringify({ handle: HOST, displayName: "Made For It" })
      })
    ).resolves.toMatchObject({
      status: 400,
      body: { error: "GroupLimitReached" }
    });
    await expect(
      byCookie(
        "org.atgrp.internal.getAuthorization",
        {},
        `?${new URLSearchParams({ requestUri: started.requestUri }).toString()}`
      )
    ).resolves.toMatchObject({ body: { prompt: "create", groups: [] } });

    // A group arriving from another host, founded there by Alice, whom this host would start one for: under the host's own name, refused while the host holds its group; under any other, refused as any host refuses a handle it doesn't serve.
    travellers = await makeGroup(hosts.from, "alice", "travellers");
    mover = await groupSession(hosts.from, alice, travellers.did, MOVING);

    const arrivals = await Promise.all(
      [HOST, `travellers.${HOST}`].map(async (handle) =>
        answerOf(
          await arriving(sandbox, await consent(hosts, mover), CREATE_ACCOUNT, {
            json: { handle, did: travellers.did }
          })
        )
      )
    );

    expect(arrivals).toMatchObject([
      { status: 400, body: { error: "GroupLimitReached" } },
      { status: 400, body: { error: "UnsupportedDomain" } }
    ]);
  });

  it("holds to one group where the registry keeps them, whatever reached it first", async () => {
    // A registration whose reservation had lapsed while the group was made: the registry itself refuses it, and keeps nothing of it.
    await expect(
      sandbox.call("HOST", "host", "register", travellers.did, "late.test")
    ).resolves.toBe(false);
    await expect(
      sandbox.call("HOST", "host", "createdAt", travellers.did)
    ).resolves.toBeNull();
    expect(
      (await ask(sandbox, "com.atproto.sync.listRepos")).body["repos"]
    ).toEqual([expect.objectContaining({ did: group })]);
  });

  it("keeps its group's place while it is taken down, frees it once the group is deleted, and takes in a group arriving then", async () => {
    const carol = sandbox.accounts["carol"]!;
    const takedown = async (applied: boolean): Promise<number> =>
      (
        await call(sandbox, carol, "com.atproto.admin.updateSubjectStatus", {
          body: {
            subject: { $type: "com.atproto.admin.defs#repoRef", did: group },
            takedown: { applied, ...(applied && { ref: "case-1" }) }
          }
        })
      ).status;

    // Taken down, it is still the host's group: put back, it is as it was, so no other may take its place meanwhile.
    await expect(takedown(true)).resolves.toBe(200);
    await expect(startAtHost(sandbox, alice)).resolves.toMatchObject({
      body: { error: "GroupLimitReached" }
    });
    await expect(takedown(false)).resolves.toBe(200);

    // Deleted, it is gone, and its place with it: set up by reaching into its object, as a group is deleted here only when it was half made.
    await sandbox.call("GROUP", group, "forget");
    await expect(
      eventually(
        async () =>
          (await ask(sandbox, "com.atproto.sync.getRepoStatus", { did: group }))
            .status === 400
      )
    ).resolves.toBe(true);

    // A group arriving now takes the host's own name, and the place.
    await move(hosts, travellers, mover, HOST, "activated");
    await expect(
      (await at(sandbox, HOST, "/.well-known/atproto-did")).text()
    ).resolves.toBe(travellers.did);
    await expect(
      ask(sandbox, "com.atproto.identity.resolveHandle", { handle: HOST })
    ).resolves.toEqual({ status: 200, body: { did: travellers.did } });
    await expect(startAtHost(sandbox, alice)).resolves.toMatchObject({
      body: { error: "GroupLimitReached" }
    });
  });
});

describe("a host for many groups, then told to hold one", () => {
  let sandbox: Sandbox;

  beforeAll(async () => {
    sandbox = await startSandbox({ accounts: ["alice"] });
  }, 180_000);

  afterAll(async () => {
    await sandbox?.dispose();
  });

  it("starts a second group with the setting off; told to hold one, keeps both as they are and starts no other", async () => {
    // Off, as it is unless set: as many groups as come, each under the handle domain.
    const first = await makeGroup(sandbox, "alice", "first");
    const second = await makeGroup(sandbox, "alice", "second");

    await expect(
      ask(sandbox, "com.atproto.server.describeServer")
    ).resolves.toMatchObject({
      body: { availableUserDomains: [HANDLE_DOMAIN] }
    });

    // Its operator sets SINGLE_GROUP, taking HANDLE_DOMAIN out, which would contradict it.
    await sandbox.restart(true);

    // Nothing is deleted or hidden: each still resolves by the handle it has, and its address still sends a reader to its page.
    for (const { did, handle } of [first, second]) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- one after the other
      await expect(
        ask(sandbox, "com.atproto.identity.resolveHandle", { handle })
      ).resolves.toEqual({ status: 200, body: { did } });
      // oxlint-disable-next-line eslint/no-await-in-loop -- as above
      await expect(
        at(sandbox, handle, "/.well-known/atproto-did").then(async (answer) =>
          answer.text()
        )
      ).resolves.toBe(did);
      // oxlint-disable-next-line eslint/no-await-in-loop -- as above
      const front = await at(sandbox, handle, "/");

      expect(front.headers.get("location")).toBe(`${CONSOLE_URL}/g/${handle}`);
    }

    // The host holds more than one already: no other group starts, at its own name, the only one a new group may have now.
    await expect(
      startAtHost(sandbox, sandbox.accounts["alice"]!)
    ).resolves.toMatchObject({
      status: 400,
      body: { error: "GroupLimitReached" }
    });
    expect((await at(sandbox, HOST, "/.well-known/atproto-did")).status).toBe(
      404
    );
    expect(
      (await ask(sandbox, "com.atproto.sync.listRepos")).body["repos"]
    ).toHaveLength(2);
  });
});
