/**
 * The reference host's `join-a-group` example, run as it is against cumulus as a sandbox's group host. Signed in to a person's own PDS, it makes their inbox, reads the invite a group wrote there, asks the group's host to let them in through their PDS, and confirms the membership in their own repo. Its README (`examples/upstream/examples/join-a-group/README.md`) says what it prints for a group that takes requests, and again once the group has invited them: this holds runs to that, for people on both PDS engines and groups of each join policy, seeded through the host's own methods, and checks that each call `spec/flows.ts` lists for it was made.
 */
import * as TID from "@atcute/tid";
import {
  createTerrarium,
  serviceAuth,
  writeAsGroup,
  type Account,
  type Group,
  type Terrarium
} from "@saeris/terrarium";
import { signIn } from "@saeris/terrarium/playwright";
import { chromium, type Browser } from "playwright-core";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import { flows } from "../spec/flows";
import {
  GROUP_HOST_URL,
  groupHostClient,
  WORKER
} from "../src/__tests__/worker-host";
import { requestsOf } from "./flows";
import {
  layOut,
  run,
  sandboxed,
  serveControl,
  watch,
  type LaidOut,
  type Seen
} from "./harness";

const INVITED = "Ride with us on Sunday.";

/** The sign-in part of what the example prints, for `person`, with the link it printed. */
const signedIn = (person: Account, stdout: string): string =>
  [
    `Sign in as ${person.did}:`,
    "",
    `  ${/^ {2}(?<link>https?:\/\/\S+)$/mu.exec(stdout)?.groups?.["link"] ?? ""}`,
    "",
    `Signed in as ${person.did}`
  ].join("\n");

describe("join-a-group", () => {
  let terrarium: Terrarium;
  let controlApi: { url: string; close: () => Promise<void> };
  let browser: Browser;
  let example: LaidOut;
  let seen: Seen[];
  let alice: Account;
  let erin: Account;
  let rita: Account;
  let riders: Group;
  let lodge: Group;
  let commons: Group;

  /** `person` running the example for `group`: they open the link it prints and sign in at their own PDS. What it printed, and how it ended. */
  const joins = async (
    person: Account,
    group: Group
  ): Promise<{ stdout: string; stderr: string; code: number | null }> => {
    const running = run(
      example.dir,
      controlApi.url,
      [person.did, group.handle],
      {
        // As its README runs it on a test network, the host resolving its group's handle.
        HANDLE_RESOLVER: GROUP_HOST_URL
      }
    );
    const context = await sandboxed(browser, terrarium);

    try {
      const link = new URL(await running.link());

      expect(link.origin).toBe(person.endpoint);

      const page = await context.newPage();

      await page.goto(link.href);
      await signIn(page, person);
      await page.waitForURL((url) => url.hostname === "127.0.0.1");

      const code = await running.exited();

      return {
        stdout: running.stdout().replaceAll("\r\n", "\n"),
        stderr: running.stderr(),
        code
      };
    } finally {
      running.stop();
      await context.close();
    }
  };

  /** `person`'s standing in `group`, as the host tells them by their own service auth. */
  const standing = async (
    person: Account,
    group: Group
  ): Promise<{ member: boolean; accepted?: boolean }> => {
    const lxm = "org.atgrp.internal.getGroup";
    const response = await terrarium.fetch(
      new Request(`${GROUP_HOST_URL}/xrpc/${lxm}?group=${group.did}`, {
        headers: {
          authorization: `Bearer ${await serviceAuth(
            groupHostClient(async (request) => terrarium.fetch(request)),
            person,
            lxm
          )}`
        }
      })
    );
    const { viewer } = (
      await response.json<{
        group: { viewer: { member: boolean; accepted?: boolean } };
      }>()
    ).group;

    return {
      member: viewer.member,
      ...(viewer.accepted !== undefined && { accepted: viewer.accepted })
    };
  };

  /** The lodge's founder inviting `person`, as her app writes the group's invite in their inbox, through the host's own methods. */
  const invite = async (person: Account): Promise<void> => {
    await writeAsGroup(
      groupHostClient(async (request) => terrarium.fetch(request)),
      alice,
      lodge.did,
      `at:space/${person.did}/org.atgrp.inbox/self`,
      [
        {
          action: "create",
          collection: "org.atgrp.invite",
          rkey: TID.now(),
          value: {
            $type: "org.atgrp.invite",
            createdAt: new Date().toISOString(),
            message: INVITED
          }
        }
      ]
    );
  };

  beforeAll(async () => {
    example = await layOut("join-a-group");
    terrarium = await createTerrarium({ groupHost: { worker: WORKER } });
    alice = await terrarium.createAccount({ name: "alice" });
    erin = await terrarium.createAccount({ name: "erin" });
    rita = await terrarium.createAccount({ name: "rita", engine: "reference" });
    riders = await terrarium.createGroup({
      name: "riders",
      founder: "alice",
      joinPolicy: "approval"
    });
    lodge = await terrarium.createGroup({
      name: "lodge",
      founder: "alice",
      joinPolicy: "invite"
    });
    commons = await terrarium.createGroup({
      name: "commons",
      founder: "alice",
      joinPolicy: "open"
    });
    seen = watch(terrarium);
    controlApi = await serveControl(terrarium);
    browser = await chromium.launch();
  }, 240_000);

  afterAll(async () => {
    await browser.close();
    await controlApi.close();
    await terrarium.dispose();
    await example.remove();
  });

  it("asked of a group that takes requests, with no invite, makes their inbox and leaves them waiting, as its README says", async () => {
    const ran = await joins(erin, riders);

    expect(ran).toEqual({
      stdout: [
        signedIn(erin, ran.stdout),
        "Made your inbox, where groups write their invites",
        "",
        `Asked to join ${riders.handle}: waiting for its admins.`,
        ""
      ].join("\n"),
      stderr: "",
      code: 0
    });
    await expect(standing(erin, riders)).resolves.toEqual({ member: false });
  }, 60_000);

  it("again, once the group has invited them, reads the invite in their inbox, and joins and confirms, as its README says", async () => {
    await invite(erin);

    const ran = await joins(erin, lodge);

    expect(ran).toEqual({
      stdout: [
        signedIn(erin, ran.stdout),
        "",
        `${lodge.handle} invited you: ${INVITED}`,
        "",
        `Joined ${lodge.handle}, and confirmed it.`,
        ""
      ].join("\n"),
      stderr: "",
      code: 0
    });
    // The host heard of her confirmation from her PDS.
    await expect(standing(erin, lodge)).resolves.toEqual({
      member: true,
      accepted: true
    });
  }, 60_000);

  it("asked of an open group, joins and confirms at once", async () => {
    const ran = await joins(erin, commons);

    expect(ran).toEqual({
      stdout: [
        signedIn(erin, ran.stdout),
        "",
        `Joined ${commons.handle}, and confirmed it.`,
        ""
      ].join("\n"),
      stderr: "",
      code: 0
    });
    await expect(standing(erin, commons)).resolves.toEqual({
      member: true,
      accepted: true
    });
  }, 60_000);

  it("on the reference PDS: refused by an invite-only group without an invite (JoinClosed), then let in by one", async () => {
    const refused = await joins(rita, lodge);

    expect(refused.stdout).toBe(
      [
        signedIn(rita, refused.stdout),
        "Made your inbox, where groups write their invites",
        ""
      ].join("\n")
    );
    // The example leaves the refusal uncaught, as its README has an invite-only group refuse it.
    expect(refused.stderr).toContain("JoinClosed");
    expect(refused.code).not.toBe(0);

    await invite(rita);

    const ran = await joins(rita, lodge);

    expect(ran).toEqual({
      stdout: [
        signedIn(rita, ran.stdout),
        "",
        `${lodge.handle} invited you: ${INVITED}`,
        "",
        `Joined ${lodge.handle}, and confirmed it.`,
        ""
      ].join("\n"),
      stderr: "",
      code: 0
    });
    await expect(standing(rita, lodge)).resolves.toEqual({
      member: true,
      accepted: true
    });
  }, 90_000);

  it("made each call spec/flows.ts lists for it", () => {
    const flow = flows.find(({ example: name }) => name === "join-a-group");

    expect(flow).toBeDefined();

    for (const step of flow?.steps ?? []) {
      expect(
        requestsOf(step, seen, {
          group: lodge.did,
          personPds: erin.endpoint
        }).length,
        `${step.from} → ${step.to}: ${step.call}`
      ).toBeGreaterThan(0);
    }
  });
});
