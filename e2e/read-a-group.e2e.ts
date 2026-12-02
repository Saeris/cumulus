/**
 * The reference host's `read-a-group` example, run as it is against cumulus as a sandbox's group host. It prints what anyone sees of a group, then a link an admin of the group opens to approve it at the host; then, signed in as the group, what its members see and its join requests. Its README (`examples/upstream/examples/read-a-group/README.md`) says what it prints: this holds the run to that, for a group seeded through the host's own methods with what each part of the output shows, and checks that each call `spec/flows.ts` lists for it was made.
 */
import * as TID from "@atcute/tid";
import {
  createTerrarium,
  membersSpace,
  serviceAuth,
  writeAsGroup,
  type Account,
  type Group,
  type Terrarium
} from "@saeris/terrarium";
import { signIn, signInAsGroup } from "@saeris/terrarium/playwright";
import { chromium, type Browser } from "playwright-core";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import { flows } from "../spec/flows";
import {
  GROUP_CONSOLE_URL,
  GROUP_HOST_URL,
  groupHostClient,
  WORKER
} from "../src/__tests__/worker-host";
import { requestsOf } from "./flows";
import {
  CONSOLE_BUILD,
  consoleStandIn,
  layOut,
  run,
  sandboxed,
  serveControl,
  watch,
  type LaidOut,
  type Seen
} from "./harness";

const NAME = "A group to ride with";
const ABOUT = "Sundays, rain or shine.";
const RULES = [
  { title: "Be kind", text: "Disagree with ideas, not people.", order: 1 },
  { title: "Stay on topic", text: "Post what the group is for.", order: 2 }
];
const ASKING = "Can I ride along on Sunday?";

/** The link a run printed. */
const printedLink = (printed: string): string =>
  /^ {2}(?<link>https?:\/\/\S+)$/mu.exec(printed)?.groups?.["link"] ?? "";

describe.each([
  { approver: "the test, standing in for the console", real: false },
  ...(CONSOLE_BUILD === undefined
    ? []
    : [{ approver: "the reference's console", real: true }])
])("read-a-group, approved through $approver", ({ real }) => {
  let terrarium: Terrarium;
  let controlApi: { url: string; close: () => Promise<void> };
  let browser: Browser;
  let example: LaidOut;
  let seen: Seen[];
  let group: Group;
  let alice: Account;
  let bob: Account;
  let carol: Account;
  const approved: Array<{ group: string; requested: unknown }> = [];
  let unmount: (() => void) | undefined;

  beforeAll(async () => {
    example = await layOut("read-a-group");
    terrarium = await createTerrarium({
      groupHost: {
        worker: WORKER,
        ...(real && CONSOLE_BUILD !== undefined
          ? { console: ["node", CONSOLE_BUILD] }
          : {})
      }
    });
    alice = await terrarium.createAccount({ name: "alice" });
    // A member on the reference PDS, whose app hasn't confirmed: listed as not confirmed.
    bob = await terrarium.createAccount({ name: "bob", engine: "reference" });
    carol = await terrarium.createAccount({ name: "carol" });

    // The group, as its founder's app makes it, with a second member.
    group = await terrarium.createGroup({
      name: "riders",
      founder: "alice",
      displayName: NAME,
      description: ABOUT,
      joinPolicy: "approval",
      members: { bob: [] }
    });

    const client = groupHostClient(async (request) => terrarium.fetch(request));

    // Its rules, as an admin's app writes them as the group.
    await writeAsGroup(
      client,
      alice,
      group.did,
      membersSpace(group.did),
      RULES.map((rule) => ({
        action: "create",
        collection: "org.atgrp.rule",
        rkey: TID.now(),
        value: { $type: "org.atgrp.rule", ...rule }
      }))
    );

    // Carol asks to join, with a word to the group, by her own service auth.
    const lxm = "org.atgrp.requestJoin";
    const asked = await terrarium.fetch(
      new Request(`${GROUP_HOST_URL}/xrpc/${lxm}`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${await serviceAuth(client, carol, lxm)}`
        },
        body: JSON.stringify({ group: group.did, message: ASKING })
      })
    );

    if (!asked.ok) {
      throw new Error(`carol's request: ${await asked.text()}`);
    }

    if (!real) {
      unmount = consoleStandIn(terrarium, approved);
    }

    seen = watch(terrarium);
    controlApi = await serveControl(terrarium);
    browser = await chromium.launch();
  }, 240_000);

  afterAll(async () => {
    unmount?.();
    await browser.close();
    await controlApi.close();
    await terrarium.dispose();
    await example.remove();
  });

  it("prints what its README says, for the group as seeded", async () => {
    const running = run(example.dir, controlApi.url, [group.handle], {
      // As its README runs it on a test network: the host resolves its group's handle.
      HANDLE_RESOLVER: GROUP_HOST_URL
    });
    const context = await sandboxed(browser, terrarium);

    try {
      const link = new URL(await running.link());

      expect(link.origin).toBe(GROUP_HOST_URL);
      expect(link.pathname).toBe("/oauth/authorize");

      const page = await context.newPage();

      if (real) {
        await page.goto(link.href);
        await signInAsGroup(page, alice, group);
      } else {
        // Alice signs in to the host at her own PDS, through the console's address, then opens the link.
        await page.goto(
          `${GROUP_CONSOLE_URL}/console/login?${new URLSearchParams({ handle: alice.handle, back: "/" }).toString()}`
        );
        await signIn(page, alice);
        await page.waitForURL((url) => url.origin === GROUP_CONSOLE_URL);
        await page.goto(link.href);
      }

      await page
        .waitForURL((url) => url.hostname === "127.0.0.1")
        .catch(async (cause: unknown) => {
          throw new Error(
            `the browser never came back to the app, at ${page.url()}: ${await page.locator("body").innerText()}
${running.stdout()}
${running.stderr()}`,
            { cause }
          );
        });
      await expect(page.locator("body").innerText()).resolves.toBe(
        "Signed in. Back to the terminal."
      );
      await expect(running.exited()).resolves.toBe(0);
    } finally {
      running.stop();
      await context.close();
    }

    const printed = running.stdout().replaceAll("\r\n", "\n");
    const [before, after = ""] = printed.split("\nMembers:\n");
    const [members = "", requests = ""] = after.split("\n\nJoin requests:");

    expect(before).toBe(
      [
        `Anyone sees ${group.handle}:`,
        `  ${NAME}: ${ABOUT}`,
        "  Joining: approval",
        "",
        `Approve the app as an admin of ${group.handle}:`,
        "",
        `  ${printedLink(printed)}`,
        "",
        `Signed in as ${group.did}, approved by ${alice.did}`,
        "",
        "Its members see:",
        `  ${NAME}: ${ABOUT}`,
        "  Joining: approval",
        "",
        "Rules:",
        ...RULES.map(({ title, text }) => `  ${title}: ${text}`),
        ""
      ].join("\n")
    );
    // Its members in the order the group's repo holds them, by DID.
    expect(members.split("\n").toSorted()).toEqual(
      [
        `  ${alice.did}  Admin, Member`,
        `  ${bob.did}  Member (not confirmed)`
      ].toSorted()
    );
    expect(requests).toBe(` 1\n  ${carol.did}  ${ASKING}\n`);
    expect(running.stderr()).toBe("");

    // The stand-in approved it once, for the group the app named; the real console approves it on its own page.
    expect(approved.map(({ group: did }) => did)).toEqual(
      real ? [] : [group.did]
    );
  }, 120_000);

  it("made each call spec/flows.ts lists for it", () => {
    const flow = flows.find(({ example: name }) => name === "read-a-group");

    expect(flow).toBeDefined();

    for (const step of flow?.steps ?? []) {
      expect(
        requestsOf(step, seen, { group: group.did }).length,
        `${step.from} → ${step.to}: ${step.call}`
      ).toBeGreaterThan(0);
    }
  });
});
