import { Secp256k1PrivateKeyExportable } from "@atcute/crypto";
import { chromium } from "playwright-core";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import { asGroup, groupToken } from "./as-group";
import { consoleSignIn } from "./console-browser";
import { groupSession } from "./oauth-app";
import {
  CONSOLE_URL,
  serviceAuth,
  startSandbox,
  type Sandbox
} from "./sandbox";
import { makeGroup, metaOf } from "./spec/groups";

/**
 * The host signs nothing with `SIGNING_KEY` and derives nothing from it: it is named in the host's own DID document, and that is all. So an operator changes it by setting another, as docs/keys.md tells them, with nothing to do to any group, no previous key to hold and nobody signed out.
 *
 * This is what says so. The day something is signed with this key, or derived from it, changing it needs a real rotation, as the rotation key's does (`change-rotation-key.spec.ts`): a previous key held while what rests on it moves over, and a way to know when that is done. This then fails, and the runbook is no longer true. Don't change what it expects without writing both.
 */

const VIEWER = "org.atgrp.internal.getViewer";

/** What the host says of itself to anyone, apart from its DID document. */
const PUBLIC = [
  "/oauth-client-metadata.json",
  "/.well-known/oauth-authorization-server",
  "/.well-known/oauth-protected-resource",
  "/xrpc/com.atproto.server.describeServer"
];

interface DidDocument {
  readonly verificationMethod: readonly {
    readonly publicKeyMultibase: string;
  }[];
}

describe("another signing key for the host", () => {
  let sandbox: Sandbox;

  beforeAll(async () => {
    sandbox = await startSandbox({ accounts: ["alice"] });
  }, 180_000);

  afterAll(async () => {
    await sandbox?.dispose();
  });

  it("changes its DID document and nothing else: whoever is signed in stays so, and every token goes on working", async () => {
    const alice = sandbox.accounts["alice"]!;
    const { did } = await makeGroup(sandbox, "alice", "ash");
    const browser = await chromium.launch();
    let cookie: string;

    try {
      const signedIn = await consoleSignIn(browser, sandbox, alice);

      ({ cookie } = signedIn);
      await signedIn.context.close();
    } finally {
      await browser.close();
    }

    const app = await groupSession(
      sandbox,
      alice,
      did,
      "atproto account:status?action=manage"
    );
    const member = await groupToken(sandbox, alice, did, metaOf(did));
    // Signed before the change, and sent after it.
    const authorization = `Bearer ${await serviceAuth(sandbox, alice, VIEWER)}`;

    /** What each of them is answered: who the cookie and the service auth name, and what the app's and the member's tokens read. */
    const answers = async (): Promise<unknown> => ({
      cookie: await (
        await sandbox.terrarium.fetch(
          new Request(`${CONSOLE_URL}/xrpc/${VIEWER}`, {
            headers: { cookie, origin: CONSOLE_URL }
          })
        )
      ).json(),
      serviceAuth: await (
        await sandbox.fetch(`/xrpc/${VIEWER}`, { headers: { authorization } })
      ).json(),
      app: await asGroup(
        sandbox,
        app,
        "com.atproto.server.checkAccountStatus",
        { params: {} }
      ),
      member: await asGroup(sandbox, member, "com.atproto.space.getRecord", {
        params: {
          space: metaOf(did),
          repo: did,
          collection: "org.atgrp.about",
          rkey: "self"
        }
      }),
      public: await Promise.all(
        PUBLIC.map(async (path) => {
          const response = await sandbox.fetch(path);

          return [path, response.status, await response.text()];
        })
      )
    });
    const document = async (): Promise<DidDocument> =>
      (await sandbox.fetch("/.well-known/did.json")).json<DidDocument>();

    const [answered, was] = [await answers(), await document()];

    expect(answered).toMatchObject({
      cookie: { actor: { did: alice.did } },
      serviceAuth: { actor: { did: alice.did } },
      app: { status: 200 },
      member: { status: 200 },
      public: PUBLIC.map((path) => [path, 200, expect.any(String) as unknown])
    });

    const key = await Secp256k1PrivateKeyExportable.createKeypair();

    await sandbox.restart(false, {
      SIGNING_KEY: await key.exportPrivateKey("rawHex")
    });

    // What the runbook has an operator compare.
    const [method] = was.verificationMethod;
    const publicKeyMultibase = await key.exportPublicKey("multikey");

    expect(method?.publicKeyMultibase).not.toBe(publicKeyMultibase);
    await expect(document()).resolves.toEqual({
      ...was,
      verificationMethod: [{ ...method, publicKeyMultibase }]
    });
    await expect(answers()).resolves.toEqual(answered);
  }, 120_000);
});
