import { P256PrivateKeyExportable } from "@atcute/crypto";
import {
  createClientAttestation,
  createDelegationToken
} from "@atcute/space/token";
import type { Account } from "@saeris/terrarium";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import { asDid, asSpace } from "../space-reads";
import { ownIdentity, startSandbox, type Sandbox } from "./sandbox";
import { makeGroup, manage, spaceOf, type Group } from "./spec/groups";

/**
 * A memberspace's `allowedApps` names the apps alone that may read it, so what matters is that an app is believed only when it proves which one it is: its client id is otherwise just a claim. An app proves it with an attestation its own key signed, for this space's host, soon after; one that is another's, another host's, old or used already proves nothing, whoever's delegation comes with it.
 */

const TYPE = "com.example.album";
const HOST = "gallery.cumulus.internal";
const APP = `https://${HOST}/client-metadata.json`;

describe("a space only the apps its policy names may read", () => {
  let sandbox: Sandbox;
  let alice: Account;
  let group: Group;
  let space: string;
  let credentialKey: string;
  let key: P256PrivateKeyExportable;
  let unmount: () => void;

  const makeSpace = async (
    skey: string,
    policy: Record<string, unknown>
  ): Promise<string> => {
    const uri = spaceOf(group.did, TYPE, skey);
    const { status, body } = await manage(
      sandbox,
      alice,
      group.did,
      uri,
      "com.atproto.space.createSpace",
      {
        spaceType: TYPE,
        skey,
        policy: { $type: "com.atproto.memberspace.policy", ...policy }
      }
    );

    expect({ status, body }).toMatchObject({ status: 200 });

    return uri;
  };

  /** What the host answers someone asking to read `at`: its error, or 200. */
  const ask = async (
    at: string,
    asked: { clientAttestation?: string; delegationToken?: string } = {}
  ): Promise<string | number> => {
    const response = await sandbox.fetch(
      "/xrpc/com.atproto.space.authorizeSpaceSync",
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ space: at, credentialKey, ...asked })
      }
    );
    const { error } = await response.json<{ error?: string }>();

    return error ?? response.status;
  };

  const attest = async (
    asked: Partial<Parameters<typeof createClientAttestation>[0]> = {}
  ): Promise<string> =>
    createClientAttestation({
      clientId: APP,
      aud: `${group.did}#atproto_pds`,
      kid: "app",
      keypair: key,
      ...asked
    });

  beforeAll(async () => {
    sandbox = await startSandbox({ accounts: ["alice"] });
    alice = sandbox.accounts["alice"]!;
    group = await makeGroup(sandbox, "alice", "gallery");
    key = await P256PrivateKeyExportable.createKeypair();
    credentialKey = await (
      await P256PrivateKeyExportable.createKeypair()
    ).exportPublicKey("did");

    const jwk = await key.exportPublicKey("jwk");

    unmount = sandbox.terrarium.mount(HOST, async () =>
      Response.json({
        client_id: APP,
        client_name: "A Gallery",
        client_uri: `https://${HOST}`,
        redirect_uris: [`https://${HOST}/callback`],
        scope: "atproto",
        grant_types: ["authorization_code", "refresh_token"],
        response_types: ["code"],
        application_type: "web",
        token_endpoint_auth_method: "private_key_jwt",
        token_endpoint_auth_signing_alg: "ES256",
        dpop_bound_access_tokens: true,
        jwks: { keys: [{ ...jwk, kid: "app" }] }
      })
    );
    space = await makeSpace("listed", {
      publicRead: true,
      allowedApps: [APP]
    });
  }, 180_000);

  afterAll(async () => {
    unmount?.();
    await sandbox?.dispose();
  });

  it("gives a credential to an app that proves it is one of them, once for each attestation, and to no other", async () => {
    await expect(ask(space)).resolves.toBe("AppNotAuthorized");

    const attestation = await attest();

    await expect(ask(space, { clientAttestation: attestation })).resolves.toBe(
      200
    );
    await expect(ask(space, { clientAttestation: attestation })).resolves.toBe(
      "InvalidClientAttestation"
    );

    // The same app, proved, where another is named, and where none is.
    const other = await makeSpace("other", {
      publicRead: true,
      allowedApps: ["https://other.example/client-metadata.json"]
    });
    const none = await makeSpace("none", { publicRead: true, allowedApps: [] });
    const any = await makeSpace("any", { publicRead: true });

    await expect(
      ask(other, { clientAttestation: await attest() })
    ).resolves.toBe("AppNotAuthorized");
    await expect(
      ask(none, { clientAttestation: await attest() })
    ).resolves.toBe("AppNotAuthorized");
    await expect(ask(any, { clientAttestation: await attest() })).resolves.toBe(
      200
    );
  });

  it("believes no attestation another key signed, for another host, past its hour or of an app with no metadata, whatever the space lets in", async () => {
    const open = await makeSpace("open", { publicRead: true });

    for (const attestation of [
      await attest({
        keypair: await P256PrivateKeyExportable.createKeypair()
      }),
      await attest({ aud: "did:web:elsewhere.example#atproto_pds" }),
      await attest({ aud: group.did }),
      await attest({ expiresIn: 3700 }),
      await attest({ expiresIn: -10 }),
      await attest({ clientId: `https://${HOST}/another.json` }),
      await attest({ clientId: "http://localhost" }),
      "not.an.attestation"
    ]) {
      for (const at of [space, open]) {
        // oxlint-disable-next-line eslint/no-await-in-loop -- each in turn
        await expect(ask(at, { clientAttestation: attestation })).resolves.toBe(
          "InvalidClientAttestation"
        );
      }
    }
  });

  it("asks who reads as well as with what: a proved app reads for nobody the space keeps out, and a delegation refused for its app is spent", async () => {
    const own = await ownIdentity(sandbox);
    const closed = await makeSpace("closed", { allowedApps: [APP] });
    const delegation = async (at: string): Promise<string> =>
      createDelegationToken({
        iss: asDid(own.did),
        sub: asSpace(at),
        aud: `${asDid(group.did)}#atproto_pds`,
        keypair: own.key
      });

    await expect(
      ask(closed, {
        clientAttestation: await attest(),
        delegationToken: await delegation(closed)
      })
    ).resolves.toBe("SpaceNotFound");

    const token = await delegation(space);

    await expect(
      ask(space, {
        clientAttestation: "not.an.attestation",
        delegationToken: token
      })
    ).resolves.toBe("InvalidClientAttestation");
    await expect(
      ask(space, { clientAttestation: await attest(), delegationToken: token })
    ).resolves.toBe("InvalidDelegationToken");
  });

  it("says a space is deleted before it judges what is sent for it, so a syncer that missed the deletion learns of it", async () => {
    const gone = await makeSpace("gone", { allowedApps: [APP] });

    await expect(
      manage(sandbox, alice, group.did, gone, "com.atproto.space.deleteSpace", {
        space: gone
      })
    ).resolves.toMatchObject({ status: 200 });
    await expect(
      ask(gone, {
        clientAttestation: "not.an.attestation",
        delegationToken: "not.a.token"
      })
    ).resolves.toBe("SpaceDeleted");
  });

  it("keeps the apps as given, for whoever reads the space's policy or publishes it", async () => {
    const { body } = await manage(
      sandbox,
      alice,
      group.did,
      space,
      "com.atproto.space.updateSpace",
      {
        space,
        policy: {
          $type: "com.atproto.memberspace.policy",
          publicRead: true,
          allowedApps: [APP, "https://other.example/client-metadata.json"],
          publishPolicy: true
        }
      }
    );

    expect(body).toEqual({});
    await expect(
      sandbox.call(
        "GROUP",
        group.did,
        "spaceRecord",
        space,
        "com.atproto.space.policy",
        "self"
      )
    ).resolves.toMatchObject({
      policy: {
        allowedApps: [APP, "https://other.example/client-metadata.json"]
      }
    });
  });
});
