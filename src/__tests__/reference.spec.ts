import { P256PrivateKeyExportable } from "@atcute/crypto";
import { createClientAttestation } from "@atcute/space/token";
import * as TID from "@atcute/tid";
import {
  createTerrarium,
  type Account,
  type Terrarium
} from "@saeris/terrarium";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import { asGroup, groupToken } from "./as-group";
import { createGroup, terrariumHost, type HostReach } from "./sandbox";
import {
  admit,
  call,
  create,
  LABEL,
  labelOn,
  makeGroup,
  manage,
  membersOf,
  query,
  recordIn,
  spaceOf,
  writeAs,
  writeOwn,
  type Answer,
  type Group
} from "./spec/groups";
import { WORKER } from "./worker-host";

/**
 * What the reference host's releases changed that a client can tell, and its own methods this host answers, asked of this host's bundle and, where `CUMULUS_REFERENCE_HOST` names a build of the reference host (the command that starts it, as JSON), of the reference too: both are held to the same answers, so what is written here is what the reference does and not what its release notes were read to say. CONTRIBUTING.md says how the reference is built, and how the version followed is moved.
 */

const REFERENCE = process.env["CUMULUS_REFERENCE_HOST"];
const RESERVED = "www, PDS,,";

const NOTE = "com.example.note";

const RAW = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";
const DAG = "bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";

/** The reference's command with this file's settings, which reach a process in WSL only as `env` gives them. */
const command = (asked: string): string[] => {
  const words = JSON.parse(asked) as string[];

  return [
    ...words.slice(0, -1),
    "env",
    `RESERVED_ADDRESSES=${RESERVED}`,
    ...words.slice(-1)
  ];
};

/** A rule whose fields nest so deep that the input holding it nests `depth`: its record, the input and the rest lists. */
const nested = (depth: number): Record<string, unknown> => ({
  title: "Be kind",
  text: "To all.",
  deep: JSON.parse(
    `${"[".repeat(depth - 2)}${"]".repeat(depth - 2)}`
  ) as unknown
});

const hosts = ["groups", ...(REFERENCE === undefined ? [] : ["guilds"])];

let terrarium: Terrarium;
const accounts: Record<string, Account> = {};

describe("what the reference host does", () => {
  beforeAll(async () => {
    terrarium = await createTerrarium({
      groupHost: [
        { worker: { ...WORKER, vars: { RESERVED_ADDRESSES: RESERVED } } },
        ...(REFERENCE === undefined
          ? []
          : [{ name: "guilds", command: command(REFERENCE) }])
      ]
    });
    accounts["alice"] = await terrarium.createAccount({ name: "alice" });
    accounts["bob"] = await terrarium.createAccount({
      name: "bob",
      engine: "reference"
    });
    accounts["carol"] = await terrarium.createAccount({ name: "carol" });
  }, 180_000);

  afterAll(async () => {
    await terrarium?.dispose();
  });

  describe.each(hosts)(
    "as the reference host has it, at %s",
    { timeout: 60_000 },
    (name) => {
      let host: HostReach;
      let alice: Account;
      let group: Group;
      let token: Awaited<ReturnType<typeof groupToken>>;

      /** `record` put in the group's members space, as an admin's app puts it: its error, or 200. */
      const put = async (
        collection: string,
        record: Record<string, unknown>
      ): Promise<unknown> => {
        const { status, body } = await asGroup(
          host,
          token,
          "com.atproto.space.putRecord",
          {
            body: {
              repo: group.did,
              space: membersOf(group.did),
              collection,
              rkey: TID.now(),
              record: { $type: collection, ...record }
            }
          }
        );

        return body["error"] ?? status;
      };

      /** A label naming the version `cid`: `put`'s answer. */
      const label = async (cid: string): Promise<unknown> =>
        put("com.atproto.label.record", labelOn(alice.did, "spam", { cid }));

      /** A rule at `order`: `put`'s answer. */
      const rule = async (order: number): Promise<unknown> =>
        put("org.atgrp.rule", { title: "Be kind", text: "To all.", order });

      /** A space anyone may read, by the apps `allowedApps` names alone: its URI. */
      const album = async (
        skey: string,
        allowedApps: string[]
      ): Promise<string> => {
        const uri = spaceOf(group.did, "com.example.album", skey);

        await expect(
          manage(host, alice, group.did, uri, "com.atproto.space.createSpace", {
            spaceType: "com.example.album",
            skey,
            policy: {
              $type: "com.atproto.memberspace.policy",
              publicRead: true,
              allowedApps
            }
          })
        ).resolves.toMatchObject({ status: 200 });

        return uri;
      };

      beforeAll(async () => {
        host = terrariumHost(terrarium, accounts, name);
        alice = accounts["alice"]!;
        group = await makeGroup(host, "alice", "club");
        token = await groupToken(host, alice, group.did, membersOf(group.did));
      }, 60_000);

      it("gives no new group an address its operator reserves (v0.15.0), in any case, and every other as before", async () => {
        const starting = async (handle: string): Promise<unknown> => {
          const response = await createGroup(host, alice, {
            handle,
            displayName: "Club"
          });

          return (await response.json<{ error?: string }>()).error ?? 200;
        };
        const free = async (address: string): Promise<unknown> =>
          (
            await (
              await query(host, "org.atgrp.internal.checkAddress", {
                address: `${address}${host.handleDomain}`
              })
            ).json<{ available: unknown }>()
          ).available;

        await expect(free("www")).resolves.toBe(false);
        await expect(free("Pds")).resolves.toBe(false);
        await expect(free("mail")).resolves.toBe(true);
        await expect(starting(`www${host.handleDomain}`)).resolves.toBe(
          "HandleTaken"
        );
        await expect(starting(`Pds${host.handleDomain}`)).resolves.toBe(
          "HandleTaken"
        );
        // One not under the domain is no address here, reserved or not.
        await expect(starting("www.example.com")).resolves.toBe(
          "InvalidHandle"
        );
        await expect(starting(`mail${host.handleDomain}`)).resolves.toBe(200);
      });

      it("holds a record of the group's own to its lexicon as the reference PDS does (v0.15.0): a CID a real one as it is written, an integer one JSON holds", async () => {
        await expect(label(RAW)).resolves.toBe(200);
        await expect(label(DAG)).resolves.toBe(200);
        await expect(label("bafynotacid")).resolves.toBe("InvalidRequest");
        await expect(label(DAG.toUpperCase())).resolves.toBe("InvalidRequest");
        await expect(rule(Number.MAX_SAFE_INTEGER)).resolves.toBe(200);
        await expect(rule(2 ** 53)).resolves.toBe("InvalidRequest");
      });

      it("takes no avatar but the whole blob the group's upload answered (v0.15.0)", async () => {
        const meta = `at:space/${group.did}/org.atgrp.meta/self`;
        const steward = await groupToken(host, alice, group.did, meta);

        for (const avatar of [
          { cid: RAW, mimeType: "image/png" },
          {
            $type: "blob",
            ref: { $link: DAG },
            mimeType: "image/png",
            size: 5
          },
          { $type: "blob", ref: { $link: RAW }, mimeType: "image/png" },
          {
            $type: "blob",
            ref: { $link: "bafynotacid" },
            mimeType: "image/png",
            size: 5
          }
        ]) {
          // oxlint-disable-next-line eslint/no-await-in-loop -- each in turn
          await expect(
            asGroup(host, steward, "com.atproto.space.putRecord", {
              body: {
                repo: group.did,
                space: meta,
                collection: "org.atgrp.about",
                rkey: "self",
                record: {
                  $type: "org.atgrp.about",
                  displayName: "Club",
                  avatar
                }
              }
            })
          ).resolves.toMatchObject({
            status: 400,
            body: { error: "InvalidRequest" }
          });
        }
      });

      it("refuses an input nested deeper than its reader goes as the caller's mistake, not a failure of the host's", async () => {
        await expect(put("org.atgrp.rule", nested(127))).resolves.toBe(200);
        await expect(put("org.atgrp.rule", nested(128))).resolves.toBe(
          "InvalidRequest"
        );
        await expect(put("org.atgrp.rule", nested(1500))).resolves.toBe(
          "InvalidRequest"
        );
      });

      it("lists every writer's records in a space, newest first, by page, field and URI, to whoever reads it, and none the group has taken down", async () => {
        const [bob, carol] = [accounts["bob"]!, accounts["carol"]!];
        const space = spaceOf(group.did, "com.example.forum", "main");
        const list = async (
          who: Account,
          params: Record<string, string> = {}
        ): Promise<Answer> =>
          call(host, who, "org.atgrp.internal.listSpaceRecords", {
            params: { group: group.did, space, ...params }
          });
        const texts = async (
          params: Record<string, string> = {}
        ): Promise<unknown[]> =>
          (
            (await list(bob, { collection: NOTE, ...params })).body[
              "records"
            ] as { value: { text: string } }[]
          ).map(({ value }) => value.text);
        const refused = async (
          who: Account,
          params: Record<string, string>
        ): Promise<unknown> => {
          const { status, body } = await list(who, params);

          return [status, body["error"]];
        };

        await admit(host, alice, group.did, [bob]);
        await expect(
          manage(
            host,
            alice,
            group.did,
            space,
            "com.atproto.space.createSpace",
            {
              spaceType: "com.example.forum",
              skey: "main",
              policy: {
                $type: "org.atgrp.policy",
                grants: [
                  { role: "member", read: true, write: true },
                  {
                    role: "admin",
                    read: true,
                    permissions: ["space:com.example.forum?collection=*"]
                  }
                ]
              }
            }
          )
        ).resolves.toMatchObject({ status: 200 });
        await writeOwn(host, bob, space, NOTE, "one", {
          text: "bob's",
          subject: { uri: "at://s/1" },
          likes: 3
        });
        await expect.poll(async () => texts()).toEqual(["bob's"]);
        await writeAs(host, alice, group.did, space, [
          create(NOTE, "one", { text: "the group's" })
        ]);
        await expect
          .poll(async () => texts())
          .toEqual(["the group's", "bob's"]);

        const { body } = await list(bob, { collection: NOTE, limit: "1" });

        await expect(
          texts({ cursor: String(body["cursor"]) })
        ).resolves.toEqual(["bob's"]);
        await expect(
          texts({ field: "subject.uri", equals: "at://s/1" })
        ).resolves.toEqual(["bob's"]);
        await expect(texts({ field: "likes", equals: "3" })).resolves.toEqual([
          "bob's"
        ]);

        const post = recordIn(space, bob.did, NOTE, "one");

        await expect(texts({ uri: post })).resolves.toEqual(["bob's"]);
        await expect(refused(carol, {})).resolves.toEqual([
          401,
          "NotAuthorized"
        ]);
        await expect(
          refused(bob, { uri: "at://elsewhere.test" })
        ).resolves.toEqual([400, "NotFound"]);
        await expect(refused(bob, { space: `${space}s` })).resolves.toEqual([
          400,
          "NotFound"
        ]);
        await expect(refused(bob, { cursor: "x" })).resolves.toEqual([
          400,
          "InvalidRequest"
        ]);
        await expect(
          writeAs(host, alice, group.did, space, [
            create(LABEL, TID.now(), labelOn(post, "!takedown"))
          ])
        ).resolves.toMatchObject({ status: 200 });
        await expect(texts()).resolves.toEqual(["the group's"]);
        await expect(texts({ uri: post })).resolves.toEqual([]);
      });

      it("gives a credential to a space whose policy names its apps only to one that proves it is one of them", async () => {
        const key = await P256PrivateKeyExportable.createKeypair();
        const app = `gallery-${name}.internal`;
        const clientId = `https://${app}/client-metadata.json`;
        const credentialKey = await key.exportPublicKey("did");
        const jwk = await key.exportPublicKey("jwk");
        const unmount = terrarium.mount(app, async () =>
          Response.json({
            client_id: clientId,
            client_name: "A Gallery",
            client_uri: `https://${app}`,
            redirect_uris: [`https://${app}/callback`],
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
        const ask = async (
          at: string,
          clientAttestation?: string
        ): Promise<unknown> => {
          const response = await host.fetch(
            "/xrpc/com.atproto.space.authorizeSpaceSync",
            {
              method: "POST",
              headers: { "content-type": "application/json" },
              body: JSON.stringify({
                space: at,
                credentialKey,
                ...(clientAttestation !== undefined && { clientAttestation })
              })
            }
          );

          return (
            (await response.json<{ error?: string }>()).error ?? response.status
          );
        };
        const attest = async (
          asked: Partial<Parameters<typeof createClientAttestation>[0]> = {}
        ): Promise<string> =>
          createClientAttestation({
            clientId,
            aud: `${group.did}#atproto_pds`,
            kid: "app",
            keypair: key,
            ...asked
          });

        try {
          const listed = await album("listed", [clientId]);
          const other = await album("other", ["https://other.internal/c.json"]);
          const attestation = await attest();

          await expect(ask(listed)).resolves.toBe("AppNotAuthorized");
          await expect(ask(listed, attestation)).resolves.toBe(200);
          await expect(ask(listed, attestation)).resolves.toBe(
            "InvalidClientAttestation"
          );
          await expect(ask(other, await attest())).resolves.toBe(
            "AppNotAuthorized"
          );

          for (const refused of [
            await attest({
              keypair: await P256PrivateKeyExportable.createKeypair()
            }),
            await attest({ aud: group.did }),
            await attest({ expiresIn: 3700 }),
            await attest({ expiresIn: -10 }),
            "not.an.attestation"
          ]) {
            // oxlint-disable-next-line eslint/no-await-in-loop -- each in turn
            await expect(ask(listed, refused)).resolves.toBe(
              "InvalidClientAttestation"
            );
          }
        } finally {
          unmount();
        }
      });
    }
  );
});
