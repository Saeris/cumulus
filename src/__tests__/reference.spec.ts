import {
  P256PrivateKeyExportable,
  Secp256k1PrivateKeyExportable
} from "@atcute/crypto";
import { signOperation, type UnsignedOperation } from "@atcute/did-plc";
import { createClientAttestation } from "@atcute/space/token";
import * as TID from "@atcute/tid";
import {
  createTerrarium,
  type Account,
  type Terrarium
} from "@saeris/terrarium";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import { serviceJwt } from "../notices";
import { genesis } from "../plc";
import { asGroup, groupToken, proven } from "./as-group";
import { MOVING, ok } from "./moving";
import { groupSession, push } from "./oauth-app";
import {
  createGroup,
  firehoseAt,
  freePort,
  serviceAuth,
  terrariumHost,
  type HostReach
} from "./sandbox";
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
  remove,
  spaceOf,
  writeAs,
  writeOwn,
  type Answer,
  type Group
} from "./spec/groups";
import { writers } from "./spec/readers";
import { WORKER } from "./worker-host";

/**
 * What the reference host's releases changed that a client can tell, and its own methods this host answers, asked of this host's bundle and, where `CUMULUS_REFERENCE_HOST` names a build of the reference host (the command that starts it, as JSON), of the reference too: both are held to the same answers, so what is written here is what the reference does and not what its release notes were read to say. CONTRIBUTING.md says how the reference is built, and how the version followed is moved.
 */

type DidKey = `did:key:${string}`;

const REFERENCE = process.env["CUMULUS_REFERENCE_HOST"];
const RESERVED = "www, PDS,,";

const NOTE = "com.example.note";

/** Where the reference is told the PLC directory is: the sandbox's own, passed on to but while a test has it fail (`failing`). Terrarium lets no Worker be told, and this host's answers to a failing one are held in `recovery-keys.spec.ts`. */
const DIRECTORY = "plc.internal";

const RAW = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";
const DAG = "bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";

/** The reference's command with this file's settings, which reach a process in WSL only as `env` gives them. */
const command = (asked: string, operator: string): string[] => {
  const words = JSON.parse(asked) as string[];

  return [
    ...words.slice(0, -1),
    "env",
    `RESERVED_ADDRESSES=${RESERVED}`,
    `HOST_ADMINS=${operator}`,
    `PLC_URL=https://${DIRECTORY}`,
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

/** An Ed25519 key, which atproto signs nothing with. */
const ED25519 = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";

/** Keys stewards hold, `count` of them, neither host ever seeing the private halves. */
const stewardsKeys = async (
  count: number
): Promise<{ key: Secp256k1PrivateKeyExportable; did: DidKey }[]> =>
  Promise.all(
    Array.from({ length: count }, async () => {
      const key = await Secp256k1PrivateKeyExportable.createKeypair();

      return { key, did: await key.exportPublicKey("did") };
    })
  );

const hosts = ["groups", ...(REFERENCE === undefined ? [] : ["guilds"])];

let terrarium: Terrarium;
const accounts: Record<string, Account> = {};
/** Each host's own port, where its firehose is read. */
const ports: Record<string, number> = {};
/** Who runs both hosts: an account whose key this file holds, as its DID is a setting of theirs before the sandbox has any account. */
let operator: { did: string; key: Secp256k1PrivateKeyExportable };
/** While set, what the directory answers an operation sent to it, in place of taking it. */
let failing: number | undefined;

/** `did`'s rotation keys put as `order` puts them, by `key`, a steward's, with no host. */
const reordered = async (
  did: string,
  key: Secp256k1PrivateKeyExportable,
  order: (keys: DidKey[]) => DidKey[]
): Promise<void> => {
  const log = await (
    await terrarium.fetch(new Request(`https://plc.directory/${did}/log/audit`))
  ).json<{ cid: string; operation: UnsignedOperation }[]>();
  const { cid, operation } = log.at(-1)!;
  const sent = await terrarium.fetch(
    new Request(`https://plc.directory/${did}`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(
        await signOperation(
          {
            type: "plc_operation",
            prev: cid,
            rotationKeys: order(operation.rotationKeys),
            alsoKnownAs: operation.alsoKnownAs,
            verificationMethods: operation.verificationMethods,
            services: operation.services
          },
          key
        )
      )
    })
  );

  expect(sent.status).toBe(200);
};

/** What `host` answers a query sent with no credential at all. */
const statusOf = async (host: HostReach, path: string): Promise<number> =>
  (await host.fetch(`/xrpc/${path}`)).status;

describe("what the reference host does", () => {
  beforeAll(async () => {
    const key = await Secp256k1PrivateKeyExportable.createKeypair();
    const { did, operation } = await genesis({
      signingKey: await key.exportPublicKey("did"),
      kemKey: await (
        await P256PrivateKeyExportable.createKeypair()
      ).exportPublicKey("did"),
      handle: "operator.test",
      pds: "https://operator.test",
      rotationKey: key
    });

    operator = { did, key };

    for (const name of hosts) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each in turn
      ports[name] = await freePort();
    }

    terrarium = await createTerrarium({
      groupHost: [
        {
          worker: {
            ...WORKER,
            vars: { RESERVED_ADDRESSES: RESERVED, HOST_ADMINS: did }
          },
          port: ports["groups"]
        },
        ...(REFERENCE === undefined
          ? []
          : [
              {
                name: "guilds",
                command: command(REFERENCE, did),
                port: ports["guilds"]
              }
            ])
      ]
    });
    terrarium.mount(DIRECTORY, async (request) =>
      failing !== undefined && request.method === "POST"
        ? Response.json({ message: "not today" }, { status: failing })
        : terrarium.fetch(
            new Request(
              request.url.replace(DIRECTORY, "plc.directory"),
              request
            )
          )
    );
    await terrarium.fetch(
      new Request(`https://plc.directory/${did}`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(operation)
      })
    );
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

      /** `takeDownGroup` or `restoreGroup` of `did`, by whoever runs the host. */
      const operates = async (method: string, did: string): Promise<void> => {
        const lxm = `org.atgrp.internal.${method}`;
        const response = await host.fetch(`/xrpc/${lxm}`, {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${await serviceJwt(operator.key, { iss: operator.did, aud: host.did, lxm })}`
          },
          body: JSON.stringify({ group: did })
        });

        ok(method, {
          status: response.status,
          body: await response.json<Record<string, unknown>>()
        });
      };

      /** Switches `did` on or off by its steward: with a session as the group here, signed in while it is on, as at a PDS; by service auth there, which has methods of its own for it. */
      const switching = async (
        did: string
      ): Promise<(to: "activate" | "deactivate") => Promise<void>> => {
        const app =
          name === "guilds"
            ? undefined
            : await groupSession(host, alice, did, MOVING);
        return async (to: "activate" | "deactivate"): Promise<void> => {
          if (app === undefined) {
            ok(
              to,
              await call(host, alice, `org.atgrp.internal.${to}Group`, {
                body: { group: did }
              })
            );

            return;
          }

          const { status } = await proven(
            host,
            app.key,
            `/xrpc/com.atproto.server.${to}Account`,
            {
              token: app.token,
              // Switching off takes an input, and switching on none.
              ...(to === "deactivate" && {
                headers: { "content-type": "application/json" },
                body: "{}"
              })
            }
          );

          expect(status).toBe(200);
        };
      };

      /** Asked of the group `did`'s recovery keys, by `who`: the status, and the error or what is answered. */
      const recovery = async (
        method: "listRecoveryKeys" | "addRecoveryKey" | "removeRecoveryKey",
        did: string,
        key?: string,
        who: Account = alice
      ): Promise<unknown[]> => {
        const { status, body } = await call(
          host,
          who,
          `org.atgrp.internal.${method}`,
          key === undefined
            ? { params: { group: did } }
            : { body: { group: did, key } }
        );

        return [status, body["error"] ?? body];
      };

      /** Who holds each rotation key `did` lists, as the host says, the highest rank first: a steward's by the key. */
      const holders = async (did: string): Promise<unknown> => {
        const [, body] = await recovery("listRecoveryKeys", did);
        const { keys, hostHolds } = body as {
          keys: { key: string; holder: string }[];
          hostHolds: boolean;
        };

        return {
          hostHolds,
          keys: keys.map(({ key, holder }) =>
            holder === "host" ? holder : key
          )
        };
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

      it("asks who calls before what they sent (v0.16.0): no one is 401 and no operator is 403, however wrong the input", async () => {
        const wrongly = async (nsid: string, who?: Account): Promise<unknown> =>
          (
            await host.fetch(`/xrpc/${nsid}`, {
              method: "POST",
              headers: {
                "content-type": "application/json",
                ...(who !== undefined && {
                  authorization: `Bearer ${await serviceAuth(host, who, nsid)}`
                })
              },
              body: "{}"
            })
          ).status;

        await expect(wrongly("org.atgrp.leaveGroup")).resolves.toBe(401);
        await expect(wrongly("org.atgrp.leaveGroup", alice)).resolves.toBe(400);
        await expect(wrongly("org.atgrp.mod.submitReport")).resolves.toBe(401);
        await expect(wrongly("com.atproto.space.createRecord")).resolves.toBe(
          401
        );
        await expect(
          wrongly("org.atgrp.internal.takeDownGroup", alice)
        ).resolves.toBe(403);
        await expect(
          wrongly("org.atgrp.internal.createInviteCode", alice)
        ).resolves.toBe(403);
        await expect(
          wrongly("org.atgrp.internal.addRecoveryKey")
        ).resolves.toBe(401);
        await expect(
          wrongly("org.atgrp.internal.removeRecoveryKey")
        ).resolves.toBe(401);
        await expect(
          statusOf(host, "org.atgrp.internal.listRecoveryKeys?group=no")
        ).resolves.toBe(401);
        await expect(
          statusOf(host, "org.atgrp.internal.listMembers?limit=many")
        ).resolves.toBe(401);
        await expect(
          statusOf(host, "com.atproto.space.getRecord?limit=many")
        ).resolves.toBe(401);
      });

      it("checks what anyone may ask against its lexicon (v0.16.0), before looking for what it names", async () => {
        for (const path of [
          "com.atproto.sync.getLatestCommit?did=alice",
          "com.atproto.repo.getRecord?repo=did:web:x.test&collection=nothing&rkey=self",
          "com.atproto.sync.getBlob?did=did:web:x.test&cid=nothing",
          "com.atproto.identity.resolveHandle?handle=not%20one"
        ]) {
          // oxlint-disable-next-line eslint/no-await-in-loop -- each in turn
          const response = await host.fetch(`/xrpc/${path}`);

          expect(response.status).toBe(400);
          // oxlint-disable-next-line eslint/no-await-in-loop -- as above
          await expect(response.json()).resolves.toMatchObject({
            error: "InvalidRequest"
          });
        }
      });

      it("takes no request to send an app's code where another app may be (v0.16.0)", async () => {
        const app = `redirects-${name}.internal`;
        const clientId = `https://${app}/client-metadata.json`;
        const asks = async (uri: string, at: string): Promise<unknown> => {
          // Each at a client id of its own, as the reference keeps a client's metadata for minutes.
          const id = `${clientId}?${at}`;
          const mounted = terrarium.mount(app, async () =>
            Response.json({
              client_id: id,
              client_name: "An App",
              client_uri: `https://${app}`,
              redirect_uris: [uri],
              scope: "atproto",
              grant_types: ["authorization_code", "refresh_token"],
              response_types: ["code"],
              application_type: "web",
              token_endpoint_auth_method: "none",
              dpop_bound_access_tokens: true
            })
          );

          try {
            await push(host, id, { redirect_uri: uri, scope: "atproto" });

            return "taken";
          } catch (cause) {
            return /"error":"(?<error>[^"]+)"/u.exec(String(cause))?.groups?.[
              "error"
            ];
          } finally {
            mounted();
          }
        };

        await expect(asks(`https://${app}/callback`, "a")).resolves.toBe(
          "taken"
        );

        for (const [index, uri] of [
          `http://${app}/callback`,
          "http://127.0.0.1/callback",
          `https://${app}:443/callback`,
          `https://user@${app}/callback`,
          `https://${app}/callback#here`,
          `https:\\\\${app}/callback`
        ].entries()) {
          // oxlint-disable-next-line eslint/no-await-in-loop -- each in turn
          await expect(asks(uri, `b${String(index)}`)).resolves.toBe(
            "invalid_client_metadata"
          );
        }
      });

      it("lets a space's policy give no more than its space (v0.16.0): none of the group's public repo, by a token or an app's", async () => {
        const dave = await terrarium.createAccount({ name: `dave-${name}` });
        const type = "com.example.wall";
        const space = spaceOf(group.did, type, "self");

        await admit(host, alice, group.did, [dave]);
        await expect(
          manage(
            host,
            alice,
            group.did,
            space,
            "com.atproto.space.createSpace",
            {
              spaceType: type,
              skey: "self",
              policy: {
                $type: "org.atgrp.policy",
                grants: [
                  {
                    role: "member",
                    read: true,
                    permissions: [`space:${type}?collection=${NOTE}`]
                  }
                ]
              }
            }
          )
        ).resolves.toMatchObject({ status: 200 });

        const own = await groupToken(host, dave, group.did, space);
        const written = async (
          nsid: string,
          at: Record<string, string>
        ): Promise<unknown> => {
          const { status, body } = await asGroup(host, own, nsid, {
            body: {
              repo: group.did,
              collection: NOTE,
              record: { $type: NOTE, text: "x" },
              ...at
            }
          });

          return body["error"] ?? status;
        };

        await expect(
          written("com.atproto.space.createRecord", { space })
        ).resolves.toBe(200);
        await expect(
          written("com.atproto.repo.createRecord", {})
        ).resolves.toBe("ScopeMissing");

        const app = await groupSession(
          host,
          dave,
          group.did,
          `atproto repo:${NOTE} space:${type}?collection=${NOTE}`
        );
        const scopes = String(app.body["scope"]).split(" ");

        expect(scopes.some((scope) => scope.startsWith("space:"))).toBe(true);
        expect(scopes.some((scope) => scope.startsWith("repo:"))).toBe(false);
      });

      it("takes an account the group takes down out of its spaces' writer sets (v0.16.0), and back once the label is gone", async () => {
        const [carol, erin] = [
          accounts["carol"]!,
          await terrarium.createAccount({ name: `erin-${name}` })
        ];
        const space = spaceOf(group.did, "com.example.square", "self");

        await admit(host, alice, group.did, [erin]);
        await expect(
          manage(
            host,
            alice,
            group.did,
            space,
            "com.atproto.space.createSpace",
            {
              spaceType: "com.example.square",
              skey: "self",
              policy: {
                $type: "org.atgrp.policy",
                grants: [{ role: "member", read: true, write: true }],
                publicRead: true
              }
            }
          )
        ).resolves.toMatchObject({ status: 200 });
        await writeOwn(host, erin, space, NOTE, "one", { text: "erin's" });

        const listed = async (): Promise<boolean> =>
          (await writers(host, space, carol)).includes(erin.did);

        await expect.poll(listed, { timeout: 10_000 }).toBe(true);

        const rkey = TID.now();

        await writeAs(host, alice, group.did, membersOf(group.did), [
          create(LABEL, rkey, labelOn(erin.did, "!takedown"))
        ]);
        await expect.poll(listed, { timeout: 10_000 }).toBe(false);
        await writeAs(host, alice, group.did, membersOf(group.did), [
          remove(LABEL, rkey)
        ]);
        await expect.poll(listed, { timeout: 10_000 }).toBe(true);
      });

      it("signs no service auth of the group's for the host itself, or for the group (v0.16.0)", async () => {
        const lxm = "com.example.do";
        const app = await groupSession(
          host,
          alice,
          group.did,
          `atproto rpc:${lxm}?aud=* rpc:com.atproto.server.createAccount?aud=*`
        );

        for (const aud of [host.did, group.did, `${host.did}#atgrp`]) {
          for (const method of [lxm, "com.atproto.server.createAccount"]) {
            // oxlint-disable-next-line eslint/no-await-in-loop -- each in turn
            const { status } = await asGroup(
              host,
              app,
              "com.atproto.server.getServiceAuth",
              { params: { aud, lxm: method } }
            );

            expect([400, 403]).toContain(status);
          }
        }
      });

      it("keeps a group's birth date for Bluesky's app, and says from it how old that makes it (v0.16.0)", async () => {
        const [getting, putting] = [
          "app.bsky.actor.getPreferences",
          "app.bsky.actor.putPreferences"
        ];
        const aud = encodeURIComponent("did:web:api.bsky.app#bsky_appview");
        const app = await groupSession(
          host,
          alice,
          group.did,
          `atproto rpc:${getting}?aud=${aud} rpc:${putting}?aud=${aud}`
        );
        const born = {
          $type: "app.bsky.actor.defs#personalDetailsPref",
          birthDate: "1990-01-02T00:00:00.000Z"
        };
        const saved = await asGroup(host, app, putting, {
          body: { preferences: [born] }
        });

        expect(saved.status).toBe(200);
        await expect(asGroup(host, app, getting, {})).resolves.toMatchObject({
          body: {
            preferences: [
              born,
              {
                $type: "app.bsky.actor.defs#declaredAgePref",
                isOverAge13: true,
                isOverAge16: true,
                isOverAge18: true
              }
            ]
          }
        });
      });

      it("names the console by its host in its client id (v0.16.0), and starts no sign-in another site asks for", async () => {
        const metadata = await host.fetch("/oauth-client-metadata.json");

        await expect(metadata.json()).resolves.toMatchObject({
          client_id: expect.stringMatching(
            /^https?:\/\/[^/]+\/oauth-client-metadata\.json$/u
          )
        });

        const elsewhere = await host.fetch(
          `/console/login?${new URLSearchParams({ handle: alice.handle }).toString()}`,
          { headers: { "sec-fetch-site": "cross-site" } }
        );

        expect(elsewhere.status).toBe(403);
        await expect(elsewhere.json()).resolves.toMatchObject({
          error: "Forbidden"
        });
      });

      it("says a group switched on, and one put back, is active on its firehose, which this host follows with who it is and its repo", async () => {
        const paused = await makeGroup(host, "alice", "paused");
        const { seen, close } = await firehoseAt(ports[name]!, paused.did);
        const switches = await switching(paused.did);

        try {
          await switches("deactivate");
          await switches("activate");
          await operates("takeDownGroup", paused.did);
          await operates("restoreGroup", paused.did);
          // Down again, so all that putting it back said has been read once this is.
          await operates("takeDownGroup", paused.did);
          await expect
            .poll(() => seen.filter(({ t }) => t === "#account").length, {
              timeout: 15_000
            })
            .toBe(5);
        } finally {
          close();
        }

        // The reference says that it is on, and no more. A relay that dropped what it knew of a group while it was off has nothing there to begin again from, so this host adds what atproto's PDS adds.
        const active =
          name === "guilds"
            ? ["#account active"]
            : ["#account active", "#identity", "#sync"];

        expect(
          seen.map(({ t, body }) =>
            t === "#account"
              ? `${t} ${body["active"] === true ? "active" : String(body["status"])}`
              : t
          )
        ).toEqual([
          "#account deactivated",
          ...active,
          "#account takendown",
          ...active,
          "#account takendown"
        ]);
      });

      it("keeps stewards' recovery keys above its own, in the order they were added, and refuses the rest by the same names (v0.16.0)", async () => {
        const { did } = await makeGroup(host, "alice", "keyed");
        const eve = await terrarium.createAccount({ name: `eve-${name}` });
        const keys = await stewardsKeys(5);
        const [first, second, third, fourth, fifth] = keys.map(
          (key) => key.did
        );
        const own = (
          (await recovery("listRecoveryKeys", did))[1] as {
            keys: { key: string }[];
          }
        ).keys[0]!.key;

        await expect(recovery("listRecoveryKeys", did)).resolves.toEqual([
          200,
          { keys: [{ key: own, holder: "host" }], hostHolds: true, max: 4 }
        ]);

        for (const [method, key, who, answer] of [
          ["addRecoveryKey", first, eve, [403, "Forbidden"]],
          ["removeRecoveryKey", first, eve, [403, "Forbidden"]],
          ["listRecoveryKeys", undefined, eve, [403, "Forbidden"]],
          // Who may comes before what they sent.
          ["addRecoveryKey", "did:web:x.test", eve, [403, "Forbidden"]],
          ["addRecoveryKey", "did:web:x.test", alice, [400, "InvalidKey"]],
          ["addRecoveryKey", ED25519, alice, [400, "InvalidKey"]],
          ["addRecoveryKey", "no key", alice, [400, "InvalidRequest"]],
          ["addRecoveryKey", own, alice, [400, "AlreadyAdded"]],
          ["removeRecoveryKey", own, alice, [400, "HostKey"]],
          ["removeRecoveryKey", first, alice, [400, "UnknownKey"]],
          ["addRecoveryKey", first, alice, [200, {}]],
          ["addRecoveryKey", first, alice, [400, "AlreadyAdded"]],
          ["addRecoveryKey", second, alice, [200, {}]],
          ["addRecoveryKey", third, alice, [200, {}]],
          ["addRecoveryKey", fourth, alice, [200, {}]],
          // Too many, but for one there already, which is asked first.
          ["addRecoveryKey", fifth, alice, [400, "TooManyKeys"]],
          ["addRecoveryKey", fourth, alice, [400, "AlreadyAdded"]],
          ["removeRecoveryKey", second, alice, [200, {}]]
        ] as const) {
          // oxlint-disable-next-line eslint/no-await-in-loop -- one after the other
          await expect(recovery(method, did, key, who)).resolves.toEqual(
            answer
          );
        }

        await expect(holders(did)).resolves.toEqual({
          hostHolds: true,
          keys: [first, third, fourth, "host"]
        });
        await expect(recovery("listRecoveryKeys", did)).resolves.toMatchObject([
          200,
          {
            keys: [
              {
                key: first,
                addedBy: alice.did,
                addedAt: expect.stringMatching(/^\d{4}-.*Z$/u) as unknown
              },
              {},
              {},
              {}
            ]
          }
        ]);

        // Logged as the member's own doing, with no app named.
        const { body } = await call(
          host,
          alice,
          "org.atgrp.internal.listGroupTokens",
          { params: { group: did } }
        );
        const [latest, before] = body["activity"] as Record<string, unknown>[];

        expect([latest, before]).toMatchObject([
          { member: alice.did, action: "removed a recovery key" },
          { member: alice.did, action: "added a recovery key" }
        ]);
        expect(latest).not.toHaveProperty("clientId");
      });

      it("moves a steward's key from below its own to above it at the next change, and lists them still, but changes none, once its own is gone (v0.16.0)", async () => {
        const { did } = await makeGroup(host, "alice", "ranked");
        const [first, second, third] = await stewardsKeys(3);

        await expect(
          recovery("addRecoveryKey", did, first!.did)
        ).resolves.toEqual([200, {}]);
        await reordered(did, first!.key, (keys) => [...keys, second!.did]);
        await expect(holders(did)).resolves.toEqual({
          hostHolds: true,
          keys: [first!.did, "host", second!.did]
        });
        await expect(
          recovery("addRecoveryKey", did, third!.did)
        ).resolves.toEqual([200, {}]);
        await expect(holders(did)).resolves.toEqual({
          hostHolds: true,
          keys: [first!.did, second!.did, third!.did, "host"]
        });
        await reordered(did, first!.key, (keys) => keys.slice(0, 2));
        await expect(holders(did)).resolves.toEqual({
          hostHolds: false,
          keys: [first!.did, second!.did]
        });
        await expect(
          recovery("addRecoveryKey", did, third!.did)
        ).resolves.toEqual([400, "NotController"]);
        await expect(
          recovery("removeRecoveryKey", did, second!.did)
        ).resolves.toEqual([400, "NotController"]);
      });

      it("changes a group's recovery keys while it is switched off, and lists them while it is taken down, when this host alone changes none (v0.16.0)", async () => {
        const { did } = await makeGroup(host, "alice", "idle");
        const [first, second] = await stewardsKeys(2);
        const switches = await switching(did);

        await switches("deactivate");
        await expect(
          recovery("addRecoveryKey", did, first!.did)
        ).resolves.toEqual([200, {}]);
        await switches("activate");
        await operates("takeDownGroup", did);
        await expect(holders(did)).resolves.toEqual({
          hostHolds: true,
          keys: [first!.did, "host"]
        });

        // The reference asks nothing of the group's status. A steward here waits for the operator who took it down.
        const taken = name === "guilds" ? [200, {}] : [400, "RepoTakendown"];

        await expect(
          recovery("addRecoveryKey", did, second!.did)
        ).resolves.toEqual(taken);
        await expect(
          recovery("removeRecoveryKey", did, first!.did)
        ).resolves.toEqual(taken);
        await expect(holders(did)).resolves.toEqual({
          hostHolds: true,
          keys: [name === "guilds" ? second!.did : first!.did, "host"]
        });
      });

      it("changes a group's recovery keys as often as it is asked, but for this host, which stops at five times in an hour (v0.16.0)", async () => {
        const { did } = await makeGroup(host, "alice", "restless");
        const [steward] = await stewardsKeys(1);

        for (let n = 0; n < 5; n++) {
          // oxlint-disable-next-line eslint/no-await-in-loop -- one after the other
          await expect(
            recovery(
              n % 2 === 0 ? "addRecoveryKey" : "removeRecoveryKey",
              did,
              steward!.did
            )
          ).resolves.toEqual([200, {}]);
        }

        await expect(
          recovery("removeRecoveryKey", did, steward!.did)
        ).resolves.toEqual(
          name === "guilds" ? [200, {}] : [429, "RateLimitExceeded"]
        );
      });

      it("brings no group back by the operators' own methods but for one of them (v0.16.0)", async () => {
        const { status, body } = await call(
          host,
          alice,
          "org.atgrp.internal.restoreGroup",
          { body: { group: group.did } }
        );

        expect([status, body["error"]]).toEqual([403, "Forbidden"]);
      });
    }
  );

  it.each(hosts.slice(1))(
    "passes on the directory's refusal of a change of recovery keys as this host does, at %s, and answers the directory's failure 500 InternalServerError, where this host answers 502 UpstreamFailure",
    async (name) => {
      const host = terrariumHost(terrarium, accounts, name);
      const { did } = await makeGroup(host, "alice", "refused");
      const [steward] = await stewardsKeys(1);
      const adding = async (): Promise<Answer> =>
        call(host, accounts["alice"]!, "org.atgrp.internal.addRecoveryKey", {
          body: { group: did, key: steward!.did }
        });

      try {
        failing = 400;
        await expect(adding()).resolves.toMatchObject({
          status: 400,
          body: { error: "InvalidOperation" }
        });
        failing = 500;
        await expect(adding()).resolves.toMatchObject({
          status: 500,
          body: { error: "InternalServerError" }
        });
      } finally {
        failing = undefined;
      }

      await expect(adding()).resolves.toMatchObject({ status: 200 });
    },
    60_000
  );
});
