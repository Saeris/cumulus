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
  labelOn,
  makeGroup,
  membersOf,
  query,
  type Group
} from "./spec/groups";
import { WORKER } from "./worker-host";

/**
 * What the reference host's releases changed that a client can tell, asked of this host's bundle and, where `CUMULUS_REFERENCE_HOST` names a build of the reference host (the command that starts it, as JSON), of the reference too: both are held to the same answers, so what is written here is what the reference does and not what its release notes were read to say. CONTRIBUTING.md says how the reference is built, and how the version followed is moved.
 */

const REFERENCE = process.env["CUMULUS_REFERENCE_HOST"];
const RESERVED = "www, PDS,,";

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

describe("what a release of the reference host changed", () => {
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
  }, 180_000);

  afterAll(async () => {
    await terrarium?.dispose();
  });

  describe.each(hosts)("as the reference host has it, at %s", (name) => {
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
      await expect(starting("www.example.com")).resolves.toBe("InvalidHandle");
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
        { $type: "blob", ref: { $link: DAG }, mimeType: "image/png", size: 5 },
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
              record: { $type: "org.atgrp.about", displayName: "Club", avatar }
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
  });
});
