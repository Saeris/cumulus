import { DatabaseSync, type SQLInputValue } from "node:sqlite";
import { Secp256k1PrivateKeyExportable } from "@atcute/crypto";
import { toBase64Url } from "@atcute/multibase";
import { encodeUtf8 } from "@atcute/uint8array";
import type { Account } from "@saeris/terrarium";
import {
  afterAll,
  afterEach,
  beforeAll,
  describe,
  expect,
  it,
  vi
} from "vite-plus/test";
import { configFrom, type Config, type Env } from "../config";
import { admission, Founders } from "../founders";
import { createGroup, startSandbox, type Sandbox } from "./sandbox";
import { call, type Answer } from "./spec/groups";

/**
 * Who a host starts groups for is the host's to choose, as the spec leaves it, and the reference host chooses founders admitted by invite codes, closed unless `INVITE_REQUIRED` is off (v0.10.0). Whatever this host chooses, it must say it truly: `describeServer`'s `inviteCodeRequired`, and each person's `canCreateGroup`, are what the console reads to show someone the invite-code form or the form for a new group; a host that said one thing and did another would show a founder a form they can't use, or leave someone it would let in with no way to start a group. And a code is only worth what it admits: as many people as its uses, each once, none once it is disabled.
 */

const INTERNAL = "org.atgrp.internal";

const b64 = (value: unknown): string =>
  toBase64Url(encodeUtf8(JSON.stringify(value)));

describe("starting groups by invite, on a host that asks one", () => {
  let sandbox: Sandbox;
  let oscar: Account;
  let carol: Account;
  let dave: Account;
  let erin: Account;
  let gina: Account;

  beforeAll(async () => {
    // Founders named by setting: none. So only those admitted, and the operator, start groups.
    sandbox = await startSandbox({
      accounts: ["oscar", "carol", "dave", "erin", "gina"],
      founders: [],
      admins: ["oscar"]
    });
    [oscar, carol, dave, erin, gina] = [
      "oscar",
      "carol",
      "dave",
      "erin",
      "gina"
    ].map((name) => sandbox.accounts[name]!) as [
      Account,
      Account,
      Account,
      Account,
      Account
    ];
  }, 120_000);

  afterAll(async () => {
    await sandbox?.dispose();
  });

  /** Whether the console would show `who` the form for a new group, as getViewer tells it. */
  const may = async (who: Account): Promise<unknown> =>
    (
      (await call(sandbox, who, `${INTERNAL}.getViewer`)).body["actor"] as
        | { canCreateGroup?: boolean }
        | undefined
    )?.canCreateGroup;
  const redeem = async (who: Account, code: string): Promise<Answer> =>
    call(sandbox, who, `${INTERNAL}.redeemInviteCode`, { body: { code } });
  const starts = async (who: Account, label: string): Promise<number> =>
    (
      await createGroup(sandbox, who, {
        handle: `${label}${sandbox.handleDomain}`,
        displayName: label
      })
    ).status;
  const made = async (useCount: number): Promise<string> => {
    const answer = await call(sandbox, oscar, `${INTERNAL}.createInviteCode`, {
      body: { useCount }
    });

    expect(answer.status).toBe(200);

    return String(answer.body["code"]);
  };

  it("says it asks an invite, and starts no group for someone not admitted", async () => {
    const described = await (
      await sandbox.fetch("/xrpc/com.atproto.server.describeServer")
    ).json<Record<string, unknown>>();

    expect(described["inviteCodeRequired"]).toBe(true);
    await expect(may(carol)).resolves.toBe(false);
    await expect(starts(carol, "early")).resolves.toBe(403);
    // Its operators start groups always, as the reference's do.
    await expect(may(oscar)).resolves.toBe(true);
  });

  it("admits as many people as a code's uses, each once, by the code as typed, and starts groups for them", async () => {
    const code = await made(2);

    // Named for the host, as the reference names them: its domain with dashes for dots, then 50 random bits.
    expect(code).toMatch(/^cumulus-test-[a-z2-7]{5}-[a-z2-7]{5}$/u);
    // Case and the spaces around it are as typed in a form.
    await expect(
      redeem(carol, `  ${code.toUpperCase()} `)
    ).resolves.toMatchObject({ status: 200 });
    await expect(may(carol)).resolves.toBe(true);
    await expect(starts(carol, "carols")).resolves.toBe(200);
    // A founder already spends nothing.
    await expect(redeem(carol, code)).resolves.toMatchObject({ status: 200 });
    await expect(redeem(dave, code)).resolves.toMatchObject({ status: 200 });
    // Used up, it admits no one more.
    await expect(redeem(erin, code)).resolves.toMatchObject({
      status: 400,
      body: { error: "InvalidInviteCode" }
    });
    await expect(may(erin)).resolves.toBe(false);

    const listed = await call(sandbox, oscar, `${INTERNAL}.listInviteCodes`);

    expect(listed.body["codes"]).toMatchObject([
      {
        code,
        useCount: 2,
        disabled: false,
        createdBy: oscar.did,
        uses: [{ usedBy: carol.did }, { usedBy: dave.did }]
      }
    ]);
  });

  it("admits no one by a code once it is disabled, keeping whom it admitted, nor by one there isn't", async () => {
    const code = await made(5);

    await expect(redeem(gina, code)).resolves.toMatchObject({ status: 200 });
    await expect(
      call(sandbox, oscar, `${INTERNAL}.disableInviteCode`, { body: { code } })
    ).resolves.toMatchObject({ status: 200 });
    await expect(redeem(erin, code)).resolves.toMatchObject({
      status: 400,
      body: { error: "InvalidInviteCode" }
    });
    await expect(may(gina)).resolves.toBe(true);
    await expect(
      redeem(erin, "cumulus-test-aaaaa-aaaaa")
    ).resolves.toMatchObject({
      status: 400,
      body: { error: "InvalidInviteCode" }
    });
    await expect(
      call(sandbox, oscar, `${INTERNAL}.disableInviteCode`, {
        body: { code: "no-such-code" }
      })
    ).resolves.toMatchObject({
      status: 400,
      body: { error: "InvalidInviteCode" }
    });
  });

  it("lets only its operators make codes and admit or remove founders, and a founder removed is not admitted again by a code they used", async () => {
    for (const nsid of ["createInviteCode", "addFounder"]) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- one refusal at a time
      await expect(
        call(sandbox, carol, `${INTERNAL}.${nsid}`, {
          body: nsid === "addFounder" ? { did: erin.did } : { useCount: 1 }
        })
      ).resolves.toMatchObject({ status: 403, body: { error: "Forbidden" } });
    }

    await expect(
      call(sandbox, oscar, `${INTERNAL}.addFounder`, {
        body: { did: erin.did }
      })
    ).resolves.toMatchObject({ status: 200 });
    await expect(may(erin)).resolves.toBe(true);

    const founders = await call(sandbox, oscar, `${INTERNAL}.listFounders`);
    const of = (did: string): Record<string, unknown> | undefined =>
      (founders.body["founders"] as Record<string, unknown>[]).find(
        (founder) => founder["did"] === did
      );

    expect(of(erin.did)).toMatchObject({ admittedBy: oscar.did });
    expect(of(erin.did)).not.toHaveProperty("inviteCode");
    expect(of(carol.did)).toMatchObject({ inviteCode: expect.any(String) });
    expect(of(carol.did)).not.toHaveProperty("admittedBy");

    const code = String(of(carol.did)?.["inviteCode"]);

    await expect(
      call(sandbox, oscar, `${INTERNAL}.removeFounder`, {
        body: { did: carol.did }
      })
    ).resolves.toMatchObject({ status: 200 });
    await expect(may(carol)).resolves.toBe(false);
    // Her group stays hers.
    await expect(
      call(sandbox, carol, `${INTERNAL}.getActorGroups`, {
        params: { actor: carol.did }
      })
    ).resolves.toMatchObject({ status: 200 });
    await expect(redeem(carol, code)).resolves.toMatchObject({
      status: 400,
      body: { error: "InvalidInviteCode" }
    });
  });
});

describe("a host open to anyone", () => {
  let sandbox: Sandbox;

  beforeAll(async () => {
    sandbox = await startSandbox({ accounts: ["carol"] });
  }, 120_000);

  afterAll(async () => {
    await sandbox?.dispose();
  });

  it("says it asks no invite, starts groups for anyone, and spends nothing of a code it is given", async () => {
    const carol = sandbox.accounts["carol"]!;
    const described = await (
      await sandbox.fetch("/xrpc/com.atproto.server.describeServer")
    ).json<Record<string, unknown>>();

    expect(described["inviteCodeRequired"]).toBe(false);
    await expect(
      call(sandbox, carol, `${INTERNAL}.redeemInviteCode`, {
        body: { code: "any-code" }
      })
    ).resolves.toMatchObject({ status: 200 });
  });
});

/** `FOUNDERS_SCHEMA` as SQLite holds it, as a Durable Object's storage reaches it: its states refused there, whatever code asks. */
const storage = (): DurableObjectStorage => {
  const db = new DatabaseSync(":memory:");
  const sql = {
    exec: (query: string, ...bindings: SQLInputValue[]) => {
      if (bindings.length === 0 && query.includes(";")) {
        db.exec(query);

        return { toArray: () => [], rowsWritten: 0 };
      }

      const statement = db.prepare(query);

      if (statement.columns().length > 0) {
        const rows = statement.all(...bindings);

        return { toArray: () => rows, rowsWritten: 0 };
      }

      const { changes } = statement.run(...bindings);

      return { toArray: () => [], rowsWritten: Number(changes) };
    }
  };

  // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- the part of a Durable Object's storage `Founders` uses
  return {
    sql,
    transactionSync: <T>(run: () => T): T => {
      db.exec("BEGIN");

      try {
        const result = run();

        db.exec("COMMIT");

        return result;
      } catch (cause) {
        db.exec("ROLLBACK");
        throw cause;
      }
    }
  } as unknown as DurableObjectStorage;
};

describe("an invite code's states, as the host's schema keeps them", () => {
  it("is unused, used some of its times, used up, or disabled, and refuses being used past its count, while disabled, or by someone twice", () => {
    const kept = storage();
    const founders = new Founders(kept);
    const state = (): unknown =>
      founders.codes(Number.MAX_SAFE_INTEGER, 1)[0]?.state;

    founders.createCode("code", 2, "did:plc:oscar", 0);
    expect(state()).toEqual({ kind: "unused", of: 2 });
    expect(founders.redeem("code", "did:plc:carol", 1)).toEqual({
      admitted: true
    });
    expect(state()).toEqual({ kind: "partlyUsed", used: 1, of: 2 });
    founders.remove("did:plc:carol");
    expect(founders.redeem("code", "did:plc:carol", 2)).toEqual({
      admitted: false,
      why: "usedBefore"
    });
    expect(founders.redeem("code", "did:plc:dave", 3)).toEqual({
      admitted: true
    });
    expect(state()).toEqual({ kind: "usedUp", of: 2 });
    expect(founders.redeem("code", "did:plc:erin", 4)).toEqual({
      admitted: false,
      why: "usedUp"
    });
    expect(founders.disableCode("code")).toBe(true);
    expect(state()).toEqual({ kind: "disabled", used: 2, of: 2 });

    // The schema refuses what the code above never asks, should anything ever ask it.
    const { sql } = kept;

    expect(() =>
      sql.exec(
        "INSERT INTO invite_code_use (code, used_by, used_at) VALUES ('code', 'did:plc:erin', 5)"
      )
    ).toThrow(/disabled, or none/u);
    sql.exec("UPDATE invite_code SET disabled = 0 WHERE code = 'code'");
    expect(() =>
      sql.exec(
        "INSERT INTO invite_code_use (code, used_by, used_at) VALUES ('code', 'did:plc:erin', 5)"
      )
    ).toThrow(/CHECK constraint failed/u);
    expect(() =>
      sql.exec("UPDATE invite_code SET disabled = 2 WHERE code = 'code'")
    ).toThrow(/CHECK constraint failed/u);
    expect(() => founders.createCode("none", 0, "did:plc:oscar", 6)).toThrow(
      /CHECK constraint failed/u
    );
    // A founder is admitted one way: by a code, naming it, or by someone, naming them.
    expect(() =>
      sql.exec(
        "INSERT INTO founder (did, admitted_at, how, by) VALUES ('did:plc:gina', 7, 'code', 'did:plc:oscar')"
      )
    ).toThrow(/CHECK constraint failed/u);
    expect(() =>
      sql.exec(
        "INSERT INTO founder (did, admitted_at, how) VALUES ('did:plc:gina', 7, 'operator')"
      )
    ).toThrow(/CHECK constraint failed/u);
  });
});

describe("an app's admission", () => {
  const SERVICE = "did:web:groups.test";
  const APP = "did:plc:appaaaaaaaaaaaaaaaaaaaaa";
  const CAROL = "did:plc:carolaaaaaaaaaaaaaaaaaaa";
  const config: Config = configFrom({
    PUBLIC_URL: "https://groups.test",
    FOUNDER_ISSUERS: APP,
    PLC_URL: "https://plc.test",
    PLC_ROTATION_KEY: "11".repeat(32),
    SIGNING_KEY: "22".repeat(32)
  } as unknown as Env);
  let key: Secp256k1PrivateKeyExportable;
  const token = async (claims: Record<string, unknown>): Promise<string> => {
    const signed = `${b64({ typ: "JWT", alg: "ES256K" })}.${b64({
      iss: APP,
      aud: SERVICE,
      lxm: `${INTERNAL}.redeemAdmission`,
      exp: Math.floor(Date.now() / 1000) + 60,
      sub: CAROL,
      ...claims
    })}`;

    return `${signed}.${toBase64Url(await key.sign(encodeUtf8(signed)))}`;
  };

  // The PLC directory, knowing the app's key alone.
  beforeAll(async () => {
    key = await Secp256k1PrivateKeyExportable.createKeypair();

    const publicKeyMultibase = await key.exportPublicKey("multikey");

    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) =>
        decodeURIComponent(
          new URL(input instanceof Request ? input.url : String(input)).pathname
        ) === `/${APP}`
          ? Response.json({
              id: APP,
              verificationMethod: [
                {
                  id: `${APP}#atproto`,
                  type: "Multikey",
                  controller: APP,
                  publicKeyMultibase
                }
              ],
              service: []
            })
          : new Response("not found", { status: 404 })
      )
    );
  });

  afterEach(() => {
    vi.mocked(fetch).mockClear();
  });

  afterAll(() => {
    vi.unstubAllGlobals();
  });

  it("names the app that vouched and whom for, once it is that app's, for this host and method", async () => {
    await expect(admission(config, await token({}))).resolves.toEqual({
      issuer: APP,
      sub: CAROL
    });
  });

  it("is refused from an app this host doesn't trust, before its key is read", async () => {
    await expect(
      admission(
        config,
        await token({ iss: "did:plc:otheraaaaaaaaaaaaaaaaaaa" })
      )
    ).rejects.toMatchObject({ error: "InvalidAdmission" });
    expect(fetch).not.toHaveBeenCalled();
  });

  it("is refused for another method or host, lapsed, naming no one, or not a JWT", async () => {
    const tokens = await Promise.all(
      [
        { lxm: `${INTERNAL}.createGroup` },
        { aud: "did:web:elsewhere.test" },
        { exp: Math.floor(Date.now() / 1000) - 600 },
        { sub: undefined }
      ].map(token)
    );

    await expect(
      Promise.allSettled(tokens.map(async (one) => admission(config, one)))
    ).resolves.toMatchObject(
      tokens.map(() => ({
        status: "rejected",
        reason: { error: "InvalidAdmission" }
      }))
    );

    await expect(admission(config, "not a token")).rejects.toMatchObject({
      error: "InvalidAdmission"
    });
  });
});
