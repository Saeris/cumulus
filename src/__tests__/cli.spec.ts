import { execFile } from "node:child_process";
import { mkdtempDisposable, readFile, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Secp256k1PrivateKeyExportable } from "@atcute/crypto";
import type { Account } from "@saeris/terrarium";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import { serveControl } from "../../e2e/harness";
import manifest from "../../package.json" with { type: "json" };
import { SERVICE_DID, startSandbox, type Sandbox } from "./sandbox";
import { makeGroup, type Group } from "./spec/groups";

/**
 * What an operator runs is a command, not the functions behind it, and often by a script that goes by its exit code alone: 0 says that a key is needed no more and may be deleted. So each is run here as they run it, in a process of its own. It must exit 0 only when it is done, do nothing at all when it was asked wrongly (a mistyped `--check` must not change every group), and say what is wrong in words, as an operator in a hurry after a leak has no use for a stack trace. And a password on the command line is refused, as others on the machine can see it there.
 *
 * The sandbox's addresses are no real ones, and its PDSes don't listen, so the process that has to reach them is started with Terrarium's `register`, which sends its requests on to the sandbox over a port of this machine. The rest is as an operator has it.
 */

const ROOT = join(import.meta.dirname, "../..");
const RUN_MS = 60_000;

interface Ran {
  readonly code: number;
  readonly stdout: string;
  readonly stderr: string;
}

/** `cumulus`, by the file `package.json` names as it, with `args`, and `env` for all it is told of the operator. */
const cumulus = async (
  args: readonly string[],
  env: Readonly<Record<string, string>> = {},
  nodeArgs: readonly string[] = []
): Promise<Ran> =>
  new Promise((resolve) => {
    const child = execFile(
      process.execPath,
      [...nodeArgs, join(ROOT, manifest.bin), ...args],
      {
        cwd: ROOT,
        env: {
          ...Object.fromEntries(
            Object.entries(process.env).filter(
              ([name]) => !/^(?:CUMULUS|OPERATOR|TERRARIUM|VITEST)/u.test(name)
            )
          ),
          ...env
        },
        timeout: RUN_MS
      },
      (_error, stdout, stderr) => {
        resolve({ code: child.exitCode ?? -1, stdout, stderr });
      }
    );
  });

const OPERATOR = {
  OPERATOR_PDS: "https://pds.example",
  OPERATOR: "oscar.example",
  OPERATOR_PASSWORD: "hunter2"
};
const HOST = "https://groups.example";

/** That it was not done, and said so in words alone. */
const expectRefused = (
  { code, stdout, stderr }: Ran,
  says: readonly string[]
): void => {
  for (const each of says) {
    expect(stderr).toContain(each);
  }

  expect(stderr).not.toMatch(/^\s+at |\.ts:\d|node:internal/mu);
  expect(stdout).toBe("");
  expect(code).toBe(1);
};

describe("the cumulus command", { timeout: RUN_MS }, () => {
  it.each([
    [
      [],
      ["deploy", "status", "keys", "group-keys", "rotation-key", "--version"]
    ],
    [
      ["deploy"],
      ["--deployment", "--secrets", "--check", "--wait", "--first-wait"]
    ],
    [["status"], ["--deployment"]],
    [["keys"], ["new"]],
    [["keys", "new"], ["--out"]],
    [["group-keys"], ["store", "change"]],
    [["rotation-key"], ["change"]],
    [
      ["group-keys", "store"],
      ["<HOST>", "--check", ...Object.keys(OPERATOR)]
    ],
    [
      ["group-keys", "change"],
      ["<HOST>", "--before", "--group", "--check", ...Object.keys(OPERATOR)]
    ],
    [
      ["rotation-key", "change"],
      ["<HOST>", "--check", ...Object.keys(OPERATOR)]
    ]
  ])("says what %j is and takes, with --help", async (route, says) => {
    const { code, stdout, stderr } = await cumulus([...route, "--help"]);

    for (const each of says) {
      expect(stdout).toContain(each);
    }

    expect(stderr).toBe("");
    expect(code).toBe(0);
  });

  it("says its version", async () => {
    await expect(cumulus(["--version"])).resolves.toEqual({
      code: 0,
      stdout: `cumulus ${manifest.version}\n`,
      stderr: ""
    });
  });

  it.each([[[]], [["keys"]], [["group-keys"]], [["rotation-key"]]])(
    "is not done where %j names nothing to do, and says what there is",
    async (route) => {
      expectRefused(await cumulus(route, OPERATOR), ["Commands:"]);
    }
  );

  it.each([
    ["no host", ["rotation-key", "change"], ["host: "]],
    ["a host that is no URL", ["group-keys", "store", "groups"], ["host: "]],
    [
      "a mistyped --check",
      ["rotation-key", "change", HOST, "--chek"],
      ["--chek"]
    ],
    ["no such command", ["group-keys", "sotre", HOST], ["sotre"]],
    ["no --before", ["group-keys", "change", HOST], ["before: "]],
    [
      "a --before and a --group that are none",
      [
        "group-keys",
        "change",
        HOST,
        "--before",
        "yesterday",
        "--group",
        "maple.example"
      ],
      ["before: ", "group: "]
    ],
    [
      "a password on the command line",
      ["group-keys", "store", HOST, "--operator-password=hunter2"],
      ["--operator-password"]
    ]
  ])("refuses %s, in words", async (_what, args, says) => {
    expectRefused(await cumulus(args, OPERATOR), says);
  });

  it("makes a host's secrets, saying the public halves of the keys in the file and nothing of what is secret, and never over a file that is there", async () => {
    await using dir = await mkdtempDisposable(join(tmpdir(), "cumulus-keys-"));
    const file = join(dir.path, "secrets.json");
    const ran = await cumulus(["keys", "new", "--out", file]);

    expect(ran).toMatchObject({ code: 0, stderr: "" });

    const written = await readFile(file, "utf8");
    const secrets = JSON.parse(written) as Record<string, string>;

    // What `cf deploy --secrets-file` takes, by the names the host reads.
    expect(Object.keys(secrets)).toEqual([
      "PLC_ROTATION_KEY",
      "SIGNING_KEY",
      "KEY_ENCRYPTION_KEY"
    ]);

    const publicHalf = async (name: string): Promise<string> =>
      (
        await Secp256k1PrivateKeyExportable.importRaw(
          Buffer.from(secrets[name] ?? "", "hex")
        )
      ).exportPublicKey("did");

    expect(JSON.parse(ran.stdout)).toEqual({
      file,
      publicKeys: {
        PLC_ROTATION_KEY: await publicHalf("PLC_ROTATION_KEY"),
        SIGNING_KEY: await publicHalf("SIGNING_KEY")
      },
      // The owner has to copy it before going on.
      onlyCopy: true,
      done: true
    });

    // Windows has no such modes, and says of any file that all may write it.
    expect((await stat(file)).mode & 0o777).toBe(
      process.platform === "win32" ? 0o666 : 0o600
    );

    // Run again, as someone would who lost track: what may be the only copy stays.
    const again = await cumulus(["keys", "new", "--out", file]);

    expectRefused(again, [file, "is there already"]);
    await expect(readFile(file, "utf8")).resolves.toBe(written);

    // A key given the wrong way round, which a deploy refuses.
    await writeFile(file, written.replace("SIGNING_KEY", "SIGNING"));

    const refused = await cumulus(["deploy", "--secrets", file]);

    expectRefused(refused, ["SIGNING_KEY"]);

    for (const secret of Object.values(secrets)) {
      expect(secret).toMatch(/^[\da-f]{64}$/u);

      for (const { stdout, stderr } of [ran, again, refused]) {
        expect(stdout + stderr).not.toContain(secret);
      }
    }
  });

  it("deploys nothing, and asks no host, where the deployment it is given isn't there", async () => {
    for (const command of ["deploy", "status"]) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- one after the other
      expectRefused(await cumulus([command, "--deployment", "none.ts"]), [
        join(ROOT, "none.ts"),
        "cumulus.deployment.example.ts"
      ]);
      // As `cloudflare.config.ts` is told of it.
      expectRefused(
        // oxlint-disable-next-line eslint/no-await-in-loop -- one after the other
        await cumulus([command], { CUMULUS_DEPLOYMENT: "none.ts" }),
        [join(ROOT, "none.ts")]
      );
    }
  });

  it("names every variable of the operator's that is missing, and what else is, at once", async () => {
    expectRefused(await cumulus(["rotation-key", "change"]), [
      "host: ",
      ...Object.keys(OPERATOR).map((name) => `${name}: `)
    ]);

    const { OPERATOR_PASSWORD: _, ...rest } = OPERATOR;
    const ran = await cumulus(["group-keys", "store", HOST], rest);

    expectRefused(ran, ["OPERATOR_PASSWORD: "]);
    expect(ran.stderr).not.toContain("OPERATOR_PDS");
    expectRefused(
      await cumulus(["group-keys", "store", HOST], {
        ...OPERATOR,
        OPERATOR: "not a handle"
      }),
      ["OPERATOR: "]
    );
  });

  it("says why a host can't be reached", async () => {
    // Nothing listens on port 1.
    expectRefused(
      await cumulus(["group-keys", "store", "http://127.0.0.1:1"], OPERATOR),
      ["fetch failed: "]
    );
  });

  describe("against a host", { timeout: 2 * RUN_MS }, () => {
    let sandbox: Sandbox;
    let control: Awaited<ReturnType<typeof serveControl>>;
    let secrets: Record<string, string>;
    let previousDid: string;
    let currentDid: string;
    let current: string;
    const groups: Group[] = [];

    /** A command as `account` runs it, its report read. */
    const run = async (
      account: Account,
      ...args: readonly string[]
    ): Promise<Ran> =>
      cumulus(
        args,
        {
          OPERATOR_PDS: account.endpoint,
          OPERATOR: account.handle,
          OPERATOR_PASSWORD: account.password,
          TERRARIUM_URL: control.url,
          TERRARIUM_UNOWNED: "refuse"
        },
        ["--import", "@saeris/terrarium/register"]
      );
    const reports = async (
      ...args: readonly string[]
    ): Promise<{ code: number; report: Record<string, unknown> }> => {
      const { code, stdout, stderr } = await run(
        sandbox.accounts["oscar"]!,
        ...args
      );

      expect(stderr).toBe("");

      return {
        code,
        report: JSON.parse(stdout) as Record<string, unknown>
      };
    };

    /** What the sandbox's directory says of each group. */
    const listed = async (): Promise<
      {
        rotationKeys: string[];
        verificationMethods: Record<string, string>;
      }[]
    > =>
      Promise.all(
        groups.map(async ({ did }) =>
          (
            await sandbox.terrarium.fetch(
              new Request(`https://plc.directory/${did}/data`)
            )
          ).json()
        )
      );

    beforeAll(async () => {
      sandbox = await startSandbox({
        accounts: ["alice", "oscar"],
        admins: ["oscar"]
      });
      control = await serveControl(sandbox.terrarium);

      const [before, after] = await Promise.all([
        Secp256k1PrivateKeyExportable.createKeypair(),
        Secp256k1PrivateKeyExportable.createKeypair()
      ]);

      secrets = { PLC_ROTATION_KEY: await before.exportPrivateKey("rawHex") };
      current = await after.exportPrivateKey("rawHex");
      previousDid = await before.exportPublicKey("did");
      currentDid = await after.exportPublicKey("did");
      await sandbox.restart(false, secrets);

      for (const label of ["ash", "birch"]) {
        // oxlint-disable-next-line eslint/no-await-in-loop -- one after the other
        groups.push(await makeGroup(sandbox, "alice", label));
      }
    }, 120_000);

    afterAll(async () => {
      await control?.close();
      await sandbox?.dispose();
    });

    it("says what the host runs and who it is, and that this checkout would deploy something else, to anyone", async () => {
      await using dir = await mkdtempDisposable(
        join(tmpdir(), "cumulus-status-")
      );
      const deployment = join(dir.path, "deployment.ts");

      await writeFile(
        deployment,
        `export default ${JSON.stringify({
          name: "maple",
          bucket: "maple-blobs",
          vars: { PUBLIC_URL: sandbox.url }
        })};`
      );
      // From long ago.
      await sandbox.restart(false, {
        ...secrets,
        COMMIT: "0".repeat(40),
        BUILD: "1".repeat(16)
      });

      // Nothing of an operator's: neither who they are nor Cloudflare's token.
      const { code, stdout, stderr } = await cumulus(
        ["status", "--deployment", deployment],
        { TERRARIUM_URL: control.url, TERRARIUM_UNOWNED: "refuse" },
        ["--import", "@saeris/terrarium/register"]
      );

      // The sandbox's own words, as it reaches no registry: the command says nothing of it.
      expect(stderr).toBe(
        "Terrarium refused a request to https://registry.npmjs.org, which it doesn't own.\n"
      );
      expect(JSON.parse(stdout)).toMatchObject({
        url: sandbox.url,
        host: {
          version: manifest.version,
          commit: "0".repeat(40),
          build: "1".repeat(16),
          did: SERVICE_DID,
          signingKey: sandbox.signingKey
        },
        project: { version: manifest.version },
        differs: true,
        newerRelease: null,
        done: false
      });
      expect(code).toBe(1);
    });

    it("stores every group's keys as the settings say, and with --check only says how they are", async () => {
      const store = ["group-keys", "store", sandbox.url];

      secrets["KEY_ENCRYPTION_KEY"] = "a1".repeat(32);
      await sandbox.restart(false, secrets);

      const unsealed = {
        code: 1,
        report: { groups: 2, stored: { unsealed: 2 }, done: false }
      };

      // Asked twice: the first changed nothing.
      await expect(reports(...store, "--check")).resolves.toMatchObject(
        unsealed
      );
      await expect(reports(...store, "--check")).resolves.toMatchObject(
        unsealed
      );

      const { code, report } = await reports(...store);

      expect(report).toMatchObject({
        stored: { [String(report["storing"])]: 2 },
        failed: [],
        done: true
      });
      expect(code).toBe(0);
      await expect(reports(...store, "--check")).resolves.toEqual({
        code: 0,
        report
      });
    });

    it("gives groups whose keys are from before a time new ones, one alone or all", async () => {
      const [ash, birch] = await listed();
      const before = new Date().toISOString();
      const change = ["group-keys", "change", sandbox.url, "--before", before];

      await expect(reports(...change, "--check")).resolves.toMatchObject({
        code: 1,
        report: { before, states: { old: 2 }, done: false }
      });
      await expect(listed()).resolves.toEqual([ash, birch]);
      await expect(
        reports(...change, "--group", groups[0]!.did)
      ).resolves.toMatchObject({
        code: 0,
        report: { groups: 1, states: { current: 1 }, done: true }
      });

      const [changed, left] = await listed();

      expect(changed?.verificationMethods).not.toEqual(
        ash?.verificationMethods
      );
      expect(left).toEqual(birch);
      await expect(reports(...change)).resolves.toMatchObject({
        code: 0,
        report: { groups: 2, states: { current: 2 }, done: true }
      });

      const all = await listed();

      expect(all[0]).toEqual(changed);
      expect(all[1]?.verificationMethods).not.toEqual(
        birch?.verificationMethods
      );
    });

    it("puts the host's rotation key in the place of the one before it", async () => {
      const change = ["rotation-key", "change", sandbox.url];

      secrets["PLC_ROTATION_KEY_PREVIOUS"] = secrets["PLC_ROTATION_KEY"]!;
      secrets["PLC_ROTATION_KEY"] = current;
      await sandbox.restart(false, secrets);

      const keys = { current: currentDid, previous: previousDid };

      await expect(reports(...change, "--check")).resolves.toMatchObject({
        code: 1,
        report: { ...keys, states: { previous: 2 }, done: false }
      });
      await expect(listed()).resolves.toMatchObject([
        { rotationKeys: [previousDid] },
        { rotationKeys: [previousDid] }
      ]);
      await expect(reports(...change)).resolves.toMatchObject({
        code: 0,
        report: { ...keys, states: { current: 2 }, others: [], done: true }
      });
      await expect(listed()).resolves.toMatchObject([
        { rotationKeys: [currentDid] },
        { rotationKeys: [currentDid] }
      ]);
    });

    it("says what refused it: the host, someone who is no operator of it, or their PDS, a wrong password", async () => {
      const alice = sandbox.accounts["alice"]!;
      const change = ["rotation-key", "change", sandbox.url, "--check"];

      expectRefused(await run(alice, ...change), ["403", "Forbidden"]);

      const ran = await run({ ...alice, password: "mistaken" }, ...change);

      expectRefused(ran, ["createSession answered 401"]);
      expect(ran.stderr).not.toContain("mistaken");
    });
  });
});
