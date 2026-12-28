import { exec, execFile } from "node:child_process";
import {
  cp,
  mkdir,
  mkdtempDisposable,
  readFile,
  symlink,
  writeFile
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, relative } from "node:path";
import { promisify } from "node:util";
import { readBuildOutput } from "@cloudflare/build-output-utils";
import {
  afterAll,
  beforeAll,
  describe,
  expect,
  it,
  type ProvidedContext
} from "vite-plus/test";
import { serveControl } from "../../e2e/harness";
import type { DeployReport } from "../../scripts/deploy";
import { askHost } from "../../scripts/host";
import { newKeys } from "../../scripts/host-keys";
import { STORAGE } from "../storage";
import { startCloudflare } from "./cloudflare";
import { RUN_MS, runNode, type Ran } from "./run-node";
import { createGroup, HOST, HOST_URL, startSandbox } from "./sandbox";

/**
 * An operator who has Cumulus from npm runs what is in the package, not what is in this repository: the Worker and the command as they were packed, with the dependencies the package says it has, from a project with none of this code in it. Everything else in the suite could pass with a package that can't be installed, built or deployed. So this packs it, and goes through what they do in a project of theirs, outside the repository: `cumulus init`, `cf build`, a deploy as far as `--check`, and the host that comes of it.
 *
 * Nothing is installed from a registry. Each place has a `node_modules` of its own with the package in it and links to this repository's copies of what its `package.json` and the package's say they need, and of nothing else: a dependency the package uses and doesn't name isn't found.
 *
 * These are one operator's steps, in order: each goes on from the project as the one before left it.
 */

const ROOT = join(import.meta.dirname, "../..");

/** What is packed: the checkout, as far as packing it and running `cumulus` from it need. */
const CHECKOUT = [
  "src",
  "scripts",
  "spec",
  "lexicons",
  "cloudflare.config.ts",
  "vite.config.ts",
  "tsconfig.json",
  "package.json",
  "README.md",
  "LICENSE.md",
  "NOTICE"
];

interface Manifest {
  readonly name: string;
  readonly version: string;
  readonly bin: string;
  readonly dependencies: Readonly<Record<string, string>>;
  readonly peerDependencies: Readonly<Record<string, string>>;
}

const readJson = async <T>(file: string): Promise<T> =>
  JSON.parse(await readFile(file, "utf8")) as T;

const link = async (name: string, dir: string): Promise<void> => {
  const at = join(dir, "node_modules", name);

  await mkdir(dirname(at), { recursive: true });
  // A junction, on Windows, which needs no privilege.
  await symlink(join(ROOT, "node_modules", name), at, "junction");
};

/** The first block of `language` under `heading` in `docs/<doc>`: what an operator copies from there. */
const blockIn = async (
  doc: string,
  heading: string,
  language: string
): Promise<string> => {
  const [, section] = (await readFile(join(ROOT, "docs", doc), "utf8")).split(
    `\n## ${heading}\n`
  );
  const [, block] =
    section?.split(/^## /mu)[0]?.split(`\n\`\`\`${language}\n`) ?? [];

  if (block === undefined) {
    throw new Error(`docs/${doc} has no ${language} under ${heading}`);
  }

  return block.split(/^```$/mu)[0] ?? "";
};

/** The report, but for the stamp, which no two builds share. */
const reported = ({ code, stdout, stderr }: Ran): unknown => {
  expect(code).toBe(0);

  const { release, steps } = JSON.parse(stdout) as DeployReport;
  const { build } = release;

  // A line for each step, apart from the report.
  expect(stderr.trimEnd().split("\n")).toEqual(
    steps.map(({ step, says }) => `${step}: ${says}`)
  );

  expect(build).toMatch(/^[\da-f]{16}$/u);

  return JSON.parse(stdout.replaceAll(String(build), "stamp"));
};

describe("the package, in a project of an operator's own", () => {
  let dir: Awaited<ReturnType<typeof mkdtempDisposable>>;
  let cloudflare: Awaited<ReturnType<typeof startCloudflare>>;
  let checkout: string;
  let project: string;
  let manifest: Manifest;

  /** Installs the package in `at`, with its dependencies and `others`. */
  const install = async (
    at: string,
    others: readonly string[] = []
  ): Promise<void> => {
    for (const name of [...Object.keys(manifest.dependencies), ...others]) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- one after the other
      await link(name, at);
    }

    // A copy, as from a link Node would look for its dependencies beside what it leads to.
    await cp(
      join(dir.path, "package"),
      join(at, "node_modules", manifest.name),
      {
        recursive: true
      }
    );
  };

  /** Only the Cloudflare played here, whoever is signed in to the real one on this machine. */
  const env = (): Record<string, string> => ({
    CLOUDFLARE_API_BASE_URL: cloudflare.url,
    CLOUDFLARE_API_TOKEN: "a-token",
    CLOUDFLARE_ACCOUNT_ID: "account",
    CF_SEND_TELEMETRY: "false"
  });

  /** `cumulus`, by the file the package installed in `at` names as it. */
  const cumulus = async (
    args: readonly string[],
    at = project,
    more: {
      readonly cwd?: string;
      readonly env?: Record<string, string>;
      readonly nodeArgs?: readonly string[];
    } = {}
  ): Promise<Ran> =>
    runNode(
      [
        ...(more.nodeArgs ?? []),
        join(at, "node_modules", manifest.name, manifest.bin),
        ...args
      ],
      more.cwd ?? at,
      { ...env(), ...more.env }
    );

  /** The project's own `cf`. */
  const cf = async (...args: readonly string[]): Promise<Ran> =>
    runNode([join(project, "node_modules/cf/bin/cf"), ...args], project, env());

  /** The type check of the project, by its own `tsconfig.json`. */
  const typesOf = async (): Promise<Ran> =>
    runNode([join(ROOT, "node_modules/typescript/bin/tsc")], project);

  /** What `cf build` left in the project, as a sandbox runs it. */
  const built = async (): Promise<{
    script: string;
    worker: ProvidedContext["worker"];
    stamp: string;
  }> => {
    const { bundleDir, config } = (await readBuildOutput(project)).workers
      .default;
    const { manifest: modules, ...worker } = config;
    const stamp = worker.env?.["BUILD"];

    if (stamp?.type !== "text") {
      throw new Error("the build has no stamp");
    }

    return {
      script: join(bundleDir ?? "", modules?.mainModule ?? ""),
      worker,
      stamp: stamp.value
    };
  };

  beforeAll(async () => {
    dir = await mkdtempDisposable(join(tmpdir(), "cumulus-package-"));
    cloudflare = await startCloudflare(HOST);
    checkout = join(dir.path, "checkout");
    project = join(dir.path, "maple");

    // Copied, so that nothing is packed or built in this one while the other tests run.
    for (const name of CHECKOUT) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- one after the other
      await cp(join(ROOT, name), join(checkout, name), {
        recursive: true,
        filter: (from) => !relative(ROOT, from).includes("__tests__")
      });
    }

    await symlink(
      join(ROOT, "node_modules"),
      join(checkout, "node_modules"),
      "junction"
    );
    // It is built as it is packed (`prepack`), as it is for a release.
    await promisify(exec)("npm pack --offline --no-update-notifier", {
      cwd: checkout
    });
    manifest = await readJson(join(checkout, "package.json"));
    await promisify(execFile)(
      "tar",
      [
        "-xzf",
        `checkout/${manifest.name.slice(1).replace("/", "-")}-${manifest.version}.tgz`
      ],
      { cwd: dir.path }
    );
  }, 180_000);

  afterAll(async () => {
    await cloudflare?.[Symbol.asyncDispose]();
    await dir?.remove();
  });

  it(
    "makes the project with nothing installed but itself, as `yarn dlx` and `npx` run it, and says there what to install",
    { timeout: RUN_MS },
    async () => {
      const alone = join(dir.path, "alone");

      // Neither `cf` nor `wrangler`, which only a project has.
      await install(alone);

      const ran = await cumulus(
        [
          "init",
          "maple",
          "--url",
          HOST_URL,
          "--founders=did:web:alice.test",
          "--name=maple"
        ],
        alone,
        { cwd: dir.path }
      );

      expect(ran).toMatchObject({ code: 0, stderr: "" });
      expect(JSON.parse(ran.stdout)).toMatchObject({
        dir: project,
        files: [
          "package.json",
          "cloudflare.config.ts",
          "cumulus.deployment.ts",
          "src/index.ts",
          ".gitignore",
          ".yarnrc.yml"
        ],
        done: true
      });

      const own = await readJson<{
        dependencies: Record<string, string>;
        devDependencies: Record<string, string>;
      }>(join(project, "package.json"));

      // This version, and what it is known to be built with: `cf` builds with the wrangler a project's own `package.json` names.
      expect(own).toMatchObject({
        dependencies: { [manifest.name]: `^${manifest.version}` },
        devDependencies: manifest.peerDependencies
      });
      expect(Object.keys(own.devDependencies)).toEqual(["cf", "wrangler"]);
      // The file `keys new` writes there holds the host's private keys: a project put in git mustn't take it along.
      await expect(
        readFile(join(project, ".gitignore"), "utf8")
      ).resolves.toMatch(/^cumulus\.secrets\.json$/mu);
      // Without it, under Yarn, `cf build` finds no wrangler to build with.
      await expect(
        readFile(join(project, ".yarnrc.yml"), "utf8")
      ).resolves.toBe("nodeLinker: node-modules\n");
      await install(project, Object.keys(own.devDependencies));
    }
  );

  it(
    "builds there, and is what cf would deploy",
    { timeout: 2 * RUN_MS },
    async () => {
      await expect(cf("build")).resolves.toMatchObject({ code: 0 });

      const { stderr, stdout, code } = await cf(
        "deploy",
        "--prebuilt",
        "--dry-run"
      );

      expect(stdout + stderr).toContain("GroupDO, defined in maple");
      expect(code).toBe(0);
      expect(cloudflare.uploads).toEqual([]);
    }
  );

  it(
    "is typed for a project that checks its own files",
    { timeout: RUN_MS },
    async () => {
      await writeFile(
        join(project, "tsconfig.json"),
        JSON.stringify({
          compilerOptions: {
            strict: true,
            noEmit: true,
            skipLibCheck: true,
            module: "nodenext",
            target: "esnext",
            types: ["node"],
            typeRoots: [join(ROOT, "node_modules/@types")]
          },
          include: ["*.ts", "src", ".cloudflare/types"]
        })
      );
      await expect(typesOf()).resolves.toEqual({
        code: 0,
        stdout: "",
        stderr: ""
      });
    }
  );

  it(
    "goes through a deploy as it does in a checkout, from anywhere in the project",
    { timeout: 3 * RUN_MS },
    async () => {
      const deployment = join(project, "cumulus.deployment.ts");
      const secrets = join(dir.path, "secrets.json");

      await newKeys(secrets);

      const check = [
        "deploy",
        "--check",
        "--deployment",
        deployment,
        "--secrets",
        secrets
      ];
      // From a directory in the project, as `cf` finds its own from.
      const there = reported(
        await cumulus(check, project, { cwd: join(project, "src") })
      );

      expect(there).toMatchObject({
        outcome: "checked",
        first: true,
        worker: "maple",
        release: { version: manifest.version, commit: null },
        blocked: [],
        unchecked: [],
        done: true
      });
      expect(there).toEqual(
        reported(
          await runNode(
            [join(checkout, "scripts/cumulus.ts"), ...check],
            checkout,
            env()
          )
        )
      );
      expect(cloudflare.uploads).toEqual([]);
      expect(cloudflare.unknown).toEqual([]);
    }
  );

  it(
    "is a host that says which build it is, with no git to say it by, and that status finds to be what is here",
    { timeout: 3 * RUN_MS },
    async () => {
      const { stamp, ...build } = await built();
      const sandbox = await startSandbox({
        accounts: [],
        founders: [],
        singleGroup: true,
        built: build
      });
      const control = await serveControl(sandbox.terrarium);

      try {
        await expect(
          (await sandbox.fetch("/xrpc/_health")).json()
        ).resolves.toEqual({
          version: manifest.version,
          commit: null,
          build: stamp,
          storage: STORAGE
        });

        const { code, stdout } = await cumulus(["status"], project, {
          env: { TERRARIUM_URL: control.url, TERRARIUM_UNOWNED: "refuse" },
          nodeArgs: [
            "--import",
            import.meta.resolve("@saeris/terrarium/register")
          ]
        });

        expect(JSON.parse(stdout)).toMatchObject({
          host: { build: stamp, signingKey: sandbox.signingKey },
          project: { version: manifest.version, commit: null },
          newerRelease: null,
          done: true
        });
        expect(code).toBe(0);
      } finally {
        await control.close();
        await sandbox.dispose();
      }
    }
  );

  it(
    "is changed in src/index.ts alone, its Durable Objects still the package's, and the build after is told from the one before",
    { timeout: 3 * RUN_MS },
    async () => {
      const before = await built();

      // What docs/deploying.md tells an operator to write.
      await writeFile(
        join(project, "src/index.ts"),
        await blockIn("deploying.md", "Changing what it answers", "ts")
      );
      await expect(typesOf()).resolves.toMatchObject({ code: 0, stdout: "" });
      await expect(cf("build")).resolves.toMatchObject({ code: 0 });

      const { stamp, ...build } = await built();

      expect(stamp).not.toBe(before.stamp);

      const sandbox = await startSandbox({
        accounts: ["alice"],
        founders: ["alice"],
        singleGroup: true,
        built: build
      });

      try {
        await expect((await sandbox.fetch("/about")).text()).resolves.toBe(
          "Maple's own group host"
        );
        await expect(
          (await sandbox.fetch("/xrpc/_health")).json()
        ).resolves.toMatchObject({ build: stamp });

        // A group is made in both kinds of object.
        const made = await createGroup(sandbox, sandbox.accounts["alice"]!, {
          handle: HOST,
          displayName: "Maple"
        });

        expect(made.status).toBe(200);

        const { did } = await made.json<{ did: string }>();

        await expect(
          (await sandbox.fetch("/.well-known/atproto-did")).text()
        ).resolves.toBe(did);
      } finally {
        await sandbox.dispose();
      }
    }
  );

  it(
    "answers security.txt as docs/deploying-from-a-repository.md has it, and as the host everywhere else, by all that a deploy asks",
    { timeout: 3 * RUN_MS },
    async () => {
      await writeFile(
        join(project, "src/index.ts"),
        await blockIn(
          "deploying-from-a-repository.md",
          "Changing the host",
          "ts"
        )
      );
      await expect(typesOf()).resolves.toMatchObject({ code: 0, stdout: "" });
      await expect(cf("build")).resolves.toMatchObject({ code: 0 });

      const { stamp, ...build } = await built();
      const sandbox = await startSandbox({
        accounts: ["alice"],
        founders: ["alice"],
        singleGroup: true,
        built: build
      });

      try {
        const security = await sandbox.fetch("/.well-known/security.txt");

        expect(security.headers.get("content-type")).toBe(
          "text/plain; charset=utf-8"
        );
        await expect(security.text()).resolves.toMatch(
          /^Contact: mailto:.+\nExpires: .+Z\n$/u
        );
        // The build after would be put back if these weren't the host's own.
        await expect(
          askHost(HOST_URL, async (input) =>
            sandbox.fetch(new URL(new Request(input).url).pathname)
          )
        ).resolves.toEqual({
          version: manifest.version,
          commit: null,
          build: stamp,
          did: `did:web:${HOST}`,
          signingKey: sandbox.signingKey,
          storage: STORAGE
        });
        // In both kinds of object.
        expect(
          (
            await createGroup(sandbox, sandbox.accounts["alice"]!, {
              handle: HOST,
              displayName: "Maple"
            })
          ).status
        ).toBe(200);
      } finally {
        await sandbox.dispose();
      }
    }
  );

  it("is kept up to date by the Dependabot file in the docs, which names all the project depends on: one it left out would stay as it is, and nobody be told", async () => {
    const own = await readJson<{
      dependencies: Record<string, string>;
      devDependencies: Record<string, string>;
    }>(join(project, "package.json"));
    const file = await blockIn(
      "deploying-from-a-repository.md",
      "Keeping up to date",
      "yaml"
    );
    const { allowed = "" } =
      /^ {4}allow:\n(?<allowed>(?: {6}.*\n)+)/mu.exec(file)?.groups ?? {};

    expect(
      [...allowed.matchAll(/dependency-name: "(?<name>.+)"/gu)].map(
        ({ groups }) => groups?.["name"]
      )
    ).toEqual(Object.keys({ ...own.dependencies, ...own.devDependencies }));
  });

  it("is deployed by the workflow in the docs for a push to main alone, one at a time, with the token in the deploy's own step: a pull request's code would run with it, and a deploy cancelled halfway has not been checked", async () => {
    const workflow = await blockIn(
      "deploying-from-a-repository.md",
      "From GitHub Actions instead",
      "yaml"
    );
    const [before, deploying] = workflow.split("- run: yarn cumulus deploy\n");

    expect(workflow).toContain(
      "\non:\n  push:\n    branches: [main]\n\npermissions:\n  contents: read\n"
    );
    expect(workflow).toContain("cancel-in-progress: false");
    expect(before).not.toContain("secrets.");
    expect(deploying).toContain("secrets.CLOUDFLARE_API_TOKEN");
  });
});
