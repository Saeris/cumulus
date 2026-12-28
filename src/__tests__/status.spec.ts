import { mkdtempDisposable, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vite-plus/test";
import manifest from "../../package.json" with { type: "json" };
import { isNewer, statusOf, type Status } from "../../scripts/status";

/**
 * `cumulus status` is asked often, and by scripts, which go by its exit code: whether the host runs what is here is all that decides it. That a newer release is out is said beside it, for a person to read, so the registry it is asked of must never be a reason it fails; and all the registry may learn is that somebody asked.
 *
 * What it says of a host by its commit is in `deploy-cf.spec.ts`, and `cli.spec.ts` asks a real one.
 */

const HOST = "https://maple.example.com";
const LATEST = "https://registry.npmjs.org/@saeris/cumulus/latest";

/** What it says in a project without git, of a host that runs `version` built from `commit`, where the registry answers as `registry` does. */
const status = async (
  registry: () => Response,
  { version = manifest.version, commit = null as string | null } = {}
): Promise<{ says: Status; asked: { url: string; init: unknown }[] }> => {
  await using dir = await mkdtempDisposable(join(tmpdir(), "cumulus-status-"));
  const asked: { url: string; init: unknown }[] = [];

  await writeFile(
    join(dir.path, "cumulus.deployment.ts"),
    `export default ${JSON.stringify({
      name: "maple",
      bucket: "maple-blobs",
      vars: { PUBLIC_URL: HOST }
    })};`
  );

  const says = await statusOf(dir.path, undefined, async (input, init) => {
    const { url } = new Request(input);

    if (!url.startsWith(HOST)) {
      asked.push({ url, init });

      return registry();
    }

    const did = "did:web:maple.example.com";

    return Response.json(
      url.endsWith("_health")
        ? { version, commit, build: "a".repeat(16) }
        : { did, id: did, verificationMethod: [{ publicKeyMultibase: "z" }] }
    );
  });

  return { says, asked };
};

const missing = (): Response => new Response(null, { status: 404 });
const released = (version: string) => () => Response.json({ version });

describe("what a host runs, beside what is here", () => {
  it("is the same by its version where there is no git to say more, as a project from npm may have none", async () => {
    expect((await status(missing)).says).toMatchObject({
      host: { build: "a".repeat(16) },
      project: { version: manifest.version, commit: null },
      differs: false,
      done: true
    });

    // Updated here, and not deployed yet; and deployed from somewhere that has git.
    for (const host of [{ version: "0.0.1" }, { commit: "b".repeat(40) }]) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- one after the other
      expect((await status(missing, host)).says).toMatchObject({
        differs: true,
        done: false
      });
    }
  });

  it("comes with a newer release, where there is one, which changes nothing of whether the host runs what is here", async () => {
    const { says, asked } = await status(released("9999.0.0"));

    expect(says).toMatchObject({ newerRelease: "9999.0.0", done: true });
    // Nothing of the host's or its operator's.
    expect(asked).toEqual([
      { url: LATEST, init: { signal: expect.any(AbortSignal) } }
    ]);
  });

  it.each<[what: string, registry: () => Response]>([
    ["has no such package", () => new Response("{}", { status: 404 })],
    ["fails", () => new Response(null, { status: 503 })],
    [
      "can't be reached",
      () => {
        throw new TypeError("fetch failed");
      }
    ],
    ["answers something else", () => new Response("<html>")],
    ["names no version", () => Response.json({ name: "cumulus" })],
    ["has the version that is here", released(manifest.version)]
  ])("says nothing of one where the registry %s", async (_what, registry) => {
    await expect(status(registry)).resolves.toMatchObject({
      says: { newerRelease: null, differs: false, done: true }
    });
  });
});

describe("a newer release", () => {
  it.each([
    ["0.2.0", "0.1.9", true],
    // As numbers, not as text.
    ["0.10.0", "0.9.0", true],
    ["1.0.0", "0.10.10", true],
    ["0.1.0", "0.1.0", false],
    // An operator who went on ahead is told of nothing to go back to.
    ["0.1.9", "0.2.0", false],
    // Its own prerelease comes before it, and the next one's after.
    ["1.0.0", "1.0.0-beta.1", true],
    ["1.0.0", "1.0.1-beta.1", false],
    // Nobody is told to deploy a prerelease.
    ["1.0.0-beta.1", "0.9.0", false],
    ["latest", "0.9.0", false]
  ])("%s, for someone with %s: %s", (latest, installed, newer) => {
    expect(isNewer(latest, installed)).toBe(newer);
  });
});
