import { execFile } from "node:child_process";
import {
  mkdir,
  mkdtempDisposable,
  readFile,
  rename,
  writeFile
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { promisify } from "node:util";
import { afterEach, beforeEach, describe, expect, it } from "vite-plus/test";
import { storageFloor } from "../../scripts/storage-floor";

/**
 * Every change is held to the first code of its storage generation, which git alone knows. Taken for a later commit than it is, the floor would let through a change that an operator who skipped releases can't go back over, with CI green; taken for one of another generation, it would fail changes that are right.
 */

const ROOT = join(import.meta.dirname, "../..");

describe("the first code of a storage generation", { timeout: 60_000 }, () => {
  let dir: Awaited<ReturnType<typeof mkdtempDisposable>>;

  const git = async (...args: string[]): Promise<string> =>
    (await promisify(execFile)("git", args, { cwd: dir.path })).stdout.trim();
  const write = async (file: string, contents: string): Promise<void> =>
    writeFile(join(dir.path, "src", file), contents);
  /** Everything as it is committed: the commit. */
  const commit = async (): Promise<string> => {
    await git("add", "--all");
    await git("commit", "--quiet", "--allow-empty", "--message", "a change");

    return git("rev-parse", "HEAD");
  };
  /** The generation said to be `generation`, among other code, `before` it. */
  const says = async (generation: number, before = ""): Promise<void> =>
    write(
      "storage.ts",
      `${before}export const STORAGE = ${String(generation)};\n`
    );
  const branch = async (name: string): Promise<void> => {
    await git("switch", "--quiet", "--create", name);
  };
  /** `name` merged into `main`, as GitHub merges a pull request: the merge. */
  const merge = async (name: string): Promise<string> => {
    await git("switch", "--quiet", "main");
    await git("merge", "--quiet", "--no-ff", "--message", "a merge", name);

    return git("rev-parse", "HEAD");
  };

  beforeEach(async () => {
    dir = await mkdtempDisposable(join(tmpdir(), "cumulus-floor-"));
    await mkdir(join(dir.path, "src"));
    await git("init", "--quiet", "--initial-branch", "main");
    await git("config", "user.name", "Cumulus");
    await git("config", "user.email", "cumulus@example.com");
    await git("config", "commit.gpgsign", "false");
    await write("index.ts", "export {};\n");
    await commit();
  });

  afterEach(async () => {
    await dir.remove();
  });

  it("is the commit that gave it its number, not the last to touch the line, to move it in its file or to take it to another", async () => {
    await says(1);

    const first = await commit();

    // Nothing older to hold it to, on the commit itself.
    expect(storageFloor(dir.path)).toBeUndefined();

    await says(1, "// Moved down.\n\nconst other = 1;\n\n");
    await commit();
    expect(storageFloor(dir.path)).toBe(first);

    await rename(
      join(dir.path, "src/storage.ts"),
      join(dir.path, "src/generation.ts")
    );
    await commit();
    await write(
      "generation.ts",
      "export const STORAGE = 1; // Said on a line that says more.\n"
    );
    await commit();
    expect(storageFloor(dir.path)).toBe(first);
  });

  it("is the first of the generation the checkout is of, and none where the files as they are raise it", async () => {
    await says(1);
    await commit();
    await says(2);

    expect(storageFloor(dir.path)).toBeUndefined();

    const second = await commit();

    await write("index.ts", "export const more = 1;\n");
    await commit();
    expect(storageFloor(dir.path)).toBe(second);
  });

  it("is the merge that raised it, on main: a branch may have raised it before its tables were what they were merged as", async () => {
    await says(1);
    await commit();
    await branch("raises");
    await says(2);
    await commit();
    await write("index.ts", "export const table = 1;\n");
    await commit();

    const raised = await merge("raises");

    expect(storageFloor(dir.path)).toBeUndefined();
    await branch("after");
    await write("index.ts", "export const table = 2;\n");
    await commit();
    await merge("after");
    expect(storageFloor(dir.path)).toBe(raised);
  });

  it("is refused of a history cut short, whose first commit would pass for it, and every change with it", async () => {
    await says(1);
    await commit();
    await commit();

    const url = pathToFileURL(dir.path).href;
    const shallow = join(dir.path, "shallow");

    await git("clone", "--quiet", "--depth", "1", url, shallow);
    expect(() => storageFloor(shallow)).toThrow(/all of its history/u);
  });

  it("is found by the line src/storage.ts has", async () => {
    await expect(
      readFile(join(ROOT, "src/storage.ts"), "utf8")
    ).resolves.toMatch(/^export const STORAGE = \d+;$/mu);
  });
});
