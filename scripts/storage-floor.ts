import { spawnSync } from "node:child_process";
import { join } from "node:path";

/**
 * The floor of the storage generation (`src/storage.ts`): the first code of the generation the checkout is of, whose Worker has to run on what this one's leaves. Run by itself, it prints the floor's commit, or nothing where there is none, for CI to build it.
 *
 * It is the newest commit of the checkout's own line that gave the generation its number, and that line is git's first parents: on `main` a pull request is then one change, which its merge makes, as what a branch was halfway was never anyone's to deploy. On the commit GitHub makes to try a pull request, the first parent is `main`.
 *
 * What counts is the number at a commit and at the one before it, wherever in `src` its line is: a commit that moved the line, or changed what is around it, gave it nothing. Having none, as before there were generations, is not the same as the first: that code said nothing it could be held to.
 */

/** The line that says the generation, as `src/storage.ts` has it. */
const LINE = "^export const STORAGE = [0-9]+;";

/** What git answers in `root`, or nothing where it exits with `none`. */
const git = (
  root: string,
  args: readonly string[],
  none?: number
): string | undefined => {
  const { error, status, stdout, stderr } = spawnSync("git", args, {
    cwd: root,
    encoding: "utf8"
  });

  if (error !== undefined) {
    throw error;
  }

  if (status !== 0 && status !== none) {
    throw new Error(`git ${args.join(" ")} failed: ${stderr.trim()}`);
  }

  return status === 0 ? stdout.trim() : undefined;
};

/** The generation of the code at `commit`, or of the files as they are without one: none where nothing says it. */
const generationAt = (root: string, commit?: string): number | undefined => {
  const found = git(
    root,
    [
      "grep",
      "-hE",
      ...(commit === undefined ? ["--untracked"] : []),
      LINE,
      ...(commit === undefined ? [] : [commit]),
      "--",
      "src"
    ],
    1
  );

  if (found === undefined) {
    return undefined;
  }

  const [line = "", ...others] = found.split("\n");

  if (others.length > 0) {
    throw new Error(
      `src says its storage generation more than once${commit === undefined ? "" : ` at ${commit}`}`
    );
  }

  return Number(/\d+/u.exec(line)?.[0]);
};

/** The commit that is the floor of the checkout at `root`: none where the generation is the checkout's own, raised by its commit or since it, so that no older code is held to it. Throws where git can't say. */
export const storageFloor = (root: string): string | undefined => {
  // Every line of code is new at the first commit of a history cut short, so it would be taken for the floor.
  if (git(root, ["rev-parse", "--is-shallow-repository"]) !== "false") {
    throw new Error(
      "this checkout doesn't have all of its history, so its storage floor can't be found: git fetch --unshallow"
    );
  }

  const generation = generationAt(root);

  if (generation === undefined) {
    throw new Error("nothing in src says the storage generation");
  }

  if (generationAt(root, "HEAD") !== generation) {
    return undefined;
  }

  // The commits that touched such a line, the newest first.
  const touched =
    git(root, [
      "log",
      "--first-parent",
      "-m",
      "--format=%H",
      `-G${LINE}`,
      "--",
      "src"
    ]) ?? "";
  const floor = touched.split("\n").find((commit) => {
    const before = git(
      root,
      ["rev-parse", "--verify", "--quiet", `${commit}^1`],
      1
    );

    return before === undefined || generationAt(root, before) !== generation;
  });

  if (floor === undefined) {
    throw new Error("git has no commit that gave the storage generation");
  }

  return floor === git(root, ["rev-parse", "HEAD"]) ? undefined : floor;
};

if (import.meta.main) {
  // oxlint-disable-next-line no-console -- what it is run for
  console.log(storageFloor(join(import.meta.dirname, "..")) ?? "");
}
