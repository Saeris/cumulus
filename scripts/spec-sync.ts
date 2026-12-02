/**
 * Keeps `spec/upstream/` a byte-for-byte copy of the Atmosphere Groups spec repository at one commit, and `spec/spec.lock.json` the record of that commit and of each file's SHA-256, which a test holds the copy to.
 *
 * - `yarn spec:sync <commit>` fetches the repository, copies `spec.md`, the licences, `lexicons/` and `examples/` as that commit has them (every byte as git holds it), and rewrites the lock.
 * - `yarn spec:check [ref]` fetches the repository and says what changed in those files between the pinned commit and `ref` (its default branch unless named), changing nothing. It exits 1 when something did.
 *
 * `--repo <url or path>` reads another copy of the repository, such as a local clone.
 */
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  mkdtempSync,
  mkdirSync,
  readFileSync,
  rmSync,
  writeFileSync
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";

const REPOSITORY = "https://tangled.org/atmospheregroups.org/spec";
const ROOT = resolve(import.meta.dirname, "..");
const UPSTREAM = join(ROOT, "spec/upstream");
const LOCK = join(ROOT, "spec/spec.lock.json");

interface Lock {
  readonly repository: string;
  readonly commit: string;
  readonly files: Readonly<Record<string, string>>;
}

/** The files of the repository cumulus keeps: the text a host is held to, the schemas, the examples, and the licences they are under. */
const vendored = (path: string): boolean =>
  path === "spec.md" ||
  path.startsWith("LICENSE") ||
  path.startsWith("lexicons/") ||
  path.startsWith("examples/");

const sha256 = (bytes: Uint8Array): string =>
  createHash("sha256").update(bytes).digest("hex");

const git = (dir: string, ...args: string[]): Buffer =>
  execFileSync("git", ["-C", dir, ...args], {
    maxBuffer: 64 * 1024 * 1024
  });

/** A bare clone of the repository, in a directory of its own that `done` removes. */
const fetchRepository = (
  repository: string
): { dir: string; done: () => void } => {
  const dir = mkdtempSync(join(tmpdir(), "atgrp-spec-"));

  execFileSync("git", ["clone", "--quiet", "--bare", repository, dir], {
    stdio: ["ignore", "ignore", "inherit"]
  });

  return {
    dir,
    done: () => {
      rmSync(dir, { recursive: true, force: true });
    }
  };
};

/** The full commit `ref` names, or a failure saying it names none. */
const commitOf = (dir: string, ref: string): string =>
  git(dir, "rev-parse", "--verify", `${ref}^{commit}`).toString().trim();

/** Each vendored file at `commit`, with its bytes as git holds them. */
const filesAt = (dir: string, commit: string): Map<string, Buffer> => {
  const paths = git(dir, "ls-tree", "-r", "--name-only", commit)
    .toString()
    .split("\n")
    .filter((path) => path !== "" && vendored(path))
    .toSorted();

  return new Map(
    paths.map((path) => [
      path,
      git(dir, "cat-file", "blob", `${commit}:${path}`)
    ])
  );
};

// oxlint-disable-next-line typescript/no-unsafe-type-assertion -- the lock is the one this script writes
const readLock = (): Lock => JSON.parse(readFileSync(LOCK, "utf8")) as Lock;

const sync = (repository: string, ref: string | undefined): void => {
  if (ref === undefined) {
    throw new Error("usage: yarn spec:sync <commit> [--repo <url or path>]");
  }

  const { dir, done } = fetchRepository(repository);

  try {
    const commit = commitOf(dir, ref);
    const files = filesAt(dir, commit);

    rmSync(UPSTREAM, { recursive: true, force: true });

    for (const [path, bytes] of files) {
      const to = join(UPSTREAM, path);

      mkdirSync(dirname(to), { recursive: true });
      writeFileSync(to, bytes);
    }

    const lock: Lock = {
      repository: REPOSITORY,
      commit,
      files: Object.fromEntries(
        [...files].map(([path, bytes]) => [path, sha256(bytes)])
      )
    };

    writeFileSync(LOCK, `${JSON.stringify(lock, null, 2)}\n`);
    console.log(`spec/upstream is ${String(files.size)} files at ${commit}`);
  } finally {
    done();
  }
};

const check = (repository: string, ref: string | undefined): boolean => {
  const lock = readLock();
  const { dir, done } = fetchRepository(repository);

  try {
    const commit = commitOf(dir, ref ?? "HEAD");

    if (commit === lock.commit) {
      console.log(
        `The pin, ${lock.commit}, is ${ref ?? "the default branch"}: nothing changed.`
      );

      return false;
    }

    const files = filesAt(dir, commit);
    const changes: string[] = [];

    for (const [path, bytes] of files) {
      const pinned = lock.files[path];

      if (pinned === undefined) {
        changes.push(`added    ${path}`);
      } else if (pinned !== sha256(bytes)) {
        changes.push(`changed  ${path}`);
      }
    }

    for (const path of Object.keys(lock.files)) {
      if (!files.has(path)) {
        changes.push(`removed  ${path}`);
      }
    }

    console.log(
      `Pinned at ${lock.commit}; ${ref ?? "the default branch"} is ${commit}.`
    );
    console.log(
      git(dir, "log", "--oneline", `${lock.commit}..${commit}`).toString()
    );
    console.log(
      changes.length === 0
        ? "None of the vendored files changed."
        : `The vendored files that changed:\n  ${changes.join("\n  ")}\n\nRead each change, then: yarn spec:sync ${commit}`
    );

    return changes.length > 0;
  } finally {
    done();
  }
};

const args = process.argv.slice(2);
const at = args.indexOf("--repo");
const repository = at === -1 ? REPOSITORY : args[at + 1];

if (repository === undefined) {
  throw new Error("--repo names a repository");
}

const [command, ref] = args.filter(
  (_arg, index) => at === -1 || (index !== at && index !== at + 1)
);

if (command === "sync") {
  sync(repository, ref);
} else if (command === "check") {
  process.exitCode = check(repository, ref) ? 1 : 0;
} else {
  throw new Error(
    "usage: node scripts/spec-sync.ts sync <commit> | check [ref]"
  );
}
