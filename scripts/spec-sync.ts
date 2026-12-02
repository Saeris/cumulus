/**
 * Keeps a vendored copy of another repository byte for byte at one commit, and a lock recording that commit and each file's SHA-256, which a test holds the copy to (`src/__tests__/spec/vendored.spec.ts`). Two are kept:
 *
 * - `spec`: `spec/upstream/`, the Atmosphere Groups spec repository's `spec.md`, licences, `lexicons/` and `examples/`, locked by `spec/spec.lock.json`.
 * - `examples`: `examples/upstream/`, the reference group host's two example apps (`examples/read-a-group` and `examples/join-a-group`: each `main.ts`, `package.json`, `tsconfig.json` and `README.md`) and its licences, locked by `examples/examples.lock.json`, which also names the tag it was taken at.
 *
 * - `yarn spec:sync <commit>` (`yarn examples:sync <tag or commit>`) fetches the repository, copies those files as that commit has them (every byte as git holds it), and rewrites the lock.
 * - `yarn spec:check [ref]` (`yarn examples:check [ref]`) fetches the repository and says what changed in those files between the pinned commit and `ref` (its default branch unless named), changing nothing. It exits 1 when something did.
 *
 * `--repo <url or path>` reads another copy of the repository, such as a local clone; `--source examples` picks the examples (the spec is the default).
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

const ROOT = resolve(import.meta.dirname, "..");

interface Lock {
  readonly repository: string;
  /** The tag the commit was taken at, for a source pinned by its tags. */
  readonly tag?: string;
  readonly commit: string;
  readonly files: Readonly<Record<string, string>>;
}

/** A repository cumulus keeps a copy of: where it is fetched from, where the copy and its lock are, and which of its files are kept. */
interface Source {
  readonly repository: string;
  readonly upstream: string;
  readonly lock: string;
  readonly vendored: (path: string) => boolean;
}

/** The example apps the reference host's repository holds, which the end-to-end tests run as they are. */
const EXAMPLES = ["read-a-group", "join-a-group"];

const SOURCES: Readonly<Record<string, Source>> = {
  // The text a host is held to, the schemas, the examples, and the licences they are under.
  spec: {
    repository: "https://tangled.org/atmospheregroups.org/spec",
    upstream: join(ROOT, "spec/upstream"),
    lock: join(ROOT, "spec/spec.lock.json"),
    vendored: (path) =>
      path === "spec.md" ||
      path.startsWith("LICENSE") ||
      path.startsWith("lexicons/") ||
      path.startsWith("examples/")
  },
  // Each example's own files, and the licences they are under: not its package-lock.json, as they run on cumulus's own installed packages.
  examples: {
    repository: "https://github.com/bluesky-social/group-host",
    upstream: join(ROOT, "examples/upstream"),
    lock: join(ROOT, "examples/examples.lock.json"),
    vendored: (path) =>
      path === "LICENSE-MIT" ||
      path === "LICENSE-APACHE" ||
      EXAMPLES.some((name) =>
        ["main.ts", "package.json", "tsconfig.json", "README.md"].some(
          (file) => path === `examples/${name}/${file}`
        )
      )
  }
};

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

/** Each file of `source` at `commit`, with its bytes as git holds them. */
const filesAt = (
  source: Source,
  dir: string,
  commit: string
): Map<string, Buffer> => {
  const paths = git(dir, "ls-tree", "-r", "--name-only", commit)
    .toString()
    .split("\n")
    .filter((path) => path !== "" && source.vendored(path))
    .toSorted();

  return new Map(
    paths.map((path) => [
      path,
      git(dir, "cat-file", "blob", `${commit}:${path}`)
    ])
  );
};

const readLock = (source: Source): Lock =>
  // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- the lock is the one this script writes
  JSON.parse(readFileSync(source.lock, "utf8")) as Lock;

/** Whether `ref` names a tag of the repository in `dir`. */
const isTag = (dir: string, ref: string): boolean => {
  try {
    git(dir, "rev-parse", "--verify", "--quiet", `refs/tags/${ref}`);

    return true;
  } catch {
    return false;
  }
};

const sync = (
  source: Source,
  repository: string,
  ref: string | undefined
): void => {
  if (ref === undefined) {
    throw new Error(
      "usage: yarn spec:sync <commit> | yarn examples:sync <tag or commit> [--repo <url or path>]"
    );
  }

  const { dir, done } = fetchRepository(repository);

  try {
    const commit = commitOf(dir, ref);
    const files = filesAt(source, dir, commit);

    rmSync(source.upstream, { recursive: true, force: true });

    for (const [path, bytes] of files) {
      const to = join(source.upstream, path);

      mkdirSync(dirname(to), { recursive: true });
      writeFileSync(to, bytes);
    }

    const lock: Lock = {
      repository: source.repository,
      ...(isTag(dir, ref) && { tag: ref }),
      commit,
      files: Object.fromEntries(
        [...files].map(([path, bytes]) => [path, sha256(bytes)])
      )
    };

    writeFileSync(source.lock, `${JSON.stringify(lock, null, 2)}\n`);
    console.log(
      `${source.upstream} is ${String(files.size)} files at ${commit}`
    );
  } finally {
    done();
  }
};

const check = (
  source: Source,
  repository: string,
  ref: string | undefined
): boolean => {
  const lock = readLock(source);
  const { dir, done } = fetchRepository(repository);

  try {
    const commit = commitOf(dir, ref ?? "HEAD");

    if (commit === lock.commit) {
      console.log(
        `The pin, ${lock.commit}, is ${ref ?? "the default branch"}: nothing changed.`
      );

      return false;
    }

    const files = filesAt(source, dir, commit);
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
        : `The vendored files that changed:\n  ${changes.join("\n  ")}\n\nRead each change, then sync to ${commit}`
    );

    return changes.length > 0;
  } finally {
    done();
  }
};

const args = process.argv.slice(2);
/** The value of `--flag`, and the arguments without it. */
const option = (
  from: readonly string[],
  flag: string
): { value: string | undefined; rest: string[] } => {
  const at = from.indexOf(flag);

  if (at === -1) {
    return { value: undefined, rest: [...from] };
  }

  if (from[at + 1] === undefined) {
    throw new Error(`${flag} names a value`);
  }

  return {
    value: from[at + 1],
    rest: from.filter((_arg, index) => index !== at && index !== at + 1)
  };
};
const named = option(args, "--source");
const repo = option(named.rest, "--repo");
const source = SOURCES[named.value ?? "spec"];

if (source === undefined) {
  throw new Error(`--source is spec or examples, not ${String(named.value)}`);
}

const repository = repo.value ?? source.repository;
const [command, ref] = repo.rest;

if (command === "sync") {
  sync(source, repository, ref);
} else if (command === "check") {
  process.exitCode = check(source, repository, ref) ? 1 : 0;
} else {
  throw new Error(
    "usage: node scripts/spec-sync.ts sync <ref> | check [ref] [--source spec|examples] [--repo <url or path>]"
  );
}
