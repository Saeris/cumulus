import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vite-plus/test";
import examplesLock from "../../../examples/examples.lock.json";
import specLock from "../../../spec/spec.lock.json";
import { filesUnder, ROOT, UPSTREAM } from "./lexicons";

/**
 * The spec is the standard cumulus is held to, and the reference host's two example apps are what the end-to-end tests run as they are, so nobody may change either here, by accident or to make a test pass: `spec/upstream` must be exactly what the spec repository holds at the pinned commit, and `examples/upstream` what the reference host's repository holds at the pinned tag, and only `yarn spec:sync` and `yarn examples:sync` change them, rewriting their locks as they do. Each file is held to the SHA-256 its lock recorded.
 */

const VENDORED = [
  {
    what: "the vendored spec",
    repository: "https://tangled.org/atmospheregroups.org/spec",
    dir: UPSTREAM,
    sync: "yarn spec:sync",
    lock: specLock
  },
  {
    what: "the vendored example apps",
    repository: "https://github.com/bluesky-social/group-host",
    dir: join(ROOT, "examples/upstream"),
    sync: "yarn examples:sync",
    lock: examplesLock
  }
] as const;

describe.each(VENDORED)("$what", ({ repository, dir, sync, lock }) => {
  it("is pinned to one commit of its repository", () => {
    expect(lock.repository).toBe(repository);
    expect(lock.commit).toMatch(/^[\da-f]{40}$/u);
  });

  it("is the files the lock records, no more and no fewer", () => {
    expect(filesUnder(dir)).toEqual(Object.keys(lock.files).toSorted());
  });

  it.each(Object.entries(lock.files))(
    "holds %s as the pinned commit has it",
    (path, sha256) => {
      expect(
        createHash("sha256")
          .update(readFileSync(join(dir, path)))
          .digest("hex"),
        `${path} was changed: only ${sync} changes it`
      ).toBe(sha256);
    }
  );
});

describe("the vendored example apps", () => {
  it("are the reference host's at its tag v0.14.0, the version cumulus follows", () => {
    expect(examplesLock.tag).toBe("v0.14.0");
  });
});
