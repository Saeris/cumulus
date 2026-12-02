import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vite-plus/test";
import lock from "../../../spec/spec.lock.json";
import { filesUnder, UPSTREAM } from "./lexicons";

/**
 * The spec is the standard cumulus is held to, so nobody may change it here, by accident or to make a test pass: `spec/upstream` must be exactly what the spec repository holds at the pinned commit, and only `yarn spec:sync` changes it, rewriting the lock as it does. Each file is held to the SHA-256 the lock recorded.
 */

describe("the vendored spec", () => {
  it("is pinned to one commit of the spec repository", () => {
    expect(lock.repository).toBe(
      "https://tangled.org/atmospheregroups.org/spec"
    );
    expect(lock.commit).toMatch(/^[\da-f]{40}$/u);
  });

  it("is the files the lock records, no more and no fewer", () => {
    expect(filesUnder(UPSTREAM)).toEqual(Object.keys(lock.files).toSorted());
  });

  it.each(Object.entries(lock.files))(
    "holds %s as the pinned commit has it",
    (path, sha256) => {
      expect(
        createHash("sha256")
          .update(readFileSync(join(UPSTREAM, path)))
          .digest("hex"),
        `${path} was changed: only yarn spec:sync changes spec/upstream`
      ).toBe(sha256);
    }
  );
});
