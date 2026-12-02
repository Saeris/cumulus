import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vite-plus/test";
import { claims } from "../../../spec/claims";
import { claim as title } from "./claim";
import { filesUnder, ROOT, UPSTREAM } from "./lexicons";

/**
 * The claims register is only as good as its quotes and its tests. Each quote must still be in the vendored spec, under the heading it names, so a spec that rewords a claim fails here until someone reads it again; each verified claim must name a test that exists and runs; and a pending claim must have no test.
 */

const spec = readFileSync(join(UPSTREAM, "spec.md"), "utf8");
const lines = spec.split("\n");

/** The text under `heading`, up to the next heading of any level. */
const sectionText = (heading: string): string | undefined => {
  const start = lines.findIndex((line) =>
    new RegExp(`^#{1,6} ${RegExp.escape(heading)}$`, "u").test(line)
  );

  if (start === -1) {
    return undefined;
  }

  const end = lines.findIndex(
    (line, index) => index > start && /^#{1,6} /u.test(line)
  );

  return lines.slice(start + 1, end === -1 ? undefined : end).join("\n");
};

const TESTS = "src/__tests__/spec";
/** Each conformance test file, with its source. */
const testFiles = new Map(
  filesUnder(join(ROOT, TESTS))
    .filter((file) => file.endsWith(".spec.ts"))
    .map((file) => [
      `${TESTS}/${file}`,
      readFileSync(join(ROOT, TESTS, file), "utf8")
    ])
);
/** Every claim a conformance test verifies, by the file it is in. */
const tested = [...testFiles].flatMap(([file, source]) =>
  [...source.matchAll(/\bit\(\s*claim\(\s*"(?<id>[^"]+)"/gu)].map((match) => ({
    file,
    id: match.groups?.["id"] ?? ""
  }))
);

describe("the claims register", () => {
  it("names each claim once", () => {
    const ids = claims.map(({ id }) => id);

    expect(ids.filter((id, index) => ids.indexOf(id) !== index)).toEqual([]);
  });

  it.each(claims)(
    "$id is quoted exactly, under its heading in the vendored spec",
    ({ section, quote, clause }) => {
      const text = sectionText(section);

      // spec.md has the heading, and the words under it.
      expect(text).toBeDefined();
      expect(text).toContain(quote);
      expect(quote).toContain(clause ?? quote);
    }
  );

  it.each(
    claims.flatMap((claim) =>
      claim.binds === "host" && claim.status.state === "verified"
        ? [{ id: claim.id, test: claim.status.test }]
        : []
    )
  )("$id names a test that exists and runs: $test", ({ id, test }) => {
    const source = testFiles.get(test);

    // A conformance test file, which Vitest runs.
    expect(source).toBeDefined();
    expect(existsSync(join(ROOT, test))).toBe(true);
    expect(tested.filter((each) => each.id === id)).toEqual([
      { file: test, id }
    ]);
  });

  it("has a test only for a claim it marks verified", () => {
    // `claim` refuses one as its file is collected as well; this says which, all at once.
    const verified = new Set(
      claims.flatMap((claim) =>
        claim.binds === "host" && claim.status.state === "verified"
          ? [claim.id]
          : []
      )
    );

    expect(tested.filter(({ id }) => !verified.has(id))).toEqual([]);
  });

  it("says what each pending claim waits for", () => {
    expect(
      claims.filter(
        (claim) =>
          claim.binds === "host" &&
          claim.status.state === "pending" &&
          claim.status.needs.trim() === ""
      )
    ).toEqual([]);
  });

  it("never marks verified a claim it says the host fails, and says how it fails each it does", () => {
    // A claim cumulus fails stays pending, so `claim()` refuses to title a test of it: it can't be both, nor fail it without saying how.
    // Read by destructuring, never dotted, as the test modifier of that name is refused below.
    const failing = claims.flatMap((claim) =>
      claim.binds === "host" && "fails" in claim
        ? [{ ...claim, state: claim.status.state }]
        : []
    );

    expect(failing.length).toBeGreaterThan(0);
    expect(
      failing
        .filter(
          ({ state, fails = "" }) => state !== "pending" || fails.trim() === ""
        )
        .map(({ id }) => id)
    ).toEqual([]);
    expect(() => title(failing[0]?.id ?? "")).toThrow("marks verified");
  });
});

describe("the conformance tests", () => {
  it.each([...testFiles.keys()])(
    "%s skips nothing: pending lives in the register, not in a skipped test",
    (file) => {
      expect(testFiles.get(file)).not.toMatch(
        /\.(?:skip|todo|only|fails|skipIf|runIf)\b/u
      );
    }
  );
});
