import { describe, expect, it } from "vite-plus/test";
import { coverage, type Kind } from "../../../spec/coverage";
import { specLexicons, workingLexicons } from "./lexicons";
import { isRouted } from "./routes";

/**
 * The register of the spec's lexicons says what cumulus implements, so it must name every one the spec defines, no others, each as what it is, and say of each method what the app really does. A lexicon added upstream fails here until someone decides about it.
 */

/** The kind of lexicon each type of `main` makes: an `object` main is a space policy, as `org.atgrp.policy` is. */
const KINDS: Readonly<Record<string, Kind>> = {
  space: "space type",
  record: "record",
  object: "space policy",
  "permission-set": "permission set",
  query: "method",
  procedure: "method"
};

/** The kind a lexicon's own `main` says it is: shared definitions when it has none. */
const kindOf = (nsid: string): Kind | undefined => {
  const main = specLexicons.get(nsid)?.doc.defs["main"];

  return main === undefined ? "shared definitions" : KINDS[main.type];
};

describe("the coverage register", () => {
  it("has an entry for every lexicon the spec defines, and none for one it doesn't", () => {
    expect(Object.keys(coverage).toSorted()).toEqual(
      [...specLexicons.keys()].toSorted()
    );
  });

  it.each(Object.entries(coverage))("says %s is what it is", (nsid, entry) => {
    expect(entry.kind).toBe(kindOf(nsid));
  });

  it.each(
    Object.entries(coverage).filter(([, entry]) => entry.status !== "not yet")
  )(
    "has a working copy in lexicons/ of %s, which cumulus uses, so the drift check reads it",
    (nsid) => {
      expect(workingLexicons.has(nsid)).toBe(true);
    }
  );

  it("leaves the spec's namespace to the spec: cumulus's own org.atgrp lexicons are org.atgrp.internal.*", () => {
    expect(
      [...workingLexicons.keys()].filter(
        (nsid) =>
          nsid.startsWith("org.atgrp.") &&
          !nsid.startsWith("org.atgrp.internal.") &&
          !specLexicons.has(nsid)
      )
    ).toEqual([]);
  });
});

describe("each method the register lists", () => {
  it("is asked of an app that does refuse an unknown method, and does answer a known one", async () => {
    // Without these the probe would say nothing: every method unrouted, or every one routed.
    await expect(isRouted("org.atgrp.noSuchMethod")).resolves.toBe(false);
    await expect(isRouted("org.atgrp.internal.createGroup")).resolves.toBe(
      true
    );
    await expect(isRouted("com.atproto.sync.getRepo")).resolves.toBe(true);
  });

  it.each(
    Object.entries(coverage).filter(([, entry]) => entry.kind === "method")
  )(
    "%s is routed exactly when the register says it is implemented",
    async (nsid, entry) => {
      // A method is answered or it isn't: `partial` would hide one that half works.
      expect(entry.status).not.toBe("partial");
      await expect(isRouted(nsid)).resolves.toBe(
        entry.status === "implemented"
      );
    }
  );
});
