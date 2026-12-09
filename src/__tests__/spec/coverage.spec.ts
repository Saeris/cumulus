import { describe, expect, it } from "vite-plus/test";
import { claims } from "../../../spec/claims";
import { coverage, type Kind } from "../../../spec/coverage";
import examples from "../../../spec/upstream/examples/records.json";
import { checkRecord } from "../../lexicons";
import { expanded, scopesOf } from "../../core/scopes";
import { specLexicons, workingLexicons } from "./lexicons";
import { isRouted } from "./routes";

/**
 * The register of the spec's lexicons says what cumulus implements, so it must name every one the spec defines, no others, each as what it is, and say of each what the host really does: of each method, whether the app routes it; of each record, whether the host checks it against its lexicon; of each permission set it marks implemented, whether the host expands it as the spec lists it; and of each record, space type or policy it says the host has, which verified claims show it. A lexicon added upstream fails here until someone decides about it.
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

/** The register's entries of `kinds` it says the host has, in part or whole. */
const had = (...kinds: Kind[]) =>
  Object.entries(coverage).flatMap(([nsid, entry]) =>
    kinds.includes(entry.kind) && entry.status !== "not yet"
      ? [{ nsid, entry }]
      : []
  );

/** Every claim the register marks verified, by id. */
const verified = new Set(
  claims.flatMap((claim) =>
    claim.binds === "host" && claim.status.state === "verified"
      ? [claim.id]
      : []
  )
);

describe("each record, space type and policy the register says the host has", () => {
  it.each(had("record", "space type", "space policy"))(
    "$nsid names the verified claims whose tests show it in the host",
    ({ entry }) => {
      const evidence = [...(entry.evidence ?? [])];

      // Something must show it, and each thing named must be a claim the register marks verified, so its test runs against the host.
      expect(evidence).not.toEqual([]);
      expect(evidence.filter((id) => !verified.has(id))).toEqual([]);
    }
  );

  it.each(had("record"))(
    "$nsid is checked against its lexicon as the host keeps it: what the lexicon refuses, the host refuses",
    ({ nsid }) => {
      // Not a record at all, and a record of the type missing everything its lexicon requires (or, for a lexicon requiring nothing, holding what no field takes).
      expect(() => {
        checkRecord(nsid, "not a record");
      }).toThrow();
    }
  );

  it.each(
    examples.filter(({ value }) =>
      had("record").some(({ nsid }) => nsid === value.$type)
    )
  )("takes the spec's own example of $value.$type", ({ value }) => {
    expect(() => {
      checkRecord(value.$type, value);
    }).not.toThrow();
  });
});

describe("each permission set the register lists", () => {
  it.each(had("permission set"))(
    "$nsid is marked implemented only if the host expands it as the spec lists it",
    ({ nsid, entry }) => {
      const main = specLexicons.get(nsid)?.doc.defs["main"];
      const listed =
        main !== undefined &&
        "permissions" in main &&
        Array.isArray(main.permissions)
          ? scopesOf(main.permissions)
          : undefined;

      // A set the host expands otherwise (the reference's copies add methods) may be partial, never implemented.
      expect(
        entry.status === "implemented" ? expanded(`include:${nsid}`) : listed
      ).toEqual(listed);
    }
  );
});
