import { readFileSync } from "node:fs";
import { join } from "node:path";
import type { LexiconDoc } from "@saeris/valicon";
import * as v from "valibot";
import { describe, expect, it } from "vite-plus/test";
import { coverage } from "../../../spec/coverage";
import { compareLexicons } from "./compatible";
import {
  compiledSpec,
  compiledWorking,
  specLexicons,
  UPSTREAM,
  workingLexicons
} from "./lexicons";

/**
 * cumulus validates with its working copies in `lexicons/` (the reference host's), so they must stay a compatible extension of the standard's: an app written to the spec must find everything it relies on there, meaning what it means. What a copy may add is listed below, each addition by name, so a new one is seen and decided, not slipped in.
 */

/** The spec's document for `nsid`. */
const spec = (nsid: string): LexiconDoc => {
  const read = specLexicons.get(nsid);

  if (read === undefined) {
    throw new Error(`the spec has no ${nsid}`);
  }

  return read.doc;
};

/** A lexicon document as a test changes it by hand, as a working copy that drifted would be. */
// oxlint-disable-next-line typescript/no-explicit-any -- any part of any lexicon, reached into freely
type Loose = Record<string, any>;

/** A copy of the spec's `nsid`, changed by `change`, as a working copy that drifted would be. */
const drifted = (nsid: string, change: (doc: Loose) => void): LexiconDoc => {
  const doc: Loose = structuredClone(spec(nsid));

  change(doc);

  // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- the spec document it was cloned from, changed
  return doc as LexiconDoc;
};

const breaks = (nsid: string, work: LexiconDoc): string[] =>
  compareLexicons(spec(nsid), work).breaks.map(
    ({ at, says }) => `${at}: ${says}`
  );

const copied = [...specLexicons.keys()]
  .filter((nsid) => workingLexicons.has(nsid))
  .toSorted();

describe("cumulus's working copy of each spec lexicon", () => {
  it.each(copied)("%s keeps everything the spec defines", (nsid) => {
    expect(breaks(nsid, workingLexicons.get(nsid)!.doc)).toEqual([]);
  });

  it("adds only these, each a kind of addition an app written to the spec can't tell from it", () => {
    const additions = Object.fromEntries(
      copied
        .map((nsid) => [
          nsid,
          compareLexicons(
            spec(nsid),
            workingLexicons.get(nsid)!.doc
          ).additions.map(({ at, says }) => `${at}: ${says}`)
        ])
        .filter(([, found]) => found!.length > 0)
    );

    // The reference host's own, copied with its lexicons: its org.atgrp.internal.* methods in the permission sets, a group named by a member's service auth, the `actor` views its console shows, the record a moderator reviews beside a subject's history (which cumulus doesn't answer, having no index of members' records), a bot flag on a role, and the errors it names.
    expect(additions).toEqual({
      "org.atgrp.authManageAdmin": [
        "org.atgrp.authManageAdmin#main.permissions: adds the lxm org.atgrp.internal.listInvites",
        "org.atgrp.authManageAdmin#main.permissions: adds the lxm org.atgrp.internal.getModSubjectBlob"
      ],
      "org.atgrp.authManageMembers": [
        "org.atgrp.authManageMembers#main.permissions: adds the lxm org.atgrp.internal.listInvites"
      ],
      "org.atgrp.authModerate": [
        "org.atgrp.authModerate#main.permissions: adds the lxm org.atgrp.internal.getModSubjectBlob"
      ],
      "org.atgrp.defs": [
        "org.atgrp.defs#joinRequest.actor: adds an optional property"
      ],
      "org.atgrp.denyJoinRequest": [
        "org.atgrp.denyJoinRequest#main.input.schema.group: adds an optional property"
      ],
      "org.atgrp.leaveGroup": [
        "org.atgrp.leaveGroup#main.errors: adds the error NotAMember",
        "org.atgrp.leaveGroup#main.errors: adds the error LastConfigurer"
      ],
      "org.atgrp.listJoinRequests": [
        "org.atgrp.listJoinRequests#main.parameters.group: adds an optional property"
      ],
      "org.atgrp.mod.defs": [
        "org.atgrp.mod.defs#subjectView.actor: adds an optional property",
        "org.atgrp.mod.defs#eventView.creator: adds an optional property"
      ],
      "org.atgrp.mod.querySubjectHistory": [
        "org.atgrp.mod.querySubjectHistory#main.parameters.group: adds an optional property",
        "org.atgrp.mod.querySubjectHistory#main.output.schema.record: adds an optional property"
      ],
      "org.atgrp.mod.querySubjects": [
        "org.atgrp.mod.querySubjects#main.parameters.group: adds an optional property"
      ],
      "org.atgrp.mod.updateSubject": [
        "org.atgrp.mod.updateSubject#main.input.schema.group: adds an optional property"
      ],
      "org.atgrp.role": [
        "org.atgrp.role#main.record.bot: adds an optional property"
      ]
    });
  });

  it.each(
    [...specLexicons.keys()]
      .filter((nsid) => !workingLexicons.has(nsid))
      .toSorted()
  )(
    "%s has no working copy yet, which only a lexicon cumulus doesn't use may lack",
    (nsid) => {
      expect(coverage[nsid]?.status).toBe("not yet");
    }
  );
});

/** What is wrong with `value` under the `main` of `nsid` in `compiled`. */
const valid = (
  compiled: typeof compiledSpec,
  nsid: string,
  value: unknown
): string[] => {
  const schema = compiled[nsid]?.["main"];

  if (schema === undefined || schema.kind === "definition") {
    throw new Error(`no schema for ${nsid}`);
  }

  return v.safeParse(schema, value).issues?.map((issue) => issue.message) ?? [];
};

describe("the spec's own examples (spec/upstream/examples/records.json)", () => {
  // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- the spec's examples, a list of records
  const examples = JSON.parse(
    readFileSync(join(UPSTREAM, "examples/records.json"), "utf8")
  ) as { uri: string; value: Record<string, unknown> }[];
  /** Each example of one of the spec's lexicons: a record, or the `org.atgrp.policy` a published `com.atproto.space.policy` holds. */
  const ofTheSpec = examples.flatMap(({ uri, value }) => {
    if (value["$type"] === "com.atproto.space.policy") {
      return [{ uri, nsid: "org.atgrp.policy", value: value["policy"] }];
    }

    return specLexicons.has(String(value["$type"]))
      ? [{ uri, nsid: String(value["$type"]), value }]
      : [];
  });

  it("cover every record the spec defines", () => {
    const records = [...specLexicons.values()]
      .filter(({ doc }) => doc.defs["main"]?.type === "record")
      .map(({ doc }) => doc.id);

    expect(new Set(ofTheSpec.map(({ nsid }) => nsid))).toEqual(
      new Set([...records, "org.atgrp.policy"])
    );
  });

  it.each(ofTheSpec)(
    "$uri is valid under the spec's $nsid",
    ({ nsid, value }) => {
      expect(valid(compiledSpec, nsid, value)).toEqual([]);
    }
  );

  it.each(ofTheSpec.filter(({ nsid }) => workingLexicons.has(nsid)))(
    "$uri is valid under cumulus's working $nsid too",
    ({ nsid, value }) => {
      expect(valid(compiledWorking, nsid, value)).toEqual([]);
    }
  );

  it("are judged by schemas that do refuse what the spec refuses", () => {
    // An about record names the group; one without a name is no record of the spec's, nor of cumulus's.
    const nameless = { $type: "org.atgrp.about", description: "Nobody" };

    expect(valid(compiledSpec, "org.atgrp.about", nameless)).not.toEqual([]);
    expect(valid(compiledWorking, "org.atgrp.about", nameless)).not.toEqual([]);
  });
});

describe("the drift check", () => {
  it("finds nothing between the spec and itself", () => {
    for (const nsid of specLexicons.keys()) {
      expect(compareLexicons(spec(nsid), spec(nsid))).toEqual({
        breaks: [],
        additions: []
      });
    }
  });

  it("fails a copy that removes or retypes what the spec defines", () => {
    expect(
      breaks(
        "org.atgrp.role",
        drifted("org.atgrp.role", (doc) => {
          delete doc["defs"].main.record.properties.canAssign;
        })
      )
    ).toEqual(["org.atgrp.role#main.record.canAssign: removes the property"]);
    expect(
      breaks(
        "org.atgrp.role",
        drifted("org.atgrp.role", (doc) => {
          doc["defs"].main.record.properties.default.type = "string";
        })
      )
    ).toEqual([
      'org.atgrp.role#main.record.default: retypes it from "boolean" to "string"'
    ]);
    expect(
      breaks(
        "org.atgrp.policy",
        drifted("org.atgrp.policy", (doc) => {
          delete doc["defs"].grant;
        })
      )
    ).toContain("org.atgrp.policy#grant: removes the definition");
  });

  it("fails a copy that makes an optional thing required, or a required one optional", () => {
    expect(
      breaks(
        "org.atgrp.about",
        drifted("org.atgrp.about", (doc) => {
          doc["defs"].main.record.required.push("description");
        })
      )
    ).toEqual([
      "org.atgrp.about#main.record.description: makes an optional property required"
    ]);
    expect(
      breaks(
        "org.atgrp.config",
        drifted("org.atgrp.config", (doc) => {
          doc["defs"].main.record.required = [];
        })
      )
    ).toEqual([
      "org.atgrp.config#main.record.joinPolicy: makes a required property optional"
    ]);
    expect(
      breaks(
        "org.atgrp.about",
        drifted("org.atgrp.about", (doc) => {
          doc["defs"].main.record.properties.pronouns = { type: "string" };
          doc["defs"].main.record.required.push("pronouns");
        })
      )
    ).toEqual([
      "org.atgrp.about#main.record.pronouns: adds a required property"
    ]);
  });

  it("fails a copy that drops a known value, an error or a permission", () => {
    expect(
      breaks(
        "org.atgrp.config",
        drifted("org.atgrp.config", (doc) => {
          doc["defs"].main.record.properties.joinPolicy.knownValues = [
            "open",
            "approval"
          ];
        })
      )
    ).toEqual([
      "org.atgrp.config#main.record.joinPolicy.knownValues: drops the known value invite"
    ]);
    expect(
      breaks(
        "org.atgrp.leaveGroup",
        drifted("org.atgrp.leaveGroup", (doc) => {
          doc["defs"].main.errors = [];
        })
      )
    ).toEqual([
      "org.atgrp.leaveGroup#main.errors: drops the error GroupNotFound"
    ]);
    expect(
      breaks(
        "org.atgrp.authModerate",
        drifted("org.atgrp.authModerate", (doc) => {
          doc["defs"].main.permissions[3].lxm.pop();
        })
      )
    ).toEqual([
      expect.stringMatching(
        /^org\.atgrp\.authModerate#main\.permissions: drops or narrows the permission /u
      )
    ]);
    expect(
      breaks(
        "org.atgrp.members",
        drifted("org.atgrp.members", (doc) => {
          doc["defs"].main.collections = ["org.atgrp.membership"];
        })
      )
    ).toContain(
      "org.atgrp.members#main.collections: drops the collection org.atgrp.role"
    );
  });

  it("fails a copy that changes a constraint, narrower or wider", () => {
    const length = (graphemes: number): LexiconDoc =>
      drifted("org.atgrp.about", (doc) => {
        doc["defs"].main.record.properties.displayName.maxGraphemes = graphemes;
      });

    expect(breaks("org.atgrp.about", length(32))).toEqual([
      "org.atgrp.about#main.record.displayName.maxGraphemes: narrows maxGraphemes from 64 to 32"
    ]);
    expect(breaks("org.atgrp.about", length(128))).toEqual([
      "org.atgrp.about#main.record.displayName.maxGraphemes: widens maxGraphemes from 64 to 128"
    ]);
    expect(
      breaks(
        "org.atgrp.membership",
        drifted("org.atgrp.membership", (doc) => {
          doc["defs"].main.key = "tid";
        })
      )
    ).toEqual([
      'org.atgrp.membership#main.key: changes key from "any" to "tid"'
    ]);
    expect(
      breaks(
        "org.atgrp.policy",
        drifted("org.atgrp.policy", (doc) => {
          doc["defs"].grant.properties.role.format = "tid";
        })
      )
    ).toEqual([
      'org.atgrp.policy#grant.role.format: changes format from "record-key" to "tid"'
    ]);
  });

  it("allows what an app written to the spec can't tell, and lists it", () => {
    const work = drifted("org.atgrp.authModerate", (doc) => {
      doc["defs"].main.description = "Moderating, as this host has it.";
      doc["defs"].main.permissions[3].lxm.push("org.atgrp.internal.seeAll");
    });

    expect(compareLexicons(spec("org.atgrp.authModerate"), work)).toEqual({
      breaks: [],
      additions: [
        {
          at: "org.atgrp.authModerate#main.permissions",
          says: "adds the lxm org.atgrp.internal.seeAll"
        }
      ]
    });
  });
});
