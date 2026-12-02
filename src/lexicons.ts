/**
 * The lexicons the host answers its own methods by, from the reference host's copies under `lexicons/` (bluesky-social/group-host, MIT OR Apache-2.0). As there, an `org.atgrp.*` method's parameters and JSON input are checked against its lexicon before anything else, and refused as `InvalidRequest`, saying where and what is wrong.
 */
import type { LexiconDoc } from "@saeris/valicon";
import { compileLexicons } from "@saeris/valicon";
import * as v from "valibot";
import createGroup from "../lexicons/org/atgrp/internal/createGroup.json";
import internalDefs from "../lexicons/org/atgrp/internal/defs.json";
import { invalid } from "./xrpc";

/** The most JSON input a method reads, as the reference host reads it. */
export const INPUT_AT_MOST = 2 * 1024 * 1024;

// oxlint-disable-next-line typescript/no-unsafe-type-assertion -- JSON imports type their numbers as numbers, not the literal `1` a document's `lexicon` is
const compiled = compileLexicons([
  createGroup,
  internalDefs
] as unknown as LexiconDoc[]);

/** Where an issue is, as the reference names it: `Input/stewards/0/did`. */
const where = (issue: v.BaseIssue<unknown>): string => {
  const path = v.getDotPath(issue);

  return path === null ? "Input" : `Input/${path.replaceAll(".", "/")}`;
};

/**
 * `input` as the procedure `nsid`'s lexicon describes it, or refused as `InvalidRequest`.
 */
export const checkInput = (nsid: string, input: unknown): void => {
  const def = compiled[nsid]?.["main"];

  if (def?.kind !== "definition" || def.type !== "procedure") {
    throw new Error(`no procedure lexicon for ${nsid}`);
  }

  const schema = def.input?.schema;

  if (schema === undefined) {
    return;
  }

  const result = v.safeParse(schema, input);

  if (!result.success) {
    const [first] = result.issues;

    throw invalid(`${where(first)} ${first.message}`);
  }
};
