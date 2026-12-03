/**
 * Checks of what the host answers against the spec's own lexicons, not cumulus's working copies: a response a spec-conformant app reads, or a record such an app finds, must be valid as the standard defines it, whatever cumulus's copy adds. A test calls these with what the host sent.
 */
import * as v from "valibot";
import { compiledSpec, compiledWorking, specLexicons } from "./lexicons";

/** What is wrong with `value` under `schema`, each as `path: message`. */
const issuesOf = (schema: v.GenericSchema, value: unknown): string[] =>
  v
    .safeParse(schema, value)
    .issues?.map(
      (issue) => `${v.getDotPath(issue) ?? "(root)"}: ${issue.message}`
    ) ?? [];

/** Fails, naming `what` and each issue, unless there are none. */
const none = (what: string, issues: readonly string[]): void => {
  if (issues.length > 0) {
    throw new Error(
      `${what} is not as the spec has it:\n  ${issues.join("\n  ")}`
    );
  }
};

/** The spec's `main` definition of `nsid`, refusing one the spec doesn't define. */
const specMain = (nsid: string) => {
  if (!specLexicons.has(nsid)) {
    throw new Error(`${nsid} is not one of the spec's lexicons`);
  }

  const main = compiledSpec[nsid]?.["main"];

  if (main === undefined) {
    throw new Error(`the spec's ${nsid} has no main definition`);
  }

  return main;
};

/**
 * Fails unless `body`, the JSON a method answered, is valid under the output the spec's lexicon for `nsid` describes.
 */
export const expectSpecOutput = (nsid: string, body: unknown): void => {
  const main = specMain(nsid);

  if (
    main.kind !== "definition" ||
    !("output" in main) ||
    main.output?.schema === undefined
  ) {
    throw new Error(`the spec's ${nsid} is no method with a JSON output`);
  }

  none(`${nsid}'s output`, issuesOf(main.output.schema, body));
};

/**
 * Fails unless `body`, the JSON one of the host's own methods answered (`org.atgrp.internal.*`, the reference's, which the spec doesn't define), is valid under the output cumulus's working lexicon for `nsid` describes.
 */
export const expectHostOutput = (nsid: string, body: unknown): void => {
  const main = compiledWorking[nsid]?.["main"];

  if (
    main?.kind !== "definition" ||
    !("output" in main) ||
    main.output?.schema === undefined
  ) {
    throw new Error(`${nsid} is no method of the host's with a JSON output`);
  }

  const issues = issuesOf(main.output.schema, body);

  if (issues.length > 0) {
    throw new Error(
      `${nsid}'s output is not as its lexicon has it:\n  ${issues.join("\n  ")}`
    );
  }
};

/**
 * Fails unless `value`, a record the host serves from `collection`, is that collection's record as the spec's lexicon describes it, `$type` and all.
 */
export const expectSpecRecord = (collection: string, value: unknown): void => {
  const main = specMain(collection);

  if (
    main.kind === "definition" ||
    specLexicons.get(collection)?.doc.defs["main"]?.type !== "record"
  ) {
    throw new Error(`the spec's ${collection} is no record`);
  }

  const named =
    typeof value === "object" && value !== null && "$type" in value
      ? value.$type
      : undefined;

  none(`a record in ${collection}`, [
    ...(named === collection ? [] : [`$type: is ${String(named)}`]),
    ...issuesOf(main, value)
  ]);
};

/** The `$type` `value` names, if it is an object that names one. */
const typeOf = (value: unknown): unknown =>
  typeof value === "object" && value !== null && "$type" in value
    ? value.$type
    : undefined;

/**
 * Fails unless `value` is a space policy as the spec's `org.atgrp.policy` describes it, naming itself one.
 */
export const expectSpecPolicy = (value: unknown): void => {
  const main = specMain("org.atgrp.policy");

  if (
    main.kind === "definition" ||
    specLexicons.get("org.atgrp.policy")?.doc.defs["main"]?.type !== "object"
  ) {
    throw new Error("the spec's org.atgrp.policy is no object");
  }

  none("a policy", [
    ...(typeOf(value) === "org.atgrp.policy"
      ? []
      : [`$type: is ${String(typeOf(value))}`]),
    ...issuesOf(main, value)
  ]);
};

/**
 * Fails unless `value` is a space's published policy: a `com.atproto.space.policy` record as atproto's lexicon has it (which the spec doesn't define, so cumulus's copy of atproto's, in `lexicons/upstream`), publishing a policy the spec's `org.atgrp.policy` takes.
 */
export const expectPublishedPolicy = (value: unknown): void => {
  const record = compiledWorking["com.atproto.space.policy"]?.["main"];

  if (record === undefined || record.kind === "definition") {
    throw new Error("no record lexicon for com.atproto.space.policy");
  }

  none("a published policy", [
    ...(typeOf(value) === "com.atproto.space.policy"
      ? []
      : [`$type: is ${String(typeOf(value))}`]),
    ...issuesOf(record, value)
  ]);
  expectSpecPolicy(
    typeof value === "object" && value !== null && "policy" in value
      ? value.policy
      : undefined
  );
};
