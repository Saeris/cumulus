/**
 * Where cumulus stands against the spec, as `docs/conformance.md` says it, written from the registers alone (`spec/coverage.ts`, `spec/claims.ts`, `spec/flows.ts`), so the document's numbers are the registers' and `readme.spec.ts` fails once they no longer are.
 */
import { claims } from "../../../spec/claims";
import { coverage, type Kind } from "../../../spec/coverage";
import { flows } from "../../../spec/flows";

/** Each kind, as `docs/conformance.md` counts it: singular and plural. */
const KINDS: readonly (readonly [Kind, string, string])[] = [
  ["space type", "space type", "space types"],
  ["record", "record", "records"],
  ["space policy", "space policy", "space policies"],
  ["permission set", "permission set", "permission sets"],
  ["method", "method", "methods"],
  [
    "shared definitions",
    "file of shared definitions",
    "files of shared definitions"
  ]
];

const STATUSES = [
  ["implemented", "implemented"],
  ["partial", "partly"],
  ["not yet", "not yet"]
] as const;

const count = (n: number, one: string, many: string): string =>
  `${String(n)} ${n === 1 ? one : many}`;

/** The section's paragraphs, from the registers. */
export const standing = (): string => {
  const entries = Object.values(coverage);
  const lexicons = KINDS.flatMap(([kind, one, many]) => {
    const of = entries.filter((entry) => entry.kind === kind);
    const by = STATUSES.flatMap(([status, word]) => {
      const n = of.filter((entry) => entry.status === status).length;

      return n === 0 ? [] : [`${String(n)} ${word}`];
    });

    return of.length === 0
      ? []
      : [`- ${count(of.length, one, many)}: ${by.join(", ")}`];
  });
  const host = claims.flatMap((claim) =>
    claim.binds === "host" ? [claim] : []
  );
  const verified = host.filter((claim) => claim.status.state === "verified");
  const failing = host.filter((claim) => "fails" in claim);
  const sections = [...new Set(claims.map(({ section }) => section))];
  const bySection = sections.flatMap((section) => {
    const theirs = host.filter((claim) => claim.section === section);
    const done = theirs.filter((claim) => claim.status.state === "verified");
    const short = theirs.filter((claim) => "fails" in claim);

    return theirs.length === 0
      ? []
      : [
          `- ${section}: ${String(done.length)} of ${String(theirs.length)} verified${short.length === 0 ? "" : `, ${String(short.length)} failed`}`
        ];
  });
  const steps = flows.flatMap(({ steps: each }) => each);
  const ready = steps.filter(({ needs }) => needs === null);

  return [
    "**Where it stands.** These numbers are the registers', written by `src/__tests__/spec/standing.ts`; `readme.spec.ts` fails when this section no longer says them.",
    `Of the ${String(entries.length)} lexicons, as \`spec/coverage.ts\` has them:`,
    lexicons.join("\n"),
    `Of ${String(claims.length)} claims, ${String(host.length)} bind the host, ${String(claims.filter(({ binds }) => binds === "app").length)} apps and ${String(claims.filter(({ binds }) => binds === "pds").length)} members' PDSes. Of the host's, ${String(verified.length)} are verified and ${String(host.length - verified.length)} pending, ${String(failing.length)} of which the host fails: it has what the claim is about but does otherwise, and \`fails\` says what it does instead and the evidence. At ${String(claims.filter(({ differs }) => differs !== undefined).length)} the reference host differs from the spec. By section:`,
    bySection.join("\n"),
    `Of the examples' ${String(steps.length)} calls, ${String(ready.length)} are ones the register says cumulus answers already; the rest wait on what each step's \`needs\` names.`
  ].join("\n\n");
};
