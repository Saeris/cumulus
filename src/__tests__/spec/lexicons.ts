/**
 * The two sets of lexicons conformance compares: the spec's, as vendored in `spec/upstream/lexicons` at the pinned commit, and cumulus's working copies in `lexicons/`, which the host validates with. Both are read from disk, so a file added to either is seen without anyone listing it.
 */
import { readdirSync, readFileSync } from "node:fs";
import { join, relative, resolve, sep } from "node:path";
import { compileLexicons, type LexiconDoc } from "@saeris/valicon";

export const ROOT = resolve(import.meta.dirname, "../../..");
export const UPSTREAM = join(ROOT, "spec/upstream");
export const SPEC_LEXICONS = join(UPSTREAM, "lexicons");
export const WORKING_LEXICONS = join(ROOT, "lexicons");

/** Every file under `dir`, as paths relative to it with `/` between their parts. */
export const filesUnder = (dir: string): string[] =>
  readdirSync(dir, { recursive: true, withFileTypes: true })
    .filter((entry) => entry.isFile())
    .map((entry) =>
      relative(dir, join(entry.parentPath, entry.name)).split(sep).join("/")
    )
    .toSorted();

/** A lexicon document and the file it was read from, relative to its directory. */
export interface Read {
  readonly path: string;
  readonly doc: LexiconDoc;
}

/** Every lexicon document under `dir`, by its NSID. */
export const readLexicons = (dir: string): ReadonlyMap<string, Read> =>
  new Map(
    filesUnder(dir)
      .filter((path) => path.endsWith(".json"))
      .map((path) => {
        // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- a lexicon document; the compile below refuses one that isn't
        const doc = JSON.parse(
          readFileSync(join(dir, path), "utf8")
        ) as LexiconDoc;

        return [doc.id, { path, doc }];
      })
  );

/** The spec's lexicons: the 32 `org.atgrp.*` documents the standard defines. */
export const specLexicons = readLexicons(SPEC_LEXICONS);

/** cumulus's working copies, its own `org.atgrp.internal.*` and the atproto ones they refer to among them. */
export const workingLexicons = readLexicons(WORKING_LEXICONS);

/** The atproto lexicons outside the spec that the spec's refer to (`com.atproto.label.defs`, `com.atproto.repo.strongRef`), as cumulus keeps them in `lexicons/upstream`. */
const atproto = [...workingLexicons.values()]
  .filter(({ path }) => path.startsWith("upstream/"))
  .map(({ doc }) => doc);

/** The spec's lexicons, compiled by Valicon. */
export const compiledSpec = compileLexicons([
  ...[...specLexicons.values()].map(({ doc }) => doc),
  ...atproto
]);

/** cumulus's working lexicons, compiled by Valicon. */
export const compiledWorking = compileLexicons(
  [...workingLexicons.values()].map(({ doc }) => doc)
);
