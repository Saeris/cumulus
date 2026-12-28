/**
 * The storage generation: any code of one generation runs correctly on storage that any other code of the same generation has written or changed, whichever of them is the newer. A Durable Object brings its own tables up to date when it next starts, in place, and nothing takes that back, so this is what says whether the version before can be given the host's requests again: `cumulus deploy` goes back only within a generation.
 *
 * A change to the tables, or to what is kept in them, that an earlier version of this generation could not run on raises it by one, in the same change. One that earlier version ignores (a new table, a new column it never has to fill) leaves it. CI holds every change to this, by running the first code of the generation on what this code left (`src/__tests__/storage-floor.spec.ts`); CONTRIBUTING.md says how. `scripts/storage-floor.ts` finds the line below in git by how it is written.
 */
export const STORAGE = 1;
