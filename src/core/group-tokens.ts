/**
 * The scope of a group token, as the reference group host writes it (`group_tokens.rs`), for `org.atgrp.internal.getGroupAuth` (`src/as-group.ts`): the member's service auth and a DPoP proof buy a 15-minute token for the group, bound to the proof's key, never refreshed, scoped to one of the group's spaces and to what that member's roles may write there as the group (and publish in its public repo, as far as their own records grant the same writes there), and to what they may do to the space itself.
 */
import { mayWrite, type Writes } from "./rbac";
import { covers, WRITES, type SpaceAt } from "./scopes";

/** `writes`, each collection with its actions, in order: as the reference's ordered maps list them. */
const listed = (writes: Writes): Array<[string, string[]]> =>
  [...writes]
    .map(([collection, actions]): [string, string[]] => [
      collection,
      [...actions].toSorted()
    ])
    .toSorted(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));

/** Where in `space` a scope is about: its type, authority and key. */
const at = (space: SpaceAt): string =>
  `space:${space.spaceType}?authority=${space.authority}&skey=${space.skey}`;

/** Of what a role may write in a space (`writes`) and what its own records let it write in the group's public repo (`repo`), the writes both hold, by collection: what it publishes. */
export const publishedOf = (writes: Writes, repo: Writes): Writes =>
  new Map(
    [...new Set([...writes.keys(), ...repo.keys()])]
      .toSorted()
      .flatMap((collection): Array<[string, Set<string>]> => {
        const both = WRITES.filter(
          (action) =>
            mayWrite(writes, collection, action) &&
            mayWrite(repo, collection, action)
        );

        return both.length === 0 ? [] : [[collection, new Set(both)]];
      })
  );

/** The scopes of what a role publishes in the group's public repo. */
export const repoScopes = (published: Writes): string[] =>
  listed(published).map(
    ([collection, actions]) =>
      `repo:${collection}?${actions.map((action) => `action=${action}`).join("&")}`
  );

/** The files a role that writes `writes` in a space uploads for them: any for one that writes every collection, else images, and of those only what `uploads`, its own records' `blob:` scopes, lets it. */
export const fileScopes = (
  writes: Writes,
  uploads: readonly string[],
  group: string
): string[] => {
  const most = writes.has("*") ? "blob:*/*" : "blob:image/*";

  return covers(uploads, most, group)
    ? [most]
    : uploads.filter((scope) => covers([most], scope, group));
};

/** The scopes of what a role writes in `space`: each collection, read and written there. */
export const spaceScopes = (space: SpaceAt, writes: Writes): string[] =>
  listed(writes).map(
    ([collection, actions]) =>
      `${at(space)}&collection=${collection}&action=read${actions.map((action) => `&action=${action}`).join("")}`
  );

/** The scope of what a role may do to `space` itself: `manage=` each of `ops`. */
export const manageScope = (space: SpaceAt, ops: readonly string[]): string =>
  `${at(space)}&action=read${ops.map((op) => `&manage=${op}`).join("")}`;
