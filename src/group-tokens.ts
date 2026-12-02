/**
 * The scope of a group token, as the reference group host writes it (`group_tokens.rs`), for `org.atgrp.internal.getGroupAuth` (`src/as-group.ts`): the member's service auth and a DPoP proof buy a 15-minute token for the group, bound to the proof's key, never refreshed, scoped to one of the group's spaces and to what that member's roles may write there as the group (and the same kinds of record in its public repo), and to what they may do to the space itself.
 */
import type { Writes } from "./rbac";
import type { SpaceAt } from "./scopes";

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

/** The scopes the writes a role holds in `space` by its policy become: each collection read and written in the space and in the group's repo, and the files those records hold (images, or any for a role writing every collection). */
export const scopesFor = (space: SpaceAt, writes: Writes): string[] => [
  "atproto",
  ...listed(writes).flatMap(([collection, actions]) => {
    const asked = actions.map((action) => `action=${action}`).join("&");

    return [
      `${at(space)}&collection=${collection}&action=read&${asked}`,
      `repo:${collection}?${asked}`
    ];
  }),
  writes.has("*") ? "blob:*/*" : "blob:image/*"
];

/** The scopes of the group's own records a role writes in its meta or members space: in the space alone, never its repo. */
export const ownScopes = (space: SpaceAt, own: Writes): string[] =>
  listed(own).map(
    ([collection, actions]) =>
      `${at(space)}&collection=${collection}&action=read${actions.map((action) => `&action=${action}`).join("")}`
  );

/** The scope of what a role may do to `space` itself: `manage=` each of `ops`. */
export const manageScope = (space: SpaceAt, ops: readonly string[]): string =>
  `${at(space)}&action=read${ops.map((op) => `&manage=${op}`).join("")}`;
