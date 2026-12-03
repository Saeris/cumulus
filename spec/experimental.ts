/**
 * An experiment of cumulus's own, off unless `EXPERIMENTAL_GROUP_INBOXES` is `true`, and no part of the Atmosphere Groups spec: a group that keeps typed inboxes, which accounts outside it write in, and a group that writes in other accounts' typed inboxes (`src/experimental/inboxes.ts`). It is kept apart from `claims.ts`, which says what the spec binds a host to and holds whole with the experiment off.
 *
 * `claims` says what the experiment shows, each in a sentence, bound to the test that shows it: each is a test in `TEST`, titled by its id. `departs` names each claim of `claims.ts` that cumulus does otherwise with the experiment on, and says how, for the spec's authors: what the experiment had to bend.
 */

/** The variable that turns it on, set to `true`. */
export const FLAG = "EXPERIMENTAL_GROUP_INBOXES";

/** Where its tests are. */
export const TEST = "src/__tests__/group-inboxes.spec.ts";

export interface ExperimentClaim {
  /** `inboxes.` and a short name. */
  readonly id: string;
  /** What the experiment shows, in a sentence. */
  readonly says: string;
}

export interface Departure {
  /** A claim's id in `claims.ts`. */
  readonly claim: string;
  /** What cumulus does instead with the experiment on. */
  readonly how: string;
}

export const claims: readonly ExperimentClaim[] = [
  {
    id: "inboxes.off-by-default",
    says: "With the flag off, no route of the experiment answers, as no path the host never had does, and a space takes no write of an account its policy does not let write, as before."
  },
  {
    id: "inboxes.admin-level",
    says: "Making a space an inbox, or changing or ending one, is an admin's act: a session as the group whose scope may change the space and whose member's roles may change it now, as `com.atproto.space.updateSpace` asks; a member who may not change the space opens and changes no inbox."
  },
  {
    id: "inboxes.advertised-only",
    says: "Anyone may list the inboxes a group advertises, each with its type and the collections it takes, and is told nothing of one it does not advertise."
  }
];

export const departs: readonly Departure[] = [];
