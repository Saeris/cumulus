/**
 * An experiment of cumulus's own, off unless `EXPERIMENTAL_GROUP_INBOXES` is `true`, and no part of the Atmosphere Groups spec: a group that keeps typed inboxes, which accounts outside it write in, and a group that writes in other accounts' typed inboxes (`src/experimental/inboxes.ts`). It is kept apart from `claims.ts`, which says what the spec binds a host to and holds whole with the experiment off.
 *
 * `claims` says what the experiment shows, each in a sentence, bound to the test that shows it: each is a test in `TEST`, titled by its id. `departs` names each claim of `claims.ts` that cumulus does otherwise with the experiment on, and says how, for the spec's authors: what the experiment had to bend.
 */

/** The variable that turns it on, set to `true`. */
export const FLAG = "EXPERIMENTAL_GROUP_INBOXES";

/** Where its tests are. */
export const TEST = "src/__tests__/group-inboxes.spec.ts";

/** Where its methods' lexicons are, in a test namespace of its own (`test.cumulus.*`). */
export const LEXICONS = "src/experimental/lexicons";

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
    says: "With the flag off, each of the experiment's methods answers exactly as a method the host never had does, and a space takes no write of an account its policy does not let write, as before."
  },
  {
    id: "inboxes.methods",
    says: "The experiment is called by three XRPC methods of a test namespace of its own, `test.cumulus.inbox.putInbox`, `closeInbox` and `listAdvertised`, and by no plain route: each answers as its lexicon describes, refusing only with errors it names; an app's OAuth session as the group calls the two procedures with the permission that changes the space, `space:<type>?manage=update`, and no `rpc:` permission, as it calls `com.atproto.space.updateSpace`."
  },
  {
    id: "inboxes.methods-input",
    says: "Input or parameters a method's lexicon does not describe are refused as `InvalidRequest`, saying where and what is wrong, before anyone is asked who calls."
  },
  {
    id: "inboxes.admin-level",
    says: "Making a space an inbox, or changing or ending one, is an admin's act: a session as the group whose scope may change the space and whose member's roles may change it now, as `com.atproto.space.updateSpace` asks; a member who may not change the space opens and changes no inbox."
  },
  {
    id: "inboxes.advertised-only",
    says: "Anyone may list the inboxes a group advertises, each with its type and the collections it takes, and is told nothing of one it does not advertise."
  },
  {
    id: "inboxes.outsiders-write",
    says: "People who are not members write in a group's inbox from their own PDSes, on either engine, which tell the group; they join its writer set, its registered syncers are told, and a member whose roles read it reads each record at its writer's PDS, while a member who doesn't, someone outside the group and the writers themselves get no credential for it."
  },
  {
    id: "inboxes.group-writes-elsewhere",
    says: "A group writes a record in a person's own public-write inbox of a type other than `org.atgrp.inbox`, as far as a permission its member's roles grant across the group reaches (`space:<type>?authority=*&collection=<collection>&action=create`) and the session's scope holds, asked again of their roles at each write; the person's PDS is told, and the person reads it; invites go as they did."
  },
  {
    id: "inboxes.app-writes-elsewhere",
    says: "An app signing in as the group by OAuth is offered and given a scope to write as the group in other accounts' spaces of a type it names (`space:<type>?authority=*&collection=<collection>&action=create`), as far as the approving member's roles grant it across the group, by the rule a group token's scope is made by; with it the app writes a record in a person's own public-write inbox of that type by the same write a group token's does, the person's PDS is told, and the person reads it."
  },
  {
    id: "inboxes.app-reads-back",
    says: "An app whose scope holds `read_self` on such a space, signed in by a member whose roles grant it there, reads back the group's own records there at the group's host with `com.atproto.space.getRecord` and `listRecords`, with no credential, as a PDS answers an account's session reading its own repo in a space; a session without it reads none of them, and none reads another account's repo there."
  },
  {
    id: "inboxes.app-scope-by-role",
    says: "A member whose roles grant no such write is offered none, as any scope their roles do not grant is withheld, and their app's write there is refused."
  },
  {
    id: "inboxes.app-scope-reach",
    says: "Such a scope writes in spaces of the type it names alone, and records of the collections it names alone."
  },
  {
    id: "inboxes.app-session-narrows",
    says: "Once the approving member's roles no longer grant it, the next write with the session is refused, and so is reading back, as every session narrows on every request to what their roles grant now."
  },
  {
    id: "inboxes.app-scope-off",
    says: "With the flag off, no app signing in as a group is given a scope to write in another account's space, but for invites in people's inboxes, as before."
  },
  {
    id: "inboxes.group-to-group",
    says: "Two groups on two hosts, neither a member of the other, each write in the other's inbox as the group, each host telling the other, and each group's member whose roles read its inbox reads the other group's record at the other's host."
  },
  {
    id: "inboxes.blocked-stays-out",
    says: "Blocking an account takes it out of an inbox's writer set at once, and it stays out however often it writes after."
  },
  {
    id: "inboxes.allow-list",
    says: "An inbox that names who may write takes no one else's writes, and naming others takes out whom it named before."
  },
  {
    id: "inboxes.writer-cap",
    says: "An inbox keeps at most `WRITERS_AT_MOST` writers holding something there; one more is refused while those it holds write on, and a writer whose repo there is empty again frees a place."
  },
  {
    id: "inboxes.rate",
    says: "A group's inboxes take at most `WRITES_AT_MOST` writes of one account outside the group in an hour and in a day, counted across all of them; past that it is refused, told when to write again, and others write on."
  },
  {
    id: "inboxes.other-spaces-closed",
    says: "With the flag on, a space that is not an inbox, an inbox once closed among them, takes only those its policy lets write, as before."
  }
];

export const departs: readonly Departure[] = [
  {
    claim: "roles.write-gives-writer-set",
    how: "An inbox's writer set holds accounts that are not members and hold no role, as its settings admit them, so their records sync to its readers; the spec has only members whose roles grant `write` there."
  },
  {
    claim: "roles.public-is-not-open-writing",
    how: "Making a space public still lets nobody in, but making it an inbox lets accounts outside the group in, and that is the host's own state beside the space, not its `org.atgrp.policy`: nobody reading the policy can tell who may write there."
  },
  {
    claim: "roles.losing-write",
    how: "A member whose role change takes away `write` on an inbox stays in its writer set while its settings would let them in as anyone else; ejection and leaving still take them out of every space."
  },
  {
    claim: "invites.user-hosts-inbox",
    how: "A group hosts inboxes too, of types of its own choosing, under its `org.atgrp.policy` with the host's settings beside it, where the spec has a person host one, under `com.atproto.memberspace.policy` with `publicWrite`; who may write is the settings', which no lexicon describes."
  },
  {
    claim: "invites.only-user-reads",
    how: "A group's inbox is read by the members whose roles read it, each with a credential from the group, not by one owner; the writers outside it still read nothing there but their own records."
  },
  {
    claim: "creating.creator-role",
    how: "A group made with the flag on gives its admin role one permission more than the spec's example admin role holds, `space:*?authority=*&collection=*&action=read_self&action=create&action=update&action=delete`, writing as the group in any account's space and reading back what it wrote there, as the spec's own permission for invites pairs `read_self` with the writes: the spec has nobody grant what they don't hold, and its admin role writes in no other account's space but for invites, so without it no role could ever be given a grant to write in another account's inbox. A group made with the flag off has no role holding it, and can't be given one."
  },
  {
    claim: "glance.space-inbox",
    how: "Groups host inboxes as well as people, of types of their own; a person's `org.atgrp.inbox` is still where a group's invites go, and nothing about it changes."
  }
];
