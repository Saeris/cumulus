/**
 * Every lexicon the Atmosphere Groups spec defines (`spec/upstream/lexicons`), what kind of thing it is, and whether cumulus implements it yet, and how.
 *
 * `src/__tests__/spec/coverage.spec.ts` holds this to the vendored lexicons both ways (a lexicon added upstream fails until it is entered here, and an entry with no lexicon fails), checks each kind against the lexicon's own `main`, and checks each method's status against what the app routes. `partial` is a lexicon cumulus's code reads or writes somewhere, but not yet as the spec has a host use it.
 */

export type Kind =
  | "space type"
  | "record"
  | "space policy"
  | "permission set"
  | "method"
  | "shared definitions";

export type Coverage =
  | {
      readonly kind: Kind;
      readonly status: "implemented" | "partial";
      /** Where and how: the route, or the collection and space it is written to, and where it is validated. */
      readonly how: string;
    }
  | {
      readonly kind: Kind;
      readonly status: "not yet";
      /** What has to exist first. */
      readonly needs: string;
    };

const SPACES =
  "spaces: the group's meta and members spaces under org.atgrp.policy, and the com.atproto.space.* methods";
const SETUP =
  "createGroup setting a group up: its meta and members spaces, about and config, admin and member roles, the founder's membership";
const OAUTH =
  "OAuth: the host as the group's authorization server, and its per-write checks";
const JOINING =
  "joining and leaving: requestJoin, cancelJoinRequest, listJoinRequests, denyJoinRequest, leaveGroup";
const INVITES =
  "invites: org.atgrp.invite written into an invitee's inbox space";
const MODERATION =
  "moderation: labels, the labeler record, the queue and org.atgrp.mod.*";
const PURE_RULES =
  "read by src/rbac.ts and src/member-writes.ts, as pure rules over a group's records, unit-tested but called by no route yet";

export const coverage: Readonly<Record<string, Coverage>> = {
  // Space types
  "org.atgrp.meta": { kind: "space type", status: "not yet", needs: SETUP },
  "org.atgrp.members": { kind: "space type", status: "not yet", needs: SETUP },
  "org.atgrp.inbox": { kind: "space type", status: "not yet", needs: INVITES },

  // Records
  "org.atgrp.declaration": {
    kind: "record",
    status: "implemented",
    how: "written by org.atgrp.internal.createGroup (src/groups.ts) to the group's public repo at org.atgrp.declaration/self, unless the group's meta is not public; served by com.atproto.repo.* and com.atproto.sync.*, and carried on the firehose. Written as `{ $type }` alone, and checked against its lexicon in lexicons/ by Valicon on the way in, as every org.atgrp.* record the repo keeps is (src/repo/engine.ts, Repo.write)"
  },
  "org.atgrp.about": { kind: "record", status: "not yet", needs: SETUP },
  "org.atgrp.config": { kind: "record", status: "not yet", needs: SETUP },
  "org.atgrp.rule": { kind: "record", status: "not yet", needs: SPACES },
  "org.atgrp.labeler": { kind: "record", status: "not yet", needs: MODERATION },
  "org.atgrp.space": { kind: "record", status: "not yet", needs: SPACES },
  "org.atgrp.role": { kind: "record", status: "partial", how: PURE_RULES },
  "org.atgrp.membership": {
    kind: "record",
    status: "partial",
    how: PURE_RULES
  },
  "org.atgrp.confirmation": {
    kind: "record",
    status: "not yet",
    needs: SPACES
  },
  "org.atgrp.invite": { kind: "record", status: "not yet", needs: INVITES },

  // The space policy
  "org.atgrp.policy": {
    kind: "space policy",
    status: "partial",
    how: "read by src/rbac.ts (`Policy`) as a pure rule over a space's grants, unit-tested but called by no route yet"
  },

  // Permission sets
  "org.atgrp.authManageBasic": {
    kind: "permission set",
    status: "partial",
    how: "expanded by src/scopes.ts from lexicons/ when a role's permissions include it, for the pure rules in src/rbac.ts; not yet offered to an app, since there is no OAuth"
  },
  "org.atgrp.authManageMembers": {
    kind: "permission set",
    status: "partial",
    how: "expanded by src/scopes.ts from lexicons/ when a role's permissions include it, for the pure rules in src/rbac.ts; not yet offered to an app, since there is no OAuth"
  },
  "org.atgrp.authModerate": {
    kind: "permission set",
    status: "partial",
    how: "expanded by src/scopes.ts from lexicons/ when a role's permissions include it, for the pure rules in src/rbac.ts; not yet offered to an app, since there is no OAuth"
  },
  "org.atgrp.authManageAdmin": {
    kind: "permission set",
    status: "partial",
    how: "expanded by src/scopes.ts from lexicons/ when a role's permissions include it, for the pure rules in src/rbac.ts; not yet offered to an app, since there is no OAuth"
  },
  "org.atgrp.authParticipate": {
    kind: "permission set",
    status: "not yet",
    needs: `${JOINING}; and the set published where a member's PDS can read it, which is the spec's to publish, not the host's`
  },

  // Methods
  "org.atgrp.requestJoin": {
    kind: "method",
    status: "implemented",
    how: "POST /xrpc/org.atgrp.requestJoin (src/membership.ts), by the caller's own service auth; its input checked against lexicons/ by Valicon. Admits at once under `open` (writing the membership in the members space), queues a request under `approval`, refuses one under `invite` (JoinClosed): invites are not redeemed yet, so a named invite is InvalidInvite"
  },

  "org.atgrp.cancelJoinRequest": {
    kind: "method",
    status: "implemented",
    how: "POST /xrpc/org.atgrp.cancelJoinRequest (src/membership.ts), by the caller's own service auth: withdraws their waiting request (JoinRequestNotFound otherwise)"
  },

  "org.atgrp.leaveGroup": {
    kind: "method",
    status: "implemented",
    how: "POST /xrpc/org.atgrp.leaveGroup (src/membership.ts), by the caller's own service auth: deletes their membership from the members space and takes them out of every writer set and the host's index of members; the last member able to configure the group is refused (LastConfigurer)"
  },
  "org.atgrp.listJoinRequests": {
    kind: "method",
    status: "implemented",
    how: "GET /xrpc/org.atgrp.listJoinRequests (src/membership.ts), newest first, for a caller whose roles hold `admit`, by their own service auth naming the group. The spec's caller is a group account session holding the rpc: permission, which comes with OAuth"
  },

  "org.atgrp.denyJoinRequest": {
    kind: "method",
    status: "implemented",
    how: "POST /xrpc/org.atgrp.denyJoinRequest (src/membership.ts), for a caller whose roles hold `admit`, by their own service auth naming the group. The spec's caller is a group account session holding the rpc: permission, which comes with OAuth"
  },

  "org.atgrp.mod.submitReport": {
    kind: "method",
    status: "not yet",
    needs: MODERATION
  },
  "org.atgrp.mod.submitAppeal": {
    kind: "method",
    status: "not yet",
    needs: MODERATION
  },
  "org.atgrp.mod.querySelfHistory": {
    kind: "method",
    status: "not yet",
    needs: MODERATION
  },
  "org.atgrp.mod.querySubjects": {
    kind: "method",
    status: "not yet",
    needs: `${MODERATION}; ${OAUTH}`
  },
  "org.atgrp.mod.querySubjectHistory": {
    kind: "method",
    status: "not yet",
    needs: `${MODERATION}; ${OAUTH}`
  },
  "org.atgrp.mod.updateSubject": {
    kind: "method",
    status: "not yet",
    needs: `${MODERATION}; ${OAUTH}`
  },

  // Shared definitions
  "org.atgrp.defs": {
    kind: "shared definitions",
    status: "not yet",
    needs: JOINING
  },
  "org.atgrp.mod.defs": {
    kind: "shared definitions",
    status: "not yet",
    needs: MODERATION
  }
};
