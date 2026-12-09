/**
 * Every lexicon the Atmosphere Groups spec defines (`spec/upstream/lexicons`), what kind of thing it is, and whether cumulus implements it yet, and how.
 *
 * `src/__tests__/spec/coverage.spec.ts` holds this to the vendored lexicons both ways (a lexicon added upstream fails until it is entered here, and an entry with no lexicon fails), checks each kind against the lexicon's own `main`, and checks each entry against what the host does: a method's status against what the app routes; a record's against the host's own validation (it must refuse what the lexicon refuses, and take the spec's examples); a permission set marked implemented against the spec's own list of its permissions; and each record, space type or policy it says the host has against `evidence`, the claims of `spec/claims.ts` whose tests show it in the sandbox, which must be verified. `partial` is a lexicon cumulus's code reads or writes somewhere, but not yet as the spec has a host use it.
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
      /** For a space type, a record or the space policy: the claims (by id) whose conformance tests show the host doing what `how` says. */
      readonly evidence?: readonly string[];
    }
  | {
      readonly kind: Kind;
      readonly status: "not yet";
      /** What has to exist first. */
      readonly needs: string;
    };

/** Labels, a collection each space type lists, as the group writes them there. */
const LABELS =
  "com.atproto.label.record, which the space type lists, written there as the group by whoever's roles grant it, at a TID, beside its subject (src/group.ts beside) and checked against atproto's lexicon";
/** How the host reads one of the standard's permission sets for a group's session. */
const STANDARD_SET =
  "expanded by src/core/scopes.ts from the spec's own lexicon (spec/upstream), exactly as it lists it: when a role's permissions include it, its holders may write and do what it lists; and as an upper bound when an app signing in as the group asks for it, the app given the parts the approving member's roles grant (src/core/narrow.ts), under the set's name when they grant all of it";

export const coverage: Readonly<Record<string, Coverage>> = {
  // Space types
  "org.atgrp.meta": {
    kind: "space type",
    status: "implemented",
    how: `made at org.atgrp.meta/self with every group by org.atgrp.internal.createGroup (src/group.ts Group.setUp), under an org.atgrp.policy its members read (and anyone, unless the founder asks otherwise), its policy published in it; holds the group's about and config, and whatever other apps' collections its policy grants a role (src/group.ts guard); never made again, nor ended; read with a credential from the group as its authority (src/space-reads.ts). Its labels: ${LABELS}, on its records`,
    evidence: [
      "spaces.meta",
      "spaces.at-least-two",
      "spaces.meta-members-undeletable",
      "glance.space-meta",
      "glance.record-label"
    ]
  },
  "org.atgrp.members": {
    kind: "space type",
    status: "implemented",
    how: `made at org.atgrp.members/self with every group by org.atgrp.internal.createGroup (src/group.ts Group.setUp), under an org.atgrp.policy that lets the member role read it and write their confirmations in it, and nobody else read it (MembersSpaceFixed); holds the group's roles, memberships, rules, labeler and space index, and members' confirmations sync through its writer set; never ended. Its labels: ${LABELS}, on its records and on accounts, whose labels it alone holds`,
    evidence: [
      "spaces.members",
      "spaces.at-least-two",
      "spaces.index",
      "glance.space-members",
      "moderation.account-labels-in-members"
    ]
  },
  "org.atgrp.inbox": {
    kind: "space type",
    status: "implemented",
    how: "someone's own space, at their PDS, which is its authority: the host neither makes nor hosts one, but writes the group's invites in the group's own repo there (src/group.ts #writeInvite), keeps that repo with its repos in its own spaces (src/spaces.ts, prepare `elsewhere`) and serves it to a reader holding a credential the invitee's PDS issued (src/space-reads.ts), and owes the invitee's PDS com.atproto.space.notifyRepoUpdate of each write, sent at once and again by the group's alarm until it lands or a day passes (src/notices.ts, src/credentials.ts). getGroupAuth gives a member whose roles hold `invite` a token for someone's inbox (src/as-group.ts)",
    evidence: [
      "invites.group-writes-invite",
      "invites.host-notifies-pds",
      "glance.record-invite"
    ]
  },

  // Records
  "org.atgrp.declaration": {
    kind: "record",
    status: "implemented",
    how: "written by org.atgrp.internal.createGroup (src/groups.ts) to the group's public repo at org.atgrp.declaration/self, unless the group's meta is not public, and kept while its meta is (src/group.ts updateSpace, writePublic); served by com.atproto.repo.* and com.atproto.sync.*, and carried on the firehose. Written as `{ $type }` alone, and checked against its lexicon in lexicons/ by Valicon on the way in, as every org.atgrp.* record the repo keeps is (src/repo/engine.ts, Repo.write)",
    evidence: [
      "presence.declaration-broadcast",
      "presence.declaration-empty",
      "glance.record-declaration"
    ]
  },
  "org.atgrp.about": {
    kind: "record",
    status: "implemented",
    how: "written in the meta space at self by createGroup, and as the group by whoever's roles grant it; checked against its lexicon (src/lexicons.ts checkRecord) and the host's rules for it: a name, a website on the web, an avatar only as the group's upload answered it (src/group.ts face)",
    evidence: [
      "creating.about-and-config",
      "presence.about",
      "glance.record-about"
    ]
  },
  "org.atgrp.config": {
    kind: "record",
    status: "implemented",
    how: "written in the meta space at self by createGroup with the founder's join policy, and as the group by whoever's roles grant it; checked against its lexicon and refused with a join policy the host doesn't know (src/group.ts face); its join policy is what requestJoin follows (src/group.ts requestJoin)",
    evidence: [
      "creating.about-and-config",
      "presence.config",
      "glance.record-config"
    ]
  },
  "org.atgrp.rule": {
    kind: "record",
    status: "implemented",
    how: "written in the members space as the group by whoever's roles grant it, at a TID, with a title (src/group.ts face), and checked against its lexicon",
    evidence: ["writing.group-authors", "glance.record-rule"]
  },
  "org.atgrp.labeler": {
    kind: "record",
    status: "implemented",
    how: "written in the members space at self by createGroup (the labels the host acts on, every reason, accounts and records), and as the group by whoever's roles grant it, kept at self, never deleted, and checked against its lexicon (src/group.ts face); what it accepts (reasons, kinds of subject, collections) is what org.atgrp.mod.submitReport takes (src/group.ts report), and its definitions are what getGroup answers as `labels`",
    evidence: ["spaces.members", "moderation.labeler", "glance.record-labeler"]
  },
  "org.atgrp.space": {
    kind: "record",
    status: "implemented",
    how: "written in the members space at a TID by the host alone, one for each space createSpace makes unless its policy is unlisted, and deleted with the space or when it is unlisted (src/group.ts #publish, deleteSpace); never for the meta and members spaces; every write of it as the group refused",
    evidence: [
      "spaces.index",
      "spaces.index-maintained",
      "spaces.index-not-writable",
      "glance.record-space"
    ]
  },
  "org.atgrp.role": {
    kind: "record",
    status: "implemented",
    how: "written in the members space at its ID by createGroup (admin and member) and as the group by whoever's roles grant it, checked against its lexicon and by src/core/member-writes.ts at each write: its ID; its grant changed (making one is changing it) only for a role in the writer's canAssign union across all their roles; no permission beyond the writer's; and kept while anyone holds it (RoleInUse), admin and member as changeable as any other; read by src/core/rbac.ts at every check",
    evidence: [
      "roles.keyed-by-id",
      "roles.id-syntax",
      "roles.admin-and-member-by-default",
      "roles.admin-and-member-changeable",
      "writing.change-assignable-only",
      "glance.record-role"
    ]
  },
  "org.atgrp.membership": {
    kind: "record",
    status: "implemented",
    how: "written in the members space at the member's DID by createGroup (the founder and stewards), requestJoin (an open group's) and as the group by whoever's roles admit, assign or eject (src/core/member-writes.ts), each role added or taken away, and each role of one put out, in the writer's canAssign union across all their roles, and any roles, member among them or not; checked against its lexicon; deleted by leaveGroup",
    evidence: [
      "roles.group-writes-membership",
      "roles.granted-in-membership",
      "roles.can-assign",
      "roles.admin-and-member-changeable",
      "roles.leave-deletes-membership",
      "glance.record-membership"
    ]
  },
  "org.atgrp.confirmation": {
    kind: "record",
    status: "implemented",
    how: "written by a member in their own repo in the members space at their own PDS, which tells the host (com.atproto.space.notifyRepoUpdate), and synced to the space's readers through its writer set while the member's roles let them write there; the host never reads the record itself, and counts a member as accepted when their repo there holds anything (src/group.ts #accepted, #confirmed). The host's roster waits for it: listMembers lists, and getGroup's and getActorGroups' memberCount count, only members who have confirmed, but to a caller who may change or end memberships, who is shown every one, each marked `accepted` or not",
    evidence: [
      "glance.record-confirmation",
      "glance.record-confirmation-roster",
      "glance.record-confirmation-not-access"
    ]
  },
  "org.atgrp.invite": {
    kind: "record",
    status: "implemented",
    how: "written as the group, in the group's repo in the invitee's inbox, by com.atproto.space.createRecord, putRecord, deleteRecord or applyWrites (one write at a time) with a session whose scope holds it, for a member whose roles hold `invite` at that write (src/group.ts #writeInvite); checked against its lexicon, at a TID, for someone not a member, lapsing (expiresAt) at a time to come; one waiting to each person, kept in the host's own list beside it (src/invites.ts), which is what redeems it. Deleting it revokes it; requestJoin redeems it, whatever the join policy, and takes it back; the group's alarm takes it back when it lapses",
    evidence: [
      "invites.group-writes-invite",
      "invites.crud",
      "invites.delete-revokes",
      "glance.record-invite"
    ]
  },

  // The space policy
  "org.atgrp.policy": {
    kind: "space policy",
    status: "implemented",
    how: "the meta and members spaces are kept under one alone, and any other space of a group's that is made under one (src/spaces.ts), checked against its lexicon, its roles the group's and its permissions space permissions (src/group.ts #checkedPolicy); taken by com.atproto.space.createSpace and updateSpace beside atproto's baseline policies the host keeps (src/core/space-policy.ts), any other refused (UnsupportedPolicy); published in its space as com.atproto.space.policy/self; read by src/core/rbac.ts Policy at every read, write and writer-set change",
    evidence: [
      "spec.hosts-implement-policy",
      "spec.policy-not-layered",
      "roles.policy-update-and-publish",
      "glance.record-policy"
    ]
  },

  // Permission sets
  "org.atgrp.authManageBasic": {
    kind: "permission set",
    status: "implemented",
    how: STANDARD_SET
  },
  "org.atgrp.authManageMembers": {
    kind: "permission set",
    status: "implemented",
    how: STANDARD_SET
  },
  "org.atgrp.authModerate": {
    kind: "permission set",
    status: "implemented",
    how: STANDARD_SET
  },
  "org.atgrp.authManageAdmin": {
    kind: "permission set",
    status: "implemented",
    how: STANDARD_SET
  },
  "org.atgrp.authParticipate": {
    kind: "permission set",
    status: "not yet",
    needs:
      "a test of what it is for: an app holding it in a person's own session at their own PDS, calling a method it lists here through that PDS (atproto-proxy), which waits on a sandbox PDS resolving the spec's permission sets. The set is the person's PDS's to grant, not the host's; the host's part is in place untested that way: each method it lists answered by the service auth the person's PDS signs (requestJoin, cancelJoinRequest, leaveGroup, mod.submitReport, submitAppeal, querySelfHistory), and the set read from spec/upstream, exactly as listed, when an app asks a group's session for it (src/core/scopes.ts, src/core/narrow.ts). No working copy of it is in lexicons/"
  },

  // Methods
  "org.atgrp.requestJoin": {
    kind: "method",
    status: "implemented",
    how: "POST /xrpc/org.atgrp.requestJoin (src/membership.ts), by the caller's own service auth; its input checked against lexicons/ by Valicon. Admits at once under `open` (writing the membership in the members space), queues a request under `approval`, refuses one under `invite` (JoinClosed); and admits at once, whatever the policy, someone whose invite from the group waits, taking it back, as the reference does whether or not they name it; an invite named that isn't the group's to them, waiting (revoked, lapsed, or someone else's), is InvalidInvite"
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
    how: "GET /xrpc/org.atgrp.listJoinRequests (src/membership.ts), newest first, for a caller whose roles hold `admit`, by a group account session (an app's DPoP token) whose scope holds its rpc: permission and whose approving member holds `admit` at the call, as the spec has it; and, as the reference adds, by a member's own service auth or the console's cookie naming the group"
  },

  "org.atgrp.denyJoinRequest": {
    kind: "method",
    status: "implemented",
    how: "POST /xrpc/org.atgrp.denyJoinRequest (src/membership.ts), for a caller whose roles hold `admit`, by a group account session (an app's DPoP token) whose scope holds its rpc: permission and whose approving member holds `admit` at the call, as the spec has it; and, as the reference adds, by a member's own service auth or the console's cookie naming the group"
  },

  "org.atgrp.mod.submitReport": {
    kind: "method",
    status: "implemented",
    how: "POST /xrpc/org.atgrp.mod.submitReport (src/moderating.ts), by the caller's own service auth; its input checked against lexicons/ by Valicon. Of an account in the group (InvalidSubject for one who holds no role) or a record in one of its spaces (InvalidSubject for anything else, a public record among them), by someone who reads the space it is in (a record's own, an account's the members space, where its labels go), for a reason, of a kind and a collection the group's labeler takes, citing a rule only of the group's own: it opens the subject in the group's queue, or reopens it (src/group.ts report, src/moderation.ts)"
  },
  "org.atgrp.mod.submitAppeal": {
    kind: "method",
    status: "implemented",
    how: "POST /xrpc/org.atgrp.mod.submitAppeal (src/moderating.ts), by the caller's own service auth, member or not: of their own account or a record of theirs in one of the group's spaces (InvalidSubject otherwise) that bears a label still applying (neither deleted since nor past its exp, after which atproto's label lexicon says it no longer applies), or an ejection (NotAppealable otherwise); it reopens the subject (src/group.ts appeal)"
  },
  "org.atgrp.mod.querySelfHistory": {
    kind: "method",
    status: "implemented",
    how: "GET /xrpc/org.atgrp.mod.querySelfHistory (src/moderating.ts), by the caller's own service auth, member or not: what the group did to their account and records in its spaces, or to the one of them named, without reports, tags, notes or who acted (src/group.ts selfHistory, src/moderation.ts eventView)"
  },
  "org.atgrp.mod.querySubjects": {
    kind: "method",
    status: "implemented",
    how: "GET /xrpc/org.atgrp.mod.querySubjects (src/moderating.ts), by a group account session (an app's DPoP token) whose scope holds its rpc: permission and whose approving member holds `mod.read` (or their roles its rpc: permission) at the call, as the spec has it; and, as the reference adds, by a member's own service auth or the console's cookie naming the group. The queue as the group's object keeps it in its SQLite (src/moderation.ts), by status and any of the tags asked, in the order asked"
  },
  "org.atgrp.mod.querySubjectHistory": {
    kind: "method",
    status: "implemented",
    how: "GET /xrpc/org.atgrp.mod.querySubjectHistory (src/moderating.ts), as querySubjects is asked: a subject's history, each event with who did it and any note, a page at a time. Not the reference's `record`, the subject as its index holds it, which cumulus has no index of members' records to answer"
  },
  "org.atgrp.mod.updateSubject": {
    kind: "method",
    status: "implemented",
    how: "POST /xrpc/org.atgrp.mod.updateSubject (src/moderating.ts), as querySubjects is asked but of a member holding `mod.resolve` (or their roles its rpc: permission): a subject's status, a note, and its tags in label value syntax, each kept as an event of the subject's history (SubjectNotFound for a subject never in the queue)"
  },

  // Shared definitions
  "org.atgrp.defs": {
    kind: "shared definitions",
    status: "implemented",
    how: "its joinRequest is the view requestJoin, listJoinRequests and getGroup answer a waiting request with (src/group.ts requestView), each answer checked against its method's lexicon"
  },
  "org.atgrp.mod.defs": {
    kind: "shared definitions",
    status: "implemented",
    how: "its reasonType is what a report and the labeler name; its subjectView and eventView, with each kind of event, are what the moderation methods answer (src/moderation.ts subjectView, eventView), each answer checked against its method's lexicon"
  }
};
