/**
 * What the Atmosphere Groups spec (`spec/upstream/spec.md`) says a host must do, sentence by sentence, and where cumulus stands on each.
 *
 * Each claim quotes its sentence exactly as the spec has it, under the heading it is under, so a spec that rewords it fails `src/__tests__/spec/claims.spec.ts` until someone reads it again. A sentence holding several obligations is recorded once for each, `clause` naming the words that one is about. A claim binds the host, an app, or a member's own PDS; only the host's are cumulus's to meet, and each of those is verified (naming the test that shows it) or pending (naming what has to exist first). `fails` says where cumulus has what the claim is about but does otherwise, with the evidence: such a claim stays pending, its `needs` the change that would make it hold, and is never tested as if it held. `differs` says where Bluesky's reference host, which cumulus otherwise follows, does something else.
 *
 * Sentences that bind nobody (examples, motivation, what a record means to an app) are left out. So is the "Group governance" section, which binds no one.
 */

/** Who a claim binds: the group host, the app calling it, or a member's own PDS. */
export type Binds = "host" | "app" | "pds";

export type Status =
  | { readonly state: "verified"; readonly test: string }
  | { readonly state: "pending"; readonly needs: string };

interface Said {
  /** Its section, then a short name: `hosts.signs-public-repo`. */
  readonly id: string;
  /** The heading it is under, as `spec.md` writes it. */
  readonly section: string;
  /** The sentence, table row or list item, exactly as `spec.md` has it. */
  readonly quote: string;
  /** The words of `quote` this claim is about, when the sentence holds more than one. */
  readonly clause?: string;
  /** Where the reference host does otherwise. */
  readonly differs?: string;
}

export type Claim =
  | (Said & {
      readonly binds: "host";
      readonly status: Status;
      /** Where cumulus does not do what the claim says: what it does instead, and the evidence. Only a pending claim has one. */
      readonly fails?: string;
    })
  | (Said & { readonly binds: "app" | "pds" });

const SPEC = "Atmosphere Groups specification";
const HOSTS = "Group hosts";
const CONFIG_SPACES = "Group configuration spaces";
const ROLES_ACCESS = "Roles & Access";
const WRITING = "Writing as the Group Account";
const CREATING = "Creating a group";
const PRESENCE = "Presence & Discoverability";
const MOD = "Moderation";
const INVITE = "Invites";
const MIGRATING = "Migration";
const SPACE_TYPES = "Space types";
const RECORD_TYPES = "Record types";
const PERMISSION_SETS = "Permission sets";
const METHODS = "Methods";

const TESTS = "src/__tests__/spec";

const pending = (needs: string): Status => ({ state: "pending", needs });
const verified = (file: string): Status => ({
  state: "verified",
  test: `${TESTS}/${file}`
});

export const claims: readonly Claim[] = [
  // ── Atmosphere Groups specification ─────────────────────────────────
  {
    id: "spec.group-is-a-did",
    section: SPEC,
    quote:
      "An **atmosphere group** is a network identity (DID) with a set of permissioned spaces under it.",
    clause: "An **atmosphere group** is a network identity (DID)",
    binds: "host",
    status: verified("specification.spec.ts")
  },
  {
    id: "spec.group-has-spaces",
    section: SPEC,
    quote:
      "An **atmosphere group** is a network identity (DID) with a set of permissioned spaces under it.",
    clause: "with a set of permissioned spaces under it",
    binds: "host",
    status: verified("specification.spec.ts")
  },
  {
    id: "spec.one-to-one",
    section: SPEC,
    quote: "There is a one-to-one mapping between groups and DIDs.",
    binds: "host",
    status: verified("specification.spec.ts")
  },
  {
    id: "spec.migrate-without-disruption",
    section: SPEC,
    quote:
      "Groups should be able to migrate from one group host to another without disrupting how members interact with the group.",
    binds: "host",
    status: verified("migration.spec.ts")
  },
  {
    id: "spec.hosts-implement-policy",
    section: SPEC,
    quote:
      "Group hosts implement this policy, and most PDSes are not expected to support it.",
    clause: "Group hosts implement this policy",
    binds: "host",
    status: verified("specification.spec.ts")
  },
  {
    id: "spec.policy-not-layered",
    section: SPEC,
    quote: "It does not layer on top of the baseline policies.",
    binds: "host",
    status: verified("specification.spec.ts")
  },

  // ── Group hosts ─────────────────────────────────────────────────────
  {
    id: "hosts.like-a-pds",
    section: HOSTS,
    quote: "A **group host** functions like a PDS for group accounts.",
    binds: "host",
    status: verified("group-hosts.spec.ts")
  },
  {
    id: "hosts.manages-identity",
    section: HOSTS,
    quote:
      "Just as a person's PDS hosts their account and data, a group host manages the group's network identity, hosts and signs its public repository and space repositories, and acts as the space host for the group's spaces.",
    clause: "a group host manages the group's network identity",
    binds: "host",
    status: verified("group-hosts.spec.ts")
  },
  {
    id: "hosts.signs-public-repo",
    section: HOSTS,
    quote:
      "Just as a person's PDS hosts their account and data, a group host manages the group's network identity, hosts and signs its public repository and space repositories, and acts as the space host for the group's spaces.",
    clause: "hosts and signs its public repository",
    binds: "host",
    status: verified("group-hosts.spec.ts")
  },
  {
    id: "hosts.signs-space-repos",
    section: HOSTS,
    quote:
      "Just as a person's PDS hosts their account and data, a group host manages the group's network identity, hosts and signs its public repository and space repositories, and acts as the space host for the group's spaces.",
    clause: "and space repositories",
    binds: "host",
    status: pending(
      "the spec saying how a host vouches for a space repo as the spaces protocol has it, or the spaces protocol signing space commits"
    ),
    fails:
      "No space repo is signed. As the spaces protocol has it (atproto's com.atproto.space.defs#commit: 'Not signed; authenticated by the repo host with a MAC instead'), the host vouches for the group's repo in each space with a MAC under a secret agreed with the group's #atproto_kem key for each request (src/space-reads.ts, @atproto/space's COMMIT_MAC_PROFILE and RECORD_MAC_PROFILE), and signs only its credentials and delegation tokens. The spec's sentence can't hold of any host on the spaces protocol, alpha or beta."
  },
  {
    id: "hosts.space-host",
    section: HOSTS,
    quote:
      "Just as a person's PDS hosts their account and data, a group host manages the group's network identity, hosts and signs its public repository and space repositories, and acts as the space host for the group's spaces.",
    clause: "acts as the space host for the group's spaces",
    binds: "host",
    status: verified("group-hosts.spec.ts")
  },
  {
    id: "hosts.collective-account",
    section: HOSTS,
    quote:
      "It adds the group-specific functionality needed to manage a collectively controlled account.",
    binds: "host",
    status: pending(
      "a judgement of what the sentence asks: if it only sums up the functionality the rest of the spec names (sessions as the group approved by members, narrowed to and rechecked against their roles at each write; canAssign; policies; join requests; the last admin kept), each held as a claim of its own and all of them verified, it holds by them and needs no test of its own; if it asks for more (some way of deciding together, such as the governance the spec leaves out of scope), the register must say what that is before a test can show it"
    )
  },
  {
    id: "hosts.understands-records-and-methods",
    section: HOSTS,
    quote:
      "It understands the Atmosphere Groups records and methods, enforces space access policies, and checks roles when authorizing group-account permissions.",
    clause: "It understands the Atmosphere Groups records and methods",
    binds: "host",
    status: pending(
      "the one lexicon spec/coverage.ts lists as not yet implemented: org.atgrp.authParticipate, not yet until a test shows an app holding it at a member's own PDS calling the methods it lists here. Every other record, method, space type, policy and permission set the spec defines is implemented, each shown by the claims its entry names"
    )
  },
  {
    id: "hosts.enforces-policies",
    section: HOSTS,
    quote:
      "It understands the Atmosphere Groups records and methods, enforces space access policies, and checks roles when authorizing group-account permissions.",
    clause: "enforces space access policies",
    binds: "host",
    status: verified("group-hosts.spec.ts")
  },
  {
    id: "hosts.checks-roles",
    section: HOSTS,
    quote:
      "It understands the Atmosphere Groups records and methods, enforces space access policies, and checks roles when authorizing group-account permissions.",
    clause: "checks roles when authorizing group-account permissions",
    binds: "host",
    status: verified("group-hosts.spec.ts")
  },
  {
    id: "hosts.authorization-service",
    section: HOSTS,
    quote:
      "It is both the authorization service and the repo host for records authored by the group.",
    clause: "the authorization service",
    binds: "host",
    status: verified("group-hosts.spec.ts")
  },
  {
    id: "hosts.repo-host-for-group-records",
    section: HOSTS,
    quote:
      "It is both the authorization service and the repo host for records authored by the group.",
    clause: "the repo host for records authored by the group",
    binds: "host",
    status: verified("group-hosts.spec.ts")
  },
  {
    id: "hosts.members-publish-to-own-pds",
    section: HOSTS,
    quote:
      "Members continue to publish their own records to their own PDSes, including records in the group's spaces.",
    binds: "pds"
  },
  {
    id: "hosts.members-repos-elsewhere",
    section: HOSTS,
    quote: "Members' repositories *are not* stored on the group host.",
    binds: "host",
    status: verified("group-hosts.spec.ts")
  },
  {
    id: "hosts.oauth-server",
    section: HOSTS,
    quote:
      "The group host serves as the OAuth authorization server for the group account.",
    binds: "host",
    status: verified("group-hosts.spec.ts")
  },
  {
    id: "hosts.users-authenticate-with-own-account",
    section: HOSTS,
    quote:
      "Users authenticate to it using their personal atproto accounts, and the host uses their roles to determine which group-account permissions they may authorize.",
    binds: "host",
    status: verified("group-hosts.spec.ts")
  },
  {
    id: "hosts.standard-oauth-only",
    section: HOSTS,
    quote:
      "A user's account may be on a different PDS, and that PDS only needs to support the standard atproto OAuth flow for authenticating them.",
    binds: "host",
    status: verified("group-hosts.spec.ts")
  },

  // ── Group configuration spaces ──────────────────────────────────────
  {
    id: "spaces.at-least-two",
    section: CONFIG_SPACES,
    quote: "Every group has at least two spaces:",
    binds: "host",
    status: verified("configuration-spaces.spec.ts")
  },
  {
    id: "spaces.meta",
    section: CONFIG_SPACES,
    quote:
      "* a `meta` space (`org.atgrp.meta/self`) for metadata about the group that is often shared publicly rather than just with members, including the group's settings and the basic information for presenting it.",
    binds: "host",
    status: verified("configuration-spaces.spec.ts")
  },
  {
    id: "spaces.members",
    section: CONFIG_SPACES,
    quote:
      "* a `members` space (`org.atgrp.members/self`) for members-only information about the group, including membership, administrative information, and an index of available modality spaces.",
    binds: "host",
    status: verified("configuration-spaces.spec.ts")
  },
  {
    id: "spaces.apps-may-publish-in-meta",
    section: CONFIG_SPACES,
    quote:
      "Apps may publish modality-specific info about the group in `meta`, but other modality- or app-specific data is not published to these spaces.",
    clause: "Apps may publish modality-specific info about the group in `meta`",
    binds: "host",
    status: verified("configuration-spaces.spec.ts"),
    differs:
      "The reference host's meta space takes only org.atgrp.about, org.atgrp.config and labels, and refuses any other collection there as Forbidden (docs/reference/api.md), so an app can't publish modality-specific info about the group in meta."
  },
  {
    id: "spaces.not-for-app-data",
    section: CONFIG_SPACES,
    quote:
      "Apps may publish modality-specific info about the group in `meta`, but other modality- or app-specific data is not published to these spaces.",
    clause:
      "other modality- or app-specific data is not published to these spaces",
    binds: "app"
  },
  {
    id: "spaces.modality-spaces",
    section: CONFIG_SPACES,
    quote:
      "Rather, a group hosts an additional space for each application or modality.",
    binds: "host",
    status: verified("configuration-spaces.spec.ts")
  },
  {
    id: "spaces.create-and-delete",
    section: CONFIG_SPACES,
    quote:
      "A group creates a space with `com.atproto.space.createSpace`, passing the space's [policy](#roles--access) (`org.atgrp.policy`), and deletes one with `com.atproto.space.deleteSpace`.",
    binds: "host",
    status: verified("configuration-spaces.spec.ts"),
    differs:
      "The reference host, from v0.14.0, also keeps a group's spaces under atproto's baseline policies (`com.atproto.personalspace.policy`, `com.atproto.memberspace.policy` and `com.atproto.managedspace.policy`), as an account's PDS keeps them, so that a group keeps an inbox under a memberspace with `publicWrite` that accounts outside it write in; cumulus does too, but for the managedspace (src/core/space-policy.ts). It still holds as written of every space made under `org.atgrp.policy`; a group's `createSpace` now also takes one of the baseline policies."
  },
  {
    id: "spaces.meta-members-undeletable",
    section: CONFIG_SPACES,
    quote: "The `meta` and `members` spaces cannot be deleted.",
    binds: "host",
    status: verified("configuration-spaces.spec.ts")
  },
  {
    id: "spaces.index",
    section: CONFIG_SPACES,
    quote:
      "The `members` space indexes the group's modality spaces with a `space` record per space.",
    binds: "host",
    status: verified("configuration-spaces.spec.ts"),
    differs:
      "The reference host, from v0.14.0, also keeps a group's spaces under atproto's baseline policies (`com.atproto.personalspace.policy`, `com.atproto.memberspace.policy` and `com.atproto.managedspace.policy`), as an account's PDS keeps them, so that a group keeps an inbox under a memberspace with `publicWrite` that accounts outside it write in; cumulus does too, but for the managedspace (src/core/space-policy.ts). A space under a baseline policy is in no index, as the reference has it, as an unlisted one under `org.atgrp.policy` is in none: `getGroup` shows it to those whose roles reach it, without a policy, as that view's lexicon describes `org.atgrp.policy` alone."
  },
  {
    id: "spaces.index-maintained",
    section: CONFIG_SPACES,
    quote:
      "The host maintains the index, adding an entry when a space is created and removing it when the space is deleted, and rejects direct writes to it.",
    clause:
      "The host maintains the index, adding an entry when a space is created and removing it when the space is deleted",
    binds: "host",
    status: verified("configuration-spaces.spec.ts")
  },
  {
    id: "spaces.index-not-writable",
    section: CONFIG_SPACES,
    quote:
      "The host maintains the index, adding an entry when a space is created and removing it when the space is deleted, and rejects direct writes to it.",
    clause: "rejects direct writes to it",
    binds: "host",
    status: verified("configuration-spaces.spec.ts")
  },
  {
    id: "spaces.unlisted",
    section: CONFIG_SPACES,
    quote:
      "A group may leave a space out by setting `unlisted` in its policy, for instance so that members cannot learn an admin-only space exists.",
    binds: "host",
    status: verified("configuration-spaces.spec.ts")
  },
  {
    id: "spaces.meta-members-never-indexed",
    section: CONFIG_SPACES,
    quote:
      "The `meta` and `members` spaces always exist and are never indexed, so `unlisted` does not apply to them.",
    binds: "host",
    status: verified("configuration-spaces.spec.ts")
  },

  // ── Roles & Access ──────────────────────────────────────────────────
  {
    id: "roles.flat-rbac",
    section: ROLES_ACCESS,
    quote:
      "Authorization and access are modeled as flat Role-Based Access Control (RBAC).",
    binds: "host",
    status: verified("roles-and-access.spec.ts")
  },
  {
    id: "roles.several-per-member",
    section: ROLES_ACCESS,
    quote:
      "The group defines multiple **roles** and assigns one or more roles to each member.",
    binds: "host",
    status: verified("roles-and-access.spec.ts")
  },
  {
    id: "roles.grant-access-and-permissions",
    section: ROLES_ACCESS,
    quote:
      "Each role can be configured to grant specific access to the group's spaces and a set of OAuth permissions on the overall group account.",
    binds: "host",
    status: verified("roles-and-access.spec.ts")
  },
  {
    id: "roles.union",
    section: ROLES_ACCESS,
    quote:
      "There are no deny rules or caveats, so a member's authorization is simply the **union of all access and permissions granted by their roles.**",
    binds: "host",
    status: verified("roles-and-access.spec.ts")
  },
  {
    id: "roles.no-order",
    section: ROLES_ACCESS,
    quote: "There is no precedence, hierarchy, or evaluation order.",
    binds: "host",
    status: verified("roles-and-access.spec.ts")
  },
  {
    id: "roles.group-writes-membership",
    section: ROLES_ACCESS,
    quote:
      "The group creates a `membership` record in the `members` space and the member in turn creates a `confirmation` record in the same space.",
    clause: "The group creates a `membership` record in the `members` space",
    binds: "host",
    status: verified("roles-and-access.spec.ts")
  },
  {
    id: "roles.member-confirms",
    section: ROLES_ACCESS,
    quote:
      "The group creates a `membership` record in the `members` space and the member in turn creates a `confirmation` record in the same space.",
    clause:
      "the member in turn creates a `confirmation` record in the same space",
    binds: "app"
  },
  {
    id: "roles.granted-in-membership",
    section: ROLES_ACCESS,
    quote: "Roles are granted in the `membership` record.",
    binds: "host",
    status: verified("roles-and-access.spec.ts")
  },
  {
    id: "roles.group-is-implicit-member",
    section: ROLES_ACCESS,
    quote:
      "The group account itself is implicitly a member with all group permissions.",
    binds: "host",
    status: pending(
      "a judgement of who the group account itself is when it acts. Only the host holds the group's keys, so no caller can be it but the host, and what the host does as it needs no membership: its own repo is in each space's writer set (roles.group-needs-no-membership), and it reads every space (src/group.ts reads). If that is all the sentence asks of a host, it holds by roles.group-needs-no-membership; if it asks that a caller authenticated as the group's own DID (service auth signed with the group's key) be answered as holding every permission, cumulus does not (its roles are none, src/group.ts roles), though no one but the host could make such a call; and every session cumulus issues as the group is approved by a member and holds what that member's roles grant, as the spec's OAuth flow has it"
    )
  },
  {
    id: "roles.group-needs-no-membership",
    section: ROLES_ACCESS,
    quote:
      "It does not need its own `membership` or `confirmation` records or assigned roles.",
    binds: "host",
    status: verified("roles-and-access.spec.ts")
  },
  {
    id: "roles.leave-deletes-membership",
    section: ROLES_ACCESS,
    quote:
      "To leave, a member calls `leaveGroup`, which deletes their `membership`.",
    binds: "host",
    status: verified("roles-and-access.spec.ts")
  },
  {
    id: "roles.leaver-deletes-confirmation",
    section: ROLES_ACCESS,
    quote: "They should also delete their `confirmation`.",
    binds: "app"
  },
  {
    id: "roles.apps-ignore-orphan-confirmation",
    section: ROLES_ACCESS,
    quote: "Apps ignore a `confirmation` without a matching `membership`.",
    binds: "app"
  },
  {
    id: "roles.can-assign",
    section: ROLES_ACCESS,
    quote:
      "When a user writes a membership, every role added or removed, and every current role of a member being removed, must be in the union of `canAssign` across the user's roles.",
    binds: "host",
    status: verified("roles-and-access.spec.ts"),
    differs:
      "The reference host takes the union of canAssign only across the writer's roles whose own permissions grant the write (member_writes.rs may_give, can_assign(…, Some(action))): a member who admits by one role and may assign member by another is refused there. cumulus takes it across all of their roles, and asks whether they may make the write at all of their permissions apart."
  },
  {
    id: "roles.can-assign-star",
    section: ROLES_ACCESS,
    quote:
      "A `canAssign` entry of `*` covers every role, including roles created later.",
    binds: "host",
    status: verified("roles-and-access.spec.ts")
  },
  {
    id: "roles.keyed-by-id",
    section: ROLES_ACCESS,
    quote: "Each role is keyed by its ID.",
    binds: "host",
    status: verified("roles-and-access.spec.ts")
  },
  {
    id: "roles.id-syntax",
    section: ROLES_ACCESS,
    quote:
      "Role IDs follow label value syntax (lowercase letters and `-`) and are at least 3 characters, since apps may display them.",
    binds: "host",
    status: verified("roles-and-access.spec.ts"),
    differs:
      "The reference host also holds a role ID to at most 64 characters (docs/design/membership.md), which the spec doesn't say."
  },
  {
    id: "roles.admin-and-member-by-default",
    section: ROLES_ACCESS,
    quote:
      "By convention, groups should have an `admin` role and a `member` role, which hosts [create by default](#creating-a-group).",
    binds: "host",
    status: verified("roles-and-access.spec.ts")
  },
  {
    id: "roles.admin-and-member-changeable",
    section: ROLES_ACCESS,
    quote:
      "This is not strictly required, and a group can change or delete either role, but apps may rely on them as a baseline.",
    clause: "a group can change or delete either role",
    binds: "host",
    status: verified("roles-and-access.spec.ts"),
    differs:
      "The reference host requires every membership to hold `member` (`MemberRole` otherwise), so a group with members can't delete its `member` role. cumulus doesn't; both keep a role while anyone holds it (`RoleInUse`), so a group deletes `member` once no membership holds it."
  },
  {
    id: "roles.every-space-has-policy",
    section: ROLES_ACCESS,
    quote:
      "Each space in the group (both modality-specific spaces and Atmosphere Groups spaces) has an `org.atgrp.policy` space policy.",
    binds: "host",
    status: pending(
      "the spec's authors saying whether a group may keep a space under one of atproto's baseline policies, as the reference host does from v0.14.0 and apps built for accounts' spaces ask of a group (a finding for them), or cumulus refusing those policies again"
    ),
    fails:
      "The reference host, from v0.14.0, also keeps a group's spaces under atproto's baseline policies (`com.atproto.personalspace.policy`, `com.atproto.memberspace.policy` and `com.atproto.managedspace.policy`), as an account's PDS keeps them, so that a group keeps an inbox under a memberspace with `publicWrite` that accounts outside it write in; cumulus does too, but for the managedspace (src/core/space-policy.ts). Such a space has no `org.atgrp.policy`, so this sentence no longer holds of every space in a group, as the addition contradicts it: it holds of the meta and members spaces, which `updateSpace` keeps under `org.atgrp.policy` alone, and of every space made under it, as src/__tests__/space-policies.spec.ts shows; it holds of none an admin makes under a baseline policy."
  },
  {
    id: "roles.policy-grants",
    section: ROLES_ACCESS,
    quote:
      "For each role, it grants `read` and `write` access for members acting as themselves, and permissions for acting as the group in that space.",
    binds: "host",
    status: verified("roles-and-access.spec.ts")
  },
  {
    id: "roles.policy-grants-local",
    section: ROLES_ACCESS,
    quote: "Grants apply only to that space.",
    binds: "host",
    status: verified("roles-and-access.spec.ts")
  },
  {
    id: "roles.policy-public-or-unlisted",
    section: ROLES_ACCESS,
    quote:
      "The policy can also make the space public or leave it out of the space index.",
    binds: "host",
    status: verified("roles-and-access.spec.ts")
  },
  {
    id: "roles.policy-update-and-publish",
    section: ROLES_ACCESS,
    quote:
      "The group changes it with `com.atproto.space.updateSpace`, and the host always publishes it in the space as a `com.atproto.space.policy` record so members can read it.",
    binds: "host",
    status: verified("roles-and-access.spec.ts")
  },
  {
    id: "roles.role-record-grants",
    section: ROLES_ACCESS,
    quote:
      "Each `role` record in the `members` space grants that role the permissions that are not tied to a single existing space: `manage=create`, `rpc:` permissions for the group methods, and grants across all spaces, such as `space:*` for writing labels.",
    clause:
      "grants that role the permissions that are not tied to a single existing space: `manage=create`",
    binds: "host",
    status: verified("roles-and-access.spec.ts")
  },
  {
    id: "roles.role-record-grants-rpc",
    section: ROLES_ACCESS,
    quote:
      "Each `role` record in the `members` space grants that role the permissions that are not tied to a single existing space: `manage=create`, `rpc:` permissions for the group methods, and grants across all spaces, such as `space:*` for writing labels.",
    clause: "`rpc:` permissions for the group methods",
    binds: "host",
    status: verified("roles-and-access.spec.ts"),
    differs:
      "The reference host asks listJoinRequests and denyJoinRequest for admit alone (group_join.rs doing(…, \"admit\")), which it reads from a permission to write memberships, and narrows an app's rpc: scope for them by that action (oauth_scope.rs), so a role holding only rpc:org.atgrp.listJoinRequests?aud=* grants nothing there. cumulus takes either: the action, or an rpc: permission for the method that the member's roles grant, for this host or any audience (src/core/rbac.ts callsFor), when the member calls by service auth or the console's cookie, when they approve an app (src/core/narrow.ts), and again at each call the app makes as the group. The mod.* methods' rpc: permissions were already read as their actions (BY_METHOD), but those methods aren't built."
  },
  {
    id: "roles.role-record-grants-across-spaces",
    section: ROLES_ACCESS,
    quote:
      "Each `role` record in the `members` space grants that role the permissions that are not tied to a single existing space: `manage=create`, `rpc:` permissions for the group methods, and grants across all spaces, such as `space:*` for writing labels.",
    clause: "grants across all spaces, such as `space:*` for writing labels",
    binds: "host",
    status: verified("roles-and-access.spec.ts")
  },
  {
    id: "roles.read-gives-credentials",
    section: ROLES_ACCESS,
    quote:
      "A member whose roles grant `read` on a space may obtain space credentials for it.",
    binds: "host",
    status: verified("roles-and-access.spec.ts")
  },
  {
    id: "roles.write-gives-writer-set",
    section: ROLES_ACCESS,
    quote:
      "Only members whose roles grant `write` may be included in its [writer set](https://github.com/bluesky-social/proposals/tree/main/0016-permissioned-data#the-sync-boundary-writer-set), so only their records sync to readers.",
    binds: "host",
    status: verified("roles-and-access.spec.ts"),
    differs:
      "The reference host, from v0.14.0, also keeps a group's spaces under atproto's baseline policies (`com.atproto.personalspace.policy`, `com.atproto.memberspace.policy` and `com.atproto.managedspace.policy`), as an account's PDS keeps them, so that a group keeps an inbox under a memberspace with `publicWrite` that accounts outside it write in; cumulus does too, but for the managedspace (src/core/space-policy.ts). It holds as written of every space under `org.atgrp.policy`. Under a baseline policy roles grant no `write` there and never prune its writer set: the policy's member list and `publicWrite` say who is in it, accounts outside the group among them, and their records sync to its readers (src/__tests__/space-policies.spec.ts)."
  },
  {
    id: "roles.public-is-not-open-writing",
    section: ROLES_ACCESS,
    quote: "Making a space public does not let non-members' records in.",
    binds: "host",
    status: verified("roles-and-access.spec.ts"),
    differs:
      "The reference host, from v0.14.0, also keeps a group's spaces under atproto's baseline policies (`com.atproto.personalspace.policy`, `com.atproto.memberspace.policy` and `com.atproto.managedspace.policy`), as an account's PDS keeps them, so that a group keeps an inbox under a memberspace with `publicWrite` that accounts outside it write in; cumulus does too, but for the managedspace (src/core/space-policy.ts). It holds as written of every space under `org.atgrp.policy`, and of `publicRead` under a memberspace; what lets non-members' records in there is `publicWrite`, which the group's own policy hasn't."
  },
  {
    id: "roles.losing-write",
    section: ROLES_ACCESS,
    quote:
      "When a member loses `write` on a space, through a role change, ejection, or leaving, the host removes them from its writer set.",
    binds: "host",
    status: verified("roles-and-access.spec.ts")
  },
  {
    id: "roles.apps-read-access",
    section: ROLES_ACCESS,
    quote:
      "Apps determine what access a member has by reading their `membership`, the grants on their role records and in each space's policy, and each role's `canAssign` list.",
    binds: "app"
  },
  {
    id: "roles.permission-sets",
    section: ROLES_ACCESS,
    quote:
      "The Atmosphere Groups lexicons include [permission sets](#permission-sets) for common grants, which roles and applications can use instead of listing individual permissions.",
    binds: "host",
    status: verified("roles-and-access.spec.ts"),
    differs:
      "The reference host reads the sets from its own copies, which add rpc:org.atgrp.internal.listInvites to authManageMembers and authManageAdmin, and rpc:org.atgrp.internal.getModSubjectBlob to authModerate and authManageAdmin; cumulus reads the spec's."
  },

  // ── Writing as the Group Account ────────────────────────────────────
  {
    id: "writing.group-authors",
    section: WRITING,
    quote:
      "The group account authors the group's info, rules, roles, memberships, invites, and labels, and sets each space's policy.",
    clause:
      "The group account authors the group's info, rules, roles, memberships",
    binds: "host",
    status: verified("writing.spec.ts")
  },
  {
    id: "writing.group-authors-invites",
    section: WRITING,
    quote:
      "The group account authors the group's info, rules, roles, memberships, invites, and labels, and sets each space's policy.",
    clause: "invites",
    binds: "host",
    status: verified("writing.spec.ts")
  },
  {
    id: "writing.group-authors-labels",
    section: WRITING,
    quote:
      "The group account authors the group's info, rules, roles, memberships, invites, and labels, and sets each space's policy.",
    clause: "and labels",
    binds: "host",
    status: verified("writing.spec.ts")
  },
  {
    id: "writing.group-sets-policy",
    section: WRITING,
    quote:
      "The group account authors the group's info, rules, roles, memberships, invites, and labels, and sets each space's policy.",
    clause: "sets each space's policy",
    binds: "host",
    status: verified("writing.spec.ts")
  },
  {
    id: "writing.modality-records",
    section: WRITING,
    quote: "It can also author modality-specific records.",
    binds: "host",
    status: verified("writing.spec.ts")
  },
  {
    id: "writing.through-space-methods",
    section: WRITING,
    quote:
      "Applications create, update, and delete these records through `com.atproto.space.*`, using an OAuth session for the group account.",
    clause:
      "Applications create, update, and delete these records through `com.atproto.space.*`",
    binds: "host",
    status: verified("writing.spec.ts")
  },
  {
    id: "writing.through-oauth-session",
    section: WRITING,
    quote:
      "Applications create, update, and delete these records through `com.atproto.space.*`, using an OAuth session for the group account.",
    clause: "using an OAuth session for the group account",
    binds: "host",
    differs:
      "The reference host also takes these writes with a 15-minute token from org.atgrp.internal.getGroupAuth (its console's, and its MCP tools'), and its app passwords' sessions write the group's public repo through com.atproto.repo.*, never a space.",
    status: verified("writing.spec.ts")
  },
  {
    id: "writing.checks-each-write",
    section: WRITING,
    quote:
      "The host checks that each write follows the semantics for that record type and that the session permits it.",
    clause:
      "The host checks that each write follows the semantics for that record type",
    binds: "host",
    status: verified("writing.spec.ts")
  },
  {
    id: "writing.checks-session-permits",
    section: WRITING,
    quote:
      "The host checks that each write follows the semantics for that record type and that the session permits it.",
    clause: "and that the session permits it",
    binds: "host",
    status: verified("writing.spec.ts")
  },
  {
    id: "writing.app-starts-oauth",
    section: WRITING,
    quote:
      "1. The application starts an atproto OAuth flow for the group account, requesting the permissions it needs.",
    binds: "app"
  },
  {
    id: "writing.host-authenticates-user",
    section: WRITING,
    quote:
      "2. The group host authenticates the user by acting as an OAuth client to their personal PDS in a second flow (requiring only authentication).",
    binds: "host",
    status: verified("writing.spec.ts")
  },
  {
    id: "writing.host-asks-consent",
    section: WRITING,
    quote:
      "3. The group host checks the user's roles and asks the user to consent to the permissions those roles allow.",
    binds: "host",
    status: verified("writing.spec.ts")
  },
  {
    id: "writing.app-gets-group-session",
    section: WRITING,
    quote:
      "4. On approval, the application receives an OAuth session for the group account.",
    binds: "host",
    status: verified("writing.spec.ts")
  },
  {
    id: "writing.shared-sessions-checked-by-app",
    section: WRITING,
    quote:
      "The application is responsible for checking each member's permissions before using the group session on their behalf.",
    binds: "app"
  },
  {
    id: "writing.tracks-authorizer",
    section: WRITING,
    quote: "The group host must track which user authorized each session.",
    binds: "host",
    status: verified("writing.spec.ts")
  },
  {
    id: "writing.checks-current-roles",
    section: WRITING,
    quote:
      "On every write, whether through CRUD or a method, the host checks them using the current roles of the user who authorized the session.",
    binds: "host",
    status: verified("writing.spec.ts")
  },
  {
    id: "writing.shared-session-admin",
    section: WRITING,
    quote: "For shared sessions, this is the authorizing admin.",
    binds: "host",
    status: verified("writing.spec.ts")
  },
  {
    id: "writing.change-assignable-only",
    section: WRITING,
    quote:
      "In a role write or a policy update, the user may change grants only for roles in their `canAssign` union.",
    binds: "host",
    status: verified("writing.spec.ts"),
    differs:
      "The reference host exempts a role the batch makes from the canAssign check (member_writes.rs role(), `!new && !assigns(&union, key)`), so a member who may write roles makes one with any grant they hold. cumulus holds a role it makes to the writer's union like any other."
  },
  {
    id: "writing.add-held-permissions-only",
    section: WRITING,
    quote:
      "Any permission they add must already be covered by their own permissions, after expanding permission sets.",
    binds: "host",
    status: verified("writing.spec.ts")
  },
  {
    id: "writing.grant-held-access-only",
    section: WRITING,
    quote:
      "Any `read` or `write` access they grant on a space must already be theirs on that space.",
    binds: "host",
    status: verified("writing.spec.ts")
  },
  {
    id: "writing.can-assign-held-only",
    section: WRITING,
    quote:
      "Any role they add to a `canAssign` list must already be in their own `canAssign` union, and only a user whose union includes `*` may add `*`.",
    binds: "host",
    status: verified("writing.spec.ts")
  },
  {
    id: "writing.session-narrowed-per-request",
    section: WRITING,
    quote:
      "A session's permissions are likewise limited on every request to what its authorizing user's current roles grant.",
    binds: "host",
    status: verified("writing.spec.ts")
  },
  {
    id: "writing.session-narrows-on-loss",
    section: WRITING,
    quote:
      "If that user loses roles or membership, the session narrows accordingly.",
    binds: "host",
    status: verified("writing.spec.ts")
  },
  {
    id: "writing.authorize-only-granted",
    section: WRITING,
    quote: "A user can authorize a permission only if their roles grant it.",
    binds: "host",
    status: verified("writing.spec.ts")
  },
  {
    id: "writing.personal-actions-service-auth",
    section: WRITING,
    quote:
      "Methods for personal actions, such as joining, leaving, or reporting, use service auth from the person's own account instead of a group account session.",
    binds: "host",
    status: verified("writing.spec.ts")
  },

  // ── Creating a group ────────────────────────────────────────────────
  {
    id: "creating.oauth-prompt-create",
    section: CREATING,
    quote:
      "An application creates a group by starting the [OAuth flow](#writing-as-the-group-account) at the group host with `prompt=create`.",
    binds: "host",
    status: verified("creating-a-group.spec.ts"),
    differs:
      "The reference host has no `prompt=create`: it starts a group with org.atgrp.internal.createGroup, by service auth from the founder's own PDS or its console's cookie, or with org.atgrp.internal.provisionGroup for an app its PROVISIONING_CLIENTS names. cumulus takes prompt=create, its approval page making the group with createGroup, which it keeps for the reference's console and Terrarium."
  },
  {
    id: "creating.returns-session",
    section: CREATING,
    quote:
      "The host authenticates the creator through their PDS, creates the group account, and returns a group account session.",
    binds: "host",
    status: verified("creating-a-group.spec.ts"),
    differs:
      "The reference's createGroup answers the group's `did`, `meta` and `members`, and no session; only provisionGroup answers one."
  },
  {
    id: "creating.who-may-create",
    section: CREATING,
    quote:
      "Each group host decides who may create groups and under what circumstances.",
    binds: "host",
    status: verified("creating-a-group.spec.ts")
  },
  {
    id: "creating.did-and-handle",
    section: CREATING,
    quote: "- a DID and handle",
    binds: "host",
    status: verified("creating-a-group.spec.ts")
  },
  {
    id: "creating.spaces",
    section: CREATING,
    quote: "- the `meta` and `members` spaces, each with a policy",
    binds: "host",
    status: verified("creating-a-group.spec.ts")
  },
  {
    id: "creating.about-and-config",
    section: CREATING,
    quote: "- `about` and `config` records",
    binds: "host",
    status: verified("creating-a-group.spec.ts")
  },
  {
    id: "creating.creator-role",
    section: CREATING,
    quote:
      "- a `role` that grants every permission and can assign every role (`*`), and a `membership` giving it to the creator",
    binds: "host",
    status: verified("creating-a-group.spec.ts")
  },
  {
    id: "creating.admin-id",
    section: CREATING,
    quote: "Hosts should give the creator's role the ID `admin`.",
    binds: "host",
    status: verified("creating-a-group.spec.ts")
  },
  {
    id: "creating.member-role",
    section: CREATING,
    quote:
      "They should also create a `member` role, marked `default`, that can read the `meta` and `members` spaces and write to `members`.",
    binds: "host",
    status: verified("creating-a-group.spec.ts")
  },
  {
    id: "creating.last-admin",
    section: CREATING,
    quote: "A host should not let a group lose its last admin.",
    binds: "host",
    status: verified("creating-a-group.spec.ts")
  },

  // ── Presence & Discoverability ──────────────────────────────────────
  {
    id: "presence.about",
    section: PRESENCE,
    quote:
      "Each group has an `about` record that it publishes in its `meta` space.",
    binds: "host",
    status: verified("presence.spec.ts")
  },
  {
    id: "presence.config",
    section: PRESENCE,
    quote:
      "The `meta` space also holds a `config` record with the group's join policy.",
    binds: "host",
    status: verified("presence.spec.ts")
  },
  {
    id: "presence.apps-display",
    section: PRESENCE,
    quote:
      "Apps that show or interact with atmosphere groups use these records to display them.",
    binds: "app"
  },
  {
    id: "presence.public-meta-is-a-space",
    section: PRESENCE,
    quote:
      "In that case, the data is still published in a **space**; the space is just permissioned to allow public reads.",
    binds: "host",
    status: verified("presence.spec.ts")
  },
  {
    id: "presence.declaration-broadcast",
    section: PRESENCE,
    quote:
      "Groups that wish to be easily discoverable may also publish a `declaration` record to the public broadcast protocol.",
    binds: "host",
    status: verified("presence.spec.ts")
  },
  {
    id: "presence.declaration-empty",
    section: PRESENCE,
    quote: "This record is empty.",
    binds: "host",
    status: verified("presence.spec.ts")
  },
  {
    id: "presence.declaration-meta-at-self",
    section: PRESENCE,
    quote:
      "It simply declares the account as a group, whose `meta` space is always at `org.atgrp.meta/self`.",
    binds: "host",
    status: verified("presence.spec.ts")
  },

  // ── Moderation ──────────────────────────────────────────────────────
  {
    id: "moderation.service",
    section: MOD,
    quote:
      "Each group is also a **moderation service** with moderation authority over all content in the group.",
    binds: "host",
    status: verified("moderation.spec.ts")
  },
  {
    id: "moderation.reports-and-labels",
    section: MOD,
    quote:
      "Moderation happens in the normal atproto way: reports come in one side, labels come out the other side.",
    binds: "host",
    status: verified("moderation.spec.ts")
  },
  {
    id: "moderation.submit-report",
    section: MOD,
    quote: "Reports are sent through `org.atgrp.mod.submitReport`.",
    binds: "host",
    status: verified("moderation.spec.ts"),
    differs:
      "The reference host also takes a report of a member's record in their public repo (an at:// URI), checked against the members space, where its label would go; cumulus refuses it (InvalidSubject), as the spec has a subject in the group. The reference also limits reports and appeals to 10 in five minutes and 100 a day for each person, across its groups; cumulus has no rate limits yet."
  },
  {
    id: "moderation.labels-beside-subject",
    section: MOD,
    quote:
      "Labels are `com.atproto.label.record` records that the group account writes in its own repo, in the same space as their subject.",
    binds: "host",
    status: verified("moderation.spec.ts")
  },
  {
    id: "moderation.label-scope",
    section: MOD,
    quote:
      "A label may reference an account or any record in that space, by any author, but not content in another space, so exactly those who can read the subject can read its labels.",
    binds: "host",
    status: verified("moderation.spec.ts"),
    differs:
      "The reference host also lets a label in the members space name a member's record in their public repo (an at:// URI), so a moderator can label one post rather than its author; cumulus refuses it, as content in no space of the group's."
  },
  {
    id: "moderation.account-labels-in-members",
    section: MOD,
    quote: "Labels on accounts are published in the `members` space.",
    binds: "host",
    status: verified("moderation.spec.ts"),
    differs:
      "The reference host puts an account's label in the members space by its own convention, but takes one in any of the group's spaces, where its takedown reaches only that space; cumulus takes an account's label in the members space alone."
  },
  {
    id: "moderation.delete-negates",
    section: MOD,
    quote: "Deleting a label record negates it.",
    binds: "host",
    status: verified("moderation.spec.ts")
  },
  {
    id: "moderation.takedown",
    section: MOD,
    quote:
      "Following the spaces convention, a `!takedown` label removes content from the space.",
    binds: "host",
    status: verified("moderation.spec.ts"),
    differs:
      "The reference host also stops serving what a !takedown takes down from its own index of the group's spaces (org.atgrp.internal.listSpaceRecords, getSpaceBlob and /img), serving it only to a moderator reviewing it. cumulus does so in listSpaceRecords and /img, and answers no getSpaceBlob; beside that it publishes the label in the subject's space, in the group's own repo there, where every syncer and app reading the space finds it and, by the spaces convention, takes the content out. An account taken down in the members space, which many of those can't read, is held out of the writer set of every other space of the group too, in both hosts, until the label goes or lapses: listWriters and its syncers have it as taken out, while its writes are still kept for the group's moderators."
  },
  {
    id: "moderation.history",
    section: MOD,
    quote:
      "The host keeps a moderation history of label writes and member ejections.",
    binds: "host",
    status: verified("moderation.spec.ts")
  },
  {
    id: "moderation.labeler",
    section: MOD,
    quote:
      "The group defines its own label values in a `labeler` record in the `members` space.",
    binds: "host",
    status: verified("moderation.spec.ts")
  },
  {
    id: "moderation.open-or-resolved",
    section: MOD,
    quote:
      "In this system, a reported subject is either **open** or **resolved**.",
    binds: "host",
    status: verified("moderation.spec.ts")
  },
  {
    id: "moderation.tags",
    section: MOD,
    quote:
      "Moderators can also tag subjects and filter the queue by tag, for example `escalated` for subjects that need another moderator.",
    binds: "host",
    status: verified("moderation.spec.ts")
  },
  {
    id: "moderation.limited-moderators",
    section: MOD,
    quote:
      "Moderators may see limited information and take limited action on reports.",
    binds: "host",
    status: verified("moderation.spec.ts")
  },
  {
    id: "moderation.appeal-and-self-history",
    section: MOD,
    quote:
      "Accounts can appeal an ejection, or a label on themselves or their records, with `mod.submitAppeal`, which reopens the subject, and see their own moderation history with `mod.querySelfHistory`.",
    binds: "host",
    status: verified("moderation.spec.ts"),
    differs:
      "The reference host takes an appeal of a label past its exp, as it reads only whether the label was deleted (moderation.rs appealable), though its takedowns lapse at exp. cumulus refuses it as NotAppealable: atproto's label lexicon says a label no longer applies after its exp, so it is no longer a label on them."
  },
  {
    id: "moderation.former-members",
    section: MOD,
    quote: "Both work for former members.",
    binds: "host",
    status: verified("moderation.spec.ts")
  },
  {
    id: "moderation.group-account-subject-to-network",
    section: MOD,
    quote:
      "Like any account, the group account itself remains subject to labels and takedowns from the wider network.",
    binds: "host",
    status: verified("moderation.spec.ts"),
    differs:
      "The reference host's operators (HOST_ADMINS) take a group's account down by its own methods alone (org.atgrp.internal.takeDownGroup and restoreGroup, from v0.16.0), and its stewards may still move it to another host or delete it. cumulus takes those, and com.atproto.admin.updateSubjectStatus, from the operators HOST_ADMINS names, by their service auth, as a PDS takes it from its own, and lets nobody move it until it is put back: the group's status takendown, said on the firehose, its repo, spaces and handle served to nobody and its sessions ended, until they put it back. Labels from the wider network ask nothing of the host: they are the labelers', about a DID like any other."
  },

  // ── Invites ─────────────────────────────────────────────────────────
  {
    id: "invites.not-broadcast",
    section: INVITE,
    quote: "Invites usually should not be broadcast publicly.",
    binds: "host",
    status: verified("invites.spec.ts")
  },
  {
    id: "invites.user-hosts-inbox",
    section: INVITE,
    quote:
      "Instead, each user who wants to receive group invites hosts an `inbox` space under their own account, and a group writes an `invite` record into that space.",
    clause:
      "each user who wants to receive group invites hosts an `inbox` space under their own account",
    binds: "pds"
  },
  {
    id: "invites.group-writes-invite",
    section: INVITE,
    quote:
      "Instead, each user who wants to receive group invites hosts an `inbox` space under their own account, and a group writes an `invite` record into that space.",
    clause: "a group writes an `invite` record into that space",
    binds: "host",
    status: verified("invites.spec.ts")
  },
  {
    id: "invites.app-makes-inbox",
    section: INVITE,
    quote:
      "The user's app creates the space with the baseline `com.atproto.memberspace.policy`, with `publicWrite` set and no members, so any group may write an invite but only the user can read the space.",
    binds: "app"
  },
  {
    id: "invites.host-notifies-pds",
    section: INVITE,
    quote:
      "When a group writes an invite, its host notifies the user's PDS with `com.atproto.space.notifyRepoUpdate`, and the PDS forwards that to apps registered for the space with `com.atproto.space.notifySpaceUpdate`.",
    clause:
      "When a group writes an invite, its host notifies the user's PDS with `com.atproto.space.notifyRepoUpdate`",
    binds: "host",
    status: verified("invites.spec.ts")
  },
  {
    id: "invites.pds-forwards",
    section: INVITE,
    quote:
      "When a group writes an invite, its host notifies the user's PDS with `com.atproto.space.notifyRepoUpdate`, and the PDS forwards that to apps registered for the space with `com.atproto.space.notifySpaceUpdate`.",
    clause:
      "the PDS forwards that to apps registered for the space with `com.atproto.space.notifySpaceUpdate`",
    binds: "pds"
  },
  {
    id: "invites.only-user-reads",
    section: INVITE,
    quote: "Only the user (and authorized applications) may read the space.",
    binds: "pds"
  },
  {
    id: "invites.group-cannot-read-others",
    section: INVITE,
    quote:
      "In other words, the inviting group writes the record but can’t read other invites in the space.",
    binds: "pds"
  },
  {
    id: "invites.crud",
    section: INVITE,
    quote:
      "The group writes and deletes invite records in its own repo through the standard CRUD methods.",
    binds: "host",
    status: verified("invites.spec.ts")
  },
  {
    id: "invites.delete-revokes",
    section: INVITE,
    quote: "Deleting an invite revokes it.",
    binds: "host",
    status: verified("invites.spec.ts")
  },

  // ── Migration ───────────────────────────────────────────────────────
  {
    id: "migration.standard-flow",
    section: MIGRATING,
    quote:
      "A group migrates to a new host through the standard account migration flow, including the migration of its space repos and space policies.",
    binds: "host",
    status: verified("migration.spec.ts"),
    differs:
      "The reference host moves a group in four calls of its own (org.atgrp.internal.migratePrepare at the source, migrateReceive at the destination, migrateComplete at the source, migrateActivate at the destination), the source host signing the PLC operation with its rotation key, since no person owns a group's identity to confirm the emailed code the standard flow asks for (docs/design/moving.md). It asks group.configure of the member moving it, where cumulus asks the permissions a PDS asks of the session; its destination asks that member to be one it starts groups for, where cumulus, told only of the group by its service auth, asks it of the stewards the group's own records name; and it keeps the stewards' recovery keys first in the operation, as cumulus does in the one it signs for a group leaving it, though the credentials cumulus recommends to one arriving, as a PDS's do, name its own rotation key alone."
  },
  {
    id: "migration.needs-policy",
    section: MIGRATING,
    quote:
      "A group can only migrate to a host that implements `org.atgrp.policy`.",
    binds: "host",
    status: verified("migration.spec.ts")
  },
  {
    id: "migration.repos-move",
    section: MIGRATING,
    quote:
      "Everything the group stores in repos, including labels, moves with it.",
    binds: "host",
    status: verified("migration.spec.ts"),
    differs:
      "The reference host leaves the group's repos in other accounts' spaces (its invites in invitees' inboxes) behind, and rebuilds the repos it moves as new commits under the destination's keys, each record keeping its CID but the commits not kept (docs/design/moving.md)."
  },
  {
    id: "migration.private-state-stays",
    section: MIGRATING,
    quote: "Private host state does not migrate.",
    binds: "host",
    status: verified("migration.spec.ts")
  },

  // ── At a glance: space types ────────────────────────────────────────
  {
    id: "glance.space-meta",
    section: SPACE_TYPES,
    quote:
      "| `org.atgrp.meta` | `self` | The group's public face. Basic information and settings. Often readable by anyone, though it may be private to members. |",
    binds: "host",
    status: verified("at-a-glance.spec.ts")
  },
  {
    id: "glance.space-members",
    section: SPACE_TYPES,
    quote:
      "| `org.atgrp.members` | `self` | Membership and administrative information, and the space index. Usually gated to members. |",
    binds: "host",
    status: verified("at-a-glance.spec.ts")
  },
  {
    id: "glance.space-inbox",
    section: SPACE_TYPES,
    quote:
      "| `org.atgrp.inbox` | `self` | Hosted by each **user**, not by groups. Where invites arrive. |",
    binds: "pds",
    differs:
      "The reference host, from v0.14.0, also keeps a group's spaces under atproto's baseline policies (`com.atproto.personalspace.policy`, `com.atproto.memberspace.policy` and `com.atproto.managedspace.policy`), as an account's PDS keeps them, so that a group keeps an inbox under a memberspace with `publicWrite` that accounts outside it write in; cumulus does too, but for the managedspace (src/core/space-policy.ts). So a group keeps inboxes of its own, each of an app's own type. Neither host refuses a group a space of this type, which this row gives users alone: a finding for the spec's authors, whether a host should. Invites go to people's inboxes as before, and a group still writes nothing but invites in an `org.atgrp.inbox`."
  },

  // ── At a glance: record types ───────────────────────────────────────
  {
    id: "glance.record-declaration",
    section: RECORD_TYPES,
    quote:
      "| `org.atgrp.declaration` | *public repo* | authority | `self` | Marks an account as a group. Discovery only. |",
    binds: "host",
    status: verified("at-a-glance.spec.ts")
  },
  {
    id: "glance.record-about",
    section: RECORD_TYPES,
    quote:
      "| `org.atgrp.about` | meta | authority | `self` | Basic information for presenting the group. |",
    binds: "host",
    status: verified("at-a-glance.spec.ts")
  },
  {
    id: "glance.record-config",
    section: RECORD_TYPES,
    quote:
      "| `org.atgrp.config` | meta | authority | `self` | Group settings, such as the join policy. |",
    binds: "host",
    status: verified("at-a-glance.spec.ts")
  },
  {
    id: "glance.record-rule",
    section: RECORD_TYPES,
    quote:
      "| `org.atgrp.rule` | members | authority | tid | One group rule with a stable URI a mod action can cite. |",
    binds: "host",
    status: verified("at-a-glance.spec.ts")
  },
  {
    id: "glance.record-labeler",
    section: RECORD_TYPES,
    quote:
      "| `org.atgrp.labeler` | members | authority | `self` | The group's label value definitions and accepted report reasons. |",
    binds: "host",
    status: verified("at-a-glance.spec.ts")
  },
  {
    id: "glance.record-space",
    section: RECORD_TYPES,
    quote:
      "| `org.atgrp.space` | members | authority | tid | Lists one space in the group's index. Maintained by the host. |",
    binds: "host",
    status: verified("at-a-glance.spec.ts")
  },
  {
    id: "glance.record-role",
    section: RECORD_TYPES,
    quote:
      "| `org.atgrp.role` | members | authority | role id | Declares a role, its group-wide permissions, and its `canAssign` list. |",
    binds: "host",
    status: verified("at-a-glance.spec.ts")
  },
  {
    id: "glance.record-membership",
    section: RECORD_TYPES,
    quote:
      "| `org.atgrp.membership` | members | authority | member DID | Grants a member their roles. |",
    binds: "host",
    status: verified("at-a-glance.spec.ts")
  },
  {
    id: "glance.record-confirmation",
    section: RECORD_TYPES,
    quote:
      "| `org.atgrp.confirmation` | members | **member** | `self` | The member's side of membership. Gates whether the member appears in the roster, not access. |",
    clause:
      "| `org.atgrp.confirmation` | members | **member** | `self` | The member's side of membership.",
    binds: "host",
    status: verified("at-a-glance.spec.ts")
  },
  {
    id: "glance.record-confirmation-roster",
    section: RECORD_TYPES,
    quote:
      "| `org.atgrp.confirmation` | members | **member** | `self` | The member's side of membership. Gates whether the member appears in the roster, not access. |",
    clause: "Gates whether the member appears in the roster",
    binds: "host",
    status: verified("at-a-glance.spec.ts"),
    differs:
      "The spec names no roster method: an app may build the roster from the members space itself, as the reference's own read-a-group example does, printing a member with no confirmation as \"(not confirmed)\". But a host that answers one is keeping a roster, so cumulus's is gated as the table says. The reference's org.atgrp.internal.listMembers lists every membership, and getGroup's and getActorGroups' memberCount count every one, confirmed or not (group_api.rs list_members and get_group, actors.rs group_view_basic); its memberView has no field saying who confirmed, only getGroup's viewer.accepted for the viewer, and its console shows nothing for it. cumulus lists only members who have confirmed, and counts only them, to everyone but a caller whose roles may change or end memberships (role.assign or eject), who is shown every membership with memberView's `accepted`, a field of cumulus's own named after viewer.accepted, so an admin can still re-role or remove someone who never confirmed. Confirmed is read as the reference reads viewer.accepted (src/group.ts #accepted, #confirmed): the member's repo in the members space holds anything, by the digest their PDS last told the host, as the host never reads members' records; the confirmation is the only record the spec has a member write there"
  },
  {
    id: "glance.record-confirmation-not-access",
    section: RECORD_TYPES,
    quote:
      "| `org.atgrp.confirmation` | members | **member** | `self` | The member's side of membership. Gates whether the member appears in the roster, not access. |",
    clause: "not access",
    binds: "host",
    status: verified("at-a-glance.spec.ts")
  },
  {
    id: "glance.record-policy",
    section: RECORD_TYPES,
    quote:
      "| `com.atproto.space.policy` | any space | authority | `self` | Published copy of the space's `org.atgrp.policy`: each role's access and permissions in this space, and whether it is public or unlisted. |",
    binds: "host",
    status: verified("at-a-glance.spec.ts"),
    differs:
      "The reference host, from v0.14.0, also keeps a group's spaces under atproto's baseline policies (`com.atproto.personalspace.policy`, `com.atproto.memberspace.policy` and `com.atproto.managedspace.policy`), as an account's PDS keeps them, so that a group keeps an inbox under a memberspace with `publicWrite` that accounts outside it write in; cumulus does too, but for the managedspace (src/core/space-policy.ts). It holds as written of every space under `org.atgrp.policy`, whose policy is always published. A space under a baseline policy publishes its policy here only if it says `publishPolicy`, as atproto's PDS has it, and this record then holds that baseline policy, not an `org.atgrp.policy`."
  },
  {
    id: "glance.record-label",
    section: RECORD_TYPES,
    quote:
      "| `com.atproto.label.record` | any space | authority | tid | A moderation label written into the space its subject lives in. |",
    binds: "host",
    status: verified("at-a-glance.spec.ts")
  },
  {
    id: "glance.record-invite",
    section: RECORD_TYPES,
    quote:
      "| `org.atgrp.invite` | inbox | inviting group | tid | An invitation delivered into the invitee's own space. |",
    binds: "host",
    status: verified("at-a-glance.spec.ts")
  },

  // ── At a glance: permission sets ────────────────────────────────────
  {
    id: "glance.permission-sets",
    section: PERMISSION_SETS,
    quote:
      "Atmosphere Groups publishes these permission sets for group account sessions: profile, members, moderation, and admin, which includes the other three.",
    binds: "host",
    status: verified("at-a-glance.spec.ts")
  },
  {
    id: "glance.set-upper-bound",
    section: PERMISSION_SETS,
    quote: "A set is an upper bound.",
    binds: "host",
    status: verified("at-a-glance.spec.ts")
  },
  {
    id: "glance.set-narrowed",
    section: PERMISSION_SETS,
    quote: "A session gets only the parts the authorizing user's roles grant.",
    binds: "host",
    status: verified("at-a-glance.spec.ts")
  },
  {
    id: "glance.set-manage-basic",
    section: PERMISSION_SETS,
    quote:
      "| `org.atgrp.authManageBasic` | `about` in `meta`; `rule` in `members` | — |",
    binds: "host",
    status: verified("at-a-glance.spec.ts")
  },
  {
    id: "glance.set-manage-members",
    section: PERMISSION_SETS,
    quote:
      "| `org.atgrp.authManageMembers` | `membership` in `members`; `invite` in invitees' `inbox` spaces | `listJoinRequests`, `denyJoinRequest` |",
    binds: "host",
    status: verified("at-a-glance.spec.ts")
  },
  {
    id: "glance.set-moderate",
    section: PERMISSION_SETS,
    quote:
      "| `org.atgrp.authModerate` | labels in `meta` and `members`; deleting `membership` (ejection) | `mod.querySubjects`, `mod.querySubjectHistory`, `mod.updateSubject` |",
    binds: "host",
    status: verified("at-a-glance.spec.ts")
  },
  {
    id: "glance.set-manage-admin",
    section: PERMISSION_SETS,
    quote:
      "| `org.atgrp.authManageAdmin` | everything above, plus `config` in `meta`; `labeler` and `role` in `members`; the `meta` and `members` policies | everything above |",
    binds: "host",
    status: verified("at-a-glance.spec.ts")
  },
  {
    id: "glance.grant-labels-anywhere",
    section: PERMISSION_SETS,
    quote:
      "| Write labels in any group space | `space:*?collection=com.atproto.label.record` |",
    binds: "host",
    status: verified("at-a-glance.spec.ts")
  },
  {
    id: "glance.grant-update-policies",
    section: PERMISSION_SETS,
    quote: "| Update any group space's policy | `space:*?manage=update` |",
    binds: "host",
    status: verified("at-a-glance.spec.ts")
  },
  {
    id: "glance.grant-create-delete-spaces",
    section: PERMISSION_SETS,
    quote:
      "| Create and delete spaces | `space:*?manage=create&manage=delete` |",
    binds: "host",
    status: verified("at-a-glance.spec.ts")
  },

  // ── At a glance: methods ────────────────────────────────────────────
  {
    id: "glance.method-list-join-requests",
    section: METHODS,
    quote:
      "| `listJoinRequests` | group account session | `rpc:` permission | Lists pending join requests, which the host stores privately. Writing a requester's membership approves their request. |",
    binds: "host",
    differs:
      "The reference host also answers it for a member calling with service auth from their own PDS, naming the group in a `group` parameter its lexicon adds.",
    status: verified("at-a-glance.spec.ts")
  },
  {
    id: "glance.method-deny-join-request",
    section: METHODS,
    quote:
      "| `denyJoinRequest` | group account session | `rpc:` permission | Denies a pending join request. |",
    binds: "host",
    differs:
      "The reference host also answers it for a member calling with service auth, naming the group in a `group` input its lexicon adds.",
    status: verified("at-a-glance.spec.ts")
  },
  {
    id: "glance.method-query-subjects",
    section: METHODS,
    quote:
      "| `mod.querySubjects` | group account session | `rpc:` permission | Lists the moderation queue, which the host stores privately. |",
    binds: "host",
    status: verified("at-a-glance.spec.ts"),
    differs:
      "The reference host also answers it for a member calling with service auth, naming the group in a `group` parameter its lexicon adds; cumulus does too."
  },
  {
    id: "glance.method-query-subject-history",
    section: METHODS,
    quote:
      "| `mod.querySubjectHistory` | group account session | `rpc:` permission | Returns a subject's moderation history, which the host stores privately. |",
    binds: "host",
    status: verified("at-a-glance.spec.ts"),
    differs:
      "The reference host also answers it for a member calling with service auth, naming the group in a `group` parameter its lexicon adds, as cumulus does; and adds `record`, a record subject as its index holds it, which cumulus, having no index of members' records, doesn't answer."
  },
  {
    id: "glance.method-update-subject",
    section: METHODS,
    quote:
      "| `mod.updateSubject` | group account session | `rpc:` permission | Reopens or resolves a subject, or changes its tags, in the host's private moderation records, optionally with a note. |",
    binds: "host",
    status: verified("at-a-glance.spec.ts"),
    differs:
      "The reference host also answers it for a member calling with service auth, naming the group in a `group` input its lexicon adds; cumulus does too."
  },
  {
    id: "glance.method-request-join",
    section: METHODS,
    quote:
      "| `requestJoin` | member service auth | — | Creates a private join request, or redeems an invite, for a non-member. |",
    clause:
      "| `requestJoin` | member service auth | — | Creates a private join request",
    binds: "host",
    status: verified("at-a-glance.spec.ts")
  },
  {
    id: "glance.method-request-join-invite",
    section: METHODS,
    quote:
      "| `requestJoin` | member service auth | — | Creates a private join request, or redeems an invite, for a non-member. |",
    clause: "or redeems an invite, for a non-member",
    binds: "host",
    status: verified("at-a-glance.spec.ts"),
    differs:
      "The spec says no more of how long an invite lasts than that deleting it revokes it. The reference host spends an invite only when requestJoin redeems it (group_join.rs), so one waiting survives a membership written for its invitee another way, a member approving their request, and their being put out after, when requestJoin redeems it whatever the join policy. cumulus spends an invite with any membership written for its invitee, created, changed or deleted, in that membership's transaction (src/group.ts #write): so it redeems only for someone who has never been a member since it was sent, and none admits someone put out (src/__tests__/invites.spec.ts)."
  },
  {
    id: "glance.method-cancel-join-request",
    section: METHODS,
    quote:
      "| `cancelJoinRequest` | member service auth | — | Withdraws a private join request. |",
    binds: "host",
    status: verified("at-a-glance.spec.ts")
  },
  {
    id: "glance.method-leave-group",
    section: METHODS,
    quote:
      "| `leaveGroup` | member service auth | — | Deletes the caller's membership record, which is authored by the group. |",
    binds: "host",
    status: verified("at-a-glance.spec.ts")
  },
  {
    id: "glance.method-submit-report",
    section: METHODS,
    quote:
      "| `mod.submitReport` | member service auth | access to the subject's space | Opens or reopens a subject in the host's private moderation records. |",
    binds: "host",
    status: verified("at-a-glance.spec.ts")
  },
  {
    id: "glance.method-submit-appeal",
    section: METHODS,
    quote:
      "| `mod.submitAppeal` | service auth | subject is the caller or their record | Appeals a label or ejection, reopening the subject. |",
    binds: "host",
    status: verified("at-a-glance.spec.ts"),
    differs:
      "The reference host also takes an appeal of a label on a record in the caller's public repo; cumulus labels nothing outside the group's spaces, so has none to appeal."
  },
  {
    id: "glance.method-query-self-history",
    section: METHODS,
    quote:
      "| `mod.querySelfHistory` | service auth | — | Returns the caller's own moderation history, without reports, notes, tags, or who acted. |",
    binds: "host",
    status: verified("at-a-glance.spec.ts")
  }
];
