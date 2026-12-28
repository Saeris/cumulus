# Conformance

How Cumulus is held to the Atmosphere Groups spec and to Bluesky's reference host, where it stands on each, where it differs, and what it doesn't do yet. What the host does is in the [README](../README.md); every route, with who may call it, is in [What the host answers](./api.md).

Cumulus is held to the [Atmosphere Groups spec](https://tangled.org/atmospheregroups.org/spec) itself, not only to the reference host. The standard is the 32 `org.atgrp.*` lexicons the spec repository publishes (and lex.atgrp.org serves). The `fyi.opensocial.*` lexicons atmospheregroups.org also lists are an older naming from the hosted reference deployment, not the standard, and out of scope.

## Where it stands

**Where it stands.** These numbers are the registers', written by `src/__tests__/spec/standing.ts`; `readme.spec.ts` fails when this section no longer says them.

Of the 32 lexicons, as `spec/coverage.ts` has them:

- 3 space types: 3 implemented
- 10 records: 10 implemented
- 1 space policy: 1 implemented
- 5 permission sets: 4 implemented, 1 not yet
- 11 methods: 11 implemented
- 2 files of shared definitions: 2 implemented

Of 179 claims, 164 bind the host, 9 apps and 6 members' PDSes. Of the host's, 159 are verified and 5 pending, 2 of which the host fails: it has what the claim is about but does otherwise, and `fails` says what it does instead and the evidence. At 32 the reference host differs from the spec. By section:

- Atmosphere Groups specification: 6 of 6 verified
- Group hosts: 12 of 15 verified, 1 failed
- Group configuration spaces: 12 of 12 verified
- Roles & Access: 27 of 29 verified, 1 failed
- Writing as the Group Account: 23 of 23 verified
- Creating a group: 10 of 10 verified
- Presence & Discoverability: 6 of 6 verified
- Moderation: 16 of 16 verified
- Invites: 5 of 5 verified
- Migration: 4 of 4 verified
- Space types: 2 of 2 verified
- Record types: 14 of 14 verified
- Permission sets: 10 of 10 verified
- Methods: 12 of 12 verified

Of the examples' 25 calls, 25 are ones the register says Cumulus answers already; the rest wait on what each step's `needs` names.

## Reading the registers

`spec/coverage.ts` has each of the 32 lexicons: its kind, and whether Cumulus implements it (and how) or what it needs first. `spec/claims.ts` has each sentence of `spec.md` that binds a host, an app or a member's PDS, quoted exactly; a host's is verified (naming its test) or pending (naming what has to exist first); `fails` marks a pending claim where the host has what it is about but does otherwise, saying what it does and the evidence; and `differs` marks where the reference host does otherwise. `spec/flows.ts` has the calls the reference's two example apps make, in order, with what each expects back: the acceptance list for OAuth and spaces.

## What is pinned

`spec/upstream` is the spec repository at one commit, byte for byte: `spec.md`, the 32 lexicons, `examples/records.json` and the licences (the text is CC BY 4.0, the lexicons and examples MIT). `spec/spec.lock.json` records the commit and each file's SHA-256. It is pinned at `6bb0f3a81381722e627432a0d3473cc12e31f0a1`, the commit the site was built from.

**Updating the pin.** `yarn spec:check [ref]` fetches the repository and lists the vendored files that changed between the pin and `ref` (its default branch unless named), changing nothing; it exits 1 when any did. Read each change, then `yarn spec:sync <commit>` rewrites `spec/upstream` and the lock, and the suite says what to look at again. Both take `--repo <url or path>` to read another copy of the repository.

## What the guards catch

In `src/__tests__/spec`:

1. The lock (`vendored.spec.ts`): any edit to `spec/upstream`, or a file added or removed there, fails until the lock is rewritten by `spec:sync`, so nobody changes the standard by accident.
2. The registers (`coverage.spec.ts`, `claims.spec.ts`, `flows.spec.ts`): a lexicon added upstream fails until it has an entry, and an entry without a lexicon fails; a method marked implemented must be routed by the app and one marked not yet must not be (asked of the app itself), as must each step of the examples the register says Cumulus answers already; a record, space type or the policy the register says the host has must name the verified claims whose tests show it, and a record so marked must be one the host checks against its lexicon (refusing what isn't one, and taking the spec's own examples); a permission set may be marked implemented only if the host expands it exactly as the spec lists it; a claim's quote must still be in `spec.md` under its heading, so a reworded claim fails until it is read again; a verified claim must name a test that exists and runs, a pending one can't have a test, and a claim the host fails can't be verified.
3. The drift check (`drift.spec.ts`): Cumulus's working copy of each lexicon in `lexicons/` must keep everything the spec's defines. Removing or retyping anything, making an optional thing required (or the reverse), dropping a known value, an error, a ref, a collection or a permission, or changing any constraint either way fails. The additions it allows are listed in `compatible.ts`, and each one the copies make today is named in the test, so a new one is decided, not slipped in. The spec's own example records must be valid under both the spec's lexicons and Cumulus's, by Valicon.
4. This document (`readme.spec.ts`): the numbers under [Where it stands](#where-it-stands) are written from the registers by `standing.ts`, so that section fails the suite once it no longer says them.

Conformance tests are titled by the claim they verify (`spec.one-to-one: There is a one-to-one mapping between groups and DIDs.`), one file per section of the spec, against the host in its sandbox: groups made, joined and written in as their members' apps do, and read as any reader does, with `@atcute/space-client`'s `SpaceReader` and a delegation from the reader's own PDS (`groups.ts`, and `readers.ts` for reading). `conforms.ts` checks an answer, a record or a published policy against the spec's lexicon rather than Cumulus's copy. The spec's writer is an OAuth session for the group account: the claims about sessions are shown with one, an app signed in as the group and approved by a member; others write with a group token, the reference's own grant, which takes the same write path.

## The reference host

Cumulus aims to be wire-compatible with Bluesky's reference host, [`bluesky-social/group-host`](https://github.com/bluesky-social/group-host): the same routes, lexicons and error names, so the reference's console and clients work against it. Which of its versions that means differs by part:

Cumulus follows its **v0.16.0**, for its lexicons, its example apps and its console:

- The `org.atgrp.*` lexicons under `lexicons/` are the reference's at v0.16.0, those of them this host answers or checks, beside atproto's own (see [NOTICE](../NOTICE)), with one addition of Cumulus's own: a member's view in `org.atgrp.internal.defs` says whether they have confirmed (`accepted`), and its `memberCount` counts the roster, for the roster difference below.
- Its two example apps are vendored at that tag in `examples/upstream`, which `vendored.spec.ts` holds as "the version Cumulus follows".
- Its console, the reference's web app, is built at that tag by the tests and CI to draw its pages against Cumulus (see [Contributing](../CONTRIBUTING.md#the-reference-console)).

As the reference has it from v0.14.0, a group keeps spaces under atproto's own policies (`com.atproto.personalspace.policy` and `com.atproto.memberspace.policy`) beside its own, which is how it keeps an inbox, and writes its own repo in another account's space for a member whose roles act as it anywhere. What of v0.16.0 is missing is under [Known gaps](#known-gaps). `src/__tests__/reference.spec.ts` holds what its releases changed, asked of the reference itself too where a build of it is given; how the version followed is moved is in [Contributing](../CONTRIBUTING.md#following-the-reference-host).

## Where it differs from the reference host

Each of these is deliberate, and each is said where it applies in [What the host answers](./api.md) as well:

- **The roster.** `listMembers` shows a plain member only the members who have confirmed, as the spec has a confirmation gate the roster, and counts them so; one whose roles may change or end memberships sees every member, each marked `accepted` or not. The reference lists everyone.
- **Who may change a membership.** Changing or removing a membership, or a role's grants, takes the union of `canAssign` across all the writer's roles over every role it touches; the reference takes it only across those granting the write.
- **Writes by `publicWrite`.** A space anyone may write in keeps at most 100 writers holding something there, and the group's spaces take at most 30 writes of one account an hour, and 200 a day, by `publicWrite` alone (`src/public-writes.ts`). The reference host has no such limits.
- **Groups' keys** may be stored sealed under a key of the host's (`KEY_ENCRYPTION_KEY`, off unless set: [Keys](./keys.md)), a setting of Cumulus's own, with a method of its own to store them again (`test.cumulus.resealGroupKeys`): the reference keeps them in its database as they are. Another method of its own gives groups new keys (`test.cumulus.changeGroupKeys`), which the reference has no way to; and a third changes the host's rotation key in every group's DID document (`test.cumulus.changeRotationKey`, with the setting `PLC_ROTATION_KEY_PREVIOUS`), which it has no way to either. The three methods' names are under the reserved `.test` namespace because the domain that will own this host's own lexicons has not been chosen, so the names will change.
- **A CID of version 0** (`Qm…`) in a record of the group's own, such as the version a label names, is refused `InvalidRequest`, as [Valicon](https://github.com/Saeris/valicon) reads atproto's `cid` format; the reference takes one. No record atproto keeps has one.
- **The index of a group's spaces** (`listSpaceRecords`) takes in at most 16 MiB of one member's repo in a space at a read, where the reference takes 64 MiB, as a group's object has 128 MB in all to read it in; reads four members' repos at once, where the reference reads one after another; ends a page of large records early; and leaves unread a repo holding a record that is no object, where the reference leaves out that record.
- **A redirect at a local name** (`.test`, `.local`, `.localhost`, `.example`, `.invalid`, or one with no dot) is refused of an app's client metadata, as the reference refuses it, but by a host that is itself at such a name (`PUBLIC_URL`), as one in a sandbox is, whose apps are there too; the reference refuses it wherever it runs. Where an app may have a code sent is judged as it signs in alone: one that only attests to a space's host who it is (`clientAttestation`) is not refused for its redirects, as the reference refuses it, since no code is sent.
- **A file kept under no media type**, one another server named `png` or left unnamed, is served as `application/octet-stream`; the reference, as atproto's PDS, serves a bare extension as its type (`image/png`), by a table of a thousand of them this host doesn't carry.
- **Someone may be forgotten** (`test.cumulus.forgetMember`, a method of this host's own: [What the host answers](./api.md#moderation)). The spec has a host keep a history of label writes and ejections, and the reference keeps it for good; here a group can have one person taken out of it, and of all else the host keeps of them, when they ask that of it. Its op logs and writer sets lose the entries about that person three days on, as atproto lets a host drop what it removed.
- **The activity log** keeps the latest 1,000 rows, where the reference keeps every one; `listGroupTokens` leaves out an app's client metadata (`client`) and what another app's kind of record is (`description`), as this host reads neither.
- **Preferences in Bluesky's apps.** A call for another service's preferences (`atproto-proxy` naming one) is not answered, where the reference sends it on, as this host sends no call on to another service.
- **A signed PLC operation** handed out for a move is good for a day and no longer, and then withdrawn: a host's choice the spec is silent on (see `signPlcOperation` in [What the host answers](./api.md#moving-a-group-between-hosts)).
- **Rotation keys others hold to a group that moves**, its stewards', are kept ahead of its new host's by `signPlcOperation` though the input leaves them out, where a PDS's signs the list it is sent and no other. The credentials a new host recommends name its own key alone, and migration tools pass them on as they are, so the standard flow would take from the stewards, unasked, the keys they could take the group back with. The reference keeps them so in the move of its own (`migrateComplete`), so a group that leaves either host has them still; and the new host takes the operation, as a PDS asks only that its own key be among those it lists. An operation that stays here is signed as asked, as a PDS signs it.
- **Recovery keys** (`listRecoveryKeys`, `addRecoveryKey`, `removeRecoveryKey`) are the reference's, with four differences. While a group is taken down they are listed and not changed (`RepoTakendown`), where the reference changes them still. They are changed 5 times an hour, 10 a day and 30 a week at most (`RateLimitExceeded`, 429), where the reference has no limit, so that nobody spends what the directory takes of a DID (10, 30 and 100) and leaves the host none to change its keys with. The directory failing, or not to be reached, is `UpstreamFailure` (502), where the reference answers `InternalServerError` (500), as nothing of this host's failed; and an operation whose answer was lost is looked for in the directory first, and is a success if it is there. And while the host's rotation key is being changed, both of its keys are the host's, where the reference has one. `src/__tests__/reference.spec.ts` holds both hosts to what they share, and to the first three.
- **A group the host's operators take down** stays where it is until they put it back: the sessions acting as it end and none is given, so its stewards can't move it to another host meanwhile, where the reference lets them move or delete it. Which it should be is a choice for whoever runs the host to make knowingly, as a group moved is out of their reach for good. One arriving from another host is no group here for them to take down until it is switched on.
- **A group switched on again, or put back after a takedown,** is announced on the firehose by its `#account`, then its `#identity` and a `#sync` of its latest commit, in the order atproto's PDS sends the three for an account switched on (on lifting a takedown it sends `#account` alone); the reference sends `#account` alone at both. A relay may drop what it knew of an account while it is off, and with the two it need not wait for the group's next commit to know its identity and its repo again. The reference makes no `#sync` at all: for a group arriving it sends `#identity`, then `#account`, where this host sends the same three as above.
- **`notifyRepoUpdate`'s refusals** are named as atproto's `verifyJwt` names them, as `createAccount`'s are; the `org.atgrp.*` methods keep the reference host's names.
- **Who may start a group** is the host's to choose, as the spec leaves it, and this host chooses as the reference does from v0.10.0: its founders, admitted by invite codes, operators or apps' admissions, unless `INVITE_REQUIRED` is off. Beside the reference's settings it keeps its own `GROUP_FOUNDERS`, naming founders by setting, who, like the operators, are founders whatever is admitted; it is refused beside `INVITE_REQUIRED=false`, which would contradict it.
- **A host that holds one group** (`SINGLE_GROUP`, off unless set) is a setting of Cumulus's own, which the reference hasn't: the group's handle is the host's own name, and a second group, started or arriving, is refused `GroupLimitReached`, a name no lexicon declares, as none of `createGroup`'s (`InvalidHandle`, `HandleTaken`, `AccountCreationFailed`, `NotAllowed`) nor `createAccount`'s (`HandleNotAvailable` among them) says a host holds its one group already: a handle taken is not that, where the group holding the place is under another name. `describeServer` offers no domain then (`availableUserDomains` is empty), so the reference's console, whose form asks for a label under the first, can't start the group. See [Starting groups](./api.md#starting-groups).
- **The reference's own methods and routes**, beyond the spec, are answered as the reference answers them: `getGroupAuth` and its group tokens, the founders' and invite codes' methods (`redeemInviteCode`, `redeemAdmission`, `createInviteCode`, `disableInviteCode`, `listInviteCodes`, `addFounder`, `removeFounder`, `listFounders`), `listGroupTokens` and `revokeGroupToken`, `listSpaceRecords`, `/img/<did>/<cid>`, the console's sign-in under `/console/`, and members calling `listJoinRequests`, `denyJoinRequest` and `listInvites` by service auth or the console's cookie, as the reference adds. Its methods for what this host doesn't have answer what is true here (`src/absent.ts`).
- **What it doesn't have yet** that the reference has, listed below with each difference it makes.

`spec/claims.ts` names, by `differs`, each claim of the spec where the reference host itself does otherwise.

## Known gaps

- No app passwords, no `provisionGroup` and no MCP. The console's sign-in has no sign-up (`SIGNUP_PDS`) and no account moves (`/console/move/login`, where the console's move page sends someone to sign in, nor `checkImport`), `getBrand` reads none of the reference's branding settings, and the host serves no app logos (`/img/app`), so the console draws none. A client's metadata is read again at each request, not kept for minutes as the reference keeps it.
- A handle on a domain of the group's own, or a new one at all (`updateGroupHandle`, `checkGroupHandle`, `putGroupDomain`, `deleteGroupDomain`).
- In moderation, no rate limits on reports and appeals, none of the reference's own methods for the labeler's definitions (`putLabelDefinition`, `deleteLabelDefinition`) or for reviewing a reported record (`getModSubjectBlob`, and `querySubjectHistory`'s `record`), nor its method for a member's file in a space (`getSpaceBlob`). A `!takedown` takes what it labels out of what the host answers of a whole space (`listSpaceRecords`), and one on an account takes that account out of its spaces' writer sets, as the reference does (from v0.16.0); of a record, a reader of the space itself applies it, as the spaces convention has them.
- `getActor` doesn't show someone only asking to join a group, as the reference does: the host has no index of who asked, across its groups, so they are `ActorNotFound`, and the console's moderation page names them by their DID alone.
- `searchActors` finds nobody, as its lexicon says a host that cannot look does: there is no typeahead service or directory behind it (the reference's `ACTOR_SEARCH`), so the console suggests nobody as someone types a handle.
- `src/__tests__/space-conformance.spec.ts` names each check of Cirrus's conformance suite for atproto spaces that this host fails, with why.
- In moving a group: a handle under its old host's domain does not move with it (it takes one under this host's, and the old one resolves no more); its files in a space are listed missing under their records' `at:space` URIs and read from the old host with `com.atproto.space.getBlob`, which a migration tool made for PDS accounts doesn't do; an archive taken in is at most 30 MiB, what one call to a group's object carries; a group can't move back to a host it left, where its account is switched off, not gone, nor can a `did:web` group arrive; and the arriving group's session answers no `getSession`, `refreshSession` or `deleteAccount`. Nor does `getServiceAuth` give service auth for any method but `createAccount`, nor the reference's own `deactivateGroup` and `activateGroup`, nor do the host's operators switch a group off. While a group is taken down or switched off its alarm still sends the word it owes its spaces' syncers and its invitees' PDSes, where the reference holds it back while a group is switched off; and a group switched off, then taken down and put back, has no session left to switch it on again, nor may one be signed in.
- Of atproto's own space policies, `com.atproto.managedspace.policy` is refused (`UnsupportedPolicy`), where the reference host, from v0.14.0, keeps it: this host asks no managing app (`com.atproto.managedspace.checkAccess`). A session as the group reading its own repo in a space of its own that was never made is answered `RepoNotFound` by every read, where the reference answers `getRecord` with `RecordNotFound`, as a PDS does.
- Deleting a group by request (a group half made is the only one deleted; `deactivateAccount`'s `deleteAfter` is taken and not kept), rate limits, or pruning of the firehose's history.
