# cumulus

A group host for [Atmosphere Groups](https://tangled.org/atmospheregroups.org/spec) (`org.atgrp`) that runs on Cloudflare Workers and Durable Objects, as [Cirrus](https://github.com/ascorbic/cirrus) is a PDS that runs there. In Atmosphere Groups a group is an atproto account of its own, its own `did:plc` and repo, held by a group host. This host aims to be wire-compatible with Bluesky's reference host, [`bluesky-social/group-host`](https://github.com/bluesky-social/group-host) (v0.9.0): the same routes, lexicons and error names, so the reference's console and clients work against it.

It is early. What exists today: a group's account (its identity, handle, public repo and the firehose), its `meta` and `members` spaces and any others it makes, with their policies, roles and memberships; joining and leaving; group tokens (`getGroupAuth`), with which a member's app writes as the group in its spaces and public repo, files included, each write asked again of the member's current roles; and the group as its spaces' authority and repo host, giving credentials and answering reads with a MAC. OAuth, the console's sign-in, invites, moderation and everything after them are still to come.

## What it answers

| Route                                                                                                  | What it does                                                                                                                                                                                                                                                                                                                                                      |
| ------------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `GET /.well-known/did.json`                                                                            | the host's own `did:web` document: its signing key, and its `#atproto_pds` and `#atgrp` services                                                                                                                                                                                                                                                                  |
| `GET /.well-known/atproto-did`                                                                         | at a group's address, the group's DID                                                                                                                                                                                                                                                                                                                             |
| `GET /xrpc/_health`                                                                                    | `{ version, commit }`                                                                                                                                                                                                                                                                                                                                             |
| `POST org.atgrp.internal.createGroup`                                                                  | makes a group for its founder, who calls with service auth from their own PDS: its keys, its `did:plc` published to `PLC_URL` with the host's rotation key, its repo, its `meta` and `members` spaces with what they hold from its first day, and its declaration when its meta is public. Answers its DID and its two spaces. A group half made is deleted again |
| `GET com.atproto.server.describeServer`, `com.atproto.identity.resolveHandle`                          | as a PDS answers them, for the groups here                                                                                                                                                                                                                                                                                                                        |
| `GET com.atproto.repo.describeRepo`, `getRecord`, `listRecords`                                        | a group's public repo, read                                                                                                                                                                                                                                                                                                                                       |
| `GET com.atproto.sync.getRepo`, `getRecord`, `getLatestCommit`, `getRepoStatus`, `listRepos`           | a group's repo as a CAR, a record's proof, its head, and every repo here                                                                                                                                                                                                                                                                                          |
| `GET com.atproto.sync.subscribeRepos`                                                                  | the firehose: `#identity`, `#account` and `#commit` for every group, one sequence, from a cursor or from now                                                                                                                                                                                                                                                      |
| `POST org.atgrp.requestJoin`, `cancelJoinRequest`, `leaveGroup`                                        | a person joining (at once under an `open` policy, by a request under `approval`, not without an invite under `invite`), withdrawing their request, and leaving, by their own service auth. The group's last admin may not leave                                                                                                                                   |
| `GET org.atgrp.listJoinRequests`, `POST org.atgrp.denyJoinRequest`                                     | the requests waiting, and turning one down, for a member holding `admit`, by their service auth naming the group                                                                                                                                                                                                                                                  |
| `GET org.atgrp.internal.getGroup`, `listMembers`, `getActorGroups`, `getJoinRequest`                   | a group as its viewer may see it, its members to whoever reads its members space, the groups someone is in that the caller shares, and the caller's own request                                                                                                                                                                                                   |
| `POST com.atproto.space.notifyRepoUpdate`                                                              | a member's PDS telling a group of a write to their repo in one of its spaces, kept in that space's writer set if its policy lets them write: how the host learns a member has confirmed                                                                                                                                                                           |
| `POST org.atgrp.internal.getGroupAuth`                                                                 | a member, by their service auth and a DPoP proof, gets a 15-minute token for the group, never refreshed, bound to the proof's key, scoped to one of its spaces: what their roles let them write there as the group (and the same collections in its public repo), and the `manage=` operations they hold on it. `Forbidden` if that is nothing                    |
| `GET /.well-known/oauth-protected-resource`, `POST /oauth/revoke`, `GET com.atproto.server.getSession` | the host as its tokens' resource server; ending a token; who a token acts as                                                                                                                                                                                                                                                                                      |
| `POST com.atproto.space.createRecord`, `putRecord`, `deleteRecord`, `applyWrites`                      | writes as the group in one of its spaces, with a token: each as far as its scope reaches (`ScopeMissing`), as its member's roles let them now (`Forbidden`), and as the host keeps such a record. In the members space this admits, changes roles and ejects                                                                                                      |
| `POST com.atproto.repo.createRecord`, `putRecord`, `deleteRecord`, `applyWrites`, `uploadBlob`         | writes to the group's public repo, with a token (`swapCommit` and `swapRecord` honoured), and files for its records, of a type the token takes                                                                                                                                                                                                                    |
| `GET com.atproto.sync.getBlob`, `listBlobs`                                                            | the files the group's public repo references                                                                                                                                                                                                                                                                                                                      |
| `GET com.atproto.space.getRecord`, `listRecords`, `getRepo`, `getLatestCommit`, `listRepoOps`          | the group's own repo in a space, for a space credential the group issued, the request signed with the credential's key; records and commits vouched for with a MAC under the group's KEM key                                                                                                                                                                      |
| `POST com.atproto.space.authorizeSpaceSync`, `GET listWriters`                                         | a credential to read a space, for a delegation token from someone it lets read it, or for anyone where it is public; with `notify`, a syncer registered to be told of its changes (`notifySpaceUpdate`); and the space's writer set                                                                                                                               |
| `GET com.atproto.space.getDelegationToken`, `getSpace`                                                 | to a token as the group: a delegation the group signs, to buy a credential as any reader does, while its member reads the space; and a space's policy                                                                                                                                                                                                             |
| `POST com.atproto.space.createSpace`, `updateSpace`, `deleteSpace`                                     | a space made under an `org.atgrp.policy`, published in it and listed in the group's index (`org.atgrp.space`) unless `unlisted`; a policy changed only as far as the changer holds; a space ended, its syncers told. The meta and members spaces are never ended                                                                                                  |

A group's address (one label under `HANDLE_DOMAIN`) answers `/.well-known/` and `/xrpc/` as the host does, and its front page redirects to the group's page in the console. Every `org.atgrp.*` and `com.atproto.space.*`, `repo.*` and `sync.*` method's parameters and input are checked against its lexicon (atproto's own, for theirs), as is every record of the group's own collections the host keeps. Every answer is open to any origin. A method no route answers is `501 MethodNotImplemented`, and a failure inside the host is `500 InternalServerError` saying no more than that.

## How it is built

One Worker, on [Hono](https://hono.dev), routes each request by the host it asks for. Two kinds of SQLite-backed Durable Object hold everything:

- **`GroupDO`**, one per group, keyed by its DID: its signing and KEM keys, its records (by path), its MST's nodes and its signed head commit; and its spaces as their authority: each space's policy, the group's records there with their op log and the repo's digest (an LtHash set hash, from `@atproto/space`), each space's writer set, and the requests waiting to join; the grants that act as it (each token by its hash, the member who approved it, its scope and DPoP key) and the DPoP proofs and delegation tokens spent; the credentials it issued and revoked, the syncers registered for each space and the word it owes them; and which records reference which of its blobs. It makes every change one at a time, and its alarm hands its outbox over, sends what it owes, and deletes files no record holds. A group's blobs are in R2 (`BLOBS`) under `<did>/<cid>` from their upload, as the reference keeps them on disk, temporary until a record references them and swept after a day.
- **`HostDO`**, one for the host: the registry of groups (DID, handle, status, and the head the firehose last carried), handles' uniqueness, the index of who is in which group (for `getActorGroups`), and the firehose, read over hibernating WebSockets.

A commit and its firehose event live in different objects, so the hand-over between them is made safe this way:

1. The group's object keeps a commit and its event in one transaction, the event in an outbox with an increasing id. An alarm is set before the commit is made.
2. It then hands the outbox to `HostDO.ingest`, which, in one transaction, sequences each event whose id is above the last it holds from that group, records the new last id, moves the group's head in the registry, and answers that id. The group's object forgets the events up to it.
3. If the hand-over fails, or the object stops before it finishes, the events are still in the outbox, and the alarm hands them over again within seconds: none is lost. An event handed over twice is skipped by its id: none is sent twice, and each group's events keep their order.

The index of members is fed by the same hand-over: a membership made or deleted puts an entry in the outbox in the transaction that keeps it, which the host applies to the index rather than sequencing, held once by its id like any event. So the index loses no change and holds none twice, in each group's order.

A reader backfilling from a cursor, and every event sequenced after, are each sent in one synchronous run inside `HostDO`, so none falls between them.

A token leads to its group without asking anything host-wide: it carries the group's DID and the host's MAC of it, before 32 random bytes, and only the group's object holds its hash. Every DPoP proof here is about one group (a token's, or the one `getGroupAuth` names), so its `jti` is spent in that group's object.

Nothing uses the Cache API, Email Workers or anything else [celld](https://github.com/denoland/celld) lacks: only SQLite-backed Durable Objects, alarms, hibernating WebSockets and Durable Object RPC. It hasn't been run on celld yet.

## Roles

Who may do what is read from the group's records alone, as the reference host reads them (`src/rbac.ts`, `src/member-writes.ts`): each role record grants permissions across the group, each space's policy grants roles reading, writing as themselves, and permissions as the group there, and roles add up with no deny. The eleven actions the host's methods ask about (`admit`, `eject`, `role.assign`, `group.configure` and the rest) are each answered by one permission, read with `@atproto/oauth-scopes`. Writing roles and memberships as the group keeps the group whole: a membership admits only someone who asked, with roles the writer may give; changing or removing one takes `canAssign` over every role it touches; no permission is given that the writer doesn't hold; and the last member able to configure the group is never removed. `GroupDO.writeAs(member, space, writes)` is that write path, which the host's methods use and a token's writes take with the token's scope besides: what a member's app may do as the group is asked of their roles as they are at that write, so a member demoted or put out loses the power at once, and putting someone out ends their tokens and revokes their credentials.

## Configuration

The variables are named as the reference host names them.

| Variable                    | Default                           | What it is                                                       |
| --------------------------- | --------------------------------- | ---------------------------------------------------------------- |
| `PUBLIC_URL`                | none: required                    | the host's origin                                                |
| `SERVICE_DID`               | `did:web:` of `PUBLIC_URL`'s host | the host's own DID                                               |
| `PLC_URL`                   | `https://plc.directory`           | where groups' identities are published                           |
| `HANDLE_DOMAIN`             | `.test`                           | the domain groups' handles are under, with its leading dot       |
| `CONSOLE_URL`               | `PUBLIC_URL`                      | where a group's front page redirects                             |
| `GROUP_FOUNDERS`            | anyone                            | comma-separated DIDs this host starts groups for                 |
| `PDS_CRAWLERS`              | none                              | comma-separated relays asked to crawl the host, every 20 minutes |
| `PLC_ROTATION_KEY` (secret) | none: required                    | the K256 key that signs every group's PLC operations, as hex     |
| `SIGNING_KEY` (secret)      | none: required                    | the K256 key of the host's `did:web` document, as hex            |

## Developing

It uses [Vite+](https://viteplus.dev) with Yarn 4.

```bash
yarn install
yarn vp check   # format, lint and type check
yarn vp test    # unit tests, and the host in a sandbox
yarn build      # bundle it as `wrangler deploy` does, into dist/
```

The integration tests bundle the Worker with Wrangler and run it under Miniflare on the real `workerd`, with [Terrarium](https://github.com/Saeris/terrarium) as its network: an in-process PLC directory, real PDSes on both of its engines (Cirrus, and the reference `@atproto/pds`), and nothing reaching the internet. A founder's own PDS signs the service auth, the sandbox's directory checks the genesis operation, a group's repo is verified with `@atcute/repo` and, independently, `@atproto/repo`, and each firehose commit is undone with `@atcute/mst` from its own blocks back to the repo before it. Members join, write their confirmations from their own PDS on either engine, and are admitted, given roles and put out by a steward's app with a group token, as Terrarium's own helpers do it; every answer is checked against its method's lexicon, and every record of the group's own against the spec's. The spaces are read with `@atproto/lex-space`'s own `SpaceReader` (the spaces alpha's), with delegations from members' PDSes and from the group, each record and commit checked against the group's MAC. A test-only entry (`src/__tests__/flaky-host.ts`) makes the hand-over to the host fail, to test that the alarm hands it over again. On Windows, run Vitest from a path with an upper-case drive letter (`C:/...`).

Neither `wrangler dev` nor a deploy has been tried yet.

## Not yet

- No OAuth: a group token from `getGroupAuth` is the only grant that acts as the group, and no app passwords. No activity log of what grants do.
- No invites: `requestJoin` under an `invite` policy refuses everyone, an invite named is never one waiting, and `getGroupAuth` gives no token for someone's inbox. No labels or moderation queue.
- `com.atproto.space.getBlob` and `listBlobs` (the group's files in a space, for a credential), and `notifyCredentialsRevoked` arriving here, aren't answered yet; nor is `notifyRepoUpdate` sent to another authority, as the group writes only in its own spaces.
- Nothing switches a group off yet: its repo reads answer `RepoDeactivated` while the registry says it is, from the `#account` event a later `deactivateGroup` will send.
- `resolveHandle` resolves only the groups here, not anyone's handle for a signed-in caller as the reference does.
- Switching a group off or deleting it by request (a group half made is the only one deleted), `checkAddress`, rate limits, or pruning of the firehose's history.

## Conformance

cumulus is held to the [Atmosphere Groups spec](https://tangled.org/atmospheregroups.org/spec) itself, not only to the reference host. The standard is the 32 `org.atgrp.*` lexicons the spec repository publishes (and lex.atgrp.org serves). The `fyi.opensocial.*` lexicons atmospheregroups.org also lists are an older naming from the hosted reference deployment, not the standard, and out of scope.

**What is pinned.** `spec/upstream` is the spec repository at one commit, byte for byte: `spec.md`, the 32 lexicons, `examples/records.json` and the licences (the text is CC BY 4.0, the lexicons and examples MIT). `spec/spec.lock.json` records the commit and each file's SHA-256. It is pinned at `6bb0f3a81381722e627432a0d3473cc12e31f0a1`, the commit the site was built from.

**Updating the pin.** `yarn spec:check [ref]` fetches the repository and lists the vendored files that changed between the pin and `ref` (its default branch unless named), changing nothing; it exits 1 when any did. Read each change, then `yarn spec:sync <commit>` rewrites `spec/upstream` and the lock, and the suite says what to look at again. Both take `--repo <url or path>` to read another copy of the repository.

**What the guards catch**, in `src/__tests__/spec`:

1. The lock (`vendored.spec.ts`): any edit to `spec/upstream`, or a file added or removed there, fails until the lock is rewritten by `spec:sync`, so nobody changes the standard by accident.
2. The registers (`coverage.spec.ts`, `claims.spec.ts`, `flows.spec.ts`): a lexicon added upstream fails until it has an entry, and an entry without a lexicon fails; a method marked implemented must be routed by the app and one marked not yet must not be (asked of the app itself), as must each step of the examples the register says cumulus answers already; a record, space type or the policy the register says the host has must name the verified claims whose tests show it, and a record so marked must be one the host checks against its lexicon (refusing what isn't one, and taking the spec's own examples); a permission set may be marked implemented only if the host expands it exactly as the spec lists it; a claim's quote must still be in `spec.md` under its heading, so a reworded claim fails until it is read again; a verified claim must name a test that exists and runs, a pending one can't have a test, and a claim the host fails can't be verified.
3. The drift check (`drift.spec.ts`): cumulus's working copy of each lexicon in `lexicons/` must keep everything the spec's defines. Removing or retyping anything, making an optional thing required (or the reverse), dropping a known value, an error, a ref, a collection or a permission, or changing any constraint either way fails. The additions it allows are listed in `compatible.ts`, and each one the copies make today is named in the test, so a new one is decided, not slipped in. The spec's own example records must be valid under both the spec's lexicons and cumulus's, by Valicon.
4. The README (`readme.spec.ts`): the numbers below are written from the registers by `standing.ts`, so this section fails the suite once it no longer says them.

Conformance tests are titled by the claim they verify (`spec.one-to-one: There is a one-to-one mapping between groups and DIDs.`), one file per section of the spec, against the host in its sandbox: groups made, joined and written in as their members' apps do, and read as any reader does, with `@atproto/lex-space`'s `SpaceReader` and a delegation from the reader's own PDS (`groups.ts`). `conforms.ts` checks an answer, a record or a published policy against the spec's lexicon rather than cumulus's copy. The spec's writer is an OAuth session for the group account, which cumulus doesn't have yet: a test writes as the group with a group token, the reference's own grant, which takes the same write path, and verifies only what is written and how it is checked; every claim about sessions stays pending until OAuth.

**Reading the registers.** `spec/coverage.ts` has each of the 32 lexicons: its kind, and whether cumulus implements it (and how) or what it needs first. `spec/claims.ts` has each sentence of `spec.md` that binds a host, an app or a member's PDS, quoted exactly; a host's is verified (naming its test) or pending (naming what has to exist first); `fails` marks a pending claim where the host has what it is about but does otherwise, saying what it does and the evidence; and `differs` marks where the reference host does otherwise. `spec/flows.ts` has the calls the reference's two example apps make, in order, with what each expects back: the acceptance list for OAuth and spaces.

**Where it stands.** These numbers are the registers', written by `src/__tests__/spec/standing.ts`; `readme.spec.ts` fails when this section no longer says them.

Of the 32 lexicons, as `spec/coverage.ts` has them:

- 3 space types: 2 partly, 1 not yet
- 10 records: 5 implemented, 4 partly, 1 not yet
- 1 space policy: 1 implemented
- 5 permission sets: 4 partly, 1 not yet
- 11 methods: 5 implemented, 6 not yet
- 2 files of shared definitions: 1 implemented, 1 not yet

Of 178 claims, 163 bind the host, 9 apps and 6 members' PDSes. Of the host's, 88 are verified and 75 pending, 9 of which the host fails: it has what the claim is about but does otherwise, and `fails` says what it does instead and the evidence. At 9 the reference host differs from the spec. By section:

- Atmosphere Groups specification: 5 of 6 verified
- Group hosts: 7 of 15 verified, 1 failed
- Group configuration spaces: 12 of 12 verified
- Roles & Access: 24 of 29 verified, 3 failed
- Writing as the Group Account: 8 of 22 verified, 1 failed
- Creating a group: 8 of 10 verified
- Presence & Discoverability: 6 of 6 verified
- Moderation: 0 of 16 verified
- Invites: 0 of 5 verified
- Migration: 0 of 4 verified
- Space types: 2 of 2 verified
- Record types: 10 of 14 verified, 1 failed
- Permission sets: 3 of 10 verified, 3 failed
- Methods: 3 of 12 verified

Of the examples' 25 calls, 8 are ones the register says cumulus answers already; the rest wait on what each step's `needs` names.

## Credits

- [Cirrus](https://github.com/ascorbic/cirrus) by Matt Kane (MIT): the repo engine, block storage, firehose framing, service auth verification, DID resolution and blob layout are adapted from its `packages/pds`. Each adapted file says what it came from and what changed. See [NOTICE](./NOTICE).
- [`bluesky-social/group-host`](https://github.com/bluesky-social/group-host) (MIT OR Apache-2.0): the behaviour this host follows, and the lexicons under `lexicons/`, copied as they are.
- [`@atproto/space`](https://github.com/bluesky-social/atproto) for a space repo's set hash, its credentials and delegation tokens, the requests they sign, the KEM and the MACs, and its STAR archives; and [`@atproto/oauth-scopes`](https://github.com/bluesky-social/atproto) for reading permissions.
- The [Atmosphere Groups spec](https://tangled.org/atmospheregroups.org/spec), © Atmosphere Groups contributors, under `spec/upstream` as it is: its text under [CC BY 4.0](./spec/upstream/LICENSE-CC-BY-4.0.txt), its lexicons and examples under [MIT](./spec/upstream/LICENSE-MIT.txt).
- [atcute](https://tangled.org/did:plc:pljn5qch4tgadongtc7i6qij) for the atproto primitives, and [Valicon](https://github.com/Saeris/valicon) for checking inputs against the lexicons.

## License

Released under the [MIT license](./LICENSE.md) © Drake Costa.
