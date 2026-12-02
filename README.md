# cumulus

A group host for [Atmosphere Groups](https://tangled.org/atmospheregroups.org/spec) (`org.atgrp`) that runs on Cloudflare Workers and Durable Objects, as [Cirrus](https://github.com/ascorbic/cirrus) is a PDS that runs there. In Atmosphere Groups a group is an atproto account of its own, its own `did:plc` and repo, held by a group host. This host aims to be wire-compatible with Bluesky's reference host, [`bluesky-social/group-host`](https://github.com/bluesky-social/group-host) (v0.9.0): the same routes, lexicons and error names, so the reference's console and clients work against it.

It is early. What exists today: a group's account (its identity, handle, public repo and the firehose), its `meta` and `members` spaces with their policies, roles and memberships, joining and leaving, and a member's PDS telling the group of their confirmation. OAuth, the console's sign-in, writes and credentialed reads over XRPC, invites, moderation and everything after them are still to come.

## What it answers

| Route                                                                                        | What it does                                                                                                                                                                                                                                                                                                                                                      |
| -------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `GET /.well-known/did.json`                                                                  | the host's own `did:web` document: its signing key, and its `#atproto_pds` and `#atgrp` services                                                                                                                                                                                                                                                                  |
| `GET /.well-known/atproto-did`                                                               | at a group's address, the group's DID                                                                                                                                                                                                                                                                                                                             |
| `GET /xrpc/_health`                                                                          | `{ version, commit }`                                                                                                                                                                                                                                                                                                                                             |
| `POST org.atgrp.internal.createGroup`                                                        | makes a group for its founder, who calls with service auth from their own PDS: its keys, its `did:plc` published to `PLC_URL` with the host's rotation key, its repo, its `meta` and `members` spaces with what they hold from its first day, and its declaration when its meta is public. Answers its DID and its two spaces. A group half made is deleted again |
| `GET com.atproto.server.describeServer`, `com.atproto.identity.resolveHandle`                | as a PDS answers them, for the groups here                                                                                                                                                                                                                                                                                                                        |
| `GET com.atproto.repo.describeRepo`, `getRecord`, `listRecords`                              | a group's public repo, read                                                                                                                                                                                                                                                                                                                                       |
| `GET com.atproto.sync.getRepo`, `getRecord`, `getLatestCommit`, `getRepoStatus`, `listRepos` | a group's repo as a CAR, a record's proof, its head, and every repo here                                                                                                                                                                                                                                                                                          |
| `GET com.atproto.sync.subscribeRepos`                                                        | the firehose: `#identity`, `#account` and `#commit` for every group, one sequence, from a cursor or from now                                                                                                                                                                                                                                                      |
| `POST org.atgrp.requestJoin`, `cancelJoinRequest`, `leaveGroup`                              | a person joining (at once under an `open` policy, by a request under `approval`, not without an invite under `invite`), withdrawing their request, and leaving, by their own service auth. The group's last admin may not leave                                                                                                                                   |
| `GET org.atgrp.listJoinRequests`, `POST org.atgrp.denyJoinRequest`                           | the requests waiting, and turning one down, for a member holding `admit`, by their service auth naming the group                                                                                                                                                                                                                                                  |
| `GET org.atgrp.internal.getGroup`, `listMembers`, `getActorGroups`, `getJoinRequest`         | a group as its viewer may see it, its members to whoever reads its members space, the groups someone is in that the caller shares, and the caller's own request                                                                                                                                                                                                   |
| `POST com.atproto.space.notifyRepoUpdate`                                                    | a member's PDS telling a group of a write to their repo in one of its spaces, kept in that space's writer set if its policy lets them write: how the host learns a member has confirmed                                                                                                                                                                           |

A group's address (one label under `HANDLE_DOMAIN`) answers `/.well-known/` and `/xrpc/` as the host does, and its front page redirects to the group's page in the console. Every `org.atgrp.*` method's parameters and input are checked against its lexicon, as is every record of the group's own collections the host keeps. Every answer is open to any origin. A method no route answers is `501 MethodNotImplemented`, and a failure inside the host is `500 InternalServerError` saying no more than that.

## How it is built

One Worker, on [Hono](https://hono.dev), routes each request by the host it asks for. Two kinds of SQLite-backed Durable Object hold everything:

- **`GroupDO`**, one per group, keyed by its DID: its signing and KEM keys, its records (by path), its MST's nodes and its signed head commit; and its spaces as their authority: each space's policy, the group's records there with their op log and the repo's digest (an LtHash set hash, from `@atproto/space`), each space's writer set, and the requests waiting to join. It makes every change one at a time. Blobs will be kept in R2 (`BLOBS`) under `<did>/<cid>`, as Cirrus keeps them, once their routes arrive.
- **`HostDO`**, one for the host: the registry of groups (DID, handle, status, and the head the firehose last carried), handles' uniqueness, the index of who is in which group (for `getActorGroups`), and the firehose, read over hibernating WebSockets.

A commit and its firehose event live in different objects, so the hand-over between them is made safe this way:

1. The group's object keeps a commit and its event in one transaction, the event in an outbox with an increasing id. An alarm is set before the commit is made.
2. It then hands the outbox to `HostDO.ingest`, which, in one transaction, sequences each event whose id is above the last it holds from that group, records the new last id, moves the group's head in the registry, and answers that id. The group's object forgets the events up to it.
3. If the hand-over fails, or the object stops before it finishes, the events are still in the outbox, and the alarm hands them over again within seconds: none is lost. An event handed over twice is skipped by its id: none is sent twice, and each group's events keep their order.

The index of members is fed by the same hand-over: a membership made or deleted puts an entry in the outbox in the transaction that keeps it, which the host applies to the index rather than sequencing, held once by its id like any event. So the index loses no change and holds none twice, in each group's order.

A reader backfilling from a cursor, and every event sequenced after, are each sent in one synchronous run inside `HostDO`, so none falls between them.

Nothing uses the Cache API, Email Workers or anything else [celld](https://github.com/denoland/celld) lacks: only SQLite-backed Durable Objects, alarms, hibernating WebSockets and Durable Object RPC. It hasn't been run on celld yet.

## Roles

Who may do what is read from the group's records alone, as the reference host reads them (`src/rbac.ts`, `src/member-writes.ts`): each role record grants permissions across the group, each space's policy grants roles reading, writing as themselves, and permissions as the group there, and roles add up with no deny. The eleven actions the host's methods ask about (`admit`, `eject`, `role.assign`, `group.configure` and the rest) are each answered by one permission, read with `@atproto/oauth-scopes`. Writing roles and memberships as the group keeps the group whole: a membership admits only someone who asked, with roles the writer may give; changing or removing one takes `canAssign` over every role it touches; no permission is given that the writer doesn't hold; and the last member able to configure the group is never removed. `GroupDO.writeAs(member, space, writes)` is that write path: the host's methods and the tests use it until the authenticated write routes arrive.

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

The integration tests bundle the Worker with Wrangler and run it under Miniflare on the real `workerd`, with [Terrarium](https://github.com/Saeris/terrarium) as its network: an in-process PLC directory, real Cirrus PDSes for the founders, and nothing reaching the internet. A founder's own PDS signs the service auth, the sandbox's directory checks the genesis operation, a group's repo is verified with `@atcute/repo` and, independently, `@atproto/repo`, and each firehose commit is undone with `@atcute/mst` from its own blocks back to the repo before it. Members join, write their confirmations from their own PDS, and are admitted and put out as the group, and every answer is checked against its method's lexicon. A test-only entry (`src/__tests__/flaky-host.ts`) makes the hand-over to the host fail, to test that the alarm hands it over again. On Windows, run Vitest from a path with an upper-case drive letter (`C:/...`).

Neither `wrangler dev` nor a deploy has been tried yet.

## Not yet

- No writes or credentialed reads over XRPC: the public repo's write path and `GroupDO.writeAs` are internal, used by the host's own methods and the tests, until group tokens and OAuth arrive.
- No invites: `requestJoin` under an `invite` policy refuses everyone, and an invite named is never one waiting. No labels or moderation queue, no activity log, no spaces beyond `meta` and `members`, and no syncers told of changes to a writer set.
- Putting someone out (ejecting, or leaving) takes their membership, their place in every writer set and in the index of members; ending their credentials, apps and app passwords comes with those.
- Nothing switches a group off yet: its repo reads answer `RepoDeactivated` while the registry says it is, from the `#account` event a later `deactivateGroup` will send.
- `resolveHandle` resolves only the groups here, not anyone's handle for a signed-in caller as the reference does.
- No blob uploads or reads, switching a group off or deleting it by request (a group half made is the only one deleted), `checkAddress`, rate limits, or pruning of the firehose's history.

## Conformance

cumulus is held to the [Atmosphere Groups spec](https://tangled.org/atmospheregroups.org/spec) itself, not only to the reference host. The standard is the 32 `org.atgrp.*` lexicons the spec repository publishes (and lex.atgrp.org serves). The `fyi.opensocial.*` lexicons atmospheregroups.org also lists are an older naming from the hosted reference deployment, not the standard, and out of scope.

**What is pinned.** `spec/upstream` is the spec repository at one commit, byte for byte: `spec.md`, the 32 lexicons, `examples/records.json` and the licences (the text is CC BY 4.0, the lexicons and examples MIT). `spec/spec.lock.json` records the commit and each file's SHA-256. It is pinned at `6bb0f3a81381722e627432a0d3473cc12e31f0a1`, the commit the site was built from.

**Updating the pin.** `yarn spec:check [ref]` fetches the repository and lists the vendored files that changed between the pin and `ref` (its default branch unless named), changing nothing; it exits 1 when any did. Read each change, then `yarn spec:sync <commit>` rewrites `spec/upstream` and the lock, and the suite says what to look at again. Both take `--repo <url or path>` to read another copy of the repository.

**What the guards catch**, in `src/__tests__/spec`:

1. The lock (`vendored.spec.ts`): any edit to `spec/upstream`, or a file added or removed there, fails until the lock is rewritten by `spec:sync`, so nobody changes the standard by accident.
2. The registers (`coverage.spec.ts`, `claims.spec.ts`, `flows.spec.ts`): a lexicon added upstream fails until it has an entry, and an entry without a lexicon fails; a method marked implemented must be routed by the app and one marked not yet must not be (asked of the app itself), as must each step of the examples the register says cumulus answers already; a claim's quote must still be in `spec.md` under its heading, so a reworded claim fails until it is read again; a verified claim must name a test that exists and runs, and a pending one can't have a test.
3. The drift check (`drift.spec.ts`): cumulus's working copy of each lexicon in `lexicons/` must keep everything the spec's defines. Removing or retyping anything, making an optional thing required (or the reverse), dropping a known value, an error, a ref, a collection or a permission, or changing any constraint either way fails. The additions it allows are listed in `compatible.ts`, and each one the copies make today is named in the test, so a new one is decided, not slipped in. The spec's own example records must be valid under both the spec's lexicons and cumulus's, by Valicon.

Conformance tests are titled by the claim they verify (`spec.one-to-one: There is a one-to-one mapping between groups and DIDs.`), one file per section of the spec, against the host in its sandbox. `conforms.ts` checks an answer or a record against the spec's lexicon rather than cumulus's copy, for the slices to come.

**Reading the registers.** `spec/coverage.ts` has each of the 32 lexicons: its kind, and whether cumulus implements it (and how) or what it needs first. `spec/claims.ts` has each sentence of `spec.md` that binds a host, an app or a member's PDS, quoted exactly; a host's is verified (naming its test) or pending (naming what has to exist first), and `differs` marks where the reference host does otherwise. `spec/flows.ts` has the calls the reference's two example apps make, in order, with what each expects back: the acceptance list for OAuth and spaces.

**Where it stands.** Of the 32 lexicons, 1 is implemented (`org.atgrp.declaration`), 7 are partly (the role, membership and policy records and four permission sets, read by the pure role rules no route calls yet) and 24 not yet: no space type and none of the 11 methods. Of 169 claims, 154 bind the host: 11 are verified and 143 pending; 9 bind apps and 6 members' PDSes; at 9 the reference host differs from the spec. Of the examples' 25 calls, the 3 the host answers today (`resolveHandle`, `describeServer`, its `did.json`) work; the rest wait on OAuth, spaces, joining and invites.

## Credits

- [Cirrus](https://github.com/ascorbic/cirrus) by Matt Kane (MIT): the repo engine, block storage, firehose framing, service auth verification, DID resolution and blob layout are adapted from its `packages/pds`. Each adapted file says what it came from and what changed. See [NOTICE](./NOTICE).
- [`bluesky-social/group-host`](https://github.com/bluesky-social/group-host) (MIT OR Apache-2.0): the behaviour this host follows, and the lexicons under `lexicons/`, copied as they are.
- [`@atproto/space`](https://github.com/bluesky-social/atproto) for a space repo's set hash, and [`@atproto/oauth-scopes`](https://github.com/bluesky-social/atproto) for reading permissions.
- The [Atmosphere Groups spec](https://tangled.org/atmospheregroups.org/spec), © Atmosphere Groups contributors, under `spec/upstream` as it is: its text under [CC BY 4.0](./spec/upstream/LICENSE-CC-BY-4.0.txt), its lexicons and examples under [MIT](./spec/upstream/LICENSE-MIT.txt).
- [atcute](https://tangled.org/did:plc:pljn5qch4tgadongtc7i6qij) for the atproto primitives, and [Valicon](https://github.com/Saeris/valicon) for checking inputs against the lexicons.

## License

Released under the [MIT license](./LICENSE.md) © Drake Costa.
