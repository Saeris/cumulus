# How Cumulus is built

This is for someone about to read or change Cumulus's code: what runs where, what each Durable Object keeps, how a commit reaches the firehose without being lost or sent twice, and how a member's roles decide what they and their apps may do. What the host does is in the [README](../README.md); every route it answers, with who may call it, is in [What the host answers](./api.md); where it stands against the spec is in [Conformance](./conformance.md); how to run the tests is in [Contributing](../CONTRIBUTING.md).

## The Worker and its bindings

One Worker, on [Hono](https://hono.dev), routes each request by the host it asks for (`src/app.ts`). Two kinds of SQLite-backed Durable Object hold everything, bound as `wrangler.jsonc` declares them: `GROUP` (`GroupDO`) and `HOST` (`HostDO`), with an R2 bucket bound as `BLOBS` for files. Its settings are the Worker's variables and secrets, read by `src/config.ts` (the table is in the [README](../README.md#-configuration)).

Nothing uses the Cache API, Email Workers or anything else [celld](https://github.com/denoland/celld) lacks: only SQLite-backed Durable Objects, alarms, hibernating WebSockets and Durable Object RPC. It hasn't been run on celld yet.

## What each Durable Object keeps

- **`GroupDO`**, one per group, keyed by its DID: its signing and KEM keys, its records (by path), its MST's nodes and its signed head commit; and its spaces as their authority: each space's policy and a memberspace's member list, the group's records there with their op log and the repo's digest (an LtHash set hash, from `@atcute/space`), each space's writer set, the writes its spaces took by `publicWrite` alone for a day, and the requests waiting to join; the grants that act as it (each token by its hash, the member who approved it, its scope and DPoP key) and the DPoP proofs and delegation tokens spent; the credentials it issued and revoked, the syncers registered for each space and the word it owes them; its own repo in each invitee's inbox and each other account's space it writes in, beside its own list of the invites it sent (one waiting to each person, with who sent it and when it lapses), and the word it owes each invitee's PDS of its writes there; its moderation queue (each subject, open or resolved, with its tags, and what was done to it, by whom); its activity log, of what was done as it with each grant (the latest 1,000 rows); the PLC operation it signed and handed out that the directory may still take, and when it signed each for a week; and which records reference which of its blobs. It makes every change one at a time, and its alarm withdraws a PLC operation handed out once it is due, takes back the invites that lapsed, hands its outbox over, sends what it owes, and deletes files no record holds. A group's blobs are in R2 (`BLOBS`) under `<did>/<cid>` from their upload, as the reference keeps them on disk, temporary until a record references them and swept after a day.
- **`HostDO`**, one for the host: the registry of groups (DID, handle, status, and the head the firehose last carried; one arriving from another host is in it switched off, holding its handle, and found nowhere until its `#sync`), handles' uniqueness, the index of who is in which group (for `getActorGroups`) and of whom each group has invited (for `getActorInvites`), and the firehose, read over hibernating WebSockets. Beside them, what signing in keeps before any group is named (`src/requests.ts`): each request an app pushed, until a member answers it or five minutes pass, with the DPoP proof and client assertion it came with spent in the same call; each sign-in to the console waiting for the browser to come back, by its `state`; when each person last signed out (the console's cookies are kept nowhere); and other apps' permission sets as resolved, for five minutes.

## From a commit to the firehose

A commit and its firehose event live in different objects, so the hand-over between them is made safe this way:

1. The group's object keeps a commit and its event in one transaction, the event in an outbox with an increasing id. An alarm is set before the commit is made.
2. It then hands the outbox to `HostDO.ingest`, which, in one transaction, sequences each event whose id is above the last it holds from that group, records the new last id, moves the group's head in the registry, and answers that id. The group's object forgets the events up to it.
3. If the hand-over fails, or the object stops before it finishes, the events are still in the outbox, and the alarm hands them over again within seconds: none is lost. An event handed over twice is skipped by its id: none is sent twice, and each group's events keep their order.

The index of members is fed by the same hand-over: a membership made or deleted puts an entry in the outbox in the transaction that keeps it, which the host applies to the index rather than sequencing, held once by its id like any event. So the index loses no change and holds none twice, in each group's order. The index of invites is fed so too, by each invite written or taken back.

A reader backfilling from a cursor, and every event sequenced after, are each sent in one synchronous run inside `HostDO`, so none falls between them.

## Tokens find their group

A token leads to its group without asking anything host-wide: it carries the group's DID and the host's MAC of it, before 32 random bytes, and only the group's object holds its hash. So does an OAuth code and a refresh token: a member's approval leaves its code in the group's object, and the grant it is exchanged for lives there with its tokens' hashes, the client and how it authenticated. A DPoP proof about a group (a token's, a code's or refresh token's, or the one `getGroupAuth` names) has its `jti` spent in that group's object, with any client assertion beside it; one pushing a request, before any group is named, in the host's.

## Roles

Who may do what is read from the group's records alone, as the reference host reads them (`src/rbac.ts`, `src/member-writes.ts`): each role record grants permissions across the group, each space's policy grants roles reading, writing as themselves, and permissions as the group there, and roles add up with no deny. The eleven actions the host's methods ask about (`admit`, `eject`, `role.assign`, `group.configure` and the rest) are each answered by one permission, read with `@atproto/oauth-scopes`. Writing roles and memberships as the group keeps the group whole: a membership admits only someone who asked, with roles the writer may give; changing or removing one takes the union of `canAssign` across all the writer's roles over every role it touches (the reference takes it only across those granting the write); a role's grants, made or changed, likewise; no permission is given that the writer doesn't hold; and the last member able to configure the group is never removed. `GroupDO.writeAs(member, space, writes)` is that write path, which the host's methods use and a token's writes take with the token's scope besides: what a member's app may do as the group is asked of their roles as they are at that write, so a member demoted or put out loses the power at once, and putting someone out ends their tokens and revokes their credentials.

## Where things are

Most files in `src/` open with a comment saying what they do and which part of the reference host they answer as. A few to start from:

| File                                                         | What it holds                                                                                                              |
| ------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------- |
| `src/index.ts`, `src/app.ts`                                 | the Worker's entry and its routes, by the host a request asks for                                                          |
| `src/group-do.ts`, `src/group.ts`                            | a group's Durable Object, and the group it keeps: its account, its spaces and what it holds in them                        |
| `src/host-do.ts`, `src/requests.ts`                          | the host's Durable Object: the registry, the indexes and the firehose, and what signing in keeps before any group is named |
| `src/rbac.ts`, `src/member-writes.ts`                        | what a group's records let each person do, as pure functions, and writing roles and memberships as the group               |
| `src/oauth.ts`, `src/narrow.ts`, `src/console.ts`            | the OAuth authorization server, what an app signed in as a group is given, and signing a person in to the console          |
| `src/spaces.ts`, `src/space-reads.ts`, `src/space-policy.ts` | the group as its spaces' authority and repo host, and the policies it keeps them under                                     |
| `src/migration.ts`, `src/plc.ts`                             | a group leaving or arriving by the standard account migration flow, and its PLC operations                                 |
| `src/absent.ts`                                              | the reference console's methods for what this host doesn't have                                                            |
| `src/repo/`                                                  | the repo engine and block storage, adapted from [Cirrus](https://github.com/ascorbic/cirrus) (see [NOTICE](../NOTICE))     |
