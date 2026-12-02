# flock

A group host for [Atmosphere Groups](https://tangled.org/atmospheregroups.org/spec) (`org.atgrp`) that runs on Cloudflare Workers and Durable Objects, as [Cirrus](https://github.com/ascorbic/cirrus) is a PDS that runs there. In Atmosphere Groups a group is an atproto account of its own, its own `did:plc` and repo, held by a group host. This host aims to be wire-compatible with Bluesky's reference host, [`bluesky-social/group-host`](https://github.com/bluesky-social/group-host) (v0.9.0): the same routes, lexicons and error names, so the reference's console and clients work against it.

It is early. What exists today is a group's account: making one, its identity, its handle, its public repo and the firehose. Spaces, membership and roles, OAuth, the console's sign-in and everything after them are still to come.

## What it answers

| Route                                                                                        | What it does                                                                                                                                                                                                                               |
| -------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `GET /.well-known/did.json`                                                                  | the host's own `did:web` document: its signing key, and its `#atproto_pds` and `#atgrp` services                                                                                                                                           |
| `GET /.well-known/atproto-did`                                                               | at a group's address, the group's DID                                                                                                                                                                                                      |
| `GET /xrpc/_health`                                                                          | `{ version, commit }`                                                                                                                                                                                                                      |
| `POST org.atgrp.internal.createGroup`                                                        | makes a group for its founder, who calls with service auth from their own PDS: its keys, its `did:plc` published to `PLC_URL` with the host's rotation key, its repo, and its declaration when its meta is public. See [Not yet](#not-yet) |
| `GET com.atproto.server.describeServer`, `com.atproto.identity.resolveHandle`                | as a PDS answers them, for the groups here                                                                                                                                                                                                 |
| `GET com.atproto.repo.describeRepo`, `getRecord`, `listRecords`                              | a group's public repo, read                                                                                                                                                                                                                |
| `GET com.atproto.sync.getRepo`, `getRecord`, `getLatestCommit`, `getRepoStatus`, `listRepos` | a group's repo as a CAR, a record's proof, its head, and every repo here                                                                                                                                                                   |
| `GET com.atproto.sync.subscribeRepos`                                                        | the firehose: `#identity`, `#account` and `#commit` for every group, one sequence, from a cursor or from now                                                                                                                               |

A group's address (one label under `HANDLE_DOMAIN`) answers `/.well-known/` and `/xrpc/` as the host does, and its front page redirects to the group's page in the console. Every answer is open to any origin. A method no route answers is `501 MethodNotImplemented`, and a failure inside the host is `500 InternalServerError` saying no more than that.

## How it is built

One Worker, on [Hono](https://hono.dev), routes each request by the host it asks for. Two kinds of SQLite-backed Durable Object hold everything:

- **`GroupDO`**, one per group, keyed by its DID: its signing and KEM keys, its records (by path), its MST's nodes and its signed head commit. It makes every commit to its repo one at a time. Blobs will be kept in R2 (`BLOBS`) under `<did>/<cid>`, as Cirrus keeps them, once their routes arrive.
- **`HostDO`**, one for the host: the registry of groups (DID, handle, status, and the head the firehose last carried), handles' uniqueness, and the firehose, read over hibernating WebSockets.

A commit and its firehose event live in different objects, so the hand-over between them is made safe this way:

1. The group's object keeps a commit and its event in one transaction, the event in an outbox with an increasing id. An alarm is set before the commit is made.
2. It then hands the outbox to `HostDO.ingest`, which, in one transaction, sequences each event whose id is above the last it holds from that group, records the new last id, moves the group's head in the registry, and answers that id. The group's object forgets the events up to it.
3. If the hand-over fails, or the object stops before it finishes, the events are still in the outbox, and the alarm hands them over again within seconds: none is lost. An event handed over twice is skipped by its id: none is sent twice, and each group's events keep their order.

A reader backfilling from a cursor, and every event sequenced after, are each sent in one synchronous run inside `HostDO`, so none falls between them.

Nothing uses the Cache API, Email Workers or anything else [celld](https://github.com/denoland/celld) lacks: only SQLite-backed Durable Objects, alarms, hibernating WebSockets and Durable Object RPC. It hasn't been run on celld yet.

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

The integration tests bundle the Worker with Wrangler and run it under Miniflare on the real `workerd`, with [Terrarium](https://github.com/Saeris/terrarium) as its network: an in-process PLC directory, real Cirrus PDSes for the founders, and nothing reaching the internet. A founder's own PDS signs the service auth, the sandbox's directory checks the genesis operation, a group's repo is verified with `@atcute/repo`, and each firehose commit is undone with `@atcute/mst` from its own blocks back to the repo before it. On Windows, run Vitest from a path with an upper-case drive letter (`C:/...`).

Neither `wrangler dev` nor a deploy has been tried yet.

## Not yet

- `createGroup` makes the group's account and its declaration, but not its `meta` and `members` spaces, their records, its roles or the founder's membership: so its answer has the group's `did` but not the `meta` and `members` its lexicon requires.
- No writes over XRPC: the write path (create, put, update, delete and batches of them, as signed commits) is internal, used by `createGroup` and the tests, until OAuth arrives.
- `resolveHandle` resolves only the groups here, not anyone's handle for a signed-in caller as the reference does.
- No blob uploads or reads, deactivation, deletion, `checkAddress`, rate limits, or pruning of the firehose's history.

## Credits

- [Cirrus](https://github.com/ascorbic/cirrus) by Matt Kane (MIT): the repo engine, block storage, firehose framing, service auth verification, DID resolution and blob layout are adapted from its `packages/pds`. Each adapted file says what it came from and what changed. See [NOTICE](./NOTICE).
- [`bluesky-social/group-host`](https://github.com/bluesky-social/group-host) (MIT OR Apache-2.0): the behaviour this host follows, and the lexicons under `lexicons/`, copied as they are.
- [atcute](https://tangled.org/did:plc:pljn5qch4tgadongtc7i6qij) for the atproto primitives, and [Valicon](https://github.com/Saeris/valicon) for checking inputs against the lexicons.

## License

Released under the [MIT license](./LICENSE.md) © Drake Costa.
