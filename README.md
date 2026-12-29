<div align="center">

# ☁️ Cumulus

[![CI status][ci_badge]][ci]

A group host for [Atmosphere Groups][spec] that runs on Cloudflare Workers and Durable Objects

</div>

---

In [Atmosphere Groups][spec] (`org.atgrp`), a group is an atproto account of its own, with its own `did:plc` and repo, held by a **group host**: the server that is the group's PDS, the authority for its spaces (sets of records, each under a policy saying who may read and write there), its OAuth server, where an app signs in as the group, and its moderation service. Cumulus is a group host on Cloudflare Workers and Durable Objects, as [Cirrus][cirrus] is a PDS that runs there. It aims to be wire-compatible with Bluesky's reference host, [`bluesky-social/group-host`][group-host]: the same routes, lexicons and error names, so the reference's console and clients work against it.

It is for you if you want to run groups on Cloudflare, or to test an app built for Atmosphere Groups against a second host beside the reference.

## 🚦 Status

It is early.

**What is tested, and how.** What Cumulus does is tested in a sandbox, never on the network: the built Worker runs under Miniflare on the real `workerd`, with [Terrarium][terrarium] as its network, a PLC directory in the same process and real PDSes on two engines (Cirrus and the reference `@atproto/pds`), and nothing reaching the internet. The suite makes groups, joins and writes in them as members' apps do, reads them as any reader does, runs the reference host's two example apps end to end as they are, and draws the reference's console against it; it holds the host to the spec's lexicons and to a register of every sentence in the spec that binds a host (see [Compatibility](#-compatibility)). CI runs all of it on each push to `main` and each pull request.

**What has never been done.** Cumulus has not been deployed, nor has a group been made on it under `cf dev`, where it has only been seen to start and answer for itself, nor has it run on [celld][celld], nor against the real PLC directory, relays or anyone's real PDS. The only way it has been tested is as a sandbox's group host, which [Getting started](#-getting-started) shows.

> [!NOTE]
>
> A "Deploy to Cloudflare" button will come here once the host has been deployed and run for real.

## 🚀 Getting started

You need Node 24 or newer and Yarn 4. Build the Worker as `cf deploy` would, without deploying it:

```bash
git clone https://github.com/Saeris/cumulus.git
cd cumulus
yarn install
yarn build   # cf build, into .cloudflare/output/
```

To try it, run that bundle as the group host of a [Terrarium][terrarium] sandbox (`@saeris/terrarium` 0.15.0 is what the tests use; Worker group hosts are taken from 0.8.0). Terrarium runs it under Miniflare at `https://groups.terrarium.test`, its groups' handles under `.groups.test`, gives it the reference host's settings by their names, and makes its two keys once, keeping them with the sandbox's state:

```ts
import { createTerrarium } from "@saeris/terrarium";

const terrarium = await createTerrarium({
  groupHost: {
    worker: {
      script:
        "path/to/cumulus/.cloudflare/output/v1/workers/default/bundle/index.js",
      compatibilityDate: "2026-09-01",
      durableObjects: { GROUP: "GroupDO", HOST: "HostDO" },
      r2Buckets: ["BLOBS"],
      secrets: ["PLC_ROTATION_KEY", "SIGNING_KEY"]
    },
    console: ["node", "path/to/group-host/web/build"] // optional: the reference's console
  }
});

await terrarium.createAccount({ name: "alice" });
await terrarium.createAccount({ name: "bob" });

const club = await terrarium.createGroup({
  name: "club", // club.groups.test
  founder: "alice", // its first admin
  joinPolicy: "approval", // or "open", or "invite"
  members: { bob: [] } // bob asks to join, and is let in
});

await terrarium.confirmMembership("club", "bob"); // bob's own side, as his app writes it
await terrarium.dispose();
```

Terrarium's helpers do what members' apps do, over the network: service auth from each person's own PDS, and a group token from the host for writing roles and memberships as the group. From there, point your app at the sandbox, as [Terrarium's README][terrarium] shows, and call the host as it would ([What the host answers](./docs/api.md) lists every method). With the reference's console (v0.16.0, built as [Contributing](./CONTRIBUTING.md#the-reference-console) shows) as its approval page, an app can sign in as a group through the console's pages, as Terrarium's `signInAsGroup` does.

This is what Cumulus's own tests do (`src/__tests__/worker-host.spec.ts`). Terrarium's own Atmosphere Groups suite passes against it too, an app signing in as a group through the console's own pages among it; [Conformance](./docs/conformance.md) says where the two hosts differ.

> [!WARNING]
>
> A deploy has not been tried yet. [Deploying a host for one group](./docs/deploying.md) goes through one step by step, with what can't be undone and how to check each, from settings that have only been through a dry run and started under `cf dev`. `yarn cumulus keys new` makes a host's keys, `yarn cumulus deploy` puts it up and checks that it answers, going back to the version before where a later one doesn't, and `yarn cumulus status` says what it runs: tested against a stand-in for Cloudflare alone. `@saeris/cumulus` is a package that a small project of your own installs and updates, which `cumulus init` makes: it is on npm from 0.1.0, its first release, it is built and tested as one, and a project has been made, installed and built from the registry's copy, on one machine. A checkout does the same.

## 🎛 Configuration

The variables are named as the reference host names them.

| Variable                               | Default                           | What it is                                                                                                                                                                                                                                                                                 |
| -------------------------------------- | --------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `PUBLIC_URL`                           | none: required                    | the host's origin                                                                                                                                                                                                                                                                          |
| `SERVICE_DID`                          | `did:web:` of `PUBLIC_URL`'s host | the host's own DID                                                                                                                                                                                                                                                                         |
| `PLC_URL`                              | `https://plc.directory`           | where groups' identities are published                                                                                                                                                                                                                                                     |
| `HANDLE_DOMAIN`                        | `.test`                           | the domain groups' handles are under, with its leading dot; not set where `SINGLE_GROUP` is on, which it would contradict                                                                                                                                                                  |
| `RESERVED_ADDRESSES`                   | none                              | comma-separated labels under `HANDLE_DOMAIN` the deployment uses for something else (`www,pds,plc`), in any case, which no new group may take, started here or arriving; a group that has one keeps it. It holds nothing back where `SINGLE_GROUP` is on, whose group is under no domain   |
| `SINGLE_GROUP`                         | `false`                           | whether this host holds one group at most, named by the host's own name (`true` or `on`), or as many as come, each under `HANDLE_DOMAIN` (`false` or `off`): see [One group to a host](#-managing-a-host)                                                                                  |
| `CONSOLE_URL`                          | `PUBLIC_URL`                      | the console: where a group's front page redirects and `/oauth/authorize` sends the browser to approve, and the origin of the host's OAuth client id (`/oauth-client-metadata.json`), its sign-in callback and its cookies, which the console sends on to the host. An origin, with no path |
| `INVITE_REQUIRED`                      | `true`                            | whether this host starts groups only for its founders (`true` or `on`), or for anyone (`false` or `off`), and takes in groups arriving from another host likewise                                                                                                                          |
| `GROUP_FOUNDERS`                       | none                              | comma-separated DIDs of founders by this setting, beside those admitted: only where an invite is required                                                                                                                                                                                  |
| `FOUNDER_ISSUERS`                      | none                              | comma-separated DIDs of apps whose signed admission (`redeemAdmission`) makes someone a founder                                                                                                                                                                                            |
| `PDS_CRAWLERS`                         | none                              | comma-separated relays asked to crawl the host, every 20 minutes                                                                                                                                                                                                                           |
| `HOST_ADMINS`                          | nobody                            | comma-separated DIDs of who runs the host: who may take a group's account down and put it back (`com.atproto.admin.updateSubjectStatus`)                                                                                                                                                   |
| `PLC_ROTATION_KEY` (secret)            | none: required                    | the K256 key that signs every group's PLC operations, as hex                                                                                                                                                                                                                               |
| `PLC_ROTATION_KEY_PREVIOUS` (secret)   | none                              | the one before it, which signs for the groups that list it still, while it is changed: see [Keys](./docs/keys.md#changing-the-hosts-rotation-key)                                                                                                                                          |
| `SIGNING_KEY` (secret)                 | none: required                    | the K256 key of the host's `did:web` document, as hex                                                                                                                                                                                                                                      |
| `KEY_ENCRYPTION_KEY` (secret)          | none                              | the AES-256 key each group's own private keys are stored sealed under, as hex, or `off`: see [Keys](./docs/keys.md)                                                                                                                                                                        |
| `KEY_ENCRYPTION_KEY_PREVIOUS` (secret) | none                              | the one they were sealed under before, still read, while it is changed                                                                                                                                                                                                                     |

`PLC_ROTATION_KEY` and `SIGNING_KEY` are each a secp256k1 private key as 64 hex digits, and `KEY_ENCRYPTION_KEY` 64 random ones. Under Terrarium, the sandbox sets all of these but `KEY_ENCRYPTION_KEY` and the two previous keys.

## 🛠 Managing a host

**Who may start a group.** As the reference host does, this host starts groups only for its founders unless `INVITE_REQUIRED` is `false`. Its operators (`HOST_ADMINS`) and those `GROUP_FOUNDERS` names always are; anyone else becomes one by redeeming an invite code an operator made, which the console asks for, by an operator adding them, or by an app `FOUNDER_ISSUERS` names vouching for them. A founder calls `org.atgrp.internal.createGroup` with service auth from their own PDS or through the console, and becomes the group's first admin. The same founders decide which groups arriving from another host it takes in. See [Starting groups](./docs/api.md#starting-groups) for the methods.

**One group to a host.** A host serves as many groups as come unless `SINGLE_GROUP` is on, as an organisation might deploy a Worker of its own for its own group, as a person deploys a PDS of their own. Then it holds one group at most, whose handle is the host's own name (the name in `PUBLIC_URL`), not a name under `HANDLE_DOMAIN`, which is left unset. Who may start that group is decided as above; a second, by any way of starting one or arriving from another host, is refused `GroupLimitReached` while the first is there, whether it is switched off, taken down or has moved away, until it is deleted. The reference's console can't start that group, as its form asks for a name under a domain the host offers and this host offers none: a founder starts it with `createGroup` by service auth from their own PDS. Turned on over a host that holds groups already, it deletes and hides nothing: those keep their handles, and no other group starts. See [Starting groups](./docs/api.md#starting-groups).

**Host administrators.** `HOST_ADMINS` names who runs the host. They may take a group's account down and put it back (`com.atproto.admin.updateSubjectStatus`, or the reference's `takeDownGroup` and `restoreGroup`), as a PDS's operators take down an account: a group taken down answers `RepoTakendown`, says so on the firehose, and every session acting as it ends until it is put back. They act on the account alone: content in a group's spaces is the group's own moderation to take out.

**Groups' keys.** Each group's signing key and KEM key are made by the host and stored in the group's Durable Object, as they are unless `KEY_ENCRYPTION_KEY` is set. With it they are stored sealed under it, so whoever reads the stored data alone can't sign as a group; and a host that loses it loses its groups' keys. Groups whose keys got out or were lost can be given new ones. [Keys](./docs/keys.md) says how to turn sealing on, change its key, check it and turn it off again, what to keep a copy of, and how to give groups new keys: read it before setting one. An operator does each with `yarn cumulus`, whose `--help` lists its commands.

**The host's rotation key.** `PLC_ROTATION_KEY` signs every change to a group's identity, and the console's sessions rest on it, so whoever else has it can take the groups and sign in as anyone. Where it may have got out, another can be put in its place in every group: [Changing the host's rotation key](./docs/keys.md#changing-the-hosts-rotation-key).

**Moderation** is each group's own: its labels, which it writes beside what they label, and reports and appeals, which open subjects in a queue the host keeps privately, read and resolved by members whose roles hold `mod.read` and `mod.resolve`. See [Features](#-features) for what is missing.

**Moving a group between hosts** uses atproto's standard account migration flow, as the spec has it: the old host's half is answered to a session as the group, the new host's to the session its `createAccount` gives the group arriving. A group can leave this host for another and arrive here from another, its spaces with it. See [Moving a group between hosts](./docs/api.md#moving-a-group-between-hosts) for every step, and [Known gaps](./docs/conformance.md#known-gaps) for what doesn't move.

**The console.** Cumulus has no console of its own: it works with the reference host's console, a separate web app at `CONSOLE_URL`, where people sign in at their own PDS, approve apps, and run their groups. The host answers the console's sign-in (`/console/*`) and the methods it asks as it draws its pages, those for what this host doesn't have answering what is true here. Some of its pages can't do everything here yet: it suggests nobody as someone types a handle, and shows no app logos.

**Relays.** `PDS_CRAWLERS` names relays the host asks to crawl it, every 20 minutes, as its groups' public repos are on its firehose (`com.atproto.sync.subscribeRepos`).

## ✨ Features

What a group on this host can do today, with what it can't yet beside each. Every route, with who may call it, is in [What the host answers](./docs/api.md).

- **An account of its own**: its identity, its handle under `HANDLE_DOMAIN` (or the host's own name, on a host that holds one group), its public repo, and the firehose; and recovery keys on its `did:plc`, which its stewards hold and rank above the host's, so they can [take the group back](./docs/keys.md#recovery-keys) from a host that fails or turns on them. _Not yet_: a handle on a domain of the group's own, or a new handle at all.
- **Spaces**: its `meta` and `members` spaces and any others it makes, with their policies, roles and memberships; and spaces under atproto's own policies beside the group's, which is how a group keeps an inbox. _Not yet_: atproto's `managedspace` policy.
- **Members and roles**: joining (at once, by a request a member admits, or by invite, as the group's join policy says) and leaving; roles read from the group's own records, so what someone may do changes the moment their roles do.
- **Invites**, which the group writes in each invitee's own inbox, at their PDS, which it tells, and which admit them whatever the join policy.
- **Apps signing in as the group**: the host is each group's OAuth authorization server, where an app signs in as the group with what the approving member's roles allow, and an OAuth client of each person's own PDS, signing them in to approve. Members also get group tokens (`getGroupAuth`), the reference's own grant. Bluesky's apps keep their preferences for the group here. _Not yet_: app passwords and MCP.
- **Writing as the group** in its spaces and its public repo, files included, each write asked again of the approving member's current roles.
- **Being read**: the group as its spaces' authority and repo host, giving credentials and answering reads with a MAC, and telling registered syncers of changes; and a whole space listed at once, every writer's records, but for what the group has taken down.
- **Moderation**: the group's labels, written beside what they label, reports and appeals, and the queue between them, which the host keeps privately; and forgetting someone who asks it of the group, the history of what was done to them included. _Not yet_: rate limits on reports and appeals, the reference's methods for a labeler's definitions and for reviewing a reported record.
- **Moving between hosts** by the standard account migration flow. _Not yet_: a handle under its old host's domain moving with it, moving back to a host it left, a `did:web` group arriving, and an archive over 30 MiB.
- **Switching off and on**, as a PDS switches off an account that has moved, and **being taken down** by those who run the host. _Not yet_: deleting a group by request.

Nor are there yet rate limits on the host's methods, or pruning of the firehose's history. The full list, with what each gap means for the console and for readers, is in [Known gaps](./docs/conformance.md#known-gaps).

## 🧭 Compatibility

Cumulus is held to the [Atmosphere Groups spec][spec] itself, not only to the reference host: the spec repository is vendored at a pinned commit, its 32 `org.atgrp.*` lexicons are the standard, and a register quotes every sentence of the spec that binds a host, an app or a member's PDS, each of the host's verified by a test or saying what it waits on. Toward [Bluesky's reference host][group-host] it keeps the same routes, lexicons and error names: its lexicons and example apps are the reference's v0.16.0, as is the console its tests draw. Where it differs from either, and where it stands claim by claim, is in [Conformance](./docs/conformance.md).

## 📚 Documentation

- [What the host answers](./docs/api.md): every route and method, who may call it, and what it does.
- [Architecture](./docs/architecture.md): the Worker, its Durable Objects, the firehose's hand-over and roles, for anyone reading or changing the code.
- [Deploying a host for one group](./docs/deploying.md): from the settings to a group, what can't be undone, and copies, upgrades and going back.
- [Deploying from a repository](./docs/deploying-from-a-repository.md): having a push deploy the host, new releases as pull requests, and a host with changes of your own.
- [Keys](./docs/keys.md): the `cumulus` command, sealing groups' keys, changing the key they are sealed under, turning it off again, giving groups new keys, and changing the host's own.
- [Conformance](./docs/conformance.md): where it stands against the spec and the reference host, how that is checked, and the known gaps.
- [Contributing](./CONTRIBUTING.md): the toolchain, the tests and what they need, and keeping the vendored spec and examples in step.

## 🤝 Contributing

The project uses [Vite+][viteplus] with Yarn 4.

```bash
yarn install
yarn vp check        # format, lint and type check
yarn vp test         # unit tests, and the host in a sandbox
yarn test:all        # those, and the reference's example apps end to end
```

[`CONTRIBUTING.md`](./CONTRIBUTING.md) says what the tests need (a browser, and optionally the reference's console) and how they work, and [`AGENTS.md`](./AGENTS.md) holds the rules for any change.

## 📣 Acknowledgements

- [Cirrus][cirrus] by Matt Kane (MIT): the repo engine, block storage, firehose framing, service auth verification, DID resolution and blob layout are adapted from its `packages/pds`. Each adapted file says what it came from and what changed. See [NOTICE](./NOTICE).
- [`bluesky-social/group-host`][group-host] (MIT OR Apache-2.0): the behaviour this host follows, and the lexicons under `lexicons/`, copied as they are at v0.16.0 but for `org.atgrp.internal.defs`, where a member's view says whether they have confirmed; beside those of atproto's own (MIT OR Apache-2.0) the reference doesn't copy, as [`bluesky-social/atproto`][atproto] has them at `494f852`: `com.atproto.admin.updateSubjectStatus` and `getSubjectStatus`; `com.atproto.server.createAccount`, `getServiceAuth`, `checkAccountStatus`, `deactivateAccount` and `activateAccount`; `com.atproto.repo.importRepo` and `listMissingBlobs`; `com.atproto.identity.getRecommendedDidCredentials`, `requestPlcOperationSignature`, `signPlcOperation` and `submitPlcOperation`; `com.atproto.space.exportSpaceMeta`, `importSpaceMeta`, `importRepo`, `listSpaces` and `removeWriter`; and `com.atproto.memberspace.putMembers`, `removeMembers`, `listMembers`, `member` and `defs`, beside the space, repo and sync methods' copied from there before.
- [`@atproto/oauth-scopes`][atproto] for reading permissions.
- [`@getcirrus/oauth-provider`][cirrus] by Matt Kane (MIT), for resolving other apps' permission sets over DNS-over-HTTPS, their records' proofs checked.
- The [Atmosphere Groups spec][spec], © Atmosphere Groups contributors, under `spec/upstream` as it is: its text under [CC BY 4.0](./spec/upstream/LICENSE-CC-BY-4.0.txt), its lexicons and examples under [MIT](./spec/upstream/LICENSE-MIT.txt).
- [atcute][atcute] for the atproto primitives, among them `@atcute/space` for a space repo's set hash, its credentials and delegation tokens, the requests they sign, the KEM and the MACs, and its STAR archives; and [Valicon][valicon] for checking inputs against the lexicons.

## 🥂 License

Released under the [MIT license][license] © [Drake Costa][personal-website].

[ci_badge]: https://github.com/Saeris/cumulus/actions/workflows/ci.yml/badge.svg
[ci]: https://github.com/Saeris/cumulus/actions/workflows/ci.yml
[spec]: https://tangled.org/atmospheregroups.org/spec
[group-host]: https://github.com/bluesky-social/group-host
[atproto]: https://github.com/bluesky-social/atproto
[cirrus]: https://github.com/ascorbic/cirrus
[terrarium]: https://github.com/Saeris/terrarium
[celld]: https://github.com/denoland/celld
[atcute]: https://tangled.org/did:plc:pljn5qch4tgadongtc7i6qij
[valicon]: https://github.com/Saeris/valicon
[viteplus]: https://viteplus.dev
[license]: ./LICENSE.md
[personal-website]: https://saeris.gg
