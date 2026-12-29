# Contributing to Cumulus

How to build Cumulus, run its tests and keep its vendored copies of the spec and the reference's examples in step. How the code is laid out is in [the architecture](./docs/architecture.md); what the host answers is in [What the host answers](./docs/api.md); how it is held to the spec is in [Conformance](./docs/conformance.md).

The rules for any change, by a person or a coding agent, are in [`AGENTS.md`](./AGENTS.md): among them, keep a change to what it needs, match the code around it, make tests say why a behaviour matters, and soft-wrap markdown prose, comments and commit messages (one line per paragraph).

## The toolchain

It uses [Vite+](https://viteplus.dev) with Yarn 4, on Node 24 or newer.

```bash
yarn install
yarn vp check        # format, lint and type check
yarn vp test         # unit tests, and the host in a sandbox
yarn test:examples   # the reference's two example apps, end to end (slow, in a browser)
yarn test:all        # both
yarn build           # build it as `cf deploy` does, into .cloudflare/output/
yarn pack --dry-run  # build the package, into dist/, and list what is in it
```

On Windows, run Vitest from a path with an upper-case drive letter (`C:/...`).

The tests that drive a browser need Playwright's Chromium, which `playwright-core` doesn't bring: `yarn playwright-core install --only-shell chromium` installs it.

## How the tests work

The integration tests build the Worker with `cf build` and run it, with the bindings that build has from `cloudflare.config.ts`, under Miniflare on the real `workerd`, with [Terrarium](https://github.com/Saeris/terrarium) as its network: an in-process PLC directory, real PDSes on both of its engines (Cirrus, and the reference `@atproto/pds`), both on the atproto spaces public beta, and nothing reaching the internet. A founder's own PDS signs the service auth, the sandbox's directory checks the genesis operation, a group's repo is verified with `@atcute/repo` and, independently, `@atproto/repo`, and each firehose commit is undone with `@atcute/mst` from its own blocks back to the repo before it. Members join, write their confirmations from their own PDS on either engine, and are admitted, given roles and put out by a steward's app with a group token, as Terrarium's own helpers do it; every answer is checked against its method's lexicon, and every record of the group's own against the spec's. The spaces are read with `@atcute/space-client`'s `SpaceReader`, with delegations from members' PDSes and from the group, each record and commit checked against the group's MAC; `src/__tests__/space-reads.spec.ts` reads each answer with `@atproto/lex-space`'s own (the spaces beta's) as well, and holds the two readers to the same result. An app signs in as a group with atproto's own OAuth client (`@atproto/oauth-client-node`, the spaces beta's, as the reference's `read-a-group` example does), public and confidential, while the member signs in at their own PDS in Playwright's Chromium through Terrarium's `route` and `signIn`.

No test reaches Cloudflare. `cumulus deploy` runs `cf` through one function (`scripts/cf.ts`), which `src/__tests__/deploy.spec.ts` stands in for, with the real Worker as the host deployed; `src/__tests__/deploy-cf.spec.ts` runs the real `cf`, in a checkout of its own, against a Cloudflare played on a port of this machine, and is what fails if a new `cf` does otherwise than the other supposes.

`src/__tests__/package.spec.ts` tests the package and not the source: it packs a copy of the checkout, unpacks it in a project `cumulus init` makes in a temporary directory, with links to only the packages the two `package.json`s name, and builds, dry-runs, checks a deploy of and starts the host from there. A dependency used and not declared, a file not packed, or a command that only works in a checkout fails there. It installs nothing from a registry and leaves this checkout's `dist/` and `.cloudflare/` alone.

A test-only entry (`src/__tests__/flaky-host.ts`) makes the hand-over to the host fail, to test that the alarm hands it over again. Another (`src/__tests__/alarm-host.ts`) runs a group's alarm when a test asks, as `alarm` is not callable over RPC. It also makes a call of a group's object, to the host's object or to R2, fail or wait, and answers a request before its work is done, as if its caller had gone. A test that fails prints, beside its own error, what its sandbox saw go wrong while it ran: the requests refused or failed, and what crashed or wrote to stderr (Terrarium's `evidence`, in `src/__tests__/evidence.ts`).

Most of the suite mounts the host itself (`src/__tests__/sandbox.ts`), with settings of its own. `src/__tests__/worker-host.spec.ts` runs the built bundle as Terrarium runs a group host that is a Worker (`groupHost.worker`, as the [README](./README.md#-getting-started) shows): Vitest's global setup builds the bundle once per run, as `yarn build` does, and Terrarium's own helpers make groups on it with roles and members, join them under each policy, admit and confirm. A group moving between hosts is shown between two such hosts in one sandbox (`groupHost` as a list, from Terrarium 0.9.0), each with keys and storage of its own, driven over the sandbox's network as a migration tool drives a move (`src/__tests__/spec/migration.spec.ts`, with `src/__tests__/moving.ts` as the tool); and between one of them and this suite's own host, whose settings it chooses (`src/__tests__/arrival.spec.ts`).

Cirrus's black-box conformance suite for atproto spaces (`@getcirrus/space-conformance`, as Terrarium runs it against its PDSes) runs against a group's spaces in `src/__tests__/space-conformance.spec.ts`, with an app signed in as the group as its operator and the parties it calls back in the sandbox: each check this host fails is named there with why, and any other must pass.

The conformance tests, one file per section of the spec, are in `src/__tests__/spec`; [Conformance](./docs/conformance.md#what-the-guards-catch) says what they and the registers beside them check. A change to what the host does should leave `spec/claims.ts`, `spec/coverage.ts` and `spec/flows.ts` saying what is true: the suite fails until they do, and until the numbers in `docs/conformance.md` match them.

## Changing a table

`cumulus deploy` gives every request back to the version before when a new one doesn't answer, and that version then runs on what the new one stored. So there is a rule for whoever changes what is stored, which `src/storage.ts` numbers as the storage generation (`STORAGE`): **any code of a generation runs correctly on storage that any other code of the same generation wrote or changed.**

- **Most changes keep the number.** A table, an index or a column that older code doesn't look at, and that takes a row older code writes without it (`NULL`, or a default that is right), is one it runs on.
- **Raise it in the same change** where older code couldn't run on what this leaves: a column renamed or taken out, one that is `NOT NULL` without a default, a new value in a column older code reads, a constraint older code's rows would break, or the same bytes meaning something else. Nobody can go back over that release by `deploy`, so ask first whether the change can be made in two: a release that reads both, and a later one that writes the new.
- Never lower it, and don't raise it for anything else.

`src/__tests__/storage-floor.spec.ts` holds a change to it. It starts this checkout's Worker on storage kept on disk and writes to every table through the host's own methods; stops it, starts the generation's **floor** on the same storage, and has that read it all and write it all again; and then starts this checkout's once more on what the floor left. The floor is the oldest code of the generation: the newest commit, along git's first parents, whose number is another than the commit's before it, so on `main` the merge that raised it (`scripts/storage-floor.ts`). A commit that only moves the line isn't one. Where the checkout's own commit gave the number, or a change not yet committed did, there is no older code to be held to, and the test says so and passes on that alone.

The floor has to be built, so without one named by `CUMULUS_STORAGE_FLOOR` the test is skipped, by name. To run it, in about a minute, build the floor outside the checkout, as CI does:

```bash
git worktree add --detach ../storage-floor "$(node scripts/storage-floor.ts)"
(cd ../storage-floor && yarn install --immutable && yarn build)
CUMULUS_STORAGE_FLOOR="$PWD/../storage-floor" yarn vp test run src/__tests__/storage-floor.spec.ts
git worktree remove --force ../storage-floor
```

Any build the variable names is compared with, whatever git says. The test fails where a table is left empty that it doesn't name with a reason, so a new table needs what writes to it there, beside the others. What it can't see is what no method shows: a value both versions take, and take to mean different things. That is the author's to say.

## The official examples, end to end

The reference host's two example apps, `read-a-group` and `join-a-group`, are kept in `examples/upstream` byte for byte as its repository has them at v0.16.0, under its licence (MIT OR Apache-2.0), locked by `examples/examples.lock.json` (the tag, its commit and each file's SHA-256) as `spec/upstream` is: `yarn examples:check [ref]` says what changed upstream, `yarn examples:sync <tag>` rewrites the copy and the lock, and the suite fails on any other change.

`yarn test:examples` (`e2e/`) runs each `main.ts` as it is, in a Node process of its own, against the built bundle as a Terrarium sandbox's group host (`groupHost.worker`): the example's requests go to the sandbox through `@saeris/terrarium/register` and a control API the test serves, its lexicon code is generated by its own `npm run lex` from the spec's lexicons (and atproto's it names) laid out beside it under `.examples/`, and it runs on Cumulus's own installed packages, with nothing installed for it: the spaces beta's `@atproto/lex`, `lex-space` and `oauth-client-node`, where its `package.json` names the alpha's. Playwright's Chromium opens the link it prints and the person signs in at their own PDS with Terrarium's `signIn`. Each run's output is held to what the example's README says it prints, for groups seeded through the host's own methods (rules, roles, a second member and a waiting request; a group of each join policy, and invites), and each call `spec/flows.ts` lists for it is checked to have been made. These are kept out of `yarn vp test` as they are slow (about a minute together) and drive a browser; `yarn test:all` runs everything.

## The reference console

Cumulus has no console of its own, so in `read-a-group`, **the test stands in for the console** at `CONSOLE_URL` (`e2e/harness.ts`, `consoleStandIn`): it sends `/console/*` and `/oauth-client-metadata.json` on to the host, as the reference's console does, so the admin signs in to the host at their own PDS through the console's address; and where the console would show its approval page, it approves the app's request for the group the app named by the host's own `getAuthorization` and `approveAuthorization` with the admin's cookie, and sends the browser back to the app. No page is drawn and no button pressed.

With a build of the reference's console named by `CUMULUS_GROUP_CONSOLE` (its `web/build`, as Terrarium's own tests take `TERRARIUM_GROUP_CONSOLE`), `read-a-group` is also run through the real console's pages, with Terrarium's `signInAsGroup`, and a plain member opens their group's page in it (`src/__tests__/console-pages.spec.ts`), which asks the reference's own methods of every member (the methods the console asks are held there without it too); and an admin gives the group an avatar on its settings page and saves its profile there, the avatar kept and drawn, and opens the group's apps page, which draws the grants acting as the group and what they did, and revokes an app there.

To build the console, check out the reference at v0.16.0 outside this repository and build it as its Dockerfile does, then name its `web/build` (with `web/package.json` beside it, so Node loads it as ES modules):

```bash
git clone --depth 1 --branch v0.16.0 https://github.com/bluesky-social/group-host.git
cd group-host/web && npm ci && npm run build
```

Keep it outside the checkout: Vitest, the type check and the linter would otherwise take it for Cumulus's own.

## Following the reference host

Cumulus follows the reference host's latest release. To move to a new one:

1. **Find it.** `git ls-remote --tags https://github.com/bluesky-social/group-host` lists the releases; `examples/examples.lock.json` names the one followed now. Nothing checks this by itself yet.
2. **Read what changed**, in a clone of it: its `CHANGELOG.md`, then `git log -p <old>..<new> -- crates lexicons web`, a commit at a time. Each is something to match, something Cumulus does already, or something that doesn't apply; what won't be matched goes in [Conformance](./docs/conformance.md), with why.
3. **Move the version.** `yarn examples:sync <tag>` for the example apps; each lexicon Cumulus has under `lexicons/org/atgrp` copied from the tag, byte for byte, but `internal/defs.json`, whose own addition is kept; then every other place that names it: `git grep -nF <old>` finds them (CI's console build and its cache key, this file, `NOTICE`, the README, Conformance, `vendored.spec.ts`). A "from v…" says when the reference began something, and stays.
4. **Ask the reference itself.** Build it at the tag (`cargo build --release -p group-host`; to run in a Terrarium sandbox it needs the two small patches Terrarium's `engines/group-host` keeps, for the proxy and its certificate authority, and starts by the wrapper there). Add what the release changed that a client can tell to `src/__tests__/reference.spec.ts`, which asks it of Cumulus always and of the reference where its command is given, holding both to one answer:

   ```bash
   CUMULUS_REFERENCE_HOST='["wsl","-e","/path/to/group-host/target/release/terrarium-group-host"]' yarn vp test run src/__tests__/reference.spec.ts
   ```

5. **Run everything**, with its console built at the tag, as above, and `yarn test:all`.

## CI

Each push to `main` and each pull request runs everything on GitHub's Ubuntu runners (`.github/workflows/ci.yml`): `vp check`, `yarn build` and a dry run of deploying it, the package built and listed, then `yarn test:all` with the reference's console and the oldest code of the storage generation, so no test is skipped, in about five minutes. The latter is found in git's history, which is why all of it is fetched, checked out beside the checkout, and installed and built by its own lockfile ([Changing a table](#changing-a-table)). What a Terrarium sandbox needed there, for anyone running one in CI: Playwright's Chromium installed with its system libraries (`yarn playwright-core install --with-deps --only-shell chromium`); a distribution with glibc 2.33 or newer, which the reference PDS's `better-sqlite3` prebuild and the type-aware linter in `vp check` need (Ubuntu 24.04 has it, 20.04 hasn't); `npm` on the path, for the examples' own `npm run lex`; and no secrets. The console is built as the reference's Dockerfile builds it (`npm ci` and `npm run build` in `web/` at v0.16.0, a few seconds), outside the checkout, and kept by its tag: `CUMULUS_GROUP_CONSOLE` names its `web/build`. The sandboxes keep nothing on disk, so a failed run keeps Vitest's JUnit report (`test-report`), each failure with its output and its sandbox's evidence.

## Keeping the spec in step

`spec/upstream` is the spec repository at one commit, locked by `spec/spec.lock.json`. `yarn spec:check [ref]` lists what changed upstream, and `yarn spec:sync <commit>` rewrites the copy and the lock; [Conformance](./docs/conformance.md#what-is-pinned) says how to read a change before taking it.

## The package

`@saeris/cumulus` is what a host's own project installs ([Deploying](./docs/deploying.md#from-npm-in-a-project-of-your-own)). `vp pack` builds it into `dist/`, by `pack` in `vite.config.ts`, and packing it does that first (`prepack`). What the Worker and the command import when they run belongs in `dependencies`. `cf` and `wrangler` are `peerDependencies`, as the project has them itself, and `cumulus init` writes the same ranges into a new project's `devDependencies`: move a range when this repository moves to a version that needs it. In this repository `yarn cumulus` runs the command from its source, not from `dist/`.

## Releases

[Bumpy](https://bumpy.varlock.dev) versions and publishes `@saeris/cumulus`. A pull request that changes what an operator or an app gets carries a bump file in `.bumpy/` (`yarn bumpy add`, or by hand: `.bumpy/README.md` says how), and the `Release Plan` check says on the pull request what it would release. One that changes none of that carries an empty one (`yarn bumpy add --empty`), without which the check fails. On `main`, `.github/workflows/release.yml` keeps one pull request open that takes every bump file there into the version and `CHANGELOG.md`, and merging that one publishes the version to npm: from the `publish` environment, by npm's trusted publishing, so no token is kept anywhere. Bump files gather on `main` until then, so a release is usually several changes. The tests read the version from `package.json`, as the host and the command do, so that pull request's own run passes.
