# Deploying from a repository

How to have Cloudflare deploy your host whenever you push to its repository, and how new releases of Cumulus reach it as pull requests you merge. It goes on from [Deploying a host for one group](./deploying.md), for a project of your own that has `@saeris/cumulus` from npm, on GitHub. What deploys it is [Workers Builds](https://developers.cloudflare.com/workers/ci-cd/builds/), which is Cloudflare's; [GitHub Actions](#from-github-actions-instead) can do the same.

> [!WARNING]
>
> Nobody has done this yet, and `@saeris/cumulus` is not published yet, so nobody can today. What is said here of Cloudflare and GitHub is from their documentation, read in December 2026, and where that says nothing, so does this page. What Cumulus's own commands do in a build has been run on one machine, with the real `cf` against a Cloudflare played there, and the changed host below has been built and run in a sandbox. No repository has been connected, no build has run at Cloudflare, and neither the Dependabot file nor the workflow has run at GitHub.

## Before you connect it

**1. Deploy by hand first, to the end.** Go through [Deploying](./deploying.md#setting-it-up) until `yarn cumulus deploy --secrets cumulus.secrets.json` says `deployed`, and your keys are in your password manager. A first deploy needs the keys, and someone to look at what it says. No later one does: the host keeps the secrets it has, so no build is ever given them.

**2. Say which account it is**, as `accountId` in `cumulus.deployment.ts` (`yarn cf accounts list`). A build has nobody to ask, and `cf` gives up where its token reaches more than one account and nothing names one.

**3. See that `package.json` says which Yarn it is**, as `packageManager`. `cumulus init` writes it, with the version of the Yarn that ran it. In a project made by npm, or by hand, it isn't there: add it, with the version `yarn --version` prints, as `"packageManager": "yarn@<version>"`. Without it, a build uses whichever Yarn its image has that month, and `yarn install --immutable` stops where another version would write `yarn.lock` differently.

**4. Commit all of it**: the six files `cumulus init` wrote and `yarn.lock`, and `cumulus.deployment.ts` above all, as a build without it would be of another Worker, at no address. `cumulus deploy` refuses to start without it. Nothing in it is secret, and `cumulus deploy` refuses it where one of the host's keys is among its variables. In a public repository anyone can read what it does hold: the host's name, the Worker's and the bucket's, the account's id, and the DIDs of the founders and operators.

_To check:_

```bash
git status --short
git ls-files
yarn cumulus status
```

The first prints nothing. The second lists `cumulus.deployment.ts` and `yarn.lock`, and not `cumulus.secrets.json`. The third says which commit the host runs: the one you deployed, before these.

**5. Decide who may push to `main`.** From here on that is who runs the host. The code they push has the host's keys once it is deployed, and with them [every group's identity](./keys.md#changing-the-hosts-rotation-key). Protect the branch at GitHub, so that every change to it goes through a pull request, and have everyone with access use two-factor authentication.

## Connecting it

In Cloudflare's dashboard, under **Workers & Pages**, open the Worker your settings name, then **Settings**, **Builds**, **Connect**, and choose the repository. GitHub asks you to install Cloudflare's app: give it this repository only. Then fill in:

| Setting         | Value                             | What it is for                                                                                                                                  |
| --------------- | --------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------- |
| Git branch      | `main`                            | the one branch a push to deploys                                                                                                                |
| Build command   | `yarn install --immutable`        | installs what `yarn.lock` says and nothing else, and stops where that and `package.json` disagree. The host itself is built by the next command |
| Deploy command  | `yarn cumulus deploy`             | builds the host, deploys it, asks it whether it runs, and goes back where it doesn't                                                            |
| Preview builds  | off                               | see below                                                                                                                                       |
| Root directory  | empty, or the project's directory | where both commands run: needed only where the project isn't at the top of the repository                                                       |
| Build variables | `SKIP_DEPENDENCY_INSTALL` = `1`   | the image otherwise installs by itself first, in its own way                                                                                    |
|                 | `NODE_VERSION` = `24`             | what Cumulus needs at least. The image has 24 by default today, and this keeps it there                                                         |
| API token       | the one Cloudflare offers to make | see below                                                                                                                                       |

**Why `yarn cumulus deploy`, and not `cf deploy`.** `cf deploy` is done once Cloudflare has the new version, whether or not the host starts with it. With nobody watching, that isn't enough: `cumulus deploy` ends well only when the host itself, at its own address, says that it is the build just made, and otherwise puts the version before back. It also makes no bucket after the first time, so a mistyped name is an error and not an empty bucket.

**Why preview builds are off.** The setting is **Enable Preview Builds**, under **Branch control**. With it on, every push to any other branch makes a [Preview](https://developers.cloudflare.com/workers/previews/): a second copy of the Worker, built from code nobody has merged. It would not be a separate host. Cumulus names its own Worker where it says which Durable Objects it uses, and with `cf` a preview of that [is given the live ones](https://developers.cloudflare.com/workers/previews/resources/#use-cf-configuration), your groups; its bucket is the live bucket, by name; and its `PUBLIC_URL` is the live host's, so it would answer as the same identity. It wouldn't have the host's secrets, which previews don't inherit, and without them the host answers every request with an error. That is all that would stand between an unmerged branch and your groups, so never give previews the secrets.

**The token.** Cloudflare makes one for builds, which may read the account's settings, edit its Workers, KV and R2, and edit Workers routes in every zone of the account. By Cloudflare's list of what each thing needs, that is enough: a later `cumulus deploy` asks only about the Worker, its versions and its own address, and never about zones, DNS records or buckets, as a first one does. If a build says it isn't, choose a token of your own under the same setting, made under **My Profile**, **API Tokens**, as builds take only a user's tokens so far. It needs Account Settings (read) and Workers Scripts (edit) for the account, Workers Routes (edit) for the domain's zone, and User Details and Memberships (read). That is also how to give builds less than Cloudflare's own does. Neither has been tried.

_To check:_ Push something that changes nothing, and see it through:

```bash
git commit --allow-empty -m "Deploy from the repository" && git push
```

The build is listed at the bottom of the Worker's **Deployments**, under **View build history**, and as a check on the commit at GitHub. Its log ends in the report `cumulus deploy` prints, with `"outcome": "deployed"`. Then, on your machine:

```bash
yarn cumulus status
```

It says `done`: the host runs the commit you just pushed. If `commit` is `null` under `host`, the build had no git to ask for it, and whether it does is not something Cloudflare's pages say. The deploy was checked all the same, by the build's own stamp, but `status` will then never say `done`; go by the `build` in the log and in `_health` instead.

Read the settings back too. `<name>` is the Worker's, and `<id>` is the `id` the first command gives:

```bash
yarn cf workers get <name>
yarn cf builds workers get <id>
```

`previews_enabled` is `false`, and `deploy_command` is yours.

## What a push does

A push to `main` builds and deploys, whatever it changed, a README included; **Build watch paths** can leave some files out. A pull request does nothing until it is merged. Each build ends in one of these ways, and is green only for the first: `cumulus deploy` exits 0 when it is `deployed`, and 1 otherwise.

| The log ends in                      | What serves                                                                                                                                                                                                       | What to do                                                                                                                                                                                                                                                    |
| ------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `"outcome": "deployed"`              | what you pushed: the host said so itself                                                                                                                                                                          | Nothing.                                                                                                                                                                                                                                                      |
| `"outcome": "rolled-back"`           | the version before, and the host answers as it did. For about two minutes the new one had every request                                                                                                           | Read `why`. `main` now has something that doesn't run: revert it, or fix it, by another pull request. The next push deploys all of `main` again.                                                                                                              |
| `"outcome": "failed"`                | whatever `why` says at its end: `version … serves as before`, or `The new version still serves`, or that the version before was put back but doesn't answer as it did, or that `another deploy went up meanwhile` | The first is no hurry. The next two are: the host may be down. The second is what a release of a new [storage generation](#when-it-goes-wrong) can end with. `yarn cumulus status` says whether it answers. For the last, look at how the other deploy ended. |
| a sentence, and no report            | the version before: it stopped before anything was changed                                                                                                                                                        | Do what it says: the settings are refused, the build failed, or Cloudflare couldn't be asked.                                                                                                                                                                 |
| a line for a step, as it was cut off | not known: a build that is cancelled, or stopped by Cloudflare after 20 minutes, may have deployed the new version and not yet looked at it. Where the last line is `uploading: uploaded, …`, it has              | `yarn cumulus status`, and if it isn't what you pushed, or doesn't answer, retry the build or [go back](./deploying.md#upgrading). Never cancel a build that is deploying.                                                                                    |

The log has a line for each step as it ends, such as `uploading: uploaded, and given every request`, and then the report, which has the same under `steps`. After that line it is quiet while the host is asked. A deploy waits two minutes for the new version, and as long again after going back. Only where the host didn't answer before the deploy either does it wait up to 15 minutes, which leaves little of a build's 20: add `--first-wait 600` to the command if you deploy to a host that is down.

Cloudflare tells nobody of a failed build by itself, as far as its pages say, beyond the check at GitHub; it has [a Worker to deploy](https://developers.cloudflare.com/workers/ci-cd/builds/event-subscriptions/) that sends word of each. Nor do they say in so many words that a command that exits 1 fails the build.

## When it goes wrong

**`last updated via the script API`.** `cf` won't deploy, from a build or a script, over a Worker that Cloudflare says was last changed through its API. Setting a secret as [Keys](./keys.md) says, going back to an earlier version by hand, and a deploy that ended `rolled-back` may each count as that; nobody has seen whether they do. The build then ends `failed`, with `Nothing was changed`, and so will every one after it. If you know what the change was, deploy over it once from your own machine, where you are signed in:

```bash
git switch main && git pull && yarn install
yarn cf deploy --force --no-provision
yarn cumulus status
```

The host keeps its secrets, as `cf` asks Cloudflare to leave them. Builds should go through again after it, as the last change is then a deploy's. Don't put `--force` in the deploy command: it would deploy over whatever anyone had done, each time, and `cf deploy` checks nothing afterwards. After you change a secret, expect this at the next push.

**A release of a new storage generation.** One that changes what is stored in a way the version before couldn't run on is never gone back from ([Storage generations](./deploying.md#storage-generations)). If the new version doesn't answer, the build ends `failed`, with `The new version still serves` and why, and the way out is forward: a release of that generation or a later one that answers. `yarn cumulus deploy --check`, in the pull request's branch on your machine, says so beforehand as `"goesBack": false`, and so does the build's log before the upload. [Take a copy](./deploying.md#copies-and-going-back), and merge it when you have time to watch.

**A release that changes the Durable Object classes.** Its deploy is the same, but Cloudflare won't go back past it. If the new version doesn't answer, the build ends `failed` with `The new version still serves`, and the way out is forward: another release, or a fix to `src/index.ts` if what is wrong is yours. [Upgrading](./deploying.md#upgrading) says how to tell such a release beforehand. [Take a copy](./deploying.md#copies-and-going-back), and merge it when you have time to watch.

**Two deploys at once.** Of builds that are waiting, Cloudflare skips all but the newest, but its pages don't say that two for one Worker never run together, and a paid plan runs six at a time. If a second deploy goes up while a first is still asking after its own, the first ends `failed` and says why: which version serves, and that `another deploy went up meanwhile, and is left as it is`. The second stands, and nothing is put back. A deploy by hand while a build runs is told apart in the same way. The one that stands is the one that went up last, so if `yarn cumulus status` says that isn't `main`'s newest commit, retry the newest build. If the second fails too, what it goes back to is the version it found, which may be the first's.

**The wrong Worker.** `cf` deploys the Worker `name` in `cumulus.deployment.ts` says, whichever one the repository is connected to. Cloudflare's pages say that a build fails where the two differ, but they say it of Wrangler. If the builds are listed under another Worker, disconnect that one and connect yours. Never change `name` to fit: that is another Worker, with none of your groups.

**An old build, retried.** It deploys its own commit, not `main`'s, so it takes the host back to an earlier version, unless that is of an earlier storage generation than the host's: `deploy` then refuses it, and nothing is changed. [Going back](./deploying.md#upgrading) says when that is safe.

**`yarn install` fails** because the lockfile would be changed: `package.json` was changed without it, or another Yarn wrote it. Run `yarn install` on your machine with the version `packageManager` names, and commit `yarn.lock`.

**The build token was deleted or rolled**, which the build says in those words: make or choose another under **Settings**, **Build**, and retry the build.

**Cloudflare opens a pull request** that adds a Wrangler configuration, or changes a name in one. It does that for projects it takes to have none. Close it: `cloudflare.config.ts` is the configuration, and `cf` takes no notice of the other.

To stop deploying from the repository, **Disconnect** under **Settings**, **Builds**. The host goes on running what it runs.

## Keeping up to date

[Dependabot](https://docs.github.com/en/code-security/reference/supply-chain-security/dependabot-options-reference) opens a pull request when there is a new version. It is the one used here because GitHub has it built in: there is nothing to install, and nobody else to give the repository to. [Renovate](https://docs.renovatebot.com/) does the same, and also works where Dependabot doesn't, such as at GitLab. Put this in `.github/dependabot.yml`:

```yaml
version: 2
updates:
  - package-ecosystem: "npm"
    # Where the project's package.json is.
    directory: "/"
    schedule:
      interval: "weekly"
    allow:
      - dependency-name: "@saeris/cumulus"
      - dependency-name: "cf"
      - dependency-name: "wrangler"
    # Cumulus says which major versions of these two it works with.
    ignore:
      - dependency-name: "cf"
        update-types: ["version-update:semver-major"]
      - dependency-name: "wrangler"
        update-types: ["version-update:semver-major"]
    # One pull request for all three, as each one merged is a deploy.
    groups:
      host:
        patterns: ["*"]
```

`cf` and `wrangler` are what build and deploy the host, so a new one can break a deploy but isn't in what runs. When a release of Cumulus asks for a new major version of either, its notes will say so, and you update that by hand (`yarn up cf@^2`, say) in the same pull request. If you add packages of your own to `src/index.ts`, name them under `allow` too. Dependabot leaves a new version alone for its first three days, unless told otherwise (`cooldown`), so `yarn cumulus status` can know of one before there is a pull request.

**Before you merge one:**

1. Read the notes of each [release of Cumulus](https://github.com/Saeris/cumulus/releases) between yours and the new one. Look for new settings, for anything about Durable Object classes, and for anything to finish first.
2. Look at what the pull request changes: `package.json` and `yarn.lock`, and nothing else.
3. If you like, try it. Nothing has built it yet, as pull requests build nothing here. On its branch, signed in, this builds it and says what a deploy would do, and changes nothing:

   ```bash
   yarn install && yarn cumulus deploy --check
   ```

**Merging it is the deploy.** Do it when you can stay until the build ends.

_To check_, once it has:

```bash
git switch main && git pull && yarn install
yarn cumulus status
```

`done` is true, `host` has the new `version`, and `newerRelease` is `null`.

**With no repository connected**, the same is done by hand. `yarn cumulus status` says when there is something to do, as `newerRelease`; run it now and then, as nothing else will tell you. Then:

```bash
yarn up @saeris/cumulus && yarn cumulus deploy
```

Yarn, too, passes over a version less than a day old, by default. [Upgrading](./deploying.md#upgrading) has what to do before.

## Changing the host

`src/index.ts` is the one file of code that is yours, and a push deploys what you make of it. [Changing what it answers](./deploying.md#changing-what-it-answers) says how it is wrapped. This one says whom to write to about a security problem, at the address [people look for it](https://www.rfc-editor.org/rfc/rfc9116), and leaves everything else to the host:

```ts
import host from "@saeris/cumulus";

export { GroupDO, HostDO } from "@saeris/cumulus";

const SECURITY = `Contact: mailto:security@example.com
Expires: 2027-12-31T00:00:00Z
`;

export default {
  async fetch(request, env, ctx) {
    const { pathname } = new URL(request.url);

    if (pathname === "/.well-known/security.txt") {
      return new Response(SECURITY, {
        headers: { "content-type": "text/plain; charset=utf-8" }
      });
    }

    return host.fetch(request, env, ctx);
  }
} satisfies ExportedHandler<Env>;
```

**What you may change:** the default export, and what it does before it hands a request to the host, or in place of it, at paths the host doesn't use ([What the host answers](./api.md) lists those it does). Other files beside it, and packages, are yours to add.

**What you must not:**

- **The line that exports `GroupDO` and `HostDO`.** The groups are in objects of those two classes, from the package, under those names. Neither `cf build` nor `cumulus deploy --check` notices when one is missing. Don't extend or wrap them either: what they store is Cumulus's to change from one release to the next.
- **`/xrpc/_health`, `/.well-known/did.json` and `describeServer`**, by which a deploy is checked.
- **A response of the host's that you didn't mean to change.** Return what `host.fetch` gives as it is: one of them is the firehose's WebSocket, which a copy of the response may lose.
- **`cloudflare.config.ts`**, which takes up what each release changes in the Worker.

Code of yours runs with the host's keys in `env`, so never log `env` or answer with it. And a release of Cumulus isn't tested with your changes: try each one as above before merging it.

## From GitHub Actions instead

If you would rather have the build at GitHub, everything above holds but for the connection, and what follows. Don't do both: each push would deploy twice, at once.

- **The token** is one you make, with what [the token](#connecting-it) above needs, for this account and this zone alone. Put it in the repository's secrets as `CLOUDFLARE_API_TOKEN`, and the account's id as `CLOUDFLARE_ACCOUNT_ID`. Here an account's own token will do, by Cloudflare's pages.
- **The workflow runs on pushes to `main` and nothing else.** Never add `pull_request` or `pull_request_target`: a pull request can change what the commands in it do, and the second of those hands the secrets to one from a fork. The `if` keeps a fork's own copy of the workflow from running; write your repository's name there.
- **It deploys one push at a time**, and never cancels one that has begun, which Workers Builds doesn't promise.
- **Its logs are public** in a public repository, the report `cumulus deploy` prints among them. Nothing in that is secret.

In `.github/workflows/deploy.yml`:

```yaml
name: Deploy

on:
  push:
    branches: [main]

permissions:
  contents: read

# One at a time, and none cut off before the host has been asked whether it runs.
concurrency:
  group: deploy
  cancel-in-progress: false

jobs:
  deploy:
    if: github.repository == '<owner>/<repo>'
    runs-on: ubuntu-latest
    timeout-minutes: 30
    steps:
      - uses: actions/checkout@v7
        with:
          persist-credentials: false
      - uses: actions/setup-node@v7
        with:
          node-version: 24
      # Yarn, at the version packageManager names.
      - run: corepack enable
      - run: yarn install --immutable
      # The one step that has the token.
      - run: yarn cumulus deploy
        env:
          CLOUDFLARE_API_TOKEN: ${{ secrets.CLOUDFLARE_API_TOKEN }}
          CLOUDFLARE_ACCOUNT_ID: ${{ secrets.CLOUDFLARE_ACCOUNT_ID }}
```

_To check:_ push an empty commit, as above. The run is under the repository's **Actions**, and is green only when the host is `deployed`.
