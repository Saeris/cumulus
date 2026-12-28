# Deploying a host for one group

How to put Cumulus on Cloudflare for one group of your own, named by the host's own name, and how to look after it. Everything here is asked of a host with `SINGLE_GROUP` on; a host for many groups differs in `HANDLE_DOMAIN` and in the wildcard address its groups' handles need, which this page doesn't cover.

> [!WARNING]
>
> Nobody has done this yet. The settings below have been through `cf deploy --dry-run` and `cf dev`, where the host starts and answers for itself, and what a group does on it is tested in a sandbox. `cumulus deploy` has been run against a Cloudflare played on one machine, with the real `cf` and with one standing in for it, and never against Cloudflare. A deploy, the real PLC directory and real PDSes have not been tried.

## What can't be undone

Read this before the first command. All else on this page can be done again or taken back.

- **The group's identity.** Starting the group registers a `did:plc` in the public directory, for good: with the group's handle, which is the host's name, and the host's address in it, and readable by anyone. The DID can be ended, never deleted, and its log stays.
- **The host's name.** The group's handle is the name in `PUBLIC_URL`, and every reader of its spaces is sent to that address. This host can't give a group another handle, so choose a name you mean to keep.
- **`PLC_ROTATION_KEY`, once a group exists.** Losing every copy of it is final for the group's identity, unless a steward holds a [recovery key](./keys.md#recovery-keys). Cloudflare never shows a secret again.
- **Deleting the Worker, or a Durable Object class.** The group is in the Worker's Durable Objects and nowhere else. Deleting either deletes it, and this host has no way to take a copy back in.
- **The host's name in certificate logs.** Cloudflare has a certificate made for it, which public logs list.

## What you need

- A Cloudflare account, with the domain in it as an active zone, and no DNS record at the name the host will have: Cloudflare makes one.
- R2 turned on in the account.
- The DID of whoever will be the group's first admin.
- Somewhere that isn't Cloudflare to keep keys, such as a password manager.
- Node 24 or newer, and Yarn 4; and git, for a checkout.

## Setting it up

Your settings and Cumulus's code come together in a project, which is a directory with a `cloudflare.config.ts`. There are two ways to have one, and everything after step 2 is the same in both.

### From npm, in a project of your own

> [!NOTE]
>
> `@saeris/cumulus` is on npm from 0.1.0, its first release. This has been done from the registry's copy of 0.1.0 as far as the rehearsal, on one machine, with Yarn 4.19.0 on Windows: `init`, `yarn install`, and `yarn cumulus deploy --check` as far as it goes without a Cloudflare account.
>
> Yarn leaves a version alone for its first day, by default (`npmMinimalAgeGate`). On the day 0.1.0 came out, `yarn dlx @saeris/cumulus` failed with `The version for tag "latest" is quarantined, and no lower version is available`. What it does on the day of a later release, with an older one there, hasn't been seen: wait the day.

**1. Make the project.** This fills in your settings and writes six files in a directory that is new or empty, over nothing that is there. It installs nothing and runs nothing: `next`, in what it prints, says what to run.

```bash
yarn dlx @saeris/cumulus init my-host --url https://group.example.com --founders <the first admin's DID>
cd my-host
yarn install
```

| File                    | What it is                                                                                                                                                                    |
| ----------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `package.json`          | names `@saeris/cumulus`, `cf` and `wrangler`, which build and deploy it, and the Yarn that made it (`packageManager`)                                                         |
| `cloudflare.config.ts`  | the Worker as the package describes it: leave it as it is                                                                                                                     |
| `cumulus.deployment.ts` | your settings: the Worker (`name`), the bucket (`bucket`), its address (`PUBLIC_URL`, the one name it answers at), the first admin (`GROUP_FOUNDERS`), and any others you add |
| `src/index.ts`          | the host, from the package, for you to wrap if you want it to answer something else ([below](#changing-what-it-answers))                                                      |
| `.gitignore`            | keeps what is installed and built out of git, and `cumulus.secrets.json`, the file your keys are made in                                                                      |
| `.yarnrc.yml`           | has Yarn install into `node_modules`, where `cf` looks for `wrangler`                                                                                                         |

`--name` and `--bucket` name the Worker and its bucket, which are otherwise made from the address, and `--check` only says what would be written. `--handle-domain .groups.example.com` makes the settings of a host for many groups, which needs more than this page covers. `.yarnrc.yml` is there as `cf` finds no `wrangler` where Yarn keeps packages by default, without a `node_modules`.

**2. Keep it in git**, if you like: the host then says which commit of your project it runs. Nothing these files hold is secret, and whether your settings are in it is up to you. What must never be is the file step 3 makes, `cumulus.secrets.json`, which the project's `.gitignore` names, with what is installed and built: leave that line where it is.

```bash
yarn cumulus deploy --check
```

### From a checkout

**1. Get the code, at a commit you note.** There are no releases yet, so what you deploy is a commit, which the host then says it runs, and going back means deploying an earlier one. Leave the code as it is: a commit you changed is said to be `-dirty`, and says no more of what was changed.

```bash
git clone https://github.com/Saeris/cumulus.git && cd cumulus
yarn install
git rev-parse HEAD
```

**2. Write the settings.** The Worker is described in `scripts/worker-config.ts`, which `cloudflare.config.ts` takes up and you leave as it is; what is yours goes in a file beside it. Copy the example and fill in the four places that name something: the Worker (`name`), the bucket (`bucket`), its address (`PUBLIC_URL`, the one name it answers at) and the first admin (`GROUP_FOUNDERS`). Git ignores the copy.

```bash
cp cumulus.deployment.example.ts cumulus.deployment.ts
yarn cumulus deploy --check
```

### Then, in either

_To check:_ `url`, `worker`, `bucket` and `did` in what it says are the ones you meant. It changes nothing. It refuses settings the host wouldn't start with, builds the Worker, and has `cf` go through deploying it without sending it. You haven't signed in yet, so it says under `unchecked` that it couldn't ask Cloudflare anything, and exits 1.

`cumulus` is Cumulus's own command: `yarn cumulus --help` lists what it does, and [Keys](./keys.md) says when to run the rest of it. It works on the project it is run in: the nearest directory with a `cloudflare.config.ts`, that one or one above it. To deploy more than one host from one project, give each a file of its own, and name it with `--deployment`, or in `CUMULUS_DEPLOYMENT`, which the plain `cf` commands go by too.

[`cf`](https://developers.cloudflare.com/cf/) is Cloudflare's command-line tool, which `yarn install` brought with the project, and which `cumulus deploy` runs. `cf deploy` and `cf dev` read your settings by themselves, but where there is no `cumulus.deployment.ts` they don't refuse: `cf deploy` would make another Worker, called `cumulus`, with none of these settings. The commands below that ask about the Worker once it is there take its name instead, which is `<name>` in them.

**3. Make the keys, and keep a copy of them before going on.**

```bash
yarn cumulus keys new
```

This writes `cumulus.secrets.json`, which git ignores in a checkout and in a project where you told it to, and is the only copy (`onlyCopy`). It never writes over a file that is there. What it prints is safe to keep anywhere: the public half of each of the two signing keys, by which you can tell later which keys a host has.

Put all three in your password manager now, each under its name, and read them back from there. What each is for, and what losing it costs, is in [Keys](./keys.md). `KEY_ENCRYPTION_KEY` is optional, and best set from the first day: with it, a copy of what the host stores (below) holds no key anyone can use.

**4. Sign in to Cloudflare.**

```bash
yarn cf auth login
yarn cf accounts list
yarn cumulus deploy --check --secrets cumulus.secrets.json
```

A sign-in to Wrangler doesn't count: `cf` keeps its own. With no browser, set `CLOUDFLARE_API_TOKEN` instead, to a token that may edit Workers scripts and routes, and R2, and read the zone and its DNS records.

_To check:_ `accounts list` names the account the domain is in; if you have more than one, set `accountId` in `cumulus.deployment.ts`. The second `--check` now says `first` is true, whether the bucket is there or would be made, and `done`, and exits 0. `blocked` lists what would stop a deploy: something at the address already, for one.

**5. Deploy, with the keys.** The host answers every request with an error until it has them, so they go with the first version.

```bash
yarn cumulus deploy --secrets cumulus.secrets.json
```

It builds the Worker from your project, makes the bucket if it isn't there, deploys both with the keys, and then asks the host itself, at its own address, until it says that it is this very build, by the right DID and with the key in your file. Each build has a stamp of its own (`build`, in `release`), so that the same code deployed again with other settings is told from what ran before. Cloudflare has a certificate made first, which can take some minutes: it waits up to 15 (`--first-wait`, in seconds). It says each step as it ends, on stderr, and then its report, on stdout. It is `deployed`, and exits 0, only when the host has answered.

If it says `failed`, `why` says what the host answered last, and everything is left as it is: nothing is final yet, as there is no group. Put it right and run it again. If the Worker was made by then, it says so and has the keys: leave `--secrets` out. Once it is `deployed`, delete the file, having read your copy back:

```bash
rm cumulus.secrets.json
```

What it runs is `cf build` and then `cf deploy --prebuilt --secrets-file cumulus.secrets.json`, which do the same by hand, without the checks before and after. One of those matters: run with no terminal, in a script, `cf deploy` takes the host's name over from whatever DNS record or other Worker has it, without asking. `cumulus deploy` refuses a first deploy to a name with any record.

_To check_ it yourself:

```bash
curl https://group.example.com/xrpc/_health
curl https://group.example.com/.well-known/did.json
curl https://group.example.com/xrpc/com.atproto.server.describeServer
yarn cf workers secrets list --worker <name>
```

`_health` gives the version of Cumulus, the commit your project was at (`null` without git) the build's stamp and its [storage generation](#storage-generations), as `deploy` said them under `release`. `did.json` has `did:web:` and your name as its `id`, and your address as each `serviceEndpoint`; its `publicKeyMultibase` is what follows `did:key:` in the `SIGNING_KEY` that `keys new` printed. `describeServer` gives the same `did`, with `inviteCodeRequired` true and no `availableUserDomains`. The secrets are listed by name. `https://group.example.com/.well-known/atproto-did` is `404` until there is a group. If anything here is wrong, put it right and deploy again: nothing is final yet.

**6. Start the group.** _This is the step that can't be undone._ The app or console you run the group with does it, signed in as the account `GROUP_FOUNDERS` names, by `org.atgrp.internal.createGroup` with the host's own name as `handle`. A second group is refused (`GroupLimitReached`).

_To check:_

```bash
curl https://group.example.com/.well-known/atproto-did
curl https://plc.directory/<the DID it gives>
```

The document's `alsoKnownAs` is `at://` and your name, and its `#atproto_pds` service is your address. Note the DID beside the keys.

**7. Make a recovery key**, while the group is new: [Recovery keys](./keys.md#recovery-keys) says what one is, how to add it and what to tell whoever holds it. Without one, the host's key is the only one there is. It can wait, and it can be taken off again.

**8. Put a limit in front.** The host has no rate limits on its own methods, but for a group's writes in spaces anyone may write in and changes to its keys, so nothing here stops someone asking it the same thing all day. A [rate limiting rule](https://developers.cloudflare.com/waf/rate-limiting-rules/) in the domain's zone does, before the Worker runs: for the host's name, by IP address, blocking at 100 requests in 10 seconds, say, which one app working through a group's members stays under. The free plan has one such rule, of that length. The rule counts addresses at Cloudflare, and its security events show those it blocked for a while. An account can also be given a spending limit for Durable Objects, past which the host stops answering.

## What is logged

The host logs its errors, which Cloudflare keeps for seven days at most, and no request. The Worker's description says so for every deploy (`observability`, in `scripts/worker-config.ts`), as Cloudflare turns logs on for a new Worker that says nothing of them, and its log of each request can hold the caller's IP address and headers. An error can name a group, a space or an account it happened to. The domain's own analytics are Cloudflare's, and are set for the zone.

`yarn cf observability tail --worker <name>` shows what is logged as it comes, so errors and no request. `cf` has no command that shows requests which aren't logged; Cloudflare's dashboard can, under the Worker's live logs, addresses among them, to whoever opens it.

## When it is down

Members keep their accounts and their own records, which are at their own PDSes. While the host doesn't answer, nobody can join, be let in or be put out, no app can sign in as the group or write as it, and an app without a credential can't get one to read its spaces with. An app that has to work regardless keeps its own copy of who is in the group, and reads the group again once it answers. What the host owed others is sent when it is back: word of a change for three days.

## Copies, and going back

**What there is.** The group is one Durable Object, of class `GroupDO`, named by the group's DID; the host's registry is another, of class `HostDO`, named `host`; its files are in the R2 bucket. Cloudflare keeps 30 days of each object's past.

**Taking a copy.** [`cf`](https://developers.cloudflare.com/durable-objects/observability/export-database/) downloads an object as a SQLite file, as it is or, with `--timestamp`, as it was at a time in those 30 days:

```bash
yarn cf durable-objects export --worker <name> --class GroupDO --name <the group's DID>
yarn cf durable-objects export --worker <name> --class HostDO --name host
```

Look at `incomplete` in what it answers. The file has everything in it: who is in the group, who asked, and what its moderators wrote; and its private keys, readable unless `KEY_ENCRYPTION_KEY` is set. Someone the group [forgets](./api.md#moderation) later is in it still, so delete copies when they have done their work. This hasn't been tried with this host.

**Putting one back.** There is no way to load a copy into a host. It is there to read: to see who was in the group, and make it again. Going back to an earlier moment of the 30 days is done in the object itself, by Cloudflare's [point-in-time recovery](https://developers.cloudflare.com/durable-objects/api/sqlite-storage-api/#pitr-point-in-time-recovery-api), which a Worker written to asks for; this host has no way to ask for it. Whatever was written since would go: the group's repo would be at an older revision than its readers have seen, and people put out or forgotten since would be back.

## Upgrading

In a project from npm, update the package and deploy, as here. [Deploying from a repository](./deploying-from-a-repository.md) has Cloudflare do it instead, whenever you merge a pull request that Dependabot opens. By hand:

```bash
yarn cumulus status
yarn up @saeris/cumulus
yarn cumulus deploy --check
yarn cumulus deploy
```

In a checkout, `git pull && yarn install` takes the place of `yarn up`.

Yarn leaves a version alone for its first day, by default (`npmMinimalAgeGate`, 1440 minutes in Yarn 4.19), so that a release found to be bad can be taken down before it reaches you. `status` names a release as soon as it is out, so for a day it can name one that `yarn up` won't take. Wait the day. What `yarn up` says meanwhile has been seen only where the version in hand was that new too, when it failed with `The version for tag "latest" is quarantined`. The gate is on choosing a version and not on installing one already chosen: `yarn install --immutable` installs what `yarn.lock` names, however new, which was seen with 0.1.0 on the day it came out.

`status` says what the host runs (`host`) and what your project has (`project`): the version of Cumulus, and the commit where there is git. It exits 0 when they are the same, and 1 when they aren't, or when files git tracks were changed since the commit. That is as far as it can tell. A stamp is made with each build, so your project has none to hold against the host's; settings git doesn't have aren't seen; and in a project without git, only the version is compared. When in doubt, deploy. It needs no sign-in. Note the version and the commit the host runs before you update.

`status` also asks the npm registry (`registry.npmjs.org`) for the latest version of `@saeris/cumulus`, and says it as `newerRelease` where it is newer than the one you have. The request says nothing of you or your host. Where the registry can't be asked, or has no such package, `newerRelease` is `null` and nothing else changes. Nothing is ever updated by itself.

`deploy` waits for the host to say that it is the new build, two minutes unless `--wait` says otherwise. If it doesn't, it gives every request back to the version that served before, waits for that to answer as it did, and says `rolled-back`, with `why`. If it says `failed` instead, read `why`: it says which version serves now. One reason is that the new version is of a later storage generation than the one before, and another that Cloudflare won't go back (both below): then the new version is still the one that serves. Another is that a second deploy went up while this one was asking after its own: that one is left as it is.

`cf` may refuse the upload because the Worker was last changed by Cloudflare's API and not by a deploy, which setting a secret or going back may count as; nobody has seen whether they do. `why` then has `cf`'s own words, which end in `cf deploy --force`, and nothing was changed. If the change was yours, `yarn cf deploy --force` deploys over it, and `yarn cumulus status` says whether the host runs it.

Take a copy first, and look for new settings: in the [README's table](../README.md#-configuration), or in a checkout by comparing `cumulus.deployment.example.ts` with yours. Secrets stay as they are, as `cf` asks Cloudflare to keep them, so leave `--secrets` out: only a first deploy sends them. Given the file anyway, `deploy` holds its `SIGNING_KEY` to the host's and refuses another host's, and sends nothing from it; a key is changed as [Keys](./keys.md) says, never by deploying. It doesn't make a bucket either: one your settings name that isn't there is taken for a mistake. Each object brings its own tables up to date when it next starts, in place; there is nothing to run.

### Storage generations

Going back changes the code a host runs and not what it has stored, which stays as the newer version left it. So each version is of a storage generation, a whole number from 1: any version runs correctly on what any other of its generation has stored or changed. A release that changes what is stored in a way the versions before it couldn't run on is of the next generation. `/xrpc/_health` says the host's, as `storage`, and one that says none is from before there were any, and of the first. `deploy --check` says the new build's under `release`, the host's under `host`, and in `goesBack` whether `deploy` would put the version before back if the new one didn't answer.

Where `goesBack` is `true`, there is nothing to do. Where it is `false`, the release can be deployed, `--check` is `done` all the same, and its steps say why, but there is no automatic way back from it:

- **Take a copy first**, of each group and of the host ([Copies](#copies-and-going-back)), and deploy when you have time to watch.
- **If the new version doesn't answer**, `deploy` says `failed`, leaves it serving, and says so in `why`. The way out is forward: a version of that generation or a later one that answers. The copy is there to read, and so is each moment of the 30 days before, but neither can be put back in a host.
- **It is `false` too where the host didn't answer before the deploy**, unless the build is of generation 1. Nothing then says which generation the host's storage is of, so it is taken for the lowest: an older version put back wrongly could spoil what is stored, and one left out only waits for you.

`deploy` refuses, before it uploads anything, a build of an earlier generation than the host's. Nothing is changed, and there is no option to do it anyway. A host that doesn't answer can't be asked, so nothing is refused of one.

**Durable Object classes** are declared in `scripts/worker-config.ts`, under `exports`, and come with the code, in the package as in a checkout: there is nothing to copy to your project. Each deploy, Cloudflare compares the classes listed there with those it keeps objects for, and does what the difference says. A new entry makes a class. One renamed or deleted stays listed, marked `renamed` or `deleted`, until that is done, and `deleted` deletes every object of it with what it holds. So before you deploy, look at what an upgrade changes there: in a checkout, `git diff <the commit you noted> -- scripts/worker-config.ts`; from npm, that file in the repository, at the one version and the other. Only a deploy makes such a change, not a version uploaded without deploying it. [Cloudflare's page on it](https://developers.cloudflare.com/durable-objects/reference/durable-objects-migrations/) has the rest.

**Going back**, where the new version answers and you want the one before anyway, is deploying the version you noted (`yarn up @saeris/cumulus@<version>`, or that commit of a checkout), or giving every request to a version Cloudflare still has. `cf` has no `rollback` of its own, as Wrangler does: find the version in the list of deployments, the latest first, each with the version, commit and stamp `cumulus` deployed it as in its message, and deploy it by its id.

```bash
yarn cf workers deployments list --worker <name>
yarn cf workers deployments create --worker <name> --strategy percentage --versions '[{"version_id":"<the version's id>","percentage":100}]'
```

Go back only to a version of the same [storage generation](#storage-generations) as the one that serves: what is stored stays as the newer version left it. `cumulus deploy` refuses any other, but `cf workers deployments create` asks nothing, so look at `storage` in `_health` before, and at what the older version's `deploy` said under `release`. One that said none is from before there were generations: it is taken for the first, but nothing holds it to that, so go back only to one you know reads the same tables. Never go back past a change to the Durable Object classes, to a version from before it, which Cloudflare refuses. [Keys](./keys.md#going-back-to-an-earlier-version) says what else to finish first.

## Changing what it answers

In a project of your own, `src/index.ts` is yours. As it is written it re-exports the host; to add a route, or do something before or after the host answers, wrap its default export:

```ts
import host from "@saeris/cumulus";

export { GroupDO, HostDO } from "@saeris/cumulus";

export default {
  async fetch(request, env, ctx) {
    return new URL(request.url).pathname === "/about"
      ? new Response("Maple's own group host")
      : host.fetch(request, env, ctx);
  }
} satisfies ExportedHandler<Env>;
```

Keep the two classes exported as they are: the groups are in objects of them. Everything else about the Worker, its objects and bindings among it, comes from the package, so an update that changes them reaches you with nothing to copy. Leave `/xrpc/_health`, `/.well-known/did.json` and `describeServer` to the host, as `cumulus deploy` asks them whether a deploy worked, and goes back when they don't answer as they should.

## Changing keys

`SIGNING_KEY` can be changed at any time. `PLC_ROTATION_KEY` and the group's own keys are changed by an operator, so set `HOST_ADMINS` and deploy before you need to: [Keys](./keys.md) goes through each. Someone it names can also take the group down.

## Ending it

A group can't be deleted by request here yet. It can be switched off, by an app signed in as it (`com.atproto.server.deactivateAccount`), or taken down by an operator; either way it says so to the network and stops answering for its spaces, and what it holds stays. Only when nothing in it is wanted: `yarn cf workers delete <name>` deletes the Worker and the group with it, and the bucket, once it is empty, is deleted by itself (`yarn cf r2 buckets delete <bucket>`). Its DID stays in the directory, pointing at a host that is gone, unless you end it with a rotation key first.
