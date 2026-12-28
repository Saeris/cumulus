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
- Node 24 or newer, Yarn 4 and git.

## Setting it up

**1. Get the code, at a commit you note.** There are no releases yet, so what you deploy is a commit, which the host then says it runs, and going back means deploying an earlier one. Leave the code as it is: a commit you changed is said to be `-dirty`, and nothing tells one such build from another.

```bash
git clone https://github.com/Saeris/cumulus.git && cd cumulus
yarn install
git rev-parse HEAD
```

**2. Write the settings.** The Worker is described in `cloudflare.config.ts`, which you leave as it is; what is yours goes in a file beside it. Copy the example and fill in the four places that name something: the Worker (`name`), the bucket (`bucket`), its address (`PUBLIC_URL`, the one name it answers at) and the first admin (`GROUP_FOUNDERS`). Git ignores the copy.

```bash
cp cumulus.deployment.example.ts cumulus.deployment.ts
yarn cumulus deploy --check
```

_To check:_ `url`, `worker`, `bucket` and `did` in what it says are the ones you meant. It changes nothing. It refuses settings the host wouldn't start with, builds the Worker, and has `cf` go through deploying it without sending it. You haven't signed in yet, so it says under `unchecked` that it couldn't ask Cloudflare anything, and exits 1.

`cumulus` is this project's own command: `yarn cumulus --help` lists what it does, and [Keys](./keys.md) says when to run the rest of it. To deploy more than one host from one checkout, give each a file of its own, and name it with `--deployment`, or in `CUMULUS_DEPLOYMENT`, which the plain `cf` commands go by too.

[`cf`](https://developers.cloudflare.com/cf/) is Cloudflare's command-line tool, which `yarn install` brought with the project, and which `cumulus deploy` runs. `cf deploy` and `cf dev` read your settings by themselves, but where there is no `cumulus.deployment.ts` they don't refuse: `cf deploy` would make another Worker, called `cumulus`, with none of these settings. The commands below that ask about the Worker once it is there take its name instead, which is `<name>` in them.

**3. Make the keys, and keep a copy of them before going on.**

```bash
yarn cumulus keys new
```

This writes `cumulus.secrets.json`, which git ignores, and is the only copy (`onlyCopy`). It never writes over a file that is there. What it prints is safe to keep anywhere: the public half of each of the two signing keys, by which you can tell later which keys a host has.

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

It builds the Worker from your checkout, makes the bucket if it isn't there, deploys both with the keys, and then asks the host itself, at its own address, until it says that it runs this commit, by the right DID and with the key in your file. Cloudflare has a certificate made first, which can take some minutes: it waits up to 15 (`--first-wait`, in seconds). It is `deployed`, and exits 0, only when the host has answered.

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

`_health` gives the version and the commit you noted. `did.json` has `did:web:` and your name as its `id`, and your address as each `serviceEndpoint`; its `publicKeyMultibase` is what follows `did:key:` in the `SIGNING_KEY` that `keys new` printed. `describeServer` gives the same `did`, with `inviteCodeRequired` true and no `availableUserDomains`. The secrets are listed by name. `https://group.example.com/.well-known/atproto-did` is `404` until there is a group. If anything here is wrong, put it right and deploy again: nothing is final yet.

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

The host logs its errors, which Cloudflare keeps for seven days at most, and no request. `cloudflare.config.ts` says so for every deploy (`observability`), as Cloudflare turns logs on for a new Worker that says nothing of them, and its log of each request can hold the caller's IP address and headers. An error can name a group, a space or an account it happened to. The domain's own analytics are Cloudflare's, and are set for the zone.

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

```bash
yarn cumulus status
git pull && yarn install
yarn cumulus deploy --check
yarn cumulus deploy
```

`status` says what the host runs (`host`) and what your checkout would deploy (`checkout`), and exits 0 when they are the same. It needs no sign-in. Note the commit the host runs before you pull.

`deploy` waits for the host to say that it runs the new commit, two minutes unless `--wait` says otherwise. If it doesn't, it gives every request back to the version that served before, waits for that to answer as it did, and says `rolled-back`, with `why`. If it says `failed` instead, read `why`: it says which version serves now. One reason is that Cloudflare won't go back (below), and then the new version is still the one that serves.

`cf` may refuse the upload because the Worker was last changed by Cloudflare's API and not by a deploy, which setting a secret or going back may count as; nobody has seen whether they do. `why` then has `cf`'s own words, which end in `cf deploy --force`, and nothing was changed. If the change was yours, `yarn cf deploy --force` deploys over it, and `yarn cumulus status` says whether the host runs it.

Take a copy first, and compare `cumulus.deployment.example.ts` with your settings for what is new. Secrets stay as they are, as `cf` asks Cloudflare to keep them, so leave `--secrets` out: only a first deploy sends them. Given the file anyway, `deploy` holds its `SIGNING_KEY` to the host's and refuses another host's, and sends nothing from it; a key is changed as [Keys](./keys.md) says, never by deploying. It doesn't make a bucket either: one your settings name that isn't there is taken for a mistake. Each object brings its own tables up to date when it next starts, in place; there is nothing to run.

**Durable Object classes** are declared in `cloudflare.config.ts`, under `exports`, and come with the code: there is nothing to copy to your settings. Each deploy, Cloudflare compares the classes listed there with those it keeps objects for, and does what the difference says. A new entry makes a class. One renamed or deleted stays listed, marked `renamed` or `deleted`, until that is done, and `deleted` deletes every object of it with what it holds. So before you deploy, look at what an upgrade changes there: `git diff <the commit you noted> -- cloudflare.config.ts`. Only a deploy makes such a change, not a version uploaded without deploying it. [Cloudflare's page on it](https://developers.cloudflare.com/durable-objects/reference/durable-objects-migrations/) has the rest.

**Going back**, where the new version answers and you want the one before anyway, is deploying the commit you noted, or giving every request to a version Cloudflare still has. `cf` has no `rollback` of its own, as Wrangler does: find the version in the list of deployments, the latest first, and deploy it by its id.

```bash
yarn cf workers deployments list --worker <name>
yarn cf workers deployments create --worker <name> --strategy percentage --versions '[{"version_id":"<the version's id>","percentage":100}]'
```

Tables stay as the newer version left them, so go back only over versions you know read the same ones, and never past a change to the Durable Object classes, to a version from before it, which Cloudflare refuses. [Keys](./keys.md#going-back-to-an-earlier-version) says what else to finish first.

## Changing keys

`SIGNING_KEY` can be changed at any time. `PLC_ROTATION_KEY` and the group's own keys are changed by an operator, so set `HOST_ADMINS` and deploy before you need to: [Keys](./keys.md) goes through each. Someone it names can also take the group down.

## Ending it

A group can't be deleted by request here yet. It can be switched off, by an app signed in as it (`com.atproto.server.deactivateAccount`), or taken down by an operator; either way it says so to the network and stops answering for its spaces, and what it holds stays. Only when nothing in it is wanted: `yarn cf workers delete <name>` deletes the Worker and the group with it, and the bucket, once it is empty, is deleted by itself (`yarn cf r2 buckets delete <bucket>`). Its DID stays in the directory, pointing at a host that is gone, unless you end it with a rotation key first.
