# Keys

How a host stores its groups' private keys: how to seal them, change the key they are sealed under, and stop sealing them, without losing one; how to give groups new keys, where the ones they have got out or were lost; how to change the host's own keys, the one it changes groups' identities with and the one its DID document names; and the recovery keys a group's stewards may hold against the day this host fails them. For whoever runs a host.

Each group has two private keys, made by the host: the K256 key it signs its repo, its space credentials and its service auth with, and the P-256 key others agree secrets with. They are stored in the group's Durable Object: as they are, unless the host has a **key-encryption key**, and then sealed under it.

## The settings

| Secret                        | What it says                                                                                               |
| ----------------------------- | ---------------------------------------------------------------------------------------------------------- |
| `KEY_ENCRYPTION_KEY`          | what groups' keys are stored under now: a key of 32 random bytes, as hex; or `off`, to store them unsealed |
| `KEY_ENCRYPTION_KEY_PREVIOUS` | the key they were sealed under before, still read while any are                                            |
| `PLC_ROTATION_KEY`            | the host's rotation key, which signs every group's operations in the PLC directory: a K256 key, as hex     |
| `PLC_ROTATION_KEY_PREVIOUS`   | the one before it, only while it is [being changed](#changing-the-hosts-rotation-key)                      |
| `SIGNING_KEY`                 | the key the host's own DID document names: a K256 key, as hex                                              |

With neither key-encryption key, keys are stored unsealed. The host refuses to start on a value that is no key, on one key given as both the one in use and the previous one, and on a previous key-encryption key with no `KEY_ENCRYPTION_KEY` beside it, as a secret deleted by mistake would leave it.

A group's keys are read under either key-encryption key, and stored again as the settings say when they are next used. A group nothing asks of isn't, so each change ends by asking it of every group.

## What sealing does, and what it doesn't

It protects against someone who gets what is stored and not the Worker's secrets: a copy of it, or an account member who can open Data Studio in the dashboard.

It doesn't protect against anyone who can run or change the Worker, which holds the secret, nor against Cloudflare; nor against anyone with `PLC_ROTATION_KEY`, who can take every group's identity and sign in to the console as anyone ([what it can do](#changing-the-hosts-rotation-key)). Nor does it undo what was stored before: Cloudflare keeps 30 days of each object's past for point-in-time recovery, keys unsealed then among it. If an unsealed key may have got out, only a new key helps: [give the groups new ones](#giving-groups-new-keys).

> [!CAUTION]
>
> **Losing every copy of a key-encryption key loses the keys sealed under it, for good.** Until they are given others, those groups can sign nothing: they can't write, give anyone a credential to read their spaces, or sign the consent to move to another host. Nothing here or at Cloudflare recovers those keys; [new ones](#giving-groups-new-keys) can take their place, as long as the host still has the `PLC_ROTATION_KEY` that puts them in the groups' DID documents. Cloudflare never shows a secret again once it is set.

## What to keep a copy of, and when

Keep `PLC_ROTATION_KEY` and each key-encryption key somewhere that isn't Cloudflare, such as a password manager, a key-encryption key with its id (below) and the dates it was used. Losing the rotation key is [final for every group](#changing-the-hosts-rotation-key). Keep each:

- **before** it is set, never after;
- a key-encryption key until **30 days after** the last group was stored under another, as an object recovered to a time before is sealed under it again;
- a rotation key until no group lists it and [the previous secret is deleted](#changing-the-hosts-rotation-key).

## Asking it of every group

`cumulus` is the command a host's operators run against it, on their own machine: from a checkout of this repository, or, once it is published, from a project that has `@saeris/cumulus` from npm ([Deploying](./deploying.md#setting-it-up) makes either), after `yarn install`. What it does to a host's groups is run by one of the accounts `HOST_ADMINS` names, who signs in at their own PDS: its URL, their handle or DID, and their password there (an app password will do) are read from the environment, and never from the command's own arguments, which others on that machine can see. `yarn cumulus --help` lists what it does, and `--help` after any of those what that takes.

`cumulus group-keys store` stores every group's keys as the settings say now, and with `--check` only says how they are stored and that each one opens:

```bash
export OPERATOR_PDS=https://pds.example.com OPERATOR=me.example.com OPERATOR_PASSWORD=...
yarn cumulus group-keys store https://groups.example.com --check
```

```json
{
  "storing": "5f0c1d2e3a4b5c6d",
  "previous": "0a1b2c3d4e5f6071",
  "groups": 12,
  "stored": { "5f0c1d2e3a4b5c6d": 11, "0a1b2c3d4e5f6071": 1 },
  "failed": [],
  "done": false
}
```

Each key-encryption key is named by an id made from it, which gives nothing of it away; `unsealed` is a key stored as it is. `done` is true, and the command exits 0, when every group's keys opened and are stored as the settings say. It exits 1 otherwise, as it does where it was asked wrongly or couldn't ask, which it says without a report. `failed` names each group whose keys didn't, and why; nothing of theirs is changed. New keys a group is being given are stored again and counted with its own, so a key-encryption key still needed for them alone is not taken for one that isn't. It may be stopped at any point and run again.

It asks `test.cumulus.resealGroupKeys`, a page of groups to a call ([What the host answers](./api.md#running-the-host)). Its name is under the reserved `.test` namespace because the domain that will own this host's own lexicons has not been chosen, so the name will change.

## Turning it on

1. Have every request answered by a version of the Worker that seals (no gradual deployment under way), as one from before can't read a sealed key.
2. Make a key, and keep a copy of it before going on: `openssl rand -hex 32`.
3. Set it: `yarn cf workers secrets update KEY_ENCRYPTION_KEY --worker <name>`, as a `secret_text`. `<name>` is the Worker's, which is deployed again with it.
4. `yarn cumulus group-keys store <host>`, then again with `--check` until it says `done`. Keep the id it gives as `storing` with the copy.

Once this is done, go back to an earlier version only as [below](#going-back-to-an-earlier-version).

## Changing the key

1. Make a new key, and keep a copy of it, and the copy of the one in use.
2. Set both **at once**: the one in use as `KEY_ENCRYPTION_KEY_PREVIOUS` and the new one as `KEY_ENCRYPTION_KEY`. `yarn cf workers secrets bulk-edit --worker <name> --file <file>`, `<name>` being the Worker's, takes both from a JSON file, which you then delete: `{"secrets":{"KEY_ENCRYPTION_KEY_PREVIOUS":{"type":"secret_text","name":"KEY_ENCRYPTION_KEY_PREVIOUS","text":"<the one in use>"},"KEY_ENCRYPTION_KEY":{"type":"secret_text","name":"KEY_ENCRYPTION_KEY","text":"<the new one>"}}}`. Set one at a time, the previous one goes first; between the two the host refuses to start (it is told one key as both), and nothing stored is touched.
3. `yarn cumulus group-keys store <host>`, then `--check`. Groups work throughout, whichever key theirs are under, and one made meanwhile is sealed under the new key.
4. Only when `--check` says `done`, and `stored` names the new key's id alone: `yarn cf workers secrets delete KEY_ENCRYPTION_KEY_PREVIOUS --worker <name>`. Then `--check` once more.
5. Keep the copy of the old key for 30 days more.

## Turning it off

1. Set the key in use as `KEY_ENCRYPTION_KEY_PREVIOUS`, and `KEY_ENCRYPTION_KEY` as `off`, at once, as above.
2. `yarn cumulus group-keys store <host>`, then `--check`, until it says `done` and `stored` names `unsealed` alone.
3. Delete both secrets.

## Giving groups new keys

Each group gets a new signing key and a new KEM key in place of those it has, whether or not the old ones can still be read. The host's rotation key puts them in the group's DID document, by one operation in the PLC directory, and the latest commit of its public repo is signed again with the new one. Nothing else of the group changes: its DID, its handle, its records, its members, the apps signed in as it.

**When.** When the keys the groups have may have got out: stored unsealed and copied, or sealed under a key-encryption key that got out. When a key-encryption key is lost for good, with the keys sealed under it. When a group's object was recovered to a time before its keys were last changed. It is not something to do on a schedule.

It doesn't help where `PLC_ROTATION_KEY` may have got out: whoever has it can put keys of their own in a group's DID document, before or after. [Change that](#changing-the-hosts-rotation-key) first.

**Before starting.**

1. Stop whatever let the keys out, as the new ones are stored as the old ones were: [turn sealing on](#turning-it-on) if it was off, or [change the key](#changing-the-key) if it was that which got out, to the end.
2. Keep a copy of the `KEY_ENCRYPTION_KEY` in use, if there is one. The new keys are sealed under it from the first.
3. Note the time now, as `date -u +%Y-%m-%dT%H:%M:%SZ` says it. It is the `--before` of every command below: keys made before it are changed, and those made since are left alone, so running the command again changes nothing twice. A later time starts another change of every group.

**Doing it.** Signed in as for the command above (`OPERATOR_PDS`, `OPERATOR` and `OPERATOR_PASSWORD`):

```bash
yarn cumulus group-keys change https://groups.example.com --before 2026-12-26T12:00:00Z --check
```

changes nothing, and says how every group's keys stand. Then for one group, to see it through:

```bash
yarn cumulus group-keys change https://groups.example.com --before 2026-12-26T12:00:00Z --group did:plc:...
```

and for every group:

```bash
yarn cumulus group-keys change https://groups.example.com --before 2026-12-26T12:00:00Z
```

```json
{
  "before": "2026-12-26T12:00:00Z",
  "groups": 12,
  "states": { "current": 10, "elsewhere": 1, "changing": 1 },
  "arriving": [],
  "elsewhere": [{ "did": "did:plc:...", "status": "deactivated" }],
  "uncontrolled": [],
  "failed": [],
  "done": false
}
```

It may be stopped at any point and run again. Groups go on working meanwhile: a write waits for its own group's change, a moment, and no longer than half a minute if the directory hangs.

**How to know it is finished.** Run it again with `--check` until `done` is true, and the command exits 0: every group's keys then were made since, open, and are the ones its DID document names, but for groups that are no longer this host's to change (`elsewhere`, `ended`). It doesn't say how a group came to be elsewhere: see [Groups elsewhere](#groups-elsewhere).

| What `--check` says of a group                                                 | What it means, and what to do                                                                                                                                                                                                                                                                                                                              |
| ------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `current`                                                                      | Its keys were made since, and are those its DID document names. Nothing.                                                                                                                                                                                                                                                                                   |
| `old`                                                                          | Its keys were made before. Run the command.                                                                                                                                                                                                                                                                                                                |
| `changing`                                                                     | New keys are made, and the directory hasn't said that it has them. If it may have, the group's object asks it again each minute until it knows, and finishes by itself. If it is still `changing` some minutes later, the directory can't be reached, which the Worker's log says, or it refused them the last time: run the command, which then says why. |
| `astray`                                                                       | Its DID document names this host, but other keys than the group has, so nobody can check what it signs: its object was recovered to a time before its keys were changed, or someone else with a rotation key of its DID wrote that. Run the command, which gives it new keys however new its own are.                                                      |
| `arriving`, listed by DID                                                      | It is moving here from another host and isn't here yet. Its keys were made for the move, and are left alone, as its old host may have signed the operation that names them. Once it has arrived, or its move has lapsed (a day), run the command again.                                                                                                    |
| `elsewhere`, listed by DID with its account's `status` here                    | Its DID document names another host, whose keys it has. Nothing for this host to do; but make sure that it moved, and was not taken: [Groups elsewhere](#groups-elsewhere).                                                                                                                                                                                |
| `ended`                                                                        | Its DID is ended in the directory. Nothing.                                                                                                                                                                                                                                                                                                                |
| `uncontrolled`, listed by DID                                                  | Its DID document names this host, but no longer this host's rotation key, so only someone with one it does name can change its keys. Ask its stewards to put this host's back. Until then `done` stays false.                                                                                                                                              |
| `failed`: a key `is sealed under the key-encryption key <id>`, or `is damaged` | Its keys are no older than `--before`, and can't be read. Set the secret with that id as `KEY_ENCRYPTION_KEY_PREVIOUS`, as [below](#when-something-is-wrong). If that secret is lost, or the key damaged, run the command with `--group` and the time now as `--before`: it changes the keys without reading them.                                         |
| `failed`: `the PLC directory refused` its operation                            | The group has the keys it had, and works. The directory's own words say why: most often the group had as many operations as the directory takes of a DID in an hour, a day or a week (10, 30 and 100). Run the command again after that.                                                                                                                   |
| `failed`: `the PLC directory gave no log`, or the request timed out            | The directory couldn't be asked, and nothing was changed. Run the command again.                                                                                                                                                                                                                                                                           |

**What is final.** Once a group is `current`, the keys it had before are gone from its object and sign nothing for it any more, whoever has a copy. What they had signed that is still in use ends with them:

- the credentials to read its spaces that it had given out are refused at once, and readers ask for others by themselves;
- an operation a steward had asked for to move the group to another host, and not yet sent, is no longer one the directory takes: they ask for it again;
- the operation that changed the keys stays in the DID's public log, as every operation does, and counts among those the directory takes of it.

There is no going back to the keys before. An object recovered to a time before the change has them again, but its DID document doesn't name them: the group is then `astray`, and the command gives it new ones.

The command asks `test.cumulus.changeGroupKeys`, a page of groups to a call ([What the host answers](./api.md#running-the-host)).

## Changing the host's rotation key

`PLC_ROTATION_KEY` is listed in the PLC directory, for every group, as a key that may change its DID document. Changing it puts another in its place, by one operation per group in the PLC directory, signed by the one before. The host holds both until every group is done. Nothing else of a group changes: its DID, its handle, its own keys, its records, its members. Any other rotation key a group lists, a steward's say, stays as it is, and before or after the host's as it was.

**What it can do in someone else's hands.** They can:

- take every group's identity: write their own keys and address in its DID document, and end the host's say in it;
- sign in to the console as anyone, an operator among them, with a cookie they make themselves, and see and do there what that person may. The key the console's cookies are signed with is made from this one.

By itself it reads nothing that is stored: not the groups' private keys, nor what is in their spaces.

**When.** When it may have got out, or someone who had it no longer should. It is not something to do on a schedule.

> [!CAUTION]
>
> **It doesn't win against someone already using it.** The directory lets a key undo what another did only if it ranks above it, and never what a key of the same rank did: where they were first, the group is theirs, and shows as `uncontrolled`, or as `elsewhere` if they named another host. Where the host is first, the key they have can do nothing more to that group; but one of their own that they had put there before can ([Others' rotation keys](#others-rotation-keys)). So change it as soon as you suspect, and no later. What protects against it is a key that ranks above the host's, held somewhere else: a steward's [recovery key](#recovery-keys), with which they can undo what was done with the host's for 72 hours. A group without one has nothing.

> [!CAUTION]
>
> **Losing every copy of the key in use is final, for every group.** Nobody can change their DID documents again, but whoever holds another rotation key of theirs: they can't be given new keys, nor move to another host. Cloudflare never shows a secret again once it is set, so while the only copy is the one the host has, groups work and it can't be changed: don't set another over it.

**Before starting.**

1. Have every request answered by a version of the Worker that knows of the previous key (no gradual deployment under way).
2. Find the copy of the key in use. It is needed to be set as the previous one.
3. Make the new one, `openssl rand -hex 32`, and keep a copy of it somewhere that isn't Cloudflare, before it is set.
4. If the key got out with the host's other secrets, those need changing too: [the key-encryption key](#changing-the-key), then [the groups' own keys](#giving-groups-new-keys), after this one.

**Doing it.** Set both **at once**: the one in use as `PLC_ROTATION_KEY_PREVIOUS` and the new one as `PLC_ROTATION_KEY`. `yarn cf workers secrets bulk-edit --worker <name> --file <file>`, `<name>` being the Worker's, takes both from a JSON file, which you then delete: `{"secrets":{"PLC_ROTATION_KEY_PREVIOUS":{"type":"secret_text","name":"PLC_ROTATION_KEY_PREVIOUS","text":"<the one in use>"},"PLC_ROTATION_KEY":{"type":"secret_text","name":"PLC_ROTATION_KEY","text":"<the new one>"}}}`. Set one at a time, the previous one goes first; between the two the host refuses to start (it is told one key as both), and nothing is changed. Then, signed in as for the commands above (`OPERATOR_PDS`, `OPERATOR` and `OPERATOR_PASSWORD`):

```bash
yarn cumulus rotation-key change https://groups.example.com --check
```

changes nothing, and says which of the two each group lists. `current` and `previous` are the host's two keys as the directory names them, to compare with what `https://plc.directory/<did>/data` lists as a group's `rotationKeys`. Then for every group:

```bash
yarn cumulus rotation-key change https://groups.example.com
```

```json
{
  "current": "did:key:zQ3sh...",
  "previous": "did:key:zQ3sh...",
  "groups": 12,
  "states": { "current": 10, "elsewhere": 1, "arriving": 1 },
  "arriving": ["did:plc:..."],
  "elsewhere": [{ "did": "did:plc:...", "status": "deactivated" }],
  "uncontrolled": [],
  "failed": [],
  "others": [
    {
      "did": "did:plc:...",
      "rotationKeys": ["did:key:zDna...", "did:key:zQ3sh..."]
    }
  ],
  "done": false
}
```

It may be stopped at any point and run again: a group already changed is left alone. Meanwhile the host signs for each group with whichever of the two it lists, and gives new groups, and those arriving, the new one alone.

**What people see.**

- Everyone signed in to the console is signed out the moment the new key is set, and signs in again. Their PDS may refuse that at first (`Signing in failed`): it keeps what it read of the console, with the key made from the one before, for 10 minutes on Bluesky's PDS and an hour on Cirrus. The command doesn't sign in that way, so an operator can go on.
- Apps signed in as a group stay so, while the previous key is set. Once it is deleted, one that hasn't renewed its tokens since the change has to sign in again; one in use renews them each hour.
- An operation a steward had asked for to move a group to another host, and not yet sent, is no longer one the directory takes: they ask for it again. For a group moving here, one its old host signed before the change and not yet submitted names the previous key, and is refused: they ask what to sign again, and go on.
- Nobody who reads the groups sees anything: a DID document names no rotation keys.

**How to know it is finished.** Run it with `--check` until `done` is true, and the command exits 0: no group lists the previous key, and none is on its way here.

| What `--check` says of a group                                      | What it means, and what to do                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| ------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `current`                                                           | It lists the new key, and not the previous one. Nothing, unless it is among the `others` too.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `previous`                                                          | It lists the previous key. Run the command. If it was `current` before, the holder of a key that ranks above the host's undid the change, as they may for 72 hours: a steward to ask, or a stranger ([Others' rotation keys](#others-rotation-keys)).                                                                                                                                                                                                                                                                                                                                   |
| `arriving`, listed by DID                                           | It is moving here from another host. If the move began before the change, it needs the previous key to finish, and the host can't tell whether it did. Once it has arrived, or its move has lapsed (a day), run the command again.                                                                                                                                                                                                                                                                                                                                                      |
| `elsewhere`, listed by DID with its account's `status` here         | Its DID document names another host, and lists neither key. Nothing for this host to do; but make sure that it moved, and was not taken: [Groups elsewhere](#groups-elsewhere).                                                                                                                                                                                                                                                                                                                                                                                                         |
| `ended`                                                             | Its DID is ended in the directory. Nothing.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| in `others` as well, listed by DID with every rotation key it lists | Beside the host's key it lists one that is neither of the host's: a steward's, or a stranger's. `done` doesn't wait for it. If the key got out, ask its stewards whose each is; and if one ranks above the host's, keep the previous secret for 72 hours: [Others' rotation keys](#others-rotation-keys).                                                                                                                                                                                                                                                                               |
| `uncontrolled`, listed by DID with the rotation keys it does list   | Its DID document names this host, and neither of its keys. If one it lists is the key from before the change, the previous secret is missing, taken away too early, or the wrong one: set it, and run the command, within the day if a group was arriving: a move whose operation wasn't submitted lapses a day after it began, and has to start again. If it is one the host had longer ago, set that as the previous one. If they are its stewards', ask them to put the new one there. If nobody knows them, someone took it with a key that got out. Until then `done` stays false. |
| `failed`: `the PLC directory refused` its operation                 | It lists the key it did, and works. The directory's own words say why: most often the group had as many operations as the directory takes of a DID in an hour, a day or a week (10, 30 and 100). Run the command again after that.                                                                                                                                                                                                                                                                                                                                                      |
| `failed`: `the PLC directory gave no log`, or the request timed out | The directory couldn't be asked, or didn't answer. Run the command again, which asks it first what it has.                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |

If the key got out, `done` does not mean that nobody took a group: see [Groups elsewhere](#groups-elsewhere). Nor does it mean that nobody can still: someone may have put a rotation key of their own in a group's document and left the rest as it was, which the change keeps, at its rank, as it keeps a steward's. So have every key of the groups in `others` confirmed by their stewards, at their own accounts and not through the group's: see [Others' rotation keys](#others-rotation-keys). And look for groups whose documents were given keys that aren't theirs: `yarn cumulus group-keys change <host> --before 2000-01-01T00:00:00Z --check` calls them `astray`, and [the same without `--check`](#giving-groups-new-keys) puts them right. It lists as `elsewhere` every group whose document names another host, whichever rotation keys it lists, where `rotation-key change` lists only those that list neither of the host's.

**When to delete the previous one.** Only when `--check` says `done`, and says it again some minutes later, as a request begun before the new key was set may have made a group with the one before: `yarn cf workers secrets delete PLC_ROTATION_KEY_PREVIOUS --worker <name>`. Then `--check` once more.

Where any group in `others` lists a key above the host's, some minutes are too few: keep the previous secret until 72 hours after the last group was changed, then run `--check` again, and delete it only if that says `done`. Until then the holder of that key can undo the change, which puts the previous key back in force, whoever has a copy; the group then shows as `previous`, and only a host that still has the previous secret can change it again, from when another 72 hours count.

There is no hurry: once no group lists it, it does nothing but let apps that haven't renewed their tokens go on, so it may stay until those have (their sessions last 14 or 90 days without being renewed).

Deleted too early, set it again. Until then groups that list it are `uncontrolled` and their apps are signed out, and once it is back both go on as they were. A group on its way here can't go on with its move meanwhile. If its PLC operation was submitted already, it finishes once the key is back. If it wasn't, and the key isn't back within a day of the move's beginning, the move lapses: what the group had brought is forgotten here, and it has to start again. It has lost nothing at its old host.

**What is final.** Each operation stays in its DID's public log. The one before has no say in a group that is `current`, whoever has a copy, unless the holder of a key that ranks above the host's undoes the change, within 72 hours of it. While the host has both, going back is the same change the other way round: set each in the other's place, and run the command.

The command asks `test.cumulus.changeRotationKey`, a page of groups to a call ([What the host answers](./api.md#running-the-host)).

## Groups elsewhere

`cumulus group-keys change` and `cumulus rotation-key change` list as `elsewhere` the groups whose accounts are here and whose DID documents name another host. **`done` doesn't mean that nobody took one of them.** It means that there is nothing left for this host to do, and so it is with these. In the directory, a group moved by its stewards and one taken by someone with the host's rotation key read the same: an operation signed by the host's key, naming another host.

So after a key got out, go through the list. Compare it with the groups whose stewards told you that they moved, and ask the stewards of any other, at their own accounts and not through the group's. What to look at for each:

| Its `status` here | What it says                                                                                                                                                                                 |
| ----------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `active`          | This host still has it switched on. Its stewards are in the middle of moving it, or never did the last step, which switches it off here; or someone else pointed it at that host. Ask first. |
| `deactivated`     | Its stewards switched it off here, as a move ends. But someone who made themselves a steward's console session with the key could have done that too.                                        |
| `takendown`       | An operator took it down here, which says nothing of whether it moved.                                                                                                                       |

`https://plc.directory/<did>/log/audit` says when its document came to name the other host, and which: compare that with when the key got out.

If nobody moved it, someone took it, and this host can't take it back: a key of the same rank can't undo what that one did. Within 72 hours of the operation, a steward who holds a rotation key that ranked above the host's can, by an operation of their own. Otherwise the DID is lost to its stewards. Tell them, so that they can tell the group's members and apps to trust nothing under it from then on, and start another group. Its records are still here, for them to take what they need. Then [change the host's rotation key](#changing-the-hosts-rotation-key), if that isn't done, as it is what was used.

## Others' rotation keys

`cumulus rotation-key change` lists as `others` the groups whose DID documents list one of the host's rotation keys and at least one that is neither, each with all the rotation keys it lists, the highest rank first. The host's is the one that `current` or `previous` names: those before it rank above it, those after it below.

A steward may have a key of their own there ([Recovery keys](#recovery-keys)), and a group that moved to another host and kept this one's key lists that host's. **The host can't tell theirs from a stranger's**: someone with the host's key could have added one. So after a key got out, ask the group's stewards about every key listed, at their own accounts and not through the group's. `https://plc.directory/<did>/log/audit` says when each came to be there: compare that with when the key got out. A key nobody owns up to is a stranger's.

Whoever holds one, whatever its rank, can take the group at any time, by an operation of their own. Its rank decides what can be undone: for 72 hours after an operation, the holder of a key that ranks above the one that signed it can undo it.

**What the host can do about one.** By itself, nothing: no operator's method takes another's rotation key out of a group's document. A steward whose roles hold `group.configure` can, once the group shows as `current`: with the group's own settings in the console, under Recovery keys, or `org.atgrp.internal.removeRecoveryKey`. That moves every other key above the host's, a stranger's not yet taken out among them. To take out several at once, or keep another order, a steward whose roles grant `identity:*` can have the whole list signed, while the group is switched on here:

1. Wait until the group shows as `current`. The change ends any operation signed before it.
2. With an app signed in as the group, they ask `com.atproto.identity.signPlcOperation` ([What the host answers](./api.md#moving-a-group-between-hosts)) with `rotationKeys` naming every key to keep, in order, the host's `current` one among them. That list takes the whole place of the one there: leave the host's key out, and the host can't change the group's document again.
3. The host signs the operation and doesn't send it. They post it to `https://plc.directory/<did>` within a day, after which the host withdraws it.

If the stranger's key ranks below the host's, that is the end of it. **If it ranks above, the host can't take it out against its holder's will**: they can undo the removal for 72 hours after it, and only once those have passed is the key gone. Someone with a key that ranks above the stranger's can take it out by an operation of their own, which the stranger can't undo.

## Recovery keys

A recovery key is a rotation key of a group's `did:plc` that a steward holds and this host never sees the private half of. It ranks above the host's, and the PLC directory lets a key undo, for 72 hours, what one ranked below it did. So whoever holds one can undo anything done to the group's identity with the host's key, by the host or by someone who got that key out, and can point the group at another host without this one. While a group has none, the host's key is the only one: lost, stolen or withheld, the group's identity goes with it.

Whoever may configure the group (`group.configure`) adds and takes off keys, four at most, in the console, under Recovery keys in the group's settings, or by `org.atgrp.internal.addRecoveryKey` ([What the host answers](./api.md)). There is nothing for an operator to turn on, and no way for one to add or take off a key.

**What to tell stewards.** Before they add one:

- **Make it yourself, and give the host the public half alone**: a `did:key`, secp256k1 or P-256. The console's dialog names a tool that makes one. Keep the private half where neither this host nor the group's other accounts are, and keep a copy: this host has none, and nobody can make it again.
- **It is the whole of the group's identity.** Whoever has it can write anything in the group's DID document at any time, asking nobody: other keys, another host, the end of the DID. The host can't undo what it did, as the host's key ranks below it; only the holder of a key that ranks above it can, within 72 hours. Give one to nobody you wouldn't give the group to.
- **The first ranks highest, and each one added ranks below those there.** So the first should be the one trusted and guarded most.
- **It isn't a role.** Someone who leaves the group, or loses their role, still has theirs. Take it off when they go.
- **Taking one off isn't final for 72 hours.** The host signs that, and the host ranks below it, so its holder can put it back until then. If a key was stolen, have the holder of one that ranks above it take it out with their own, by an operation it can't undo. If none does, watch the group's log (below) for 72 hours.
- **It takes back the identity, not what the group holds.** The records, files and spaces are on the host. A host gone for good takes them along, but for what someone has a copy of.
- **Look now and then.** The directory tells nobody of a change, and after 72 hours none can be undone. `https://plc.directory/<did>/log/audit` lists every operation, with when it came.

**Undoing what the host's key did.** No host takes part, and it is one operation of the steward's own:

1. In `https://plc.directory/<did>/log/audit`, find the last operation from before what is to be undone, the last whose contents are right. Everything after it goes, good or bad.
2. Make an operation that says what that one says (its `rotationKeys`, `alsoKnownAs`, `verificationMethods` and `services`), or that and what should be otherwise, with that one's `cid` as its `prev`. The rotation key must be one that operation lists, above the one that signed the first operation to be undone, and less than 72 hours may have passed since that.
3. Sign it with the recovery key, and post it to `https://plc.directory/<did>`. The log then shows what it undid as `nullified`.

This host's tests do exactly this against a directory that checks as plc.directory does (`src/__tests__/recovery-keys.spec.ts`), signing with `@atcute/did-plc`. No command-line tool has been tried through it, so none is given here: rehearse with the tool you mean to use, on a group that doesn't matter, before you need it.

If it was the host's key that was stolen, putting the host's key back in the document leaves it to whoever has it. Leave it out of the list in step 2, and have the operator [change it](#changing-the-hosts-rotation-key) before putting the new one in.

**What an undo does to this host.** Whatever the host had changed since that operation is undone with the rest:

- recovery keys added since are gone from the document, and those taken off since are back. The list this host shows is the directory's, so it is right; who added a key that came back may be missing from it.
- a [new rotation key](#changing-the-hosts-rotation-key) of the host's is undone, and the one before in force again: the group shows as `previous`, and only a host that still has the previous secret can change it. That is why it is kept for 72 hours.
- [new keys of the group's](#giving-groups-new-keys) are undone: the group is `astray`, and needs giving new ones.
- if the steward's operation leaves the host's key out, the group is `uncontrolled`: this host goes on serving it, and can change nothing in its document, the recovery keys among it, until a steward puts the host's key back.

**What operators should know.**

- **A takedown doesn't hold the identity.** While a group is taken down, nobody changes its recovery keys here; but someone who holds one already can point the group at another host, as they can at any time.
- **Changes are limited** to 5 an hour, 10 a day and 30 a week for a group, as the directory takes only 10, 30 and 100 operations of a DID, the host's own among them. A steward locked out by it waits, or signs with a key of their own.
- **After the host's previous rotation key is deleted, the host no longer knows it.** Someone could then add it to a group as if it were a steward's, above the new one. If it got out, look for it in what `yarn cumulus rotation-key change <host> --check` lists as `others`.
- **A group that moves takes them along**: they stay above the new host's key, though the tool that moves it names that key alone.

**When a change is refused.**

| The error           | What it means, and what to do                                                                                                                                         |
| ------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `UpstreamFailure`   | The directory failed or couldn't be reached. List the keys before asking again: if its answer was lost, the change may have been made.                                |
| `InvalidOperation`  | The directory refused the operation, and nothing changed. Its own words say why: most often the DID had as many operations as it takes in an hour, a day or a week.   |
| `NotController`     | The group's document no longer lists this host's key, or its DID is ended. A steward put it so, or someone took the group: see [Groups elsewhere](#groups-elsewhere). |
| `RepoTakendown`     | An operator took the group down here. They can be listed, and are changed once it is put back.                                                                        |
| `RateLimitExceeded` | As many changes as this host makes. It says when to ask again.                                                                                                        |

**What is final.** Every operation stays in the DID's public log, so which keys a group had, and when, is there for anyone to read. An operation nobody undid within 72 hours can't be undone. A DID whose every rotation key is lost, the host's and the stewards', can never be changed again; nor can one that was ended, once 72 hours have passed.

## Changing the host's signing key

`SIGNING_KEY` is the key the host's own DID document names, at `/.well-known/did.json`, where the host is a `did:web`. The host signs nothing with it, and makes nothing else from it: groups sign with their own keys. So changing it touches no group, ends nobody's session and no token, and there is nothing to run and no previous one to keep.

**When.** When it may have got out: whoever has it could sign something as the host, though nothing of this host's or its groups' asks for such a signature. Or when it was lost.

**Doing it.**

1. Note the key the document names now, the `publicKeyMultibase` in `https://groups.example.com/.well-known/did.json`.
2. Make a new one, `openssl rand -hex 32`, and keep a copy of it.
3. Set it: `yarn cf workers secrets update SIGNING_KEY --worker <name>`, as a `secret_text`. `<name>` is the Worker's, which is deployed again with it.

**How to know it is finished.** The document names another `publicKeyMultibase`, and is otherwise as it was. If it names the one noted, the version with the new secret isn't the one answering yet. If the host answers every request with an error, what was set is no key: the log says so.

**Going back.** Set the one before again, if there is a copy of it. Nothing is final here: without one, any new key does as well.

## Going back to an earlier version

To one from before the host's rotation key could be changed: first finish any change of it, until `--check` says `done`, as that version knows nothing of the previous key.

To one from before groups could be given new keys: first finish any change of them, until `--check` says `done`. A group left `changing` there would go on signing with its old keys once the directory names the new ones, until this version is back.

To a version of the Worker from before sealing: turn sealing off first, to the end, with the version that seals. Then deploy the earlier one. Its groups' keys are stored as it expects them.

If it was deployed without that, groups whose keys are sealed can't sign there. Nothing is lost: deploy the version that seals again, with the secret it had.

## When something is wrong

| What `--check`, or the log, says of a group                                                | What to do                                                                                                                                                                                                                                                                                                                                          |
| ------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| its key `is sealed under the key-encryption key <id>, and this host holds` others, or none | A secret was taken away too early, or is the wrong one. Set the one with that id as `KEY_ENCRYPTION_KEY_PREVIOUS`, and run the command. Until then that group signs nothing, and its public repo is still served.                                                                                                                                   |
| its key `is damaged`                                                                       | The host has the right secret, and what is stored was changed. Only point-in-time recovery of that group's object, to a time before, brings the key back, and its writes since go with it. This host has no way to ask for that: it takes a Worker written to. Or [give the group new keys](#giving-groups-new-keys), which loses nothing it wrote. |
| the host answers every request with an error, and the log names a setting                  | Two secrets contradict each other or one is no key: the log says which. Nothing stored was touched.                                                                                                                                                                                                                                                 |
| the new key-encryption key set isn't the one meant                                         | Groups go on working, sealed under whichever was set. Set the right one as `KEY_ENCRYPTION_KEY` and the one set by mistake as `KEY_ENCRYPTION_KEY_PREVIOUS`, and run the command: which is why a key is copied before it is set, and the old one kept after. If groups are still under a third, put that one back first and finish.                 |
| the new rotation key set isn't the one meant                                               | Groups go on working. Keep a copy of the one that was set, as groups changed or made since list it; finish the change to it, then change it for the right one.                                                                                                                                                                                      |
