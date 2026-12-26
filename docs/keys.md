# Groups' keys

How a host stores its groups' private keys, and how to seal them, change the key they are sealed under, and stop sealing them, without losing one. For whoever runs a host.

Each group has two private keys, made by the host: the K256 key it signs its repo, its space credentials and its service auth with, and the P-256 key others agree secrets with. They are stored in the group's Durable Object: as they are, unless the host has a **key-encryption key**, and then sealed under it.

## The settings

| Secret                        | What it says                                                                                               |
| ----------------------------- | ---------------------------------------------------------------------------------------------------------- |
| `KEY_ENCRYPTION_KEY`          | what groups' keys are stored under now: a key of 32 random bytes, as hex; or `off`, to store them unsealed |
| `KEY_ENCRYPTION_KEY_PREVIOUS` | the key they were sealed under before, still read while any are                                            |

With neither, keys are stored unsealed. The host refuses to start on a value that is no key, on one key given as both, and on a previous key with no `KEY_ENCRYPTION_KEY` beside it, as a secret deleted by mistake would leave it.

A group's keys are read under either secret, and stored again as the settings say when they are next used. A group nothing asks of isn't, so each change ends by asking it of every group.

## What sealing does, and what it doesn't

It protects against someone who gets what is stored and not the Worker's secrets: a copy of it, or an account member who can open Data Studio in the dashboard.

It doesn't protect against anyone who can run or change the Worker, which holds the secret, nor against Cloudflare; nor against anyone with `PLC_ROTATION_KEY`, which can take over every group's identity. Nor does it undo what was stored before: Cloudflare keeps 30 days of each object's past for point-in-time recovery, keys unsealed then among it. If an unsealed key may have got out, only a new key helps, and this host has no way yet to give a group one.

> [!CAUTION]
>
> **Losing every copy of a key-encryption key loses the keys sealed under it, for good.** Those groups can sign nothing again: they can't write, give anyone a credential to read their spaces, or sign the consent to move to another host. Nothing here or at Cloudflare recovers those keys; `PLC_ROTATION_KEY` can still put new ones in a group's DID document, but this host has no way yet to do that or to take them. Cloudflare never shows a secret again once it is set.

## What to keep a copy of, and when

Keep each key-encryption key somewhere that isn't Cloudflare, such as a password manager, with its id (below) and the dates it was used:

- **before** it is set, never after;
- until **30 days after** the last group was stored under another, as an object recovered to a time before is sealed under it again.

## Asking it of every group

`scripts/group-keys.ts` stores every group's keys as the settings say now, and with `--check` only says how they are stored and that each one opens. It is run by one of the accounts `HOST_ADMINS` names, who signs in at their own PDS (an app password will do):

```bash
export OPERATOR_PDS=https://pds.example.com OPERATOR=me.example.com OPERATOR_PASSWORD=...
node scripts/group-keys.ts https://groups.example.com --check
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

Each key-encryption key is named by an id made from it, which gives nothing of it away; `unsealed` is a key stored as it is. `done` is true, and the command exits 0, when every group's keys opened and are stored as the settings say. `failed` names each group whose keys didn't, and why; nothing of theirs is changed. It may be stopped at any point and run again.

It asks `test.cumulus.resealGroupKeys`, a page of groups to a call ([What the host answers](./api.md#running-the-host)). Its name is under the reserved `.test` namespace because the domain that will own this host's own lexicons has not been chosen, so the name will change.

## Turning it on

1. Have every request answered by a version of the Worker that seals (no gradual deployment under way), as one from before can't read a sealed key.
2. Make a key, and keep a copy of it before going on: `openssl rand -hex 32`.
3. Set it: `npx wrangler secret put KEY_ENCRYPTION_KEY`, which deploys the Worker again with it.
4. `node scripts/group-keys.ts <host>`, then again with `--check` until it says `done`. Keep the id it gives as `storing` with the copy.

Once this is done, go back to an earlier version only as [below](#going-back-to-an-earlier-version).

## Changing the key

1. Make a new key, and keep a copy of it, and the copy of the one in use.
2. Set both **at once**: the one in use as `KEY_ENCRYPTION_KEY_PREVIOUS` and the new one as `KEY_ENCRYPTION_KEY`. `npx wrangler secret bulk <file>` takes both from a JSON file, which you then delete. Set one at a time, the previous one goes first; between the two the host refuses to start (it is told one key as both), and nothing stored is touched.
3. `node scripts/group-keys.ts <host>`, then `--check`. Groups work throughout, whichever key theirs are under, and one made meanwhile is sealed under the new key.
4. Only when `--check` says `done`, and `stored` names the new key's id alone: `npx wrangler secret delete KEY_ENCRYPTION_KEY_PREVIOUS`. Then `--check` once more.
5. Keep the copy of the old key for 30 days more.

## Turning it off

1. Set the key in use as `KEY_ENCRYPTION_KEY_PREVIOUS`, and `KEY_ENCRYPTION_KEY` as `off`, at once, as above.
2. `node scripts/group-keys.ts <host>`, then `--check`, until it says `done` and `stored` names `unsealed` alone.
3. Delete both secrets.

## Going back to an earlier version

To a version of the Worker from before sealing: turn sealing off first, to the end, with the version that seals. Then deploy the earlier one. Its groups' keys are stored as it expects them.

If it was deployed without that, groups whose keys are sealed can't sign there. Nothing is lost: deploy the version that seals again, with the secret it had.

## When something is wrong

| What `--check`, or the log, says of a group                                                | What to do                                                                                                                                                                                                                                                                                                                         |
| ------------------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| its key `is sealed under the key-encryption key <id>, and this host holds` others, or none | A secret was taken away too early, or is the wrong one. Set the one with that id as `KEY_ENCRYPTION_KEY_PREVIOUS`, and run the script. Until then that group signs nothing, and its public repo is still served.                                                                                                                   |
| its key `is damaged`                                                                       | The host has the right secret, and what is stored was changed. Only point-in-time recovery of that group's object, to a time before, brings the key back, and its writes since go with it. This host has no way to ask for that: it takes a Worker written to.                                                                     |
| the host answers every request with an error, and the log names a setting                  | The two secrets contradict each other or one is no key: the log says which. Nothing stored was touched.                                                                                                                                                                                                                            |
| the new key set isn't the one meant                                                        | Groups go on working, sealed under whichever was set. Set the right one as `KEY_ENCRYPTION_KEY` and the one set by mistake as `KEY_ENCRYPTION_KEY_PREVIOUS`, and run the script: which is why a key is copied before it is set, and the old one kept after. If groups are still under a third, put that one back first and finish. |
