import { mkdtempDisposable, readdir } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { isDeepStrictEqual } from "node:util";
import {
  P256PrivateKeyExportable,
  Secp256k1PrivateKeyExportable
} from "@atcute/crypto";
import * as TID from "@atcute/tid";
import type { SpaceCredential } from "@atcute/space-client/credentials";
import { verifyRepoCar } from "@atproto/repo";
import { readBuildOutput } from "@cloudflare/build-output-utils";
import type { Account } from "@saeris/terrarium";
import {
  afterAll,
  beforeAll,
  describe,
  expect,
  inject,
  it
} from "vite-plus/test";
import { storageFloor } from "../../scripts/storage-floor";
import { STORAGE } from "../storage";
import { asGroup, groupToken, proven } from "./as-group";
import {
  answerOf,
  arriving,
  bytesOf,
  CREATE_ACCOUNT,
  MOVING,
  ok,
  sessionPost
} from "./moving";
import { MAIN } from "./build";
import {
  approve,
  groupSession,
  loopbackClient,
  push,
  toServer
} from "./oauth-app";
import {
  CONSOLE_URL,
  serviceAuth,
  startSandbox,
  subscribe,
  type Built,
  type Sandbox
} from "./sandbox";
import {
  admit,
  call,
  confirm,
  create,
  eventually,
  invite,
  inviteRecord,
  LABEL,
  labelOn,
  makeGroup,
  makeInbox,
  manage,
  membership,
  membersOf,
  metaOf,
  query,
  remove,
  spaceOf,
  uninvite,
  update,
  writeAs,
  writeOwn,
  type Group
} from "./spec/groups";
import {
  mayRead,
  reader,
  readerFor,
  readRepo,
  refusal,
  writers
} from "./spec/readers";

/**
 * `cumulus deploy` gives every request back to the version before when a new one doesn't answer, and what the new one stored stays as it left it. So the version before must run on that: any code of a storage generation (`src/storage.ts`) on storage any other code of the same generation wrote or changed. No one version can tell that of itself, and an operator whose host is broken is the first to learn that it isn't so, with no way back.
 *
 * So the oldest code of this checkout's generation, its floor (`scripts/storage-floor.ts`), is run here on what this checkout's Worker stored, and this checkout's on what the floor's left after it. The floor stands for every version between: each was held to the same floor when it was the newest. Held to is what people have here: what was written is read as it was, and can be written over, by either.
 *
 * It needs the floor built, which takes its commit, checked out and built somewhere of its own: `CUMULUS_STORAGE_FLOOR` names that directory (CI does it so, `.github/workflows/ci.yml`; CONTRIBUTING.md says how by hand). Where it names one, the floor is that, whatever git says.
 */

const ROOT = join(import.meta.dirname, "../..");
const FLOOR = process.env["CUMULUS_STORAGE_FLOOR"] ?? "";

const INTERNAL = "org.atgrp.internal";
const MOD = "org.atgrp.mod";
const NOTE = "com.example.note";
const FORUM = "com.example.forum";
const INBOX = "com.example.calendar.inbox";
const MEMBER = "com.atproto.memberspace.policy";
const SET = "com.example.authPosts";
const CALLBACK = "http://127.0.0.1/callback";
const APPVIEW = "did:web:api.bsky.app#bsky_appview";
const PREFERENCES = ["get", "put"].map(
  (verb) =>
    `rpc:app.bsky.actor.${verb}Preferences?aud=${encodeURIComponent(APPVIEW)}`
);

/** A round by name, as the IDs of roles and tags take no digits. */
const nth = (round: number): string =>
  ["one", "two", "three"][round - 1] ?? String(round);

/** What a list holds at `keys`, as each version of a generation answers it: a later one may say more beside. */
const only = (
  of: unknown,
  ...keys: readonly string[]
): Record<string, unknown>[] =>
  (of as Record<string, unknown>[]).map((entry) =>
    Object.fromEntries(keys.map((key) => [key, entry[key]]))
  );

/** Waits until `holds` does: a PDS tells the host of a write in its own time. */
const comes = async (holds: () => Promise<boolean>): Promise<void> => {
  await expect(eventually(holds)).resolves.toBe(true);
};

/** The Worker the checkout at `root` built, as `build.ts` reads this one's. */
const builtAt = async (root: string): Promise<Built> => {
  const { bundleDir, config } = (await readBuildOutput(root)).workers.default;
  const { manifest, ...worker } = config;

  if (bundleDir === undefined || manifest === undefined) {
    throw new Error(`${root} has no build of the Worker: yarn build there`);
  }

  return { script: join(bundleDir, manifest.mainModule), worker };
};

/** The accounts of the sandbox: `posts` publishes an app's permission set, and the rest are people. */
const PEOPLE = [
  "alice",
  "bob",
  "carol",
  "dave",
  "erin",
  "frank",
  "gina",
  "hank",
  "oscar",
  "posts"
] as const;

/** Something the host keeps, as whoever uses it sees it. */
interface Store {
  readonly what: string;
  /** Why it must outlast going back and forth. */
  readonly why: string;
  /** Where writing shows nothing in what is read, and is held to what `write` asks itself. */
  readonly unseen?: true;
  /** What there is of it, the same however often it is asked and whichever version is. */
  readonly read: () => Promise<unknown>;
  /** More of it written, and some of what there is changed or taken out: `round` is 1 for this checkout's, 2 for the floor's, 3 for this checkout's again. */
  readonly write: (round: number) => Promise<void>;
}

/** The tables this run leaves empty, and why: any other must hold something at its end, so that a table nobody wrote to here can't pass for one that was held to the rule. */
const EMPTY: Readonly<Record<string, string>> = {
  blob_gone: "emptied as soon as R2 has deleted the file it names",
  outbox: "emptied as soon as the host's object has the event it holds",
  reservation: "held only while a group is being made at its handle",
  space_dropped:
    "written three days after someone is forgotten, when what is left of them goes"
};

/* oxlint-disable eslint/no-await-in-loop -- everything here is done in its order: a write is an event, and logged, and each is read by the next */
/* oxlint-disable vitest/no-conditional-tests -- one or the other, so that a run with a floor skips nothing, and one without skips what it does by name */
if (FLOOR === "") {
  describe("this checkout's storage generation", () => {
    /** Whether there is older code to hold this checkout to, or why git can't say. */
    const older = (() => {
      try {
        return storageFloor(ROOT);
      } catch (cause) {
        return String(cause);
      }
    })();

    it.skipIf(older !== undefined)(
      `has none older to be held to${older === undefined ? ", as this checkout gave it its number" : `: skipped, as its oldest code is ${older} and CUMULUS_STORAGE_FLOOR names no build of it`}`,
      () => {
        expect(older).toBeUndefined();
      }
    );
  });
} else {
  describe(
    "the oldest code of this storage generation, on storage this checkout wrote",
    { timeout: 120_000 },
    () => {
      let storage: Awaited<ReturnType<typeof mkdtempDisposable>>;
      let sandbox: Sandbox;
      let alice: Account;
      let bob: Account;
      let carol: Account;
      let dave: Account;
      let erin: Account;
      let frank: Account;
      let gina: Account;
      let hank: Account;
      let oscar: Account;
      /** The group everything is done in but what would get in the way of the rest: `signs`, whose DID's operations are counted, and `rekeys`, given new keys. */
      let club: Group;
      let signs: Group;
      let rekeys: Group;

      /** The apps signed in as the club, one from each round, by the version that signed it in. */
      const apps: Awaited<ReturnType<typeof groupSession>>[] = [];
      const made: Group[] = [];
      const forums: string[] = [];
      /** What the syncer was told: by which registration, and the revision of the space it was told of. */
      const heard: { token: unknown; rev: unknown }[] = [];
      let mover: Awaited<ReturnType<typeof groupSession>>;
      let invited: string | undefined;
      let arrival: string | undefined;
      let credentials:
        | {
            reads: SpaceCredential;
            revoked: SpaceCredential;
            through: SpaceCredential;
          }
        | undefined;

      const ask = async (
        who: Account,
        lxm: string,
        asked: Parameters<typeof call>[3]
      ): Promise<Record<string, unknown>> => {
        const answer = await call(sandbox, who, lxm, asked);

        ok(lxm, answer);

        return answer.body;
      };
      const inClub = { params: {} as Record<string, string> };

      /** A file uploaded with `session`, of `text`, as a record names it. */
      const upload = async (
        session: { token: string; key: (typeof apps)[number]["key"] },
        text: string
      ): Promise<{ ref: { $link: string } }> => {
        const answer = await answerOf(
          await proven(
            sandbox,
            session.key,
            "/xrpc/com.atproto.repo.uploadBlob",
            {
              headers: { "content-type": "text/plain" },
              body: text,
              token: session.token
            }
          )
        );

        ok("uploadBlob", answer);

        return answer.body["blob"] as { ref: { $link: string } };
      };

      /** `did`'s public repo, whole: its records, once atproto's own reader has checked each, and the commit over them, against the key the directory names for it. */
      const repoOf = async (did: string): Promise<unknown> => {
        const data = await (
          await sandbox.terrarium.fetch(
            new Request(`https://plc.directory/${did}/data`)
          )
        ).json<{ verificationMethods: Record<string, string> }>();
        const car = await query(sandbox, "com.atproto.sync.getRepo", { did });

        if (!car.ok) {
          throw new Error(`no repo of ${did}: ${await car.text()}`);
        }

        const { creates } = await verifyRepoCar(
          await bytesOf(car),
          did,
          data.verificationMethods["atproto"]
        );

        return creates
          .map(
            ({ collection, rkey, cid }) =>
              `${collection}/${rkey} ${cid.toString()}`
          )
          .toSorted();
      };

      /** The operations of `did`, as the directory logs them. */
      const operations = async (did: string): Promise<number> =>
        (
          await (
            await sandbox.terrarium.fetch(
              new Request(`https://plc.directory/${did}/log/audit`)
            )
          ).json<unknown[]>()
        ).length;

      const refresh = async (
        app: (typeof apps)[number],
        scope: string
      ): Promise<(typeof apps)[number]> => {
        const answer = await toServer(sandbox, app.key, "/oauth/token", {
          grant_type: "refresh_token",
          refresh_token: String(app.body["refresh_token"]),
          client_id: loopbackClient(scope, CALLBACK)
        });

        ok("the refresh token", answer);

        return {
          ...app,
          token: String(answer.body["access_token"]),
          body: answer.body
        };
      };

      /** Whether the host answers someone reading the first forum with `credential`, or what it refuses them with. */
      const readsWith = async (
        credential: SpaceCredential
      ): Promise<true | string> => {
        try {
          await reader(
            sandbox,
            credential.space,
            undefined,
            async () => credential
          ).getWriterSet();

          return true;
        } catch (cause) {
          return refusal(cause);
        }
      };

      /** Whether the host lists the note of Bob's at `rkey` in the space at `space`. */
      const bobsIn = async (space: string, rkey: string): Promise<boolean> =>
        only(
          (
            await ask(bob, `${INTERNAL}.listSpaceRecords`, {
              params: { group: club.did, space }
            })
          )["records"],
          "uri"
        ).some(({ uri }) => String(uri).endsWith(`${bob.did}/${NOTE}/${rkey}`));
      const writesIn = async (space: string, who: Account): Promise<boolean> =>
        (await writers(sandbox, space, bob)).includes(who.did);

      const stores: readonly Store[] = [
        {
          what: "the groups it holds",
          why: "a group the host no longer knows is gone from the network, and its handle anyone's",
          read: async () =>
            Promise.all(
              [club, signs, rekeys, ...made].map(async ({ did, handle }) => [
                (
                  await (
                    await query(sandbox, "com.atproto.identity.resolveHandle", {
                      handle
                    })
                  ).json<{ did: string }>()
                ).did,
                (
                  await (
                    await query(sandbox, "com.atproto.sync.getRepoStatus", {
                      did
                    })
                  ).json<{ active: boolean }>()
                ).active
              ])
            ),
          write: async (round) => {
            made.push(await makeGroup(sandbox, "alice", `made-${nth(round)}`));
          }
        },
        {
          what: "a group's public repo and its files",
          why: "a commit that doesn't check, or a file that isn't there, and no relay or app takes the group's word again",
          read: async () => {
            const listed = await (
              await query(sandbox, "com.atproto.sync.listBlobs", {
                did: club.did
              })
            ).json<{ cids: string[] }>();
            const files = await Promise.all(
              listed.cids.map(async (cid) =>
                (
                  await query(sandbox, "com.atproto.sync.getBlob", {
                    did: club.did,
                    cid
                  })
                ).text()
              )
            );

            return { repo: await repoOf(club.did), files: files.toSorted() };
          },
          write: async (round) => {
            const named = { repo: club.did, collection: NOTE };
            const record = async (
              rkey: string,
              text: string
            ): Promise<void> => {
              ok(
                "putRecord",
                await asGroup(sandbox, mover, "com.atproto.repo.putRecord", {
                  body: {
                    ...named,
                    rkey,
                    record: {
                      $type: NOTE,
                      text,
                      file: await upload(mover, text)
                    }
                  }
                })
              );
            };

            await record("kept", `kept, as of round ${nth(round)}`);
            await record(`round-${nth(round)}`, `round ${nth(round)}`);
            await record("gone", `gone in round ${nth(round)}`);
            ok(
              "deleteRecord",
              await asGroup(sandbox, mover, "com.atproto.repo.deleteRecord", {
                body: { ...named, rkey: "gone" }
              })
            );
          }
        },
        {
          what: "a group's members and their roles",
          why: "someone who was put out must not be let back in by the host going back, nor a member lose what they may do",
          read: async () => {
            const [listed, groups, records] = [
              await ask(alice, `${INTERNAL}.listMembers`, inClub),
              await ask(bob, `${INTERNAL}.getActorGroups`, {
                params: { actor: bob.did }
              }),
              await readRepo(sandbox, membersOf(club.did), club.did, bob)
            ];

            return {
              members: Object.fromEntries(
                (listed["members"] as Record<string, unknown>[]).map(
                  (member) => [
                    (member["actor"] as { did: string }).did,
                    [only(member["roles"], "key"), member["accepted"]]
                  ]
                )
              ),
              groups: only(groups["groups"], "did"),
              // Labels aside, which the moderation queue reads.
              records: [...records].filter(([path]) => !path.startsWith(LABEL))
            };
          },
          write: async (round) => {
            const role = `role-${nth(round)}`;

            await admit(sandbox, alice, club.did, [gina]);
            ok("gina's confirmation", await confirm(sandbox, gina, club.did));
            ok(
              "the roles",
              await writeAs(sandbox, alice, club.did, membersOf(club.did), [
                create("org.atgrp.role", role, {
                  displayName: role,
                  permissions: [`repo:${NOTE}`]
                }),
                update(
                  "org.atgrp.membership",
                  bob.did,
                  membership(["member", role])
                ),
                remove("org.atgrp.membership", gina.did)
              ])
            );
          }
        },
        {
          what: "requests to join",
          why: "someone waiting on a group would wait for ever on one that lost their request",
          read: async () =>
            only(
              (await ask(alice, "org.atgrp.listJoinRequests", inClub))[
                "requests"
              ],
              "member",
              "createdAt",
              "message"
            ),
          write: async (round) => {
            if (round > 1) {
              await ask(alice, "org.atgrp.denyJoinRequest", {
                body: { group: club.did, member: dave.did }
              });
            }

            await ask(dave, "org.atgrp.requestJoin", {
              body: {
                group: club.did,
                message: `asked in round ${nth(round)}`
              }
            });
          }
        },
        {
          what: "invites",
          why: "an invite the group took back must stay taken back, and one it gave must still let its invitee in",
          read: async () => ({
            given: only(
              (await ask(alice, `${INTERNAL}.listInvites`, inClub))["invites"],
              "uri",
              "invitee",
              "message"
            ),
            got: only(
              (await ask(erin, `${INTERNAL}.getActorInvites`, {}))["invites"],
              "message"
            )
          }),
          write: async (round) => {
            if (invited !== undefined) {
              ok(
                "the invite taken back",
                await uninvite(sandbox, alice, club.did, invited)
              );
            }

            const answer = await invite(
              sandbox,
              alice,
              club.did,
              erin.did,
              inviteRecord({ message: `from round ${nth(round)}` })
            );

            ok("the invite", answer);
            invited = String(answer.body["uri"]);
          }
        },
        {
          what: "spaces, their records, files and writers",
          why: "what members wrote to each other is kept nowhere else but where they wrote it, and is read through the host alone",
          read: async () =>
            Promise.all(
              forums.map(async (space) => ({
                space,
                own: [...(await readRepo(sandbox, space, club.did, bob))],
                files: (
                  await readerFor(sandbox, space, bob).listBlobs(
                    club.did as `did:${string}:${string}`
                  )
                ).cids.map(String),
                writers: (await writers(sandbox, space, bob)).toSorted(),
                all: only(
                  (
                    await ask(bob, `${INTERNAL}.listSpaceRecords`, {
                      params: { group: club.did, space }
                    })
                  )["records"],
                  "uri",
                  "cid",
                  "value"
                )
              }))
            ),
          write: async (round) => {
            const skey = `round-${nth(round)}`;
            const space = spaceOf(club.did, FORUM, skey);
            const grants = [
              { role: "member", read: true, write: true },
              {
                role: "keeper",
                read: true,
                permissions: [`space:${FORUM}?collection=*`]
              }
            ];

            ok(
              "createSpace",
              await manage(
                sandbox,
                alice,
                club.did,
                space,
                "com.atproto.space.createSpace",
                {
                  spaceType: FORUM,
                  skey,
                  policy: { $type: "org.atgrp.policy", grants }
                }
              )
            );
            forums.push(space);

            // In the new space and in the first, so that each version writes in one the other made.
            for (const at of new Set([forums[0] ?? space, space])) {
              const token = await groupToken(sandbox, alice, club.did, at);
              const file = await upload(mover, `a file of ${skey} in ${at}`);
              const written = await asGroup(
                sandbox,
                token,
                "com.atproto.space.applyWrites",
                {
                  body: {
                    repo: club.did,
                    space: at,
                    writes: [
                      create(NOTE, skey, { text: skey, file }),
                      create(NOTE, `${skey}-gone`, { text: "gone" })
                    ]
                  }
                }
              );

              ok("the group's records", written);
              ok(
                "a record of the group's deleted",
                await writeAs(sandbox, alice, club.did, at, [
                  remove(NOTE, `${skey}-gone`)
                ])
              );
              ok(
                "bob's record",
                await writeOwn(sandbox, bob, at, NOTE, skey, { text: skey })
              );
              // His PDS tells the host in its own time, and the host then reads it.
              await comes(async () => bobsIn(at, skey));
            }

            ok(
              "updateSpace",
              await manage(
                sandbox,
                alice,
                club.did,
                space,
                "com.atproto.space.updateSpace",
                {
                  space,
                  policy: {
                    $type: "org.atgrp.policy",
                    grants,
                    publicRead: true
                  }
                }
              )
            );
          }
        },
        {
          what: "a space under atproto's own policy, and who is let in it",
          why: "its list is all that says who reads it: lost, it is closed to its readers; an older one put back, open to someone taken off",
          read: async () => {
            const space = spaceOf(club.did, INBOX);
            const listed = await asGroup(
              sandbox,
              mover,
              "com.atproto.memberspace.listMembers",
              { params: { space } }
            );

            ok("listMembers", listed);

            return {
              members: only(listed.body["members"], "did", "read", "write"),
              writers: (await writers(sandbox, space, bob)).toSorted()
            };
          },
          write: async (round) => {
            const space = spaceOf(club.did, INBOX);

            if (round === 1) {
              ok(
                "createSpace",
                await manage(
                  sandbox,
                  alice,
                  club.did,
                  space,
                  "com.atproto.space.createSpace",
                  {
                    spaceType: INBOX,
                    skey: "self",
                    policy: { $type: MEMBER, publicWrite: true }
                  }
                )
              );
            }

            // Carol is let in and out again, and Bob reads it throughout.
            ok(
              "putMembers",
              await asGroup(
                sandbox,
                await groupToken(sandbox, alice, club.did, space),
                "com.atproto.memberspace.putMembers",
                {
                  body: {
                    space,
                    members: [
                      { did: bob.did, read: true, write: round > 1 },
                      { did: carol.did, read: round % 2 === 1, write: false }
                    ]
                  }
                }
              )
            );

            // Two strangers to the group, one of them new: anyone may write in it, so many times.
            for (const stranger of [hank, [dave, erin, frank][round - 1]!]) {
              ok(
                "a stranger's record",
                await writeOwn(sandbox, stranger, space, NOTE, TID.now(), {
                  text: "hello"
                })
              );
              await comes(async () => writesIn(space, stranger));
            }
          }
        },
        {
          what: "who hears of a space's changes",
          why: "a server that registered with one version has no way to know it must again with another: it would show its people a space as it was",
          // What was heard, and that only: hearing needs a change, which `write` makes.
          read: async () => [...heard],
          write: async (round) => {
            const name = `round-${nth(round)}`;
            const space = metaOf(club.did);
            const listens = async (
              at: string,
              endpoint: string
            ): Promise<void> => {
              const key = await P256PrivateKeyExportable.createKeypair();
              const answer = await answerOf(
                await sandbox.fetch(
                  "/xrpc/com.atproto.space.authorizeSpaceSync",
                  {
                    method: "POST",
                    headers: { "content-type": "application/json" },
                    body: JSON.stringify({
                      space: at,
                      credentialKey: await key.exportPublicKey("did"),
                      notify: { endpoint, token: name }
                    })
                  }
                )
              );

              ok("the registration", answer);
            };

            await listens(space, "https://hears.test");
            ok(
              "the about record",
              await writeAs(sandbox, alice, club.did, space, [
                update("org.atgrp.about", "self", { displayName: name })
              ])
            );
            // Told by each registration there is: this round's, and those of the versions before.
            await expect
              .poll(
                () => {
                  const rev = heard.at(-1)?.rev;

                  return heard
                    .flatMap((word) =>
                      word.rev === rev ? [String(word.token)] : []
                    )
                    .toSorted();
                },
                { timeout: 5000 }
              )
              .toEqual(
                Array.from(
                  { length: round },
                  (_, before) => `round-${nth(before + 1)}`
                ).toSorted()
              );

            // And word that doesn't land, of a space deleted, which the host then owes.
            const gone = spaceOf(club.did, FORUM, `gone-${nth(round)}`);

            ok(
              "createSpace",
              await manage(
                sandbox,
                alice,
                club.did,
                gone,
                "com.atproto.space.createSpace",
                {
                  spaceType: FORUM,
                  skey: `gone-${nth(round)}`,
                  policy: { $type: MEMBER, publicRead: true }
                }
              )
            );
            await listens(gone, "https://fails.test");
            ok(
              "deleteSpace",
              await manage(
                sandbox,
                alice,
                club.did,
                gone,
                "com.atproto.space.deleteSpace",
                { space: gone }
              )
            );
            await expect(mayRead(sandbox, gone)).resolves.toBe("SpaceDeleted");
          }
        },
        {
          what: "credentials to read a space, and those revoked",
          why: "a credential works for hours at whatever version answers: one revoked when its holder was put out must not read again",
          read: async () =>
            credentials === undefined
              ? undefined
              : {
                  space: credentials.reads.token,
                  reads: await readsWith(credentials.reads),
                  through: await readsWith(credentials.through),
                  revoked: await readsWith(credentials.revoked)
                },
          write: async () => {
            const space = metaOf(club.did);
            const members = membersOf(club.did);

            await admit(sandbox, alice, club.did, [gina]);

            const revoked = await readerFor(sandbox, members, gina).authorize();

            await expect(readsWith(revoked)).resolves.toBe(true);
            ok(
              "gina put out",
              await writeAs(sandbox, alice, club.did, members, [
                remove("org.atgrp.membership", gina.did)
              ])
            );
            // One bought through an app signed in as the group, which ends with its grant.
            credentials = {
              revoked,
              reads: await readerFor(sandbox, members, bob).authorize(),
              through: await reader(sandbox, space, async () => {
                const { status, body } = await asGroup(
                  sandbox,
                  mover,
                  "com.atproto.space.getDelegationToken",
                  { params: { space } }
                );

                ok("getDelegationToken", { status, body });

                return String(body["token"]);
              }).authorize()
            };
            await expect(readsWith(revoked)).resolves.not.toBe(true);
          }
        },
        {
          what: "the apps signed in as a group, and what they did",
          why: "an app signed in stays so until someone ends it, whichever version signed it in, and the log is how a group learns what was done as it",
          read: async () => {
            const { sessions, activity } = await ask(
              alice,
              `${INTERNAL}.listGroupTokens`,
              inClub
            );

            return {
              sessions: only(
                sessions,
                "tokenId",
                "clientId",
                "member",
                "source",
                "scope",
                "grantedAt"
              ).filter(({ source }) => source === "oauth"),
              // A group token taken, by the steward or by the tests' own reading, is logged as it is: only what was done is read here.
              activity: only(activity, "member", "action", "at").filter(
                ({ action }) => !String(action).startsWith("took a token")
              ),
              answered: await Promise.all(
                apps.map(async (app) =>
                  asGroup(
                    sandbox,
                    app,
                    "com.atproto.server.checkAccountStatus",
                    {}
                  ).then(({ status }) => status)
                )
              )
            };
          },
          write: async () => {
            // The one the version before signed in is refreshed by this one, as an app is within hours of any deploy.
            const last = apps.pop();

            if (last !== undefined) {
              apps.push(await refresh(last, `atproto repo:${NOTE}`));
            }

            const app = await groupSession(
              sandbox,
              alice,
              club.did,
              `atproto repo:${NOTE}`
            );

            apps.push(app);
            ok(
              "createRecord",
              await asGroup(sandbox, app, "com.atproto.repo.createRecord", {
                body: {
                  repo: club.did,
                  collection: NOTE,
                  record: { $type: NOTE, text: "by an app" }
                }
              })
            );

            // Two left where the host stops: one waiting to be approved, one approved whose app has yet to come for it.
            const form = {
              redirect_uri: CALLBACK,
              scope: "atproto",
              login_hint: club.did
            };
            const client = loopbackClient("atproto", CALLBACK);

            await push(sandbox, client, form);
            await approve(
              sandbox,
              alice,
              (await push(sandbox, client, form)).requestUri,
              club.did
            );
          }
        },
        {
          what: "permission sets looked up for apps",
          why: "an app whose set can't be read back is refused its sign-in, until what was kept of it lapses",
          unseen: true,
          read: async () =>
            String(
              (
                await groupSession(
                  sandbox,
                  alice,
                  signs.did,
                  `atproto include:${SET}`
                )
              ).body["scope"]
            )
              .split(" ")
              .toSorted(),
          write: async () => {
            // Read by asking: the first round asks the publisher, and the others what was kept, within minutes.
          }
        },
        {
          what: "a group's preferences in Bluesky's apps",
          why: "its feeds and muted words are kept at the host alone",
          read: async () => {
            const app = await groupSession(
              sandbox,
              alice,
              signs.did,
              `atproto ${PREFERENCES.join(" ")}`
            );
            const answer = await asGroup(
              sandbox,
              app,
              "app.bsky.actor.getPreferences",
              {}
            );

            ok("getPreferences", answer);

            return answer.body["preferences"];
          },
          write: async (round) => {
            const app = await groupSession(
              sandbox,
              alice,
              signs.did,
              `atproto ${PREFERENCES.join(" ")}`
            );

            ok(
              "putPreferences",
              await asGroup(sandbox, app, "app.bsky.actor.putPreferences", {
                body: {
                  preferences: [
                    {
                      $type: "app.bsky.actor.defs#interestsPref",
                      tags: [`round-${nth(round)}`]
                    }
                  ]
                }
              })
            );
          }
        },
        {
          what: "the moderation queue and its histories",
          why: "what a moderator hid or resolved must stand, and what was reported still be there to be looked at",
          read: async () => {
            const { subjects } = await ask(
              alice,
              `${MOD}.querySubjects`,
              inClub
            );
            const listed = only(
              subjects,
              "subject",
              "status",
              "tags",
              "reportCount",
              "createdAt",
              "updatedAt"
            );

            return Promise.all(
              listed.map(async (subject) => ({
                ...subject,
                history: only(
                  (
                    await ask(alice, `${MOD}.querySubjectHistory`, {
                      params: {
                        group: club.did,
                        subject: String(subject["subject"])
                      }
                    })
                  )["events"],
                  "eventId",
                  "createdAt",
                  "createdBy",
                  "event"
                )
              }))
            );
          },
          write: async (round) => {
            const note = `${membersOf(club.did)}/${bob.did}/${NOTE}/${TID.now()}`;

            for (const subject of [bob.did, note]) {
              await ask(carol, `${MOD}.submitReport`, {
                body: {
                  group: club.did,
                  subject,
                  reasonType: `${MOD}.defs#reasonSpam`,
                  reason: `in round ${nth(round)}`
                }
              });
            }

            await ask(alice, `${MOD}.updateSubject`, {
              body: {
                group: club.did,
                subject: bob.did,
                status: "resolved",
                note: "looked at",
                addTags: [`round-${nth(round)}`],
                ...(round > 1 && { removeTags: [`round-${nth(round - 1)}`] })
              }
            });
            ok(
              "the label",
              await writeAs(sandbox, alice, club.did, membersOf(club.did), [
                create(LABEL, TID.now(), labelOn(note, "spam")),
                create(LABEL, TID.now(), labelOn(bob.did, "spam"))
              ])
            );
            await ask(bob, `${MOD}.submitAppeal`, {
              body: { group: club.did, subject: bob.did, note: "not so" }
            });
          }
        },
        {
          what: "someone the group had forgotten",
          why: "they asked for it, and the rest of it is owed three days on: a version that lost sight of that would keep them for good",
          unseen: true,
          read: async () => {
            const listed = await ask(alice, `${INTERNAL}.listMembers`, inClub);
            const { events } = await ask(alice, `${MOD}.querySubjectHistory`, {
              params: { group: club.did, subject: frank.did }
            });

            return {
              member: (listed["members"] as { actor: { did: string } }[]).some(
                ({ actor }) => actor.did === frank.did
              ),
              history: events
            };
          },
          write: async () => {
            await admit(sandbox, alice, club.did, [frank]);
            await ask(alice, "test.cumulus.forgetMember", {
              body: { group: club.did, member: frank.did }
            });
          }
        },
        {
          what: "a group's recovery keys",
          why: "they are a steward's way back from a host that fails, so the host must not say one is there that isn't, nor drop one",
          read: async () =>
            only(
              (await ask(alice, `${INTERNAL}.listRecoveryKeys`, inClub))[
                "keys"
              ],
              "key",
              "addedBy",
              "addedAt"
            ),
          write: async () => {
            await ask(alice, `${INTERNAL}.addRecoveryKey`, {
              body: {
                group: club.did,
                key: await (
                  await Secp256k1PrivateKeyExportable.createKeypair()
                ).exportPublicKey("did")
              }
            });
          }
        },
        {
          what: "an operation signed for a group and not sent",
          why: "whoever holds one can move the group with it, until the host withdraws it: one that a version before signed no less",
          unseen: true,
          read: async () => operations(signs.did),
          write: async (round) => {
            const before = await operations(signs.did);
            const app = await groupSession(sandbox, alice, signs.did, MOVING);

            ok(
              "requestPlcOperationSignature",
              await sessionPost(
                sandbox,
                app,
                "com.atproto.identity.requestPlcOperationSignature"
              )
            );
            ok(
              "signPlcOperation",
              await asGroup(
                sandbox,
                app,
                "com.atproto.identity.signPlcOperation",
                { body: { alsoKnownAs: [`at://round-${nth(round)}.test`] } }
              )
            );

            // The one signed in the round before is withdrawn as this one is signed: an operation of the host's own put in its place.
            if (round > 1) {
              await expect(
                eventually(async () => (await operations(signs.did)) > before)
              ).resolves.toBe(true);
            }
          }
        },
        {
          what: "a group's keys, changed by the operator",
          why: "a group whose keys can't be read back can sign nothing again, and is over",
          read: async () => {
            const { states } = await ask(
              oscar,
              "test.cumulus.changeGroupKeys",
              {
                body: {
                  before: new Date(0).toISOString(),
                  group: rekeys.did,
                  check: true
                }
              }
            );

            return {
              states: only(states, "state", "groups"),
              // Checked against the key its DID document names.
              repo: await repoOf(rekeys.did),
              operations: await operations(rekeys.did)
            };
          },
          write: async (round) => {
            const { failed } = await ask(
              oscar,
              "test.cumulus.changeGroupKeys",
              {
                body: { before: new Date().toISOString(), group: rekeys.did }
              }
            );

            expect(failed).toEqual([]);
            ok(
              "the about record",
              await writeAs(sandbox, alice, rekeys.did, metaOf(rekeys.did), [
                update("org.atgrp.about", "self", {
                  displayName: `keys of round ${nth(round)}`
                })
              ])
            );
          }
        },
        {
          what: "an account on its way here from another host",
          why: "it is its new host's session that its move goes on with, for a day: a deploy in the middle must not strand it",
          read: async () =>
            arrival === undefined
              ? undefined
              : {
                  session: arrival,
                  ...only(
                    [
                      await (
                        await arriving(
                          sandbox,
                          arrival,
                          "com.atproto.server.checkAccountStatus"
                        )
                      ).json()
                    ],
                    "activated",
                    "validDid",
                    "repoRev"
                  )[0]
                },
          write: async () => {
            const answer = await answerOf(
              await arriving(
                sandbox,
                await serviceAuth(sandbox, hank, CREATE_ACCOUNT),
                CREATE_ACCOUNT,
                {
                  json: { handle: `hank${sandbox.handleDomain}`, did: hank.did }
                }
              )
            );

            ok(CREATE_ACCOUNT, answer);
            arrival = String(answer.body["accessJwt"]);
          }
        },
        {
          what: "who may start groups, and the codes that let them",
          why: "a code used up or disabled must admit no one more, and whoever was admitted still be",
          read: async () => ({
            codes: (
              (await ask(oscar, `${INTERNAL}.listInviteCodes`, {}))[
                "codes"
              ] as Record<string, unknown>[]
            ).map((code) => ({
              ...only([code], "code", "useCount", "disabled", "createdBy")[0],
              uses: only(code["uses"], "usedBy", "usedAt")
            })),
            founders: only(
              (await ask(oscar, `${INTERNAL}.listFounders`, {}))["founders"],
              "did",
              "admittedAt",
              "inviteCode"
            )
          }),
          write: async (round) => {
            const code = async (): Promise<string> =>
              String(
                (
                  await ask(oscar, `${INTERNAL}.createInviteCode`, {
                    body: { useCount: 2 }
                  })
                )["code"]
              );

            await ask(
              [bob, carol, dave][round - 1]!,
              `${INTERNAL}.redeemInviteCode`,
              {
                body: { code: await code() }
              }
            );
            await ask(oscar, `${INTERNAL}.disableInviteCode`, {
              body: { code: await code() }
            });
            await ask(oscar, `${INTERNAL}.addFounder`, {
              body: { did: [erin, frank, gina][round - 1]!.did }
            });
          }
        },
        {
          what: "who signed out of the console",
          why: "someone who signed out on a machine they share is signed in on it again, if the host forgets that they did",
          // Asked of the host's object as its own code asks it: over the network it takes a browser, and a page of the person's PDS.
          read: async () => sandbox.call("HOST", "host", "signedOut", bob.did),
          write: async () => {
            await sandbox.call("HOST", "host", "signOut", bob.did, Date.now());

            // And a sign-in under way, which waits on its person's PDS.
            const started = await sandbox.terrarium.fetch(
              new Request(
                `${CONSOLE_URL}/console/login?${new URLSearchParams({ handle: bob.handle }).toString()}`,
                { redirect: "manual" }
              )
            );

            expect(started.status).toBeGreaterThanOrEqual(300);
            expect(started.status).toBeLessThan(400);
          }
        },
        {
          what: "the events its groups' changes made",
          why: "a relay comes back to the host with the last it had, whichever version serves then: one that lost any, or numbered them again, is one it stops trusting",
          read: async () => {
            const events = await subscribe(sandbox, "?cursor=0");
            const seen: unknown[] = [];

            try {
              // All it has at once, until no more comes.
              for (
                let waited = 300;
                !(await events.quiet(waited));
                waited = 100
              ) {
                while (!(await events.quiet(0))) {
                  const { header, body } = await events.next();

                  seen.push([
                    body["seq"],
                    header.t,
                    body["did"] ?? body["repo"],
                    body["rev"]
                  ]);
                }
              }
            } finally {
              events.close();
            }

            return seen;
          },
          write: async () => {
            ok(
              "createRecord",
              await asGroup(sandbox, mover, "com.atproto.repo.createRecord", {
                body: {
                  repo: club.did,
                  collection: NOTE,
                  record: { $type: NOTE, text: "an event" }
                }
              })
            );
          }
        }
      ];

      /** What each store held when the last version was stopped. */
      const kept = new Map<string, unknown>();

      beforeAll(async () => {
        storage = await mkdtempDisposable(join(tmpdir(), "cumulus-storage-"));
        sandbox = await startSandbox({
          accounts: PEOPLE,
          founders: ["alice"],
          admins: ["oscar"],
          storage: storage.path
        });
        ({ alice, bob, carol, dave, erin, frank, gina, hank, oscar } =
          sandbox.accounts as Record<(typeof PEOPLE)[number], Account>);
        await sandbox.terrarium.publishLexicons("posts", [
          {
            lexicon: 1,
            id: SET,
            defs: {
              main: {
                type: "permission-set",
                title: "Posts",
                permissions: [
                  { type: "permission", resource: "repo", collection: [NOTE] }
                ]
              }
            }
          }
        ]);
        sandbox.terrarium.mount("hears.test", async (request) => {
          const { url } = request;
          const body = await request.json<Record<string, unknown>>();

          if (url.endsWith("com.atproto.space.confirmRegistration")) {
            return Response.json({ challenge: body["challenge"] });
          }

          heard.push({
            token: body["token"],
            rev: (body["update"] as { spaceRev?: unknown }).spaceRev
          });

          return new Response("");
        });
        sandbox.terrarium.mount("fails.test", async (request) =>
          request.url.endsWith("com.atproto.space.confirmRegistration")
            ? Response.json({
                challenge: (await request.json<{ challenge: string }>())
                  .challenge
              })
            : new Response("", { status: 503 })
        );
        ok("erin's inbox", await makeInbox(sandbox, erin));

        club = await makeGroup(sandbox, "alice", "club", {
          joinPolicy: "approval"
        });
        signs = await makeGroup(sandbox, "alice", "signs");
        rekeys = await makeGroup(sandbox, "alice", "rekeys");
        inClub.params = { group: club.did };
        await admit(sandbox, alice, club.did, [bob, carol]);
        ok("bob's confirmation", await confirm(sandbox, bob, club.did));
        ok(
          "alice's role",
          await writeAs(sandbox, alice, club.did, membersOf(club.did), [
            create("org.atgrp.role", "keeper", {
              permissions: [`space:${INBOX}?action=read&action=read_self`]
            }),
            update(
              "org.atgrp.membership",
              alice.did,
              membership(["member", "admin", "keeper"])
            )
          ])
        );
        mover = await groupSession(
          sandbox,
          alice,
          club.did,
          `${MOVING} space:${INBOX}?authority=*&action=read_self`
        );
      }, 300_000);

      afterAll(async () => {
        await sandbox?.dispose();
        await storage?.remove();
      });

      describe.each([
        { round: 1, version: "this checkout's", old: false },
        { round: 2, version: "the floor's", old: true },
        { round: 3, version: "this checkout's, back again", old: false }
      ])("the version serving is $version", ({ round, old }) => {
        let built: Built;

        beforeAll(async () => {
          const script = inject("bundles")[MAIN];

          if (script === undefined) {
            throw new Error("the global setup built no Worker");
          }

          built = old
            ? await builtAt(FLOOR)
            : { script, worker: inject("worker") };
          // Keys of groups made before are kept as they are, and of those made from now on under this.
          await sandbox.restart(
            false,
            { KEY_ENCRYPTION_KEY: "a1".repeat(32) },
            built
          );
        }, 120_000);

        afterAll(async () => {
          for (const { what, read } of stores) {
            kept.delete(what);

            try {
              kept.set(what, await read());
            } catch {
              // Said by the test that wrote it, and by the next version's reading it: the other stores are held to theirs.
            }
          }
        }, 120_000);

        it("starts, and is the version it is taken for, so that what follows is said of it", async () => {
          const health = await (
            await sandbox.fetch("/xrpc/_health")
          ).json<Record<string, unknown>>();
          const build = built.worker.env?.["BUILD"];

          expect(build).toMatchObject({ value: expect.any(String) as unknown });
          expect(health).toMatchObject({
            build: build?.type === "text" ? build.value : undefined,
            storage: STORAGE
          });
        });

        // All of it read before any is written, which changes the rest: a write is an event, and logged.
        it.each(round === 1 ? [] : stores)(
          "reads $what, as the version before left them",
          async ({ what, why, read }) => {
            expect(kept.has(what)).toBe(true);
            // Beside why it matters, for whoever reads the failure.
            expect({ why, held: await read() }).toEqual({
              why,
              held: kept.get(what)
            });
          }
        );

        it.each(stores)(
          "writes $what, over what is there",
          async ({ what, unseen = false, read, write }) => {
            await write(round);

            const now = await read();

            // Or the reading, here and by the next version, would show nothing.
            expect(isDeepStrictEqual(now, kept.get(what)) && !unseen).toBe(
              false
            );
          }
        );
      });

      it("wrote to every table there is, but those named here and why: one nobody wrote to was held to nothing", async () => {
        await sandbox.dispose();

        const files = (await readdir(storage.path, { recursive: true })).filter(
          (file) => file.endsWith(".sqlite")
        );
        const written = new Map<string, number>();

        for (const file of files) {
          using database = new DatabaseSync(join(storage.path, file));

          for (const { name } of database
            .prepare(
              "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name NOT GLOB '_cf_*' AND name NOT GLOB '_mf_*'"
            )
            .all()) {
            const [row] = database
              .prepare(`SELECT COUNT(*) AS n FROM "${String(name)}"`)
              .all();

            written.set(
              String(name),
              (written.get(String(name)) ?? 0) + Number(row?.["n"])
            );
          }
        }

        expect(written.size).toBeGreaterThan(0);
        expect(
          [...written]
            .flatMap(([name, rows]) => (rows === 0 ? [name] : []))
            .toSorted()
        ).toEqual(Object.keys(EMPTY).toSorted());
      });
    }
  );
}
