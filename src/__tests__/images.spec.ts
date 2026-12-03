import type { Account } from "@saeris/terrarium";
import { chromium, type Browser, type BrowserContext } from "playwright-core";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import type { Write } from "../repo/records";
import { asGroup, groupToken, proven } from "./as-group";
import { consoleSignIn } from "./console-browser";
import {
  createGroup,
  serviceAuth,
  startSandbox,
  type Sandbox
} from "./sandbox";

/**
 * A group's pictures at `/img/<did>/<cid>`, the reference host's own route, which its console draws a group's avatar from, and reads the avatar back from when it saves the group's profile: so a file is served exactly as it was uploaded, to exactly those who may see a record of the group's that references it, as the reference has it (`blobs.rs`). Who asks is whom the console's cookie names: an image carries no `Authorization`. Whatever is refused is a bare `404`, so a refusal says nothing of what is there.
 */

let sandbox: Sandbox;
let browser: Browser;
let alice: Account;
let bob: Account;
let carol: Account;
let oscar: Account;
let group: string;
const contexts: BrowserContext[] = [];
/** Each person's console cookie, as their browser sends it on to the host. */
const cookies = new Map<Account, string>();

/** The bytes of a picture, each `n` a picture of its own, with a CID of its own. */
const picture = (n: number): Uint8Array<ArrayBuffer> =>
  new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, n]);

/** The avatar, in the meta space; a photo in a space only admins read; a picture and a text in the public repo; and an upload no record took. */
const files = { avatar: "", album: "", posted: "", text: "", loose: "" };

const metaOf = (did: string): string => `at:space/${did}/org.atgrp.meta/self`;
const albumOf = (did: string): string =>
  `at:space/${did}/com.example.album/main`;

/** `/img/<did>/<cid>` asked as `who` is (by their console cookie), or as someone signed in nowhere. */
const img = async (
  who: Account | undefined,
  cid: string,
  { did = group, origin }: { did?: string; origin?: string } = {}
): Promise<Response> =>
  sandbox.fetch(`/img/${did}/${cid}`, {
    headers: {
      ...(who !== undefined && { cookie: cookies.get(who) ?? "" }),
      ...(origin !== undefined && { origin })
    }
  });

/** The status of `/img` for `cid`, as each of `people` asks it. */
const statuses = async (
  cid: string,
  people: readonly (Account | undefined)[]
): Promise<number[]> =>
  Promise.all(
    people.map(async (who) => {
      const response = await img(who, cid);

      await response.arrayBuffer();

      return response.status;
    })
  );

/** `bytes`, of the type `type`, uploaded as the group with `token`: the blob, as a record holds it. */
const upload = async (
  token: Awaited<ReturnType<typeof groupToken>>,
  type: string,
  bytes: Uint8Array
): Promise<{ ref: { $link: string } }> => {
  const response = await proven(
    sandbox,
    token.key,
    "/xrpc/com.atproto.repo.uploadBlob",
    { headers: { "content-type": type }, body: bytes, token: token.token }
  );

  if (!response.ok) {
    throw new Error(await response.text());
  }

  return (await response.json<{ blob: { ref: { $link: string } } }>()).blob;
};

/** `nsid` asked as the group, which must take it, or throws. */
const taken = async (...asked: Parameters<typeof asGroup>): Promise<void> => {
  const { status, body } = await asGroup(...asked);

  if (status !== 200) {
    throw new Error(`${asked[2]}: ${JSON.stringify(body)}`);
  }
};

/** `writes` as the group in `space`, as `member` may make them, or throws. */
const writeAs = async (
  member: Account,
  space: string,
  writes: Write[]
): Promise<void> => {
  const done = await sandbox.call<{ refused?: unknown }>(
    "GROUP",
    group,
    "writeAs",
    member.did,
    space,
    writes
  );

  if (done.refused !== undefined) {
    throw new Error(JSON.stringify(done.refused));
  }
};

/** Takes the group down, or puts it back, as oscar, who runs the host. */
const takedown = async (applied: boolean): Promise<void> => {
  const lxm = "com.atproto.admin.updateSubjectStatus";
  const response = await sandbox.fetch(`/xrpc/${lxm}`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      authorization: `Bearer ${await serviceAuth(sandbox, oscar, lxm)}`
    },
    body: JSON.stringify({
      subject: { $type: "com.atproto.admin.defs#repoRef", did: group },
      takedown: { applied }
    })
  });

  expect(response.status).toBe(200);
};

describe("a group's pictures, for the console to draw", () => {
  beforeAll(async () => {
    sandbox = await startSandbox({
      accounts: ["alice", "bob", "carol", "oscar"],
      admins: ["oscar"]
    });
    alice = sandbox.accounts["alice"]!;
    bob = sandbox.accounts["bob"]!;
    carol = sandbox.accounts["carol"]!;
    oscar = sandbox.accounts["oscar"]!;

    // Its meta space public, as a group starts unless asked otherwise.
    const made = await createGroup(sandbox, alice, {
      handle: "pictures.cumulus.test",
      displayName: "Pictures",
      joinPolicy: "open"
    });

    if (!made.ok) {
      throw new Error(await made.text());
    }

    group = (await made.json<{ did: string }>()).did;
    await sandbox.fetch("/xrpc/org.atgrp.requestJoin", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${await serviceAuth(sandbox, bob, "org.atgrp.requestJoin")}`
      },
      body: JSON.stringify({ group })
    });

    // Its avatar, as the console's settings page puts it.
    const meta = await groupToken(sandbox, alice, group, metaOf(group));
    const avatar = await upload(meta, "image/png", picture(1));

    files.avatar = avatar.ref.$link;
    await taken(sandbox, meta, "com.atproto.space.putRecord", {
      body: {
        repo: group,
        space: metaOf(group),
        collection: "org.atgrp.about",
        rkey: "self",
        record: {
          $type: "org.atgrp.about",
          displayName: "Pictures",
          avatar
        }
      }
    });

    // A space only its admins read, and a photo there.
    await taken(
      sandbox,
      await groupToken(sandbox, alice, group, albumOf(group)),
      "com.atproto.space.createSpace",
      {
        body: {
          spaceType: "com.example.album",
          skey: "main",
          policy: {
            $type: "org.atgrp.policy",
            grants: [
              {
                role: "admin",
                read: true,
                permissions: ["space:com.example.album?collection=*"]
              }
            ]
          }
        }
      }
    );

    const album = await groupToken(sandbox, alice, group, albumOf(group));
    const photo = await upload(album, "image/png", picture(2));

    files.album = photo.ref.$link;
    await taken(sandbox, album, "com.atproto.space.createRecord", {
      body: {
        repo: group,
        space: albumOf(group),
        collection: "com.example.photo",
        record: { $type: "com.example.photo", image: photo }
      }
    });

    // In its public repo, which an admin of the album may publish in: a picture, and a text.
    const posted = await upload(album, "image/png", picture(3));
    const text = await upload(
      album,
      "text/plain",
      new TextEncoder().encode("<script>alert(1)</script>")
    );

    files.posted = posted.ref.$link;
    files.text = text.ref.$link;

    for (const [rkey, file] of [
      ["picture", posted],
      ["text", text]
    ] as const) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- one commit after another
      await taken(sandbox, album, "com.atproto.repo.createRecord", {
        body: {
          repo: group,
          collection: "com.example.post",
          rkey,
          record: { $type: "com.example.post", file }
        }
      });
    }

    files.loose = (await upload(album, "image/png", picture(4))).ref.$link;

    // Each signed in to the console, as the browser sends its cookie on.
    browser = await chromium.launch();

    for (const who of [alice, bob, carol]) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- one browser sign-in at a time
      const { context, cookie } = await consoleSignIn(browser, sandbox, who);

      contexts.push(context);
      cookies.set(who, cookie);
    }
  }, 180_000);

  afterAll(async () => {
    for (const context of contexts) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each closed in turn
      await context.close();
    }

    await browser?.close();
    await sandbox?.dispose();
  });

  it("serves the group's avatar, as it was uploaded and never as a page, to whoever signed in its meta space lets read", async () => {
    // Its meta space is public: so anyone signed in, member or not.
    for (const who of [alice, bob, carol]) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- each in turn
      const served = await img(who, files.avatar);

      expect(served.status).toBe(200);
      // The console writes the avatar back with this type and this size, which the host holds to what was uploaded: anything else would fail the save.
      expect(Object.fromEntries(served.headers)).toMatchObject({
        "content-type": "image/png",
        "content-length": "9",
        "x-content-type-options": "nosniff",
        "content-security-policy": "default-src 'none'; sandbox",
        "cache-control": "private, max-age=31536000, immutable"
      });
      // oxlint-disable-next-line eslint/no-await-in-loop -- as above
      expect(new Uint8Array(await served.arrayBuffer())).toEqual(picture(1));
    }

    // In a space, it is for someone signed in, as the reference has it, as a group shows no more than its handle to anyone else; and a cookie a page elsewhere sends names nobody.
    await expect(statuses(files.avatar, [undefined])).resolves.toEqual([404]);
    expect(
      (await img(alice, files.avatar, { origin: "https://elsewhere.test" }))
        .status
    ).toBe(404);
  });

  it("serves a file in a space that isn't public only to whom its policy lets read it", async () => {
    // Only admins read the album: not a member, nor anyone else.
    await expect(
      statuses(files.album, [alice, bob, carol, undefined])
    ).resolves.toEqual([200, 404, 404, 404]);
  });

  it("serves a picture of the public repo to anyone, signed in or not, but nothing that isn't a picture", async () => {
    await expect(
      statuses(files.posted, [alice, carol, undefined])
    ).resolves.toEqual([200, 200, 200]);
    // A page could be made to run it: so not here, though the repo serves it to whoever syncs it.
    await expect(statuses(files.text, [alice, undefined])).resolves.toEqual([
      404, 404
    ]);
    expect(
      (
        await sandbox.fetch(
          `/xrpc/com.atproto.sync.getBlob?did=${group}&cid=${files.text}`
        )
      ).status
    ).toBe(200);
  });

  it("serves nothing a record of the group's doesn't reference, nor anything of what is no group here", async () => {
    await expect(statuses(files.loose, [alice])).resolves.toEqual([404]);
    await expect(statuses("not-a-cid", [alice])).resolves.toEqual([404]);
    expect(
      (
        await img(alice, files.posted, {
          did: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
        })
      ).status
    ).toBe(404);
    // A group's handle names it elsewhere, not here.
    expect(
      (await img(alice, files.posted, { did: "pictures.cumulus.test" })).status
    ).toBe(404);
  });

  it("serves nothing in a space that a !takedown of the group's takes out, until the label is taken back", async () => {
    const meta = metaOf(group);
    const rkey = "3mabcdefghij2";

    await writeAs(alice, meta, [
      {
        action: "create",
        collection: "com.atproto.label.record",
        rkey,
        value: {
          $type: "com.atproto.label.record",
          uri: `${meta}/${group}/org.atgrp.about/self`,
          val: "!takedown",
          cts: new Date().toISOString()
        }
      }
    ]);
    await expect(statuses(files.avatar, [alice, bob])).resolves.toEqual([
      404, 404
    ]);
    // Only what it labels: the album is not taken down.
    await expect(statuses(files.album, [alice])).resolves.toEqual([200]);

    await writeAs(alice, meta, [
      { action: "delete", collection: "com.atproto.label.record", rkey }
    ]);
    await expect(statuses(files.avatar, [alice, bob])).resolves.toEqual([
      200, 200
    ]);
  });

  it("serves nothing of a group taken down or switched off, to anyone, and serves it again once it is back", async () => {
    const all = async (): Promise<number[]> => [
      ...(await statuses(files.avatar, [alice])),
      ...(await statuses(files.album, [alice])),
      ...(await statuses(files.posted, [undefined]))
    ];

    await takedown(true);
    await expect(all()).resolves.toEqual([404, 404, 404]);
    await takedown(false);
    await expect(all()).resolves.toEqual([200, 200, 200]);

    await expect(
      sandbox.call("GROUP", group, "deactivate", alice.did)
    ).resolves.not.toHaveProperty("refused");
    await expect(all()).resolves.toEqual([404, 404, 404]);
    await expect(
      sandbox.call("GROUP", group, "activate", alice.did)
    ).resolves.not.toHaveProperty("refused");
    await expect(all()).resolves.toEqual([200, 200, 200]);
  });
});
