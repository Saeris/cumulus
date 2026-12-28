/**
 * The built bundle as a sandbox's group host, as anyone runs it with Terrarium (`groupHost.worker`), driven by Terrarium's own helpers, which do what members' apps do over the network: `createGroup` with roles and members, `joinGroup` under each join policy, `admit`, `confirmMembership`, and the sandbox's list of its groups. The rest of the suite mounts the host itself (`sandbox.ts`), with settings of its own; this shows the bundle works where Terrarium puts it, with the settings Terrarium gives it, at `https://groups.terrarium.test`.
 */
import {
  createTerrarium,
  serviceAuth,
  type Account,
  type Group,
  type Terrarium
} from "@saeris/terrarium";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import {
  GROUP_HOST,
  GROUP_HOST_URL,
  groupHostClient,
  WORKER
} from "./worker-host";

let terrarium: Terrarium;
let accounts: Record<string, Account>;

/** Who `name` is to the host, by their own service auth: `getGroup`'s `viewer` for them in `group`. */
const standing = async (
  name: string,
  group: Group
): Promise<{ member: boolean; roles: string[]; accepted?: boolean }> => {
  const lxm = "org.atgrp.internal.getGroup";
  const person = accounts[name];

  if (person === undefined) {
    throw new Error(`no account ${name}`);
  }

  const response = await terrarium.fetch(
    new Request(`${GROUP_HOST_URL}/xrpc/${lxm}?group=${group.did}`, {
      headers: {
        authorization: `Bearer ${await serviceAuth(
          groupHostClient(async (request) => terrarium.fetch(request)),
          person,
          lxm
        )}`
      }
    })
  );

  expect(response.status).toBe(200);

  const { viewer } = (
    await response.json<{
      group: {
        viewer: {
          member: boolean;
          roles: { role: string }[];
          accepted?: boolean;
        };
      };
    }>()
  ).group;

  return {
    member: viewer.member,
    roles: viewer.roles.map(({ role }) => role).toSorted(),
    ...(viewer.accepted !== undefined && { accepted: viewer.accepted })
  };
};

describe("as a sandbox's group host", () => {
  let club: Group;

  beforeAll(async () => {
    terrarium = await createTerrarium({ groupHost: { worker: WORKER } });
    accounts = {
      alice: await terrarium.createAccount({ name: "alice" }),
      bob: await terrarium.createAccount({ name: "bob", engine: "reference" }),
      carol: await terrarium.createAccount({ name: "carol" }),
      dave: await terrarium.createAccount({ name: "dave" })
    };
    club = await terrarium.createGroup({
      name: "club",
      founder: "alice",
      joinPolicy: "approval",
      roles: [
        {
          id: "poster",
          displayName: "Poster",
          permissions: ["repo:com.example.post"],
          canAssign: []
        }
      ],
      members: { bob: ["poster"] }
    });
  }, 180_000);

  afterAll(async () => {
    await terrarium.dispose();
  });

  it("is where Terrarium says, and its groups' handles resolve there", async () => {
    expect(terrarium.groupHost).toBe(GROUP_HOST_URL);
    expect(club.handle).toBe("club.groups.test");
    expect(terrarium.groups().map(({ did }) => did)).toContain(club.did);

    // By the group's own address, as any resolver asks it.
    const atAddress = await terrarium.fetch(
      new Request(`https://${club.handle}/.well-known/atproto-did`)
    );

    expect((await atAddress.text()).trim()).toBe(club.did);

    // Terrarium runs the bundle by itself, without the commit and the stamp `cf build` gives the Worker beside it.
    await expect(
      (
        await terrarium.fetch(new Request(`${GROUP_HOST_URL}/xrpc/_health`))
      ).json()
    ).resolves.toMatchObject({ commit: null, build: null });

    // And as the host says it, at its own address.
    const resolved = await terrarium.fetch(
      new Request(
        `https://${GROUP_HOST}/xrpc/com.atproto.identity.resolveHandle?handle=${club.handle}`
      )
    );

    await expect(resolved.json()).resolves.toEqual({ did: club.did });
  });

  it("a group made with roles and members gives each their roles, its founder its admin", async () => {
    await expect(standing("alice", club)).resolves.toEqual({
      member: true,
      roles: ["admin", "member"],
      accepted: true
    });
    // Admitted by the founder, as Terrarium's helpers do it; their own side is their app's to write.
    await expect(standing("bob", club)).resolves.toEqual({
      member: true,
      roles: ["member", "poster"],
      accepted: false
    });

    await terrarium.confirmMembership("club", "bob");

    expect((await standing("bob", club)).accepted).toBe(true);
  });

  it("under `approval`, someone asking waits until a member admits them", async () => {
    await expect(terrarium.joinGroup("club", "dave")).resolves.toBe("pending");
    expect((await standing("dave", club)).member).toBe(false);

    await terrarium.admit("club", "dave");

    await expect(standing("dave", club)).resolves.toMatchObject({
      member: true,
      roles: ["member"]
    });
  });

  it("under `open`, someone asking is let in at once, and their app confirms it", async () => {
    await terrarium.createGroup({
      name: "commons",
      founder: "alice",
      joinPolicy: "open"
    });

    const commons = terrarium.group("commons");

    expect(commons).toBeDefined();
    await expect(terrarium.joinGroup("commons", "carol")).resolves.toBe(
      "admitted"
    );
    await expect(standing("carol", commons!)).resolves.toEqual({
      member: true,
      roles: ["member"],
      accepted: true
    });
  }, 60_000);

  it("under `invite`, nobody uninvited gets in", async () => {
    await terrarium.createGroup({
      name: "lodge",
      founder: "alice",
      joinPolicy: "invite"
    });

    await expect(terrarium.joinGroup("lodge", "carol")).rejects.toThrow(
      /JoinClosed/u
    );
    expect((await standing("carol", terrarium.group("lodge")!)).member).toBe(
      false
    );
  }, 60_000);
});
