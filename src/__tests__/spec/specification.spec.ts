// oxlint-disable vitest/valid-title -- each test is titled by the claim it verifies, from spec/claims.ts
import { getAtprotoHandle } from "@atcute/identity";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import { createGroup, startSandbox, type Sandbox } from "../sandbox";
import { didDocument, makeGroup, query, type Group } from "./groups";
import { claim } from "./claim";

/**
 * "Atmosphere Groups specification", the spec's opening: what a group is. Everything an app does with a group starts from its DID, so a group must be one, and one only.
 */

describe('the spec\'s opening, "Atmosphere Groups specification"', () => {
  let sandbox: Sandbox;
  let riders: Group;
  let cyclists: Group;

  beforeAll(async () => {
    sandbox = await startSandbox({ accounts: ["alice", "bob"] });
    riders = await makeGroup(sandbox, "alice", "riders");
    cyclists = await makeGroup(sandbox, "bob", "cyclists");
  }, 120_000);

  afterAll(async () => {
    await sandbox.dispose();
  });

  it(claim("spec.group-is-a-did"), async () => {
    // The group is named by a DID anyone resolves, and the host knows the group by it.
    expect(riders.did).toMatch(/^did:plc:[a-z2-7]{24}$/u);
    expect((await didDocument(sandbox, riders.did)).id).toBe(riders.did);
    await expect(
      (
        await query(sandbox, "com.atproto.repo.describeRepo", {
          repo: riders.did
        })
      ).json()
    ).resolves.toMatchObject({ did: riders.did, handle: riders.handle });
  });

  it(claim("spec.one-to-one"), async () => {
    // Two groups are two DIDs.
    expect(riders.did).not.toBe(cyclists.did);

    for (const { did, handle } of [riders, cyclists]) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- one group, then the other
      const resolved = await query(
        sandbox,
        "com.atproto.identity.resolveHandle",
        {
          handle
        }
      );

      // oxlint-disable-next-line eslint/no-await-in-loop -- as above
      await expect(resolved.json()).resolves.toEqual({ did });
      // oxlint-disable-next-line eslint/no-await-in-loop -- as above
      expect(getAtprotoHandle(await didDocument(sandbox, did))).toBe(handle);
    }

    // Asking for the same group again makes no second DID for it.
    const again = await createGroup(sandbox, sandbox.accounts["alice"]!, {
      handle: riders.handle,
      displayName: "Riders again"
    });

    expect(again.status).toBe(400);
    await expect(again.json()).resolves.toMatchObject({ error: "HandleTaken" });

    const { repos } = await (
      await query(sandbox, "com.atproto.sync.listRepos")
    ).json<{ repos: { did: string }[] }>();

    expect(repos.map(({ did }) => did).toSorted()).toEqual(
      [riders.did, cyclists.did].toSorted()
    );
  });
});
