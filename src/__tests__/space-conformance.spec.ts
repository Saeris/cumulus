import {
  ALPHA_BUILD,
  createSyncerInbox,
  filterCatalog,
  runChecks,
  type RunReport
} from "@getcirrus/space-conformance";
import {
  fullCatalog,
  KeypairIdentityProvider
} from "@getcirrus/space-conformance/full";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import { proven } from "./as-group";
import { groupSession } from "./oauth-app";
import { HOST_URL, startSandbox, type Sandbox } from "./sandbox";
import { makeGroup } from "./spec/groups";

/**
 * Cirrus's black-box conformance suite for atproto spaces (`@getcirrus/space-conformance`), run against a group's spaces here as Terrarium runs it against an account's PDS: the group is the target, an app signed in as the group (approved by its founder, an admin) is the operator, and every party the protocol calls back (syncers, foreign identities) lives in the sandbox. A group host is not a PDS, so some checks don't apply, and each check left out is named below with why; every other check must pass.
 */

const INBOX = "inbox.conformance.internal";

/** A did:web host for a harness identity: one host each, since atproto's did:web has no paths. */
const hostFor = (role: string): string =>
  `${role.toLowerCase().replaceAll(/[^a-z0-9-]/gu, "-")}.identities.internal`;

/** What the operator's session asks for, the nearest a group's session comes to a PDS account's full access: every space of any authority, read, written and managed (a foreign authority's, for the checks that write in or manage a space the group is not the authority of), and its public repo and files (for the blob checks). */
const SCOPE = [
  "atproto",
  "space:*?authority=*&collection=*&action=read&action=create&action=update&action=delete&manage=create&manage=update&manage=delete",
  "repo:*",
  "blob:*/*"
].join(" ");

/**
 * The checks this host fails, by why: each fails today, and one that starts passing fails this test until it is taken off. Any check not here must pass.
 */
const LEFT_OUT: Readonly<Record<string, string>> = {
  // Not applicable, by this host's choice (docs/conformance.md): it keeps no space under `com.atproto.managedspace.policy`, as it asks no managing app, nor a memberspace with `allowedApps`, as it holds no reader to the app they attest they are. Each is refused `UnsupportedPolicy` at createSpace.
  "managedspace.bare-did-rejected":
    "its positive control makes a managedspace naming a did#serviceId, which this host refuses",
  "managedspace.check-access-tokenless": "makes a managedspace",
  "managedspace.check-access-account": "makes a managedspace",
  "managedspace.unreachable-app-fails-closed": "makes a managedspace",
  "managedspace.unreachable-app-upstream-failure": "makes a managedspace",
  "credential.allowed-apps-gate": "makes a memberspace with allowedApps",
  "credential.valid-attestation-issues": "makes a memberspace with allowedApps",
  "credential.valid-attestation-unlisted-refused":
    "makes a memberspace with allowedApps",

  // The check assumes an account's PDS, not a group host.
  "migration.import-space-meta":
    "imports into the operator's own active account, over a space it has; this host takes importSpaceMeta only from a group arriving by migration, with the arriving group's session (docs/api.md), so the operator's is refused AuthMissing",
  "migration.import-space-meta-not-authority":
    "as migration.import-space-meta: asks with the active group's session",
  "migration.import-space-meta-unsupported-policy":
    "as migration.import-space-meta: asks with the active group's session",
  "migration.import-space-meta-invalid":
    "as migration.import-space-meta: asks with the active group's session",
  "migration.import-repo":
    "imports into the operator's own active account, over a space it has; this host takes importRepo only from a group arriving by migration, with the arriving group's session",
  "migration.import-repo-space-not-found":
    "as migration.import-repo: asks with the active group's session",
  "migration.import-repo-invalid":
    "as migration.import-repo: asks with the active group's session",
  "migration.import-repo-mismatch":
    "as migration.import-repo: asks with the active group's session",
  "sync.listrecords-descending-default":
    "a should, citing the reference PDS's order alone: listRecords's lexicon says none, and this host lists in key order, ascending, a cursor being the last record's path",

  // This host answers otherwise than the spaces beta asks, each a gap docs/conformance.md names or one found here, not fixed yet.
  "credential.unverifiable-attestation-refused":
    "authorizeSpaceSync takes a clientAttestation and leaves it unread (docs/conformance.md), so one that can't be verified is not refused InvalidClientAttestation",
  "credential.garbage-attestation-refused":
    "as credential.unverifiable-attestation-refused: a malformed attestation is not refused either",
  "credential.unhosted-repo-not-found":
    "com.atproto.space.listBlobs isn't answered to a space credential yet (docs/conformance.md), so it is refused 401 where the other six reads answer RepoNotFound",
  "credential.deleted-space":
    "a deleted space with a bad delegation token is answered InvalidDelegationToken: the Worker verifies the token before the group's object says the space is gone, where atproto's PDS answers SpaceDeleted before reading the token"
};

describe("atproto spaces conformance, on a group's spaces", () => {
  let sandbox: Sandbox;
  let report: RunReport;

  beforeAll(async () => {
    sandbox = await startSandbox({ accounts: ["alice"] });

    const { terrarium } = sandbox;
    const alice = sandbox.accounts["alice"]!;
    const group = await makeGroup(sandbox, "alice", "probe");
    const app = await groupSession(sandbox, alice, group.did, SCOPE);
    const sandboxFetch: typeof fetch = async (input, init) =>
      terrarium.fetch(new Request(input, init));
    // The app's requests as the group, each with a fresh DPoP proof, once more with the host's nonce when it asks for one.
    const operatorFetch: typeof fetch = async (input, init) => {
      const request = new Request(input, init);
      const url = new URL(request.url);

      return proven(sandbox, app.key, `${url.pathname}${url.search}`, {
        method: request.method,
        headers: Object.fromEntries(request.headers),
        ...(request.method !== "GET" &&
          request.method !== "HEAD" && {
            body: new Uint8Array(await request.arrayBuffer())
          }),
        token: app.token
      });
    };
    const identities = new KeypairIdentityProvider((role, didKey) => {
      const host = hostFor(role);
      const did = `did:web:${host}`;

      terrarium.mount(host, async (request) =>
        new URL(request.url).pathname === "/.well-known/did.json"
          ? Response.json(KeypairIdentityProvider.didDocument({ did, didKey }))
          : new Response("Not found", { status: 404 })
      );

      return did;
    });
    const inboxIdentity = await identities.identity("inbox");
    const inbox = createSyncerInbox({
      endpoint: `https://${INBOX}`,
      service: `${inboxIdentity.did}#atproto_pds`
    });

    // The inbox's identity names the inbox as its service.
    terrarium.mount(hostFor("inbox"), async (request) =>
      new URL(request.url).pathname === "/.well-known/did.json"
        ? Response.json(
            KeypairIdentityProvider.didDocument(inboxIdentity, {
              serviceEndpoint: `https://${INBOX}`
            })
          )
        : new Response("Not found", { status: 404 })
    );
    terrarium.mount(INBOX, async (request) => inbox.handle(request));

    report = await runChecks({
      catalog: filterCatalog(fullCatalog, {
        capabilities: [
          "operator",
          "oauth-session",
          "pds-blobs",
          "pds-delegation",
          "identities",
          "syncer-inbox"
        ],
        destructive: true
      }),
      context: {
        target: {
          origin: HOST_URL,
          did: group.did,
          implementation: "cumulus",
          plcDirectory: terrarium.plcUrl
        },
        fetch: sandboxFetch,
        operator: { oauth: true, fetch: operatorFetch },
        identities,
        syncerInbox: inbox.inbox
      },
      suiteVersion: "0.2.0",
      alphaBuild: ALPHA_BUILD
    });
  }, 300_000);

  afterAll(async () => {
    await sandbox.dispose();
  });

  it("passes every check but those left out, each for the reason it gives", () => {
    const failed = report.results.filter(
      ({ status }) => status === "fail" || status === "error"
    );

    // The details say why, if this fails.
    expect(
      failed
        .map(({ id, tier, status, detail }) => ({
          id,
          why: `${tier} (${status}): ${detail}`
        }))
        .toSorted((a, b) => a.id.localeCompare(b.id))
    ).toEqual(
      Object.keys(LEFT_OUT)
        .toSorted((a, b) => a.localeCompare(b))
        .map((id) => ({ id, why: expect.any(String) }))
    );
  });

  it("runs every check but the ones that wait out real expiry windows", () => {
    // A check the harness can't run is reported as skipped, and a skip must never read as a pass: only the slow ones are left out, which wait a registration's real lifetime (notify.registration-expired).
    const skipped = report.results
      .filter(({ status }) => status === "skipped")
      .filter(({ detail }) => detail !== "slow checks not enabled")
      .map(({ id, detail }) => `${id}: ${detail}`);

    expect(skipped).toEqual([]);
    expect(report.results).toHaveLength(fullCatalog.length);
  });
});
