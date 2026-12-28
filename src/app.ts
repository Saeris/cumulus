/**
 * The host's routes, by the `Host` a request asks for (its URL's host, in a Worker): a group's address answers `/.well-known/` and `/xrpc/` as the host does, and its front page sends a reader to the group's page in the console; any other name is the host's own. Every answer, a refusal among them, is open to any origin, as the reference host's are.
 */
import { Secp256k1PrivateKey } from "@atcute/crypto";
import { fromBase16 } from "@atcute/multibase";
import { Hono, type Context } from "hono";
import manifest from "../package.json";
import {
  accountMove,
  createAppPassword,
  getAccountMove,
  listAppPasswords,
  listConnectedApps,
  revokeAppPassword,
  revokeConnectedApp,
  searchActors
} from "./absent";
import { listGroupTokens, revokeGroupToken } from "./group-apps";
import {
  addRecoveryKey,
  listRecoveryKeys,
  removeRecoveryKey
} from "./recovery";
import {
  getSubjectStatus,
  restoreGroup,
  takeDownGroup,
  updateSubjectStatus
} from "./admin";
import { getGroupAuth, getSession, manageSpace } from "./as-group";
import {
  addFounder,
  createInviteCode,
  disableInviteCode,
  listFounders,
  listInviteCodes,
  redeemAdmission,
  redeemInviteCode,
  removeFounder
} from "./founders";
import { authorize, par, revoke, serverMetadata, token } from "./oauth";
import {
  approveAuthorization,
  declineAuthorization,
  getActor,
  getAuthorization,
  getBrand,
  getViewer
} from "./authorization";
import { configFrom, type Config, type Env } from "./config";
import {
  callbackFrom,
  clientMetadata,
  login,
  logout,
  switchTo
} from "./console";
import { checkAddress, CREATE_GROUP, createGroup } from "./groups";
import { groupObject, hostObject } from "./objects";
import {
  activateAccount,
  activateArriving,
  arrivingStatus,
  arrivingUpload,
  byArrival,
  bySession,
  checkAccountStatus,
  createAccount,
  deactivateAccount,
  exportSpaceMeta,
  getRecommendedDidCredentials,
  getServiceAuth,
  importRepo,
  importSpaceMeta,
  importSpaceRepo,
  listMissingBlobs,
  listSpaces,
  ownSpaceRead,
  requestPlcOperationSignature,
  signPlcOperation,
  submitPlcOperation
} from "./migration";
import { resolveHandle } from "./did-resolver";
import {
  CHANGE_KEYS,
  CHANGE_ROTATION,
  changeGroupKeys,
  changeRotationKey
} from "./change-keys";
import { RESEAL, resealGroupKeys } from "./group-keys";
import { hostHandle, hostName, isGroupAddress } from "./handles";
import { image } from "./images";
import {
  answersNothing,
  checkParams,
  INPUT_AT_MOST,
  type Sent
} from "./lexicons";
import {
  caller,
  cancelJoinRequest,
  denyJoinRequest,
  forgetMember,
  declineInvite,
  getActorGroups,
  getActorInvites,
  getGroup,
  getJoinRequest,
  leaveGroup,
  listInvites,
  listJoinRequests,
  listMembers,
  notifyRepoUpdate,
  requestJoin,
  signedIn,
  type Asking
} from "./membership";
import { changeMembers, listSpaceMembers } from "./memberspace";
import {
  querySelfHistory,
  querySubjectHistory,
  querySubjects,
  submitAppeal,
  submitReport,
  updateSubject
} from "./moderating";
import { getPreferences, putPreferences } from "./preferences";
import { recordJson } from "./repo/records";
import {
  repoApplyWrites,
  repoCreateRecord,
  repoDeleteRecord,
  repoPutRecord,
  spaceApplyWrites,
  spaceCreateRecord,
  spaceClearRecords,
  spaceDeleteRecord,
  spacePutRecord,
  uploadBlob
} from "./token-writes";
import { blobKey, servedAs } from "./blobs";
import {
  authorizeSpaceSync,
  getDelegationToken,
  getSpace,
  listWriters,
  notifyCredentialsRevoked,
  spaceRead
} from "./space-reads";
import { listSpaceRecords } from "./space-records";
import { STORAGE } from "./storage";
import {
  checkEncoding,
  failure,
  inactive,
  page,
  param,
  repoNotFound
} from "./xrpc";
import { nestsWithin } from "./core/json";
import { invalid, XrpcError } from "./core/xrpc-error";

type Ctx = Context<{ Bindings: Env }>;
type Method = (c: Ctx, config: Config) => Response | Promise<Response>;

/** The headers a page may read from an answer, unless the answer names its own, as the reference host exposes them. */
const EXPOSED =
  "dpop-nonce, www-authenticate, retry-after, ratelimit-limit, ratelimit-remaining, ratelimit-reset, ratelimit-policy, atproto-repo-rev, atproto-content-labelers";

/** Lets a page anywhere call the host: every answer and every preflight, allowing the headers it asks to send. It allows no credentials. */
const open = (response: Response, asked: string | undefined): Response => {
  // A WebSocket's upgrade isn't read by a page's CORS, and its headers can't be changed.
  if (response.status === 101) {
    return response;
  }

  const answer = new Response(response.body, response);

  answer.headers.set("access-control-allow-origin", "*");
  answer.headers.set("access-control-allow-methods", "GET, POST, OPTIONS");
  answer.headers.set("access-control-max-age", "600");

  if (asked !== undefined) {
    answer.headers.set("access-control-allow-headers", asked);
  }

  if (!answer.headers.has("access-control-expose-headers")) {
    answer.headers.set("access-control-expose-headers", EXPOSED);
  }

  return answer;
};

/** The group a request's `repo` or `did` names, by DID or handle, or `RepoNotFound` (a deleted one among them); `RepoTakendown` while it is taken down, and `RepoDeactivated` while it is switched off. */
const groupNamed = async (
  c: Ctx,
  repo: string
): Promise<{ did: string; handle: string }> => {
  const found = await hostObject(c.env).find(repo);

  if (found === undefined) {
    throw repoNotFound(repo);
  }

  if (found.status !== "active") {
    throw inactive(found.did, found.status);
  }

  return found;
};

/** What each membership method is told of a request. */
const asking = (c: Ctx, config: Config): Asking => ({
  env: c.env,
  config,
  authorization: c.req.header("authorization"),
  headers: c.req.raw.headers
});

/** A query's parameters, as its lexicon reads and checks them once the method asks for them. */
const queryOf =
  (c: Ctx, nsid: string): Sent<Record<string, unknown>> =>
  () =>
    checkParams(nsid, new URL(c.req.url).searchParams);

const car = (bytes: Uint8Array): Response =>
  new Response(bytes, {
    headers: { "content-type": "application/vnd.ipld.car" }
  });

/** A list's page, with the cursor to the next where there is one: never `null`, which a client checking the lexicon refuses. */
const paged = <T extends object>(
  body: T,
  cursor: string | undefined
): T & { cursor?: string } =>
  cursor === undefined ? body : { ...body, cursor };

const queries: Readonly<Record<string, Method>> = {
  _health: (c, { commit = null, build = null }) =>
    c.json({ version: manifest.version, commit, build, storage: STORAGE }),

  "com.atproto.server.describeServer": (c, config) =>
    c.json({
      did: config.serviceDid,
      // A host that holds one group names it by its own name, under no domain: none is offered.
      availableUserDomains: config.singleGroup ? [] : [config.handleDomain],
      inviteCodeRequired: config.inviteRequired,
      blobUploadLimit: 50 * 1024 * 1024,
      links: {},
      contact: {}
    }),

  // A group's here, to anyone; anyone else's to someone signed in, as the reference answers it: the host asks the handle's own server, which no stranger may send it to.
  "com.atproto.identity.resolveHandle": async (c, config) => {
    const lxm = "com.atproto.identity.resolveHandle";
    const handle = param(
      new URL(c.req.url).searchParams,
      "handle"
    ).toLowerCase();
    const found = await hostObject(c.env).find(handle);

    // A group taken down or switched off is no handle's, as a PDS resolves none of an account that is not active.
    const did =
      found?.handle === handle
        ? found.status === "active"
          ? found.did
          : undefined
        : (await caller(asking(c, config), lxm)) === undefined
          ? undefined
          : await resolveHandle(handle);

    if (did === undefined) {
      throw new XrpcError(
        400,
        "HandleNotFound",
        `no account ${handle} we can find`
      );
    }

    return c.json({ did });
  },

  "com.atproto.repo.describeRepo": async (c, config) => {
    const { did, handle } = await groupNamed(
      c,
      param(new URL(c.req.url).searchParams, "repo")
    );
    const described = await groupObject(c.env, did).describe();
    const doc = await fetch(`${config.plcUrl}/${did}`);

    if (described === undefined) {
      throw repoNotFound(did);
    }

    if (!doc.ok) {
      throw new Error(`no document for ${did}`);
    }

    return c.json({
      handle,
      did,
      didDoc: await doc.json(),
      collections: described.collections,
      handleIsCorrect: true
    });
  },

  "com.atproto.repo.getRecord": async (c) => {
    const params = new URL(c.req.url).searchParams;
    const { did } = await groupNamed(c, param(params, "repo"));
    const collection = param(params, "collection");
    const rkey = param(params, "rkey");
    const found = await groupObject(c.env, did).getRecord(collection, rkey);
    // A `cid` asks for that version, which is only ever the one here.
    const asked = params.get("cid");

    if (found === undefined || (asked !== null && asked !== found.cid)) {
      throw new XrpcError(
        400,
        "RecordNotFound",
        `no record ${collection}/${rkey}`
      );
    }

    return c.json({
      uri: `at://${did}/${collection}/${rkey}`,
      cid: found.cid,
      value: recordJson(found.bytes)
    });
  },

  "com.atproto.repo.listRecords": async (c) => {
    const params = new URL(c.req.url).searchParams;
    const { did } = await groupNamed(c, param(params, "repo"));
    const collection = param(params, "collection");
    const limit = page(params, 50, 100);
    const records = await groupObject(c.env, did).listRecords(collection, {
      limit,
      cursor: params.get("cursor") ?? undefined,
      reverse: params.get("reverse") === "true"
    });

    return c.json(
      paged(
        {
          records: records.map(({ rkey, cid, bytes }) => ({
            uri: `at://${did}/${collection}/${rkey}`,
            cid,
            value: recordJson(bytes)
          }))
        },
        // A full page may have more after it.
        records.length === limit ? records.at(-1)?.rkey : undefined
      )
    );
  },

  "com.atproto.sync.getRepo": async (c) => {
    const { did } = await groupNamed(
      c,
      param(new URL(c.req.url).searchParams, "did")
    );
    const group = groupObject(c.env, did);

    if ((await group.latest()) === undefined) {
      throw repoNotFound(did);
    }

    return car(await group.exportCar());
  },

  "com.atproto.sync.getRecord": async (c) => {
    const params = new URL(c.req.url).searchParams;
    const { did } = await groupNamed(c, param(params, "did"));

    if ((await groupObject(c.env, did).latest()) === undefined) {
      throw repoNotFound(did);
    }

    return car(
      await groupObject(c.env, did).proofCar(
        param(params, "collection"),
        param(params, "rkey")
      )
    );
  },

  "com.atproto.sync.getLatestCommit": async (c) => {
    const { did } = await groupNamed(
      c,
      param(new URL(c.req.url).searchParams, "did")
    );
    const latest = await groupObject(c.env, did).latest();

    if (latest === undefined) {
      throw repoNotFound(did);
    }

    return c.json(latest);
  },

  // A repo switched off is still answered for here: that it is, and why.
  "com.atproto.sync.getRepoStatus": async (c) => {
    const asked = param(new URL(c.req.url).searchParams, "did");
    const found = await hostObject(c.env).find(asked);

    if (found === undefined) {
      throw repoNotFound(asked);
    }

    return c.json(
      found.status === "active"
        ? { did: found.did, active: true, rev: found.rev }
        : { did: found.did, active: false, status: found.status }
    );
  },

  "com.atproto.sync.listRepos": async (c) => {
    const params = new URL(c.req.url).searchParams;
    // As atproto's lexicons have it: 1 to 1000, 500 unless asked; a relay crawling the host asks for 1000.
    const limit = page(params, 500, 1000);
    const repos = await hostObject(c.env).list(
      params.get("cursor") ?? undefined,
      limit
    );

    return c.json(
      paged(
        {
          repos: repos.map(({ did, head, rev, status }) => ({
            did,
            head,
            rev,
            active: status === "active",
            ...(status !== "active" && { status })
          }))
        },
        repos.length === limit ? repos.at(-1)?.did : undefined
      )
    );
  },

  // A file a record of the group's public repo references: never one only a space's records do, which a credential reads.
  "com.atproto.sync.getBlob": async (c) => {
    const params = new URL(c.req.url).searchParams;
    const { did } = await groupNamed(c, param(params, "did"));
    const cid = param(params, "cid");
    const held = await groupObject(c.env, did).blob("", cid);
    const file =
      held === undefined ? null : await c.env.BLOBS.get(blobKey(did, held.cid));

    if (held === undefined || file === null) {
      throw new XrpcError(400, "BlobNotFound", `no blob ${cid} here`);
    }

    return new Response(file.body, {
      headers: {
        "content-type": servedAs(held.mimeType),
        "content-length": String(held.size),
        "x-content-type-options": "nosniff",
        "content-security-policy": "default-src 'none'; sandbox"
      }
    });
  },

  "com.atproto.sync.listBlobs": async (c) => {
    const params = new URL(c.req.url).searchParams;
    const { did } = await groupNamed(c, param(params, "did"));
    const limit = page(params, 500, 1000);
    const cids = await groupObject(c.env, did).listBlobs(
      "",
      params.get("cursor") ?? "",
      limit
    );

    return c.json(
      paged({ cids }, cids.length === limit ? cids.at(-1) : undefined)
    );
  },

  "com.atproto.sync.subscribeRepos": async (c) =>
    hostObject(c.env).fetch(c.req.raw),

  // A group's preferences in Bluesky's apps (`src/preferences.ts`), as the reference keeps them from v0.12.0.
  "app.bsky.actor.getPreferences": async (c, config) =>
    c.json(await getPreferences(c.env, config, c.req.raw.headers)),

  "com.atproto.server.getSession": async (c, config) =>
    c.json(await getSession(c.env, config, c.req.raw.headers)),

  "com.atproto.space.getRecord": async (c, config) =>
    spaceRead(
      c.env,
      config,
      c.req.raw.headers,
      "com.atproto.space.getRecord",
      queryOf(c, "com.atproto.space.getRecord")
    ),

  "com.atproto.space.listRecords": async (c, config) =>
    spaceRead(
      c.env,
      config,
      c.req.raw.headers,
      "com.atproto.space.listRecords",
      queryOf(c, "com.atproto.space.listRecords")
    ),

  // A space credential's read, or the group's own, by a session acting as it (as a group moving away reads its space repos).
  "com.atproto.space.getRepo": async (c, config) =>
    (bySession(c.req.raw.headers) ? ownSpaceRead : spaceRead)(
      c.env,
      config,
      c.req.raw.headers,
      "com.atproto.space.getRepo",
      queryOf(c, "com.atproto.space.getRepo")
    ),

  // The group's files in a space, to a space credential, or to a session acting as it.
  "com.atproto.space.listBlobs": async (c, config) =>
    (bySession(c.req.raw.headers) ? ownSpaceRead : spaceRead)(
      c.env,
      config,
      c.req.raw.headers,
      "com.atproto.space.listBlobs",
      queryOf(c, "com.atproto.space.listBlobs")
    ),

  // A file the group's records in a space reference, to a space credential, or to a session acting as it.
  "com.atproto.space.getBlob": async (c, config) =>
    (bySession(c.req.raw.headers) ? ownSpaceRead : spaceRead)(
      c.env,
      config,
      c.req.raw.headers,
      "com.atproto.space.getBlob",
      queryOf(c, "com.atproto.space.getBlob")
    ),

  "com.atproto.space.listSpaces": async (c, config) =>
    c.json(
      await listSpaces(
        c.env,
        config,
        c.req.raw.headers,
        queryOf(c, "com.atproto.space.listSpaces")
      )
    ),

  "com.atproto.space.exportSpaceMeta": async (c, config) =>
    exportSpaceMeta(
      c.env,
      config,
      c.req.raw.headers,
      queryOf(c, "com.atproto.space.exportSpaceMeta")
    ),

  // To a session as the group, or the one a group arriving here was given.
  "com.atproto.server.checkAccountStatus": async (c, config) =>
    c.json(
      await (
        byArrival(c.req.raw.headers) ? arrivingStatus : checkAccountStatus
      )(c.env, config, c.req.raw.headers)
    ),

  "com.atproto.repo.listMissingBlobs": async (c, config) =>
    c.json(
      await listMissingBlobs(
        c.env,
        config,
        c.req.raw.headers,
        queryOf(c, "com.atproto.repo.listMissingBlobs")
      )
    ),

  "com.atproto.identity.getRecommendedDidCredentials": async (c, config) =>
    c.json(
      await getRecommendedDidCredentials(c.env, config, c.req.raw.headers)
    ),

  "com.atproto.server.getServiceAuth": async (c, config) =>
    c.json(
      await getServiceAuth(
        c.env,
        config,
        c.req.raw.headers,
        queryOf(c, "com.atproto.server.getServiceAuth")
      )
    ),

  "com.atproto.space.getLatestCommit": async (c, config) =>
    spaceRead(
      c.env,
      config,
      c.req.raw.headers,
      "com.atproto.space.getLatestCommit",
      queryOf(c, "com.atproto.space.getLatestCommit")
    ),

  "com.atproto.space.listRepoOps": async (c, config) =>
    spaceRead(
      c.env,
      config,
      c.req.raw.headers,
      "com.atproto.space.listRepoOps",
      queryOf(c, "com.atproto.space.listRepoOps")
    ),

  "com.atproto.space.listWriters": async (c, config) =>
    c.json(
      await listWriters(
        c.env,
        config,
        c.req.raw.headers,
        new URL(c.req.url).searchParams
      )
    ),

  "com.atproto.space.getDelegationToken": async (c, config) =>
    c.json(
      await getDelegationToken(
        c.env,
        config,
        c.req.raw.headers,
        new URL(c.req.url).searchParams
      )
    ),

  "com.atproto.space.getSpace": async (c, config) => {
    const params = queryOf(c, "com.atproto.space.getSpace");

    return c.json(await getSpace(c.env, config, c.req.raw.headers, params));
  },

  "com.atproto.memberspace.listMembers": async (c, config) => {
    const params = queryOf(c, "com.atproto.memberspace.listMembers");

    return c.json(
      await listSpaceMembers(c.env, config, c.req.raw.headers, params)
    );
  },

  "com.atproto.admin.getSubjectStatus": async (c, config) =>
    c.json(
      await getSubjectStatus(
        asking(c, config),
        queryOf(c, "com.atproto.admin.getSubjectStatus")
      )
    ),

  "org.atgrp.internal.listInviteCodes": async (c, config) =>
    c.json(
      await listInviteCodes(
        asking(c, config),
        queryOf(c, "org.atgrp.internal.listInviteCodes")
      )
    ),

  "org.atgrp.internal.listFounders": async (c, config) =>
    c.json(
      await listFounders(
        asking(c, config),
        queryOf(c, "org.atgrp.internal.listFounders")
      )
    ),

  "org.atgrp.internal.getGroup": async (c, config) =>
    c.json(
      await getGroup(
        asking(c, config),
        queryOf(c, "org.atgrp.internal.getGroup")
      )
    ),

  "org.atgrp.internal.listMembers": async (c, config) =>
    c.json(
      await listMembers(
        asking(c, config),
        queryOf(c, "org.atgrp.internal.listMembers")
      )
    ),

  "org.atgrp.internal.getActorGroups": async (c, config) =>
    c.json(
      await getActorGroups(
        asking(c, config),
        queryOf(c, "org.atgrp.internal.getActorGroups")
      )
    ),

  "org.atgrp.internal.getActorInvites": async (c, config) =>
    c.json(
      await getActorInvites(
        asking(c, config),
        queryOf(c, "org.atgrp.internal.getActorInvites")
      )
    ),

  "org.atgrp.internal.listInvites": async (c, config) =>
    c.json(
      await listInvites(
        asking(c, config),
        queryOf(c, "org.atgrp.internal.listInvites")
      )
    ),

  "org.atgrp.internal.listSpaceRecords": async (c, config) =>
    c.json(
      await listSpaceRecords(
        asking(c, config),
        queryOf(c, "org.atgrp.internal.listSpaceRecords")
      )
    ),

  "org.atgrp.internal.getJoinRequest": async (c, config) =>
    c.json(
      await getJoinRequest(
        asking(c, config),
        queryOf(c, "org.atgrp.internal.getJoinRequest")
      )
    ),

  "org.atgrp.internal.getViewer": async (c, config) =>
    c.json(await getViewer(asking(c, config))),

  "org.atgrp.internal.getBrand": (c) => c.json(getBrand()),

  "org.atgrp.internal.getActor": async (c, config) =>
    c.json(
      await getActor(
        asking(c, config),
        queryOf(c, "org.atgrp.internal.getActor")
      )
    ),

  "org.atgrp.internal.checkAddress": async (c, config) =>
    c.json(
      await checkAddress(
        c.env,
        config,
        queryOf(c, "org.atgrp.internal.checkAddress")
      )
    ),

  // The reference's own, for what this host doesn't have (`src/absent.ts`): none of each.
  "org.atgrp.internal.searchActors": (c) => {
    queryOf(c, "org.atgrp.internal.searchActors")();

    return c.json(searchActors());
  },

  "org.atgrp.internal.listConnectedApps": async (c, config) =>
    c.json(
      await listConnectedApps(
        asking(c, config),
        queryOf(c, "org.atgrp.internal.listConnectedApps")
      )
    ),

  "org.atgrp.internal.listAppPasswords": async (c, config) =>
    c.json(
      await listAppPasswords(
        asking(c, config),
        queryOf(c, "org.atgrp.internal.listAppPasswords")
      )
    ),

  "org.atgrp.internal.getAccountMove": async (c, config) =>
    c.json(await getAccountMove(asking(c, config))),

  // The grants that act as a group, and what they did as it (`src/group-apps.ts`).
  "org.atgrp.internal.listGroupTokens": async (c, config) =>
    c.json(
      await listGroupTokens(
        asking(c, config),
        queryOf(c, "org.atgrp.internal.listGroupTokens")
      )
    ),

  // The rotation keys of a group's DID, its stewards' and this host's (`src/recovery.ts`).
  "org.atgrp.internal.listRecoveryKeys": async (c, config) =>
    c.json(
      await listRecoveryKeys(
        asking(c, config),
        queryOf(c, "org.atgrp.internal.listRecoveryKeys")
      )
    ),

  "org.atgrp.internal.getAuthorization": async (c, config) =>
    c.json(
      await getAuthorization(
        asking(c, config),
        queryOf(c, "org.atgrp.internal.getAuthorization")
      )
    ),

  "org.atgrp.listJoinRequests": async (c, config) =>
    c.json(
      await listJoinRequests(
        asking(c, config),
        queryOf(c, "org.atgrp.listJoinRequests")
      )
    ),

  "org.atgrp.mod.querySubjects": async (c, config) =>
    c.json(
      await querySubjects(
        asking(c, config),
        queryOf(c, "org.atgrp.mod.querySubjects")
      )
    ),

  "org.atgrp.mod.querySubjectHistory": async (c, config) =>
    c.json(
      await querySubjectHistory(
        asking(c, config),
        queryOf(c, "org.atgrp.mod.querySubjectHistory")
      )
    ),

  "org.atgrp.mod.querySelfHistory": async (c, config) =>
    c.json(
      await querySelfHistory(
        asking(c, config),
        queryOf(c, "org.atgrp.mod.querySelfHistory")
      )
    )
};

/** The queries anyone may ask, whose parameters are checked against their lexicons before anything else, there being no one to ask for first. */
const OPEN: ReadonlySet<string> = new Set([
  "com.atproto.identity.resolveHandle",
  "com.atproto.repo.describeRepo",
  "com.atproto.repo.getRecord",
  "com.atproto.repo.listRecords",
  "com.atproto.sync.getRepo",
  "com.atproto.sync.getRecord",
  "com.atproto.sync.getLatestCommit",
  "com.atproto.sync.getRepoStatus",
  "com.atproto.sync.listRepos",
  "com.atproto.sync.getBlob",
  "com.atproto.sync.listBlobs"
]);

/** How deep a JSON input's lists and objects may nest, as the reference host's JSON reader has it. */
const NESTED_AT_MOST = 127;

/** The JSON `bytes` are, sent with `headers`, if there are no more than `most` of them. */
const jsonOf = (
  headers: Headers,
  bytes: ArrayBuffer,
  most: number
): unknown => {
  checkEncoding(headers, "application/json", bytes.byteLength === 0);

  if (bytes.byteLength > most) {
    throw new XrpcError(
      413,
      "PayloadTooLargeError",
      `a JSON input is at most ${String(most)} bytes`
    );
  }

  let value: unknown;

  try {
    value = JSON.parse(new TextDecoder().decode(bytes));
  } catch {
    throw invalid("the input is not JSON");
  }

  // Deeper, and reading it over again, as each step from here to a record's bytes does, would run out of stack.
  if (!nestsWithin(value, NESTED_AT_MOST)) {
    throw invalid(
      `the input nests deeper than ${String(NESTED_AT_MOST)} lists and objects`
    );
  }

  return value;
};

/** A procedure's JSON input, up to `most` bytes: the most any method reads, unless the method reads less. What is wrong with it is said once the method asks for it. */
const input = async (c: Ctx, most = INPUT_AT_MOST): Promise<Sent> => {
  const bytes = await c.req.arrayBuffer();

  return () => jsonOf(c.req.raw.headers, bytes, most);
};

/** The most a space write that carries records reads, and a delete, as atproto's PDS reads them (its `jsonLimit`, and its default). */
const WRITE_AT_MOST = 1_000_000;
const DELETE_AT_MOST = 150 * 1024;

const procedures: Readonly<Record<string, Method>> = {
  [CREATE_GROUP]: async (c, config) => {
    const made = createGroup(
      c.env,
      config,
      async (lxm) => signedIn(asking(c, config), lxm),
      await input(c)
    );

    // Seen through, or undone, though the client goes away meanwhile (for the 30 seconds the runtime gives it then): what a request started may be dropped with its client, and a group registered and never made would hold its handle for good. A refusal is the caller's to be told, below, not the runtime's to log.
    c.executionCtx.waitUntil(Promise.allSettled([made]));

    return c.json(await made);
  },

  "com.atproto.admin.updateSubjectStatus": async (c, config) =>
    c.json(await updateSubjectStatus(asking(c, config), await input(c))),

  "org.atgrp.internal.takeDownGroup": async (c, config) =>
    c.json(await takeDownGroup(asking(c, config), await input(c))),

  "org.atgrp.internal.restoreGroup": async (c, config) =>
    c.json(await restoreGroup(asking(c, config), await input(c))),

  // This host's own, for its operators (`src/group-keys.ts`, `src/change-keys.ts`).
  [RESEAL]: async (c, config) =>
    c.json(await resealGroupKeys(asking(c, config), await input(c))),

  [CHANGE_KEYS]: async (c, config) =>
    c.json(await changeGroupKeys(asking(c, config), await input(c))),
  [CHANGE_ROTATION]: async (c, config) =>
    c.json(await changeRotationKey(asking(c, config), await input(c))),

  "org.atgrp.internal.getGroupAuth": async (c, config) =>
    c.json(
      await getGroupAuth(c.env, config, c.req.raw.headers, await input(c))
    ),

  "org.atgrp.internal.approveAuthorization": async (c, config) =>
    c.json(await approveAuthorization(asking(c, config), await input(c))),

  "org.atgrp.internal.declineAuthorization": async (c, config) =>
    c.json(await declineAuthorization(asking(c, config), await input(c))),

  "org.atgrp.requestJoin": async (c, config) =>
    c.json(await requestJoin(asking(c, config), await input(c))),

  "org.atgrp.cancelJoinRequest": async (c, config) =>
    c.json(await cancelJoinRequest(asking(c, config), await input(c))),

  "org.atgrp.leaveGroup": async (c, config) =>
    c.json(await leaveGroup(asking(c, config), await input(c))),

  "org.atgrp.denyJoinRequest": async (c, config) =>
    c.json(await denyJoinRequest(asking(c, config), await input(c))),

  "test.cumulus.forgetMember": async (c, config) =>
    c.json(await forgetMember(asking(c, config), await input(c))),

  "org.atgrp.mod.submitReport": async (c, config) =>
    c.json(await submitReport(asking(c, config), await input(c))),

  "org.atgrp.mod.submitAppeal": async (c, config) =>
    c.json(await submitAppeal(asking(c, config), await input(c))),

  "org.atgrp.mod.updateSubject": async (c, config) =>
    c.json(await updateSubject(asking(c, config), await input(c))),

  "com.atproto.space.createRecord": async (c, config) =>
    c.json(
      await spaceCreateRecord(
        c.env,
        config,
        c.req.raw.headers,
        await input(c, WRITE_AT_MOST)
      )
    ),

  "com.atproto.space.putRecord": async (c, config) =>
    c.json(
      await spacePutRecord(
        c.env,
        config,
        c.req.raw.headers,
        await input(c, WRITE_AT_MOST)
      )
    ),

  "com.atproto.space.deleteRecord": async (c, config) =>
    c.json(
      await spaceDeleteRecord(
        c.env,
        config,
        c.req.raw.headers,
        await input(c, DELETE_AT_MOST)
      )
    ),

  "app.bsky.actor.putPreferences": async (c, config) => {
    await putPreferences(
      c.env,
      config,
      c.req.raw.headers,
      await input(c, DELETE_AT_MOST)
    );

    return c.body(null, 200);
  },

  "com.atproto.space.clearRecords": async (c, config) =>
    c.json(
      await spaceClearRecords(
        c.env,
        config,
        c.req.raw.headers,
        await input(c, DELETE_AT_MOST)
      )
    ),

  "com.atproto.space.applyWrites": async (c, config) =>
    c.json(
      await spaceApplyWrites(
        c.env,
        config,
        c.req.raw.headers,
        await input(c, WRITE_AT_MOST)
      )
    ),

  "com.atproto.repo.createRecord": async (c, config) =>
    c.json(
      await repoCreateRecord(c.env, config, c.req.raw.headers, await input(c))
    ),

  "com.atproto.repo.putRecord": async (c, config) =>
    c.json(
      await repoPutRecord(c.env, config, c.req.raw.headers, await input(c))
    ),

  "com.atproto.repo.deleteRecord": async (c, config) =>
    c.json(
      await repoDeleteRecord(c.env, config, c.req.raw.headers, await input(c))
    ),

  "com.atproto.repo.applyWrites": async (c, config) =>
    c.json(
      await repoApplyWrites(c.env, config, c.req.raw.headers, await input(c))
    ),

  // A file the group's session uploads, or one a group arriving here brings.
  "com.atproto.repo.uploadBlob": async (c, config) =>
    c.json(
      await (byArrival(c.req.raw.headers) ? arrivingUpload : uploadBlob)(
        c.env,
        config,
        c.req.raw
      )
    ),

  "com.atproto.server.createAccount": async (c, config) =>
    c.json(
      await createAccount(c.env, config, c.req.raw.headers, await input(c))
    ),

  "com.atproto.repo.importRepo": async (c, config) =>
    c.json(await importRepo(c.env, config, c.req.raw)),

  "com.atproto.space.importSpaceMeta": async (c, config) =>
    c.json(await importSpaceMeta(c.env, config, c.req.raw)),

  "com.atproto.space.importRepo": async (c, config) =>
    c.json(await importSpaceRepo(c.env, config, c.req.raw)),

  "com.atproto.identity.submitPlcOperation": async (c, config) =>
    c.json(
      await submitPlcOperation(c.env, config, c.req.raw.headers, await input(c))
    ),

  "com.atproto.space.createSpace": async (c, config) =>
    c.json(
      await manageSpace(
        c.env,
        config,
        c.req.raw.headers,
        "com.atproto.space.createSpace",
        await input(c)
      )
    ),

  "com.atproto.space.updateSpace": async (c, config) =>
    c.json(
      await manageSpace(
        c.env,
        config,
        c.req.raw.headers,
        "com.atproto.space.updateSpace",
        await input(c)
      )
    ),

  "com.atproto.space.deleteSpace": async (c, config) =>
    c.json(
      await manageSpace(
        c.env,
        config,
        c.req.raw.headers,
        "com.atproto.space.deleteSpace",
        await input(c)
      )
    ),

  "com.atproto.space.removeWriter": async (c, config) =>
    c.json(
      await manageSpace(
        c.env,
        config,
        c.req.raw.headers,
        "com.atproto.space.removeWriter",
        await input(c)
      )
    ),

  "com.atproto.memberspace.putMembers": async (c, config) =>
    c.json(
      await changeMembers(
        c.env,
        config,
        c.req.raw.headers,
        "com.atproto.memberspace.putMembers",
        await input(c)
      )
    ),

  "com.atproto.memberspace.removeMembers": async (c, config) =>
    c.json(
      await changeMembers(
        c.env,
        config,
        c.req.raw.headers,
        "com.atproto.memberspace.removeMembers",
        await input(c)
      )
    ),

  "com.atproto.space.authorizeSpaceSync": async (c, config) =>
    c.json(await authorizeSpaceSync(c.env, config, await input(c))),

  "com.atproto.space.notifyCredentialsRevoked": async (c, config) =>
    c.json(
      await notifyCredentialsRevoked(
        c.env,
        config,
        c.req.header("authorization"),
        await input(c)
      )
    ),

  "com.atproto.space.notifyRepoUpdate": async (c, config) =>
    c.json(await notifyRepoUpdate(asking(c, config), await input(c))),

  "org.atgrp.internal.revokeGroupToken": async (c, config) =>
    c.json(await revokeGroupToken(asking(c, config), await input(c))),

  "org.atgrp.internal.addRecoveryKey": async (c, config) =>
    c.json(await addRecoveryKey(asking(c, config), await input(c))),

  "org.atgrp.internal.removeRecoveryKey": async (c, config) =>
    c.json(await removeRecoveryKey(asking(c, config), await input(c))),

  "org.atgrp.internal.declineInvite": async (c, config) =>
    c.json(await declineInvite(asking(c, config), await input(c))),

  // Who this host starts groups for (`src/founders.ts`), as the reference has it from v0.10.0.
  "org.atgrp.internal.redeemInviteCode": async (c, config) =>
    c.json(await redeemInviteCode(asking(c, config), await input(c))),

  "org.atgrp.internal.redeemAdmission": async (c, config) =>
    c.json(await redeemAdmission(asking(c, config), await input(c))),

  "org.atgrp.internal.createInviteCode": async (c, config) =>
    c.json(await createInviteCode(asking(c, config), await input(c))),

  "org.atgrp.internal.disableInviteCode": async (c, config) =>
    c.json(await disableInviteCode(asking(c, config), await input(c))),

  "org.atgrp.internal.addFounder": async (c, config) =>
    c.json(await addFounder(asking(c, config), await input(c))),

  "org.atgrp.internal.removeFounder": async (c, config) =>
    c.json(await removeFounder(asking(c, config), await input(c))),

  // The reference's own, for what this host doesn't have (`src/absent.ts`): each refused but the first, which disconnects what isn't connected.
  "org.atgrp.internal.revokeConnectedApp": async (c, config) =>
    c.json(await revokeConnectedApp(asking(c, config), await input(c))),

  "org.atgrp.internal.createAppPassword": async (c, config) =>
    c.json(await createAppPassword(asking(c, config), await input(c))),

  "org.atgrp.internal.revokeAppPassword": async (c, config) =>
    c.json(await revokeAppPassword(asking(c, config), await input(c))),

  "org.atgrp.internal.startAccountMove": async (c, config) =>
    c.json(
      await accountMove(
        asking(c, config),
        "org.atgrp.internal.startAccountMove",
        await input(c)
      )
    ),

  "org.atgrp.internal.finishAccountMove": async (c, config) =>
    c.json(
      await accountMove(
        asking(c, config),
        "org.atgrp.internal.finishAccountMove",
        await input(c)
      )
    ),

  // Its lexicon takes no input: any sent is not read.
  "org.atgrp.internal.cancelAccountMove": async (c, config) =>
    c.json(
      await accountMove(
        asking(c, config),
        "org.atgrp.internal.cancelAccountMove",
        undefined
      )
    ),

  "com.atproto.identity.requestPlcOperationSignature": async (c, config) =>
    c.json(
      await requestPlcOperationSignature(c.env, config, c.req.raw.headers)
    ),

  "com.atproto.identity.signPlcOperation": async (c, config) =>
    c.json(
      await signPlcOperation(c.env, config, c.req.raw.headers, await input(c))
    ),

  "com.atproto.server.deactivateAccount": async (c, config) =>
    c.json(
      await deactivateAccount(c.env, config, c.req.raw.headers, await input(c))
    ),

  // A group switched on again by a session as it, or one arriving here switched on by the session it was given.
  "com.atproto.server.activateAccount": async (c, config) =>
    c.json(
      await (byArrival(c.req.raw.headers) ? activateArriving : activateAccount)(
        c.env,
        config,
        c.req.raw.headers
      )
    )
};

export const app = new Hono<{ Bindings: Env }>();

app.onError((cause) => failure(cause));

// Open to any origin, a preflight answered before anything else.
app.use("*", async (c, next) => {
  const asked = c.req.header("access-control-request-headers");

  if (c.req.method === "OPTIONS") {
    c.res = open(new Response(null, { status: 204 }), asked);

    return;
  }

  await next();
  c.res = open(c.res, asked);
});

// A group's address: its front page, and nothing else but the host's own paths. On a host that holds one group, whose handle is the host's own name, that name stays the host's, and a group's address is any other name a group here has (one it held before the host held one group).
app.use("*", async (c, next) => {
  const config = configFrom(c.env);
  const name = hostName(new URL(c.req.url).host);
  const ours =
    c.req.path.startsWith("/.well-known/") || c.req.path.startsWith("/xrpc/");
  const address = config.singleGroup
    ? name !== hostHandle(config.publicUrl)
    : isGroupAddress(name, config.handleDomain);

  if (ours || !address) {
    await next();

    return;
  }

  const group = await hostObject(c.env).find(name);

  if (group?.handle !== name) {
    await next();

    return;
  }

  if (
    ["GET", "HEAD"].includes(c.req.method) &&
    c.req.path === "/" &&
    group.status === "active"
  ) {
    return c.redirect(`${config.consoleUrl}/g/${group.handle}`, 302);
  }

  return c.text("nothing here", 404);
});

// The host's own DID document, when its DID is a did:web of its address: its groups' PDS, and the service an app reaches through a person's PDS, by `atproto-proxy: <did>#atgrp`, to act as them here.
app.get("/.well-known/did.json", async (c) => {
  const config = configFrom(c.env);

  if (!config.serviceDid.startsWith("did:web:")) {
    return c.notFound();
  }

  const key = await Secp256k1PrivateKey.importRaw(
    fromBase16(config.signingKey)
  );

  return c.json({
    "@context": [
      "https://www.w3.org/ns/did/v1",
      "https://w3id.org/security/multikey/v1",
      "https://w3id.org/security/suites/secp256k1-2019/v1"
    ],
    id: config.serviceDid,
    verificationMethod: [
      {
        id: `${config.serviceDid}#atproto`,
        type: "Multikey",
        controller: config.serviceDid,
        publicKeyMultibase: await key.exportPublicKey("multikey")
      }
    ],
    service: [
      {
        id: "#atproto_pds",
        type: "AtprotoPersonalDataServer",
        serviceEndpoint: config.publicUrl
      },
      {
        id: "#atgrp",
        type: "AtgrpGroupHost",
        serviceEndpoint: config.publicUrl
      }
    ]
  });
});

// The host as the resource server of its groups' tokens, as the reference describes itself.
app.get("/.well-known/oauth-protected-resource", (c) => {
  const { publicUrl } = configFrom(c.env);

  return c.json({
    resource: publicUrl,
    authorization_servers: [publicUrl],
    scopes_supported: [],
    bearer_methods_supported: ["header"],
    resource_documentation: "https://atproto.com"
  });
});

// The host as its groups' authorization server (`src/oauth.ts`).
app.get("/.well-known/oauth-authorization-server", (c) =>
  c.json(serverMetadata(configFrom(c.env)))
);

app.post("/oauth/par", async (c) => par(c.env, configFrom(c.env), c.req.raw));

app.get("/oauth/authorize", async (c) =>
  authorize(c.env, configFrom(c.env), new URL(c.req.url))
);

app.post("/oauth/token", async (c) =>
  token(c.env, configFrom(c.env), c.req.raw)
);

// Ending a grant: answered the same whether it ended one or not.
app.post("/oauth/revoke", async (c) =>
  revoke(c.env, configFrom(c.env), c.req.raw)
);

// A group's handle, as its own address answers it: the DID its account is.
// Signing a person in to the console, as themselves (`src/console.ts`), at the console's address as the reference's console sends these on to its host.
app.get("/oauth-client-metadata.json", async (c) =>
  c.json(await clientMetadata(configFrom(c.env)))
);

app.on(["GET", "POST"], "/console/login", async (c) =>
  login(c.env, configFrom(c.env), c.req.raw)
);

app.get("/console/callback", async (c) =>
  callbackFrom(c.env, configFrom(c.env), c.req.raw.headers, new URL(c.req.url))
);

app.post("/console/switch", async (c) =>
  switchTo(c.env, configFrom(c.env), c.req.raw)
);

app.post("/console/logout", async (c) =>
  logout(c.env, configFrom(c.env), c.req.raw)
);

// A group's picture for a page to draw (`src/images.ts`), as the reference's console asks for one through its own address.
app.get("/img/:did/:cid", async (c) =>
  image(
    c.env,
    configFrom(c.env),
    c.req.raw.headers,
    c.req.param("did"),
    c.req.param("cid")
  )
);

app.get("/.well-known/atproto-did", async (c) => {
  const name = hostName(new URL(c.req.url).host);
  const group = await hostObject(c.env).find(name);

  return group?.handle === name && group.status === "active"
    ? c.text(group.did)
    : c.body(null, 404);
});

// A query is asked by GET, or HEAD, which Hono answers as GET without its body; a procedure by POST.
app.on(["GET", "POST"], "/xrpc/:nsid", async (c) => {
  const nsid = c.req.param("nsid");
  const config = configFrom(c.env);
  const method = c.req.method === "POST" ? procedures[nsid] : queries[nsid];

  if (method !== undefined) {
    if (method === queries[nsid] && OPEN.has(nsid)) {
      queryOf(c, nsid)();
    }

    const answer = await method(c, config);

    // A procedure whose lexicon declares no output answers a success with nothing, as atproto's server ends a handler that returns nothing: no `{}`, and no Content-Type.
    if (c.req.method === "POST" && answer.ok && answersNothing(nsid)) {
      const headers = new Headers(answer.headers);

      headers.delete("content-type");
      headers.delete("content-length");

      return new Response(null, { status: answer.status, headers });
    }

    return answer;
  }

  const expected =
    queries[nsid] === undefined
      ? procedures[nsid] === undefined
        ? undefined
        : "POST"
      : "GET";

  if (expected !== undefined) {
    throw invalid(
      `Incorrect HTTP method (${c.req.method}) expected ${expected}`
    );
  }

  return failure(new XrpcError(501));
});
