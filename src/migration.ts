/**
 * A group leaving this host by the standard account migration flow, as the spec has it ("A group migrates to a new host through the standard account migration flow, including the migration of its space repos and space policies"): the calls a PDS answers its account's session as the account moves away, answered here for a session as the group, an app signed in as it and approved by a member, as every other group-account call here.
 *
 * - `com.atproto.server.checkAccountStatus`: how the group stands, to any session acting as it.
 * - `com.atproto.server.getServiceAuth`: the group's service auth for `com.atproto.server.createAccount` at the host it moves to, which proves to that host that the group consents. Only that method, for now.
 * - `com.atproto.space.listSpaces` and `exportSpaceMeta`: the spaces it has a repo in, and what it keeps of each it is the authority of (its policy and writer set), to carry beside its repos there (`com.atproto.space.getRepo`, `listBlobs` and `getBlob`, answered to the session by `ownSpaceRead`, as `src/space-reads.ts` answers a space credential).
 * - `com.atproto.identity.requestPlcOperationSignature` and `signPlcOperation`: the operation that points its DID at its new host, signed by this host's rotation key.
 * - `com.atproto.server.deactivateAccount` and `activateAccount`: switching it off here once it has moved, and on again.
 *
 * Each asks of the session's scope what a PDS asks of an OAuth session (`rpc:`, `space:…?action=read_self`, `identity:*`, `account:status?action=manage`), and again of the approving member's roles at the call, as every write as the group does: the admin role every group starts with grants all of them.
 *
 * A group has no email, so no code is sent: `requestPlcOperationSignature` answers without sending anything, and `signPlcOperation` takes no `token`, the member's approval of the session and their roles at the call standing in for the code an account's owner confirms. The reference host moves a group by four calls of its own instead (`migratePrepare` and the rest), which this host does not answer.
 *
 * And a group arriving here from another host, as a PDS answers an account bringing its DID: `createAccount` for the group's service auth, which gives a session for the move alone (`Bearer`, as a PDS's legacy session is sent, `byArrival`); with it `importRepo`, `listMissingBlobs` and `uploadBlob`, `space.importSpaceMeta` and `space.importRepo`, `getRecommendedDidCredentials` and `submitPlcOperation`, `checkAccountStatus` and `activateAccount`.
 */
import * as CID from "@atcute/cid";
import {
  P256PrivateKeyExportable,
  Secp256k1PrivateKeyExportable
} from "@atcute/crypto";
import { isDid } from "@atcute/lexicons/syntax";
import { toBase64 } from "@atcute/multibase";
import { rotationKeysOf } from "./rotation-keys";
import { BLOB_UPLOAD_LIMIT, blobKey, servedAs } from "./blobs";
import type { Config, Env } from "./config";
import { resolveDid } from "./did-resolver";
import { founding } from "./founders";
import { sha256 } from "./dpop";
import { groupOfToken, tokenFor } from "./grants";
import type { GroupDO } from "./group-do";
import { CREATE_GROUP, groupLimitReached } from "./groups";
import { groupHandle, hostHandle, isReserved } from "./handles";
import { checked, type Sent } from "./lexicons";
import { groupObject } from "./objects";
import type { Change } from "./plc";
import { spaceAt } from "./core/rbac";
import { acting, type Acting } from "./resource";
import { accountOf, serviceCaller } from "./service-auth";
import { answered, checkEncoding, unauthorized } from "./xrpc";
import { invalid, XrpcError } from "./core/xrpc-error";

const SERVER = "com.atproto.server";
const IDENTITY = "com.atproto.identity";
const SPACE = "com.atproto.space";

/** The method whose service auth the standard flow asks of the account's old host: the new host's `createAccount`, for the DID that exists. */
export const CREATE_ACCOUNT = `${SERVER}.createAccount`;

/** The longest a service auth asked for may last, as a PDS gives one. */
const HOUR_S = 60 * 60;

/** A session's scope lacks what a method asks: `scope`, the narrowest that would hold it. */
const scopeMissing = (scope: string): XrpcError =>
  new XrpcError(
    403,
    "ScopeMissing",
    `the token's scope does not hold ${scope}`
  );

/** The session a request to `nsid` here is made with, by `method`. */
const session = async (
  env: Env,
  config: Config,
  headers: Headers,
  method: "GET" | "POST",
  nsid: string
): Promise<Acting> => acting(env, config, headers, method, `/xrpc/${nsid}`);

/** How the group stands, as a PDS answers its account during a migration: to any session acting as it, switched on or not. */
export const checkAccountStatus = async (
  env: Env,
  config: Config,
  headers: Headers
): Promise<unknown> => {
  const token = await session(
    env,
    config,
    headers,
    "GET",
    `${SERVER}.checkAccountStatus`
  );

  return answered(groupObject(env, token.group).accountStatus());
};

/**
 * The group's service auth for `lxm` at `aud`, as a PDS gives its account's session one: `lxm` being `com.atproto.server.createAccount`, the standard flow's, the only method given here for now; `aud` a DID or a DID's service; lapsing within an hour, or a minute unless asked. The session's scope must hold `rpc:<lxm>?aud=<aud>`, and the approving member's roles let an app call it there, as narrowing gives another service's method.
 */
export const getServiceAuth = async (
  env: Env,
  config: Config,
  headers: Headers,
  sent: Sent<Record<string, unknown>>
): Promise<{ token: string }> => {
  const token = await session(
    env,
    config,
    headers,
    "GET",
    `${SERVER}.getServiceAuth`
  );
  const params = sent();
  const aud = String(params["aud"]);
  const lxm = params["lxm"];
  const exp = params["exp"];

  if (lxm !== CREATE_ACCOUNT) {
    throw invalid(
      `a group's service auth is given here only for ${CREATE_ACCOUNT}, which moving it asks`
    );
  }

  const [did = "", service, ...more] = aud.split("#");

  if (!isDid(did) || service === "" || more.length > 0) {
    throw invalid("aud must be a valid atproto DID or did#serviceId reference");
  }

  // The group's word is for others to take: to this host or to itself, whoever holds it would be the group with no session to end.
  if (did === config.serviceDid || did === token.group) {
    throw invalid(
      "service auth requires an audience outside this host and group"
    );
  }

  if (typeof exp === "number") {
    const left = exp - Date.now() / 1000;

    if (left < 0) {
      throw new XrpcError(400, "BadExpiration", "expiration is in past");
    }

    if (left > HOUR_S) {
      throw new XrpcError(
        400,
        "BadExpiration",
        "cannot request a token with an expiration more than an hour in the future"
      );
    }
  }

  if (!token.permissions.rpc(aud, lxm)) {
    throw scopeMissing(`rpc:${lxm}?aud=${aud}`);
  }

  return {
    token: await answered(
      groupObject(env, token.group).serviceAuth({
        member: token.grant.member,
        aud,
        lxm,
        exp: typeof exp === "number" ? exp : undefined
      })
    )
  };
};

/** A session acting as the group whose scope holds `identity:*`, for a member whose roles grant it now: what a PDS asks before the account's PLC operation. */
const changingIdentity = async (
  env: Env,
  config: Config,
  headers: Headers,
  nsid: string
): Promise<Acting> => {
  const token = await session(env, config, headers, "POST", nsid);

  if (!token.permissions.identity("*")) {
    throw scopeMissing("identity:*");
  }

  await answered(
    groupObject(env, token.group).mayChangeIdentity(token.grant.member)
  );

  return token;
};

/** Answers a request for the group's PLC operation to be signed, sending nothing: a group has no email for a code to go to, and `signPlcOperation` asks the member's roles again instead. */
export const requestPlcOperationSignature = async (
  env: Env,
  config: Config,
  headers: Headers
): Promise<Record<string, never>> => {
  await changingIdentity(
    env,
    config,
    headers,
    `${IDENTITY}.requestPlcOperationSignature`
  );

  // No output is declared: an empty object, as the host's other procedures answer.
  return {};
};

/**
 * The group's next PLC operation, signed by this host's rotation key, as a PDS's `signPlcOperation` makes its account's: what the input names (the rotation keys, handles, verification methods and services the new host recommends) in place of what the last operation has, the rest kept, and with it the rotation keys its stewards hold, though the input leaves them out, where it moves away. Not sent to the directory: the new host submits it. A `token` is taken and not read, as no code was sent. Good for a day, unless the group's object withdraws it sooner (`GroupDO.signPlcOperation`).
 */
export const signPlcOperation = async (
  env: Env,
  config: Config,
  headers: Headers,
  sent: Sent
): Promise<{ operation: unknown }> => {
  const lxm = `${IDENTITY}.signPlcOperation`;

  const token = await changingIdentity(env, config, headers, lxm);
  const body = checked(lxm, sent);

  return {
    operation: await answered(
      groupObject(env, token.group).signPlcOperation(
        token.grant.member,
        // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- its lexicon has checked it
        body as Change,
        Date.now()
      )
    )
  };
};

/** A session acting as the group whose scope holds `account:status?action=manage`: what a PDS asks before switching its account off or on. Its member's roles are asked again by the group's object. */
const managingStatus = async (
  env: Env,
  config: Config,
  headers: Headers,
  nsid: string
): Promise<Acting> => {
  const token = await session(env, config, headers, "POST", nsid);

  if (!token.permissions.account("status", "manage")) {
    throw scopeMissing("account:status?action=manage");
  }

  return token;
};

/** Switches the group off here, as `Group.deactivate` has it. `deleteAfter` is taken and not kept: this host deletes no group by request yet. */
export const deactivateAccount = async (
  env: Env,
  config: Config,
  headers: Headers,
  sent: Sent
): Promise<Record<string, never>> => {
  const lxm = `${SERVER}.deactivateAccount`;

  const token = await managingStatus(env, config, headers, lxm);

  checked(lxm, sent);
  await answered(groupObject(env, token.group).deactivate(token.grant.member));

  return {};
};

/** Switches the group on again here, as `GroupDO.activate` has it. */
export const activateAccount = async (
  env: Env,
  config: Config,
  headers: Headers
): Promise<Record<string, never>> => {
  const token = await managingStatus(
    env,
    config,
    headers,
    `${SERVER}.activateAccount`
  );

  await answered(groupObject(env, token.group).activate(token.grant.member));

  return {};
};

/** The spaces the group has a repo in that the session reads, as a PDS lists its account's (`Group.spacesOf`), a page at a time. */
export const listSpaces = async (
  env: Env,
  config: Config,
  headers: Headers,
  sent: Sent<Record<string, unknown>>
): Promise<unknown> => {
  const token = await session(
    env,
    config,
    headers,
    "GET",
    `${SPACE}.listSpaces`
  );
  const params = sent();
  const limit = typeof params["limit"] === "number" ? params["limit"] : 50;

  // A cursor this host gives is the last space listed: anything else it never gave.
  if (
    typeof params["cursor"] === "string" &&
    spaceAt(params["cursor"]) === undefined
  ) {
    throw new XrpcError(400, "InvalidCursor", "a cursor this host gave");
  }

  const spaces = await answered(
    groupObject(env, token.group).listSpaces(
      token.grant.member,
      token.grant.scope,
      {
        spaceDid:
          typeof params["spaceDid"] === "string"
            ? params["spaceDid"]
            : undefined,
        spaceType:
          typeof params["spaceType"] === "string"
            ? params["spaceType"]
            : undefined,
        cursor: typeof params["cursor"] === "string" ? params["cursor"] : "",
        limit
      }
    )
  );
  const last = spaces.at(-1);

  return {
    spaces: spaces.map(({ data, ...space }) => ({
      ...space,
      ...(data !== undefined && { data: { $bytes: toBase64(data) } })
    })),
    ...(last !== undefined && spaces.length === limit && { cursor: last.space })
  };
};

/** What the group keeps of one of its spaces as its authority, as a STAR archive (`atproto-space-meta`), to a session that reads it, as `Group.spaceMeta` has it. */
export const exportSpaceMeta = async (
  env: Env,
  config: Config,
  headers: Headers,
  sent: Sent<Record<string, unknown>>
): Promise<Response> => {
  const token = await session(
    env,
    config,
    headers,
    "GET",
    `${SPACE}.exportSpaceMeta`
  );
  const params = sent();

  return new Response(
    await answered(
      groupObject(env, token.group).exportSpaceMeta(
        token.grant.member,
        token.grant.scope,
        String(params["space"])
      )
    ),
    { headers: { "content-type": "application/vnd.dasl.star" } }
  );
};

/** Whether a request is made with a session as the group (`Authorization: DPoP …`), not a space credential. */
export const bySession = (headers: Headers): boolean =>
  /^dpop /iu.test(headers.get("authorization") ?? "");

// ── A group arriving from another host ───────────────────────────────

/** How long a group arriving here has, from `createAccount`, for the directory to name this host, before what it brought is forgotten and its handle is free again: a day, as an upload no record takes is kept a day. */
const ARRIVAL_MS = 24 * 60 * 60 * 1000;

/** The most an archive taken in may be: what one call to the group's object carries, whose arguments Workers cap at 32 MiB. */
export const IMPORT_AT_MOST = 30 * 1024 * 1024;

/** Whether a request is made with the session `createAccount` gave a group arriving here (`Authorization: Bearer …`), as a PDS's legacy session is sent. */
export const byArrival = (headers: Headers): boolean =>
  /^bearer /iu.test(headers.get("authorization") ?? "");

/** This host's rotation key, as a `did:key`: the one it has now, which a group arriving is to list. */
const rotationDid = async (config: Config): Promise<string> =>
  (await rotationKeysOf(config)).current.did;

/**
 * Takes in a group arriving from another host, as a PDS's `com.atproto.server.createAccount` takes an account bringing its DID: for the service auth the group signed for this method at this host (`getServiceAuth` at its old host), which is checked against its DID document as all service auth is, the proof that its old host lets it go; under a handle of this host's (`UnsupportedDomain` for one elsewhere: a group's handle here is one this host serves), which on a host that holds one group (`SINGLE_GROUP`) is the host's own name, taken only while it holds none (`GroupLimitReached`); made switched off, with keys of this host's, and found nowhere until it is switched on. Who may bring a group here is asked once its members space has arrived, as only then are its stewards known here: before its PLC operation goes to the directory (`GroupDO.submitPlcOperation`), and again as it is switched on.
 *
 * Its answer is a session as a PDS gives one, but narrower: good for the move alone (`importRepo`, `listMissingBlobs`, `uploadBlob`, `importSpaceMeta`, `space.importRepo`, `getRecommendedDidCredentials`, `submitPlcOperation`, `checkAccountStatus` and `activateAccount`), for this group, never refreshed (`refreshJwt` is the same token), and ended once it is switched on, or a day after this unless the directory names this host by then, when what it brought is forgotten. Asked again before that, an arrival under way gives way to the new one, unless its PLC operation has gone to the directory or the directory names this host already (`AlreadyExists`): that move is ended with the session it has.
 */
export const createAccount = async (
  env: Env,
  config: Config,
  headers: Headers,
  sent: Sent
): Promise<Record<string, unknown>> => {
  const body = checked(CREATE_ACCOUNT, sent);
  // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- its lexicon has checked it
  const asked = body as { handle: string; did?: string };

  if (asked.did === undefined) {
    throw invalid(
      `a group is made here by ${CREATE_GROUP}: ${CREATE_ACCOUNT} takes one in from another host, by its DID`
    );
  }

  // The account a service of it (`did#fragment`) is, as the reference group host's `import.rs` takes it.
  const group = accountOf(
    await serviceCaller(headers.get("authorization"), {
      lxm: CREATE_ACCOUNT,
      serviceDid: config.serviceDid,
      plcUrl: config.plcUrl,
      atproto: true
    })
  );

  if (group !== asked.did) {
    throw unauthorized(
      "AuthenticationRequired",
      `Missing auth to create account with did: ${asked.did}`
    );
  }

  if (!group.startsWith("did:plc:")) {
    throw new XrpcError(
      400,
      "IncompatibleDidDoc",
      "a group here is a did:plc, whose identity this host's rotation key changes"
    );
  }

  // On a host that holds one group, its group's handle is the host's own name, and no other.
  const own = config.singleGroup ? hostHandle(config.publicUrl) : undefined;

  if (
    own === undefined
      ? !asked.handle.toLowerCase().endsWith(config.handleDomain)
      : asked.handle.toLowerCase() !== own
  ) {
    throw new XrpcError(
      400,
      "UnsupportedDomain",
      own === undefined
        ? `a group's handle here is under ${config.handleDomain}`
        : `a group's handle here is the host's own name, ${own}`
    );
  }

  const handle = own ?? groupHandle(asked.handle, config.handleDomain);

  if (isReserved(handle, config)) {
    throw new XrpcError(
      400,
      "HandleNotAvailable",
      `${handle} is reserved on this host`
    );
  }

  const token = await tokenFor(config.rotationKey, group);
  const signing = await Secp256k1PrivateKeyExportable.createKeypair();
  const kem = await P256PrivateKeyExportable.createKeypair();
  const held = await answered(
    groupObject(env, group).arrive({
      account: {
        did: group,
        handle,
        signingKey: await signing.exportPrivateKey("raw"),
        kemKey: await kem.exportPrivateKey("raw")
      },
      tokenHash: await sha256(token),
      lapsesAt: Date.now() + ARRIVAL_MS
    })
  );

  if (held === "GroupLimitReached") {
    throw groupLimitReached();
  }

  if (held === "HandleTaken") {
    throw new XrpcError(400, "HandleNotAvailable", `${handle} is taken`);
  }

  if (held === "AlreadyExists") {
    throw new XrpcError(400, "AlreadyExists", `${group} is here already`);
  }

  const didDoc = await resolveDid(config.plcUrl, group);

  return {
    handle,
    did: group,
    ...(didDoc !== undefined && { didDoc }),
    accessJwt: token,
    refreshJwt: token
  };
};

/** The group arriving here that the session on a request (`Authorization: Bearer`, as `createAccount` gave it) acts as, while its arrival lasts. */
const arriving = async (
  env: Env,
  config: Config,
  headers: Headers
): Promise<{ did: string; group: DurableObjectStub<GroupDO> }> => {
  const authorization = headers.get("authorization") ?? "";
  const token = byArrival(headers) ? authorization.slice(7) : undefined;

  if (token === undefined) {
    throw new XrpcError(401, "AuthMissing", "a token is required");
  }

  const did = await groupOfToken(config, token);

  if (did === undefined) {
    throw new XrpcError(401, "InvalidToken", "the token is invalid");
  }

  const group = groupObject(env, did);

  await answered(group.arrivalSession(await sha256(token), Date.now()));

  return { did, group };
};

/** A request's body, of `encoding` (as XRPC reads one: `checkEncoding`), read whole up to `most` bytes: `PayloadTooLargeError` past it. */
const bodyOf = async (
  request: Request,
  encoding: string,
  most: number
): Promise<Uint8Array> => {
  checkEncoding(
    request.headers,
    encoding,
    request.body === null || request.headers.get("content-length") === "0"
  );

  const tooLarge = new XrpcError(
    413,
    "PayloadTooLargeError",
    `the input is at most ${String(most)} bytes`
  );

  if (Number(request.headers.get("content-length") ?? "0") > most) {
    throw tooLarge;
  }

  const bytes = new Uint8Array(await request.arrayBuffer());

  if (bytes.length > most) {
    throw tooLarge;
  }

  return bytes;
};

/** How the arriving group stands, to its session: `checkAccountStatus`, as for any session as it. */
export const arrivingStatus = async (
  env: Env,
  config: Config,
  headers: Headers
): Promise<unknown> => {
  const { group } = await arriving(env, config, headers);

  return answered(group.accountStatus());
};

/** Takes in the arriving group's public repo from the CAR its old host served (`com.atproto.sync.getRepo`), as `com.atproto.repo.importRepo` does: its commit kept as it was signed, which the key its DID document names now must have signed, so before its identity moves here, as the standard flow orders it. */
export const importRepo = async (
  env: Env,
  config: Config,
  request: Request
): Promise<Record<string, never>> => {
  const { did, group } = await arriving(env, config, request.headers);
  const car = await bodyOf(request, "application/vnd.ipld.car", IMPORT_AT_MOST);
  const data = await fetch(`${config.plcUrl}/${did}/data`);
  const signedBy = data.ok
    ? (await data.json<{ verificationMethods?: Record<string, string> }>())
        .verificationMethods?.["atproto"]
    : undefined;

  if (signedBy === undefined) {
    throw new XrpcError(
      400,
      "UnresolvableDid",
      `no #atproto key found for ${did}`
    );
  }

  await answered(group.importRepo(car, signedBy));

  return {};
};

/** The files the arriving group's records reference that it has not brought yet, as `com.atproto.repo.listMissingBlobs` lists them, a page at a time. */
export const listMissingBlobs = async (
  env: Env,
  config: Config,
  headers: Headers,
  sent: Sent<Record<string, unknown>>
): Promise<{ blobs: unknown[]; cursor?: string }> => {
  const { group } = await arriving(env, config, headers);
  const params = sent();
  const limit = typeof params["limit"] === "number" ? params["limit"] : 500;
  const blobs = await answered(
    group.missingBlobs(
      typeof params["cursor"] === "string" ? params["cursor"] : "",
      limit
    )
  );
  const last = blobs.at(-1);

  return {
    blobs,
    ...(last !== undefined && blobs.length === limit && { cursor: last.cid })
  };
};

/** A file the arriving group brings, as `com.atproto.repo.uploadBlob` takes one for an account switched off: kept under its CID, for good once a record of the group's references it. */
export const arrivingUpload = async (
  env: Env,
  config: Config,
  request: Request
): Promise<Record<string, unknown>> => {
  const { did, group } = await arriving(env, config, request.headers);
  const named = request.headers.get("content-type")?.split(";")[0]?.trim();
  const mimeType =
    named === undefined || named === "" ? "application/octet-stream" : named;
  const bytes = await bodyOf(request, "*/*", BLOB_UPLOAD_LIMIT);
  const cid = CID.toString(await CID.create(CID.CODEC_RAW, bytes));

  await group.expectUpload(cid);
  await env.BLOBS.put(blobKey(did, cid), bytes, {
    httpMetadata: { contentType: mimeType }
  });
  await answered(group.keepArrivingUpload(cid, mimeType, bytes.length));

  return {
    blob: { $type: "blob", ref: { $link: cid }, mimeType, size: bytes.length }
  };
};

/** Takes in one of the arriving group's spaces, its policy, members and writer set, from the archive its old host exported (`exportSpaceMeta`), as `com.atproto.space.importSpaceMeta` does: under `org.atgrp.policy` or one of atproto's policies the host keeps, with a memberspace's members (`Group.importSpaceMeta`), and before its repo there. */
export const importSpaceMeta = async (
  env: Env,
  config: Config,
  request: Request
): Promise<Record<string, never>> => {
  const { group } = await arriving(env, config, request.headers);

  await answered(
    group.importSpaceMeta(
      await bodyOf(request, "application/vnd.dasl.star", IMPORT_AT_MOST)
    )
  );

  return {};
};

/** Takes in the arriving group's repo in a space, from the archive its old host served (`com.atproto.space.getRepo`), as `com.atproto.space.importRepo` does: in one of its own spaces, taken in first, or an invitee's inbox. */
export const importSpaceRepo = async (
  env: Env,
  config: Config,
  request: Request
): Promise<Record<string, never>> => {
  const { group } = await arriving(env, config, request.headers);

  await answered(
    group.importSpaceRepo(
      await bodyOf(request, "application/vnd.dasl.star", IMPORT_AT_MOST)
    )
  );

  return {};
};

/** What the arriving group's DID document should name for this host to hold it, as `com.atproto.identity.getRecommendedDidCredentials` answers: what its old host's `signPlcOperation` is asked to sign. */
export const getRecommendedDidCredentials = async (
  env: Env,
  config: Config,
  headers: Headers
): Promise<unknown> => {
  const { group } = await arriving(env, config, headers);

  return answered(
    group.recommendedCredentials({
      rotationKey: await rotationDid(config),
      publicUrl: config.publicUrl
    })
  );
};

/** Sends the arriving group's PLC operation, signed by its old host, to the directory, as `com.atproto.identity.submitPlcOperation` does, once it names what this host recommends (`GroupDO.submitPlcOperation`). */
export const submitPlcOperation = async (
  env: Env,
  config: Config,
  headers: Headers,
  sent: Sent
): Promise<Record<string, never>> => {
  const lxm = `${IDENTITY}.submitPlcOperation`;

  const { group } = await arriving(env, config, headers);
  const body = checked(lxm, sent);

  await answered(
    group.submitPlcOperation(
      // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- its lexicon has checked it
      (body as { operation: unknown }).operation,
      {
        rotationKey: await rotationDid(config),
        publicUrl: config.publicUrl,
        founding: await founding(env, config)
      }
    )
  );

  return {};
};

/** Switches the arriving group on, as `com.atproto.server.activateAccount` switches on an account a PDS took in, as `GroupDO.activateArrived` has it, by who this host starts groups for (`founding`). */
export const activateArriving = async (
  env: Env,
  config: Config,
  headers: Headers
): Promise<Record<string, never>> => {
  const { group } = await arriving(env, config, headers);

  await answered(group.activateArrived(await founding(env, config)));

  return {};
};

/**
 * A read of the group's own repo in a space by a session acting as it, as a PDS answers its account's own reads there (`com.atproto.space.getRepo`, `listBlobs`, `getBlob`), with no MAC, which a credential's reader asks for: the space one of the group's own or one elsewhere it writes in, and the session reading it (`Group.readsOwn`). What its old host serves a group moving away of its space repos and their files.
 */
export const ownSpaceRead = async (
  env: Env,
  config: Config,
  headers: Headers,
  nsid: string,
  sent: Sent<Record<string, unknown>>
): Promise<Response> => {
  const token = await session(env, config, headers, "GET", nsid);
  const params = sent();
  const space = String(params["space"]);
  const group = groupObject(env, token.group);
  const { member, scope } = token.grant;

  const at = spaceAt(space);

  if (params["repo"] !== token.group || at === undefined) {
    throw new XrpcError(
      400,
      "RepoNotFound",
      `no repo ${String(params["repo"])} in ${space} for this session`
    );
  }

  // As the reference asks, the scope before the member's roles.
  if (!token.permissions.space(at, undefined, "read_self")) {
    throw scopeMissing(`space:${at.spaceType}?action=read_self`);
  }

  switch (nsid) {
    case `${SPACE}.listBlobs`: {
      const limit = typeof params["limit"] === "number" ? params["limit"] : 500;
      const cids = await answered(
        group.ownSpaceBlobs(
          member,
          scope,
          space,
          typeof params["cursor"] === "string" ? params["cursor"] : "",
          limit
        )
      );

      return Response.json({
        cids,
        ...(cids.length === limit && { cursor: cids.at(-1) })
      });
    }
    case `${SPACE}.getBlob`: {
      const cid = String(params["cid"]);
      const held = await answered(
        group.ownSpaceBlob(member, scope, space, cid)
      );
      const file = await env.BLOBS.get(blobKey(token.group, held.cid));

      if (file === null) {
        throw new XrpcError(400, "BlobNotFound", `no blob ${cid} here`);
      }

      // A download named for its CID, as a PDS serves a space's file.
      return new Response(file.body, {
        headers: {
          "content-type": servedAs(held.mimeType),
          "content-length": String(held.size),
          "content-disposition": `attachment; filename="${held.cid}"`,
          "x-content-type-options": "nosniff",
          "content-security-policy": "default-src 'none'; sandbox"
        }
      });
    }
    default: {
      return new Response(
        await answered(group.ownSpaceRepo(member, scope, space)),
        { headers: { "content-type": "application/vnd.dasl.star" } }
      );
    }
  }
};
