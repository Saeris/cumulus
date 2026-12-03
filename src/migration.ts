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
 */
import { Secp256k1PrivateKey } from "@atcute/crypto";
import { isDid } from "@atcute/lexicons/syntax";
import { fromBase16, toBase64 } from "@atcute/multibase";
import { blobKey } from "./blobs";
import type { Config, Env } from "./config";
import { groupObject } from "./groups";
import { checkInput } from "./lexicons";
import { updateOperation, type Change } from "./plc";
import { spaceAt } from "./rbac";
import { acting, type Acting } from "./resource";
import { answered, invalid, XrpcError } from "./xrpc";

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
  params: Record<string, unknown>
): Promise<{ token: string }> => {
  const token = await session(
    env,
    config,
    headers,
    "GET",
    `${SERVER}.getServiceAuth`
  );
  const aud = String(params["aud"]);
  const lxm = params["lxm"];
  const exp = params["exp"];

  if (lxm !== CREATE_ACCOUNT) {
    throw invalid(
      `a group's service auth is given here only for ${CREATE_ACCOUNT}, which moving it asks`
    );
  }

  if (!isDid(aud.split("#")[0] ?? "")) {
    throw invalid("aud must be a valid atproto DID or did#serviceId reference");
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
 * The group's next PLC operation, signed by this host's rotation key, as a PDS's `signPlcOperation` makes its account's: what the input names (the rotation keys, handles, verification methods and services the new host recommends) in place of what the last operation has, the rest kept. Not sent to the directory: the new host submits it. A `token` is taken and not read, as no code was sent.
 */
export const signPlcOperation = async (
  env: Env,
  config: Config,
  headers: Headers,
  body: unknown
): Promise<{ operation: unknown }> => {
  const lxm = `${IDENTITY}.signPlcOperation`;

  checkInput(lxm, body);

  const token = await changingIdentity(env, config, headers, lxm);

  return {
    operation: await updateOperation(
      config.plcUrl,
      token.group,
      await Secp256k1PrivateKey.importRaw(fromBase16(config.rotationKey)),
      // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- its lexicon has checked it
      body as Change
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
  body: unknown
): Promise<Record<string, never>> => {
  const lxm = `${SERVER}.deactivateAccount`;

  checkInput(lxm, body);

  const token = await managingStatus(env, config, headers, lxm);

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
  params: Record<string, unknown>
): Promise<unknown> => {
  const token = await session(
    env,
    config,
    headers,
    "GET",
    `${SPACE}.listSpaces`
  );
  const limit = typeof params["limit"] === "number" ? params["limit"] : 50;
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
  params: Record<string, unknown>
): Promise<Response> => {
  const token = await session(
    env,
    config,
    headers,
    "GET",
    `${SPACE}.exportSpaceMeta`
  );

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

/**
 * A read of the group's own repo in a space by a session acting as it, as a PDS answers its account's own reads there (`com.atproto.space.getRepo`, `listBlobs`, `getBlob`), with no MAC, which a credential's reader asks for: the space one of the group's own or one elsewhere it writes in, and the session reading it (`Group.readsOwn`). What its old host serves a group moving away of its space repos and their files.
 */
export const ownSpaceRead = async (
  env: Env,
  config: Config,
  headers: Headers,
  nsid: string,
  params: Record<string, unknown>
): Promise<Response> => {
  const token = await session(env, config, headers, "GET", nsid);
  const space = String(params["space"]);
  const group = groupObject(env, token.group);
  const { member, scope } = token.grant;

  if (params["repo"] !== token.group || spaceAt(space) === undefined) {
    throw new XrpcError(
      400,
      "RepoNotFound",
      `no repo ${String(params["repo"])} in ${space} for this session`
    );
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

      return new Response(file.body, {
        headers: {
          "content-type": held.mimeType,
          "content-length": String(held.size),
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
