/**
 * The group as its spaces' authority and as the repo host of its own repo in each, as the reference group host answers it (`space_api.rs`, `authority_api.rs`, `group_spaces.rs`):
 *
 * - Reads (`com.atproto.space.getRecord`, `listRecords`, `getRepo`, `getLatestCommit`, `listRepoOps`, and `getBlob`, a file the group's records there reference) for whoever holds a space credential the group issued, the request signed with the key it is bound to, each answer that vouches for a record or a commit MAC'd under a secret agreed with the group's `#atproto_kem` key for that request.
 * - `authorizeSpaceSync`, which gives such a credential; `listWriters`, the writer set, to a credential for the authority; and, to a session as the group, `getDelegationToken` (a delegation the group signs, to buy a credential as any reader does) and `getSpace`.
 *
 * The credential is checked here, in the Worker; whether it has been revoked since is the group's object's to say, as it answers.
 */
import { getAtprotoVerificationMaterial } from "@atcute/identity";
import {
  getPublicKeyFromDidController,
  P256PublicKey,
  Secp256k1PublicKey
} from "@atcute/crypto";
import { isDid, isNsid } from "@atcute/lexicons/syntax";
import {
  COMMIT_MAC_PROFILE,
  isP256DidKey,
  parseMacRequest,
  RECORD_MAC_PROFILE,
  type SpaceMacProfile
} from "@atcute/space/mac";
import {
  parseSpaceToken,
  spaceHostAud,
  verifyCredentialSig,
  verifySpaceToken
} from "@atproto/space";
import { blobKey, type BlobRow } from "./blobs";
import type { Config, Env } from "./config";
import { signerDocument } from "./did-resolver";
import { checkInput } from "./lexicons";
import { groupObject, hostObject } from "./objects";
import { spaceAt } from "./rbac";
import { acting } from "./resource";
import { answered, invalid, page, param, XrpcError } from "./xrpc";

/** A MAC a reader asked for: its label, the key share to agree a secret with, and its parameters, as `parseMacRequest` reads them. */
export interface MacAsked {
  readonly label: string;
  readonly keyShare: string;
  readonly signatureParams: string;
}

/** A read of the group's repo in a space, as its object is asked it. */
export type SpaceReadAsked = {
  readonly space: string;
  readonly jti: string;
} & (
  | {
      readonly kind: "getRecord";
      readonly collection: string;
      readonly rkey: string;
      readonly mac: MacAsked;
    }
  | {
      readonly kind: "listRecords";
      readonly collection: string | undefined;
      readonly cursor: string | undefined;
      readonly limit: number;
      readonly excludeValues: boolean;
    }
  | { readonly kind: "getLatestCommit" | "getRepo"; readonly mac: MacAsked }
  | {
      readonly kind: "listRepoOps";
      readonly after: { readonly rev: string; readonly idx: number };
      readonly limit: number;
      readonly excludeValues: boolean;
      readonly mac: MacAsked;
    }
);

/** What the group's object answers a read: JSON or bytes, and the MAC's headers. */
export interface SpaceReadAnswer {
  readonly body?: unknown;
  readonly bytes?: Uint8Array;
  readonly headers: Record<string, string>;
}

/** A DID, as `@atproto/space` types one: `text`, read as one. */
export const asDid = (text: string): `did:${string}:${string}` => {
  if (!isDid(text)) {
    throw invalid(`not a DID: ${text}`);
  }

  return text;
};

/** A space, as `@atproto/space` types one: `text`, read as one. */
export const asSpace = (
  text: string
): `at:space/did:${string}:${string}/${string}.${string}.${string}/${string}` => {
  const at = spaceAt(text);

  if (at === undefined || !isNsid(at.spaceType)) {
    throw invalid(`not a space: ${text}`);
  }

  return `at:space/${asDid(at.authority)}/${at.spaceType}/${at.skey}`;
};

/** A commit, as `com.atproto.space.defs#commit` has it in JSON and as the MAC is computed over it. */
export interface SpaceCommitJson {
  readonly json: Record<string, unknown>;
  readonly commit: {
    readonly ver: 1;
    readonly repo: string;
    readonly space: string;
    readonly rev: string;
    readonly data: Uint8Array;
  };
}

const unauthorized = (error: string, message: string): XrpcError =>
  new XrpcError(401, error, message);

/** `did`'s `#atproto` key, as a did:key: a group's here, while it is active, from its own object, which holds it, never from its document; anyone else's from their document, kept a few minutes unless `fresh` asks for it read again (`signerDocument`), as `verifySpaceToken` asks when a signature fails against the key it was given first. */
const signingKey = async (
  env: Env,
  config: Config,
  did: string,
  fresh: boolean
): Promise<string> => {
  if ((await hostObject(env).find(did))?.status === "active") {
    const own = await groupObject(env, did).signingKey();

    if (own !== undefined) {
      return own;
    }
  }

  const doc = await signerDocument(config.plcUrl, did, fresh);
  const material =
    doc === undefined ? undefined : getAtprotoVerificationMaterial(doc);

  if (material === undefined) {
    throw unauthorized("BadJwtIss", `no signing key for ${did}`);
  }

  const found = getPublicKeyFromDidController(material);
  const key =
    found.type === "p256"
      ? await P256PublicKey.importRaw(found.publicKeyBytes)
      : await Secp256k1PublicKey.importRaw(found.publicKeyBytes);

  return key.exportPublicKey("did");
};

/** A refusal of the spaces library's, named as it names it: each of its errors is a `Space…Error` (the classes themselves are exported from `@atcute/space`'s root alone), and a token's carries its `code`. */
const refused = (cause: unknown, status = 401, name?: string): unknown => {
  if (!(cause instanceof Error) || !/^Space\w*Error$/u.test(cause.name)) {
    return cause;
  }

  const code: unknown = Reflect.get(cause, "code");

  return new XrpcError(
    status,
    name ?? (typeof code === "string" ? code : "BadJwt"),
    cause.message
  );
};

/**
 * The request's space credential (`Authorization: Atproto-Space-Credential <jwt>`), checked: issued by the space's authority, for a space, unexpired and signed by the authority's key, and the request signed with the key it is bound to, for `audience` (the repo read, or the authority). Its space and `jti`: whether it was revoked is the group's object's to say.
 */
const credential = async (
  env: Env,
  headers: Headers,
  config: Config,
  space: string,
  audience: string
): Promise<{ jti: string }> => {
  const [scheme = "", jwt] = (headers.get("authorization") ?? "").split(" ");

  if (
    scheme.toLowerCase() !== "atproto-space-credential" ||
    jwt === undefined
  ) {
    throw unauthorized("MissingJwt", "missing space credential");
  }

  let token: ReturnType<typeof parseSpaceToken<"credential">>;

  try {
    token = parseSpaceToken("credential", jwt);
  } catch (cause) {
    throw refused(cause);
  }

  const issuedFor = spaceAt(token.payload.sub);

  if (issuedFor === undefined) {
    throw unauthorized("BadJwtSub", "space credential subject is not a space");
  }

  if (token.payload.iss !== issuedFor.authority) {
    throw unauthorized(
      "BadJwtIss",
      "space credential issuer is not the space authority"
    );
  }

  try {
    await verifySpaceToken("credential", jwt, {
      getSigningKey: async (iss, fresh) => signingKey(env, config, iss, fresh)
    });
  } catch (cause) {
    throw refused(cause);
  }

  const asked = headers.get("atproto-space-audience");

  if (asked === null || !isDid(asked)) {
    throw unauthorized(
      "BadSpaceSignature",
      "missing or invalid space audience DID"
    );
  }

  try {
    await verifyCredentialSig(
      Object.fromEntries(headers),
      token.payload.cnf.kid
    );
  } catch (cause) {
    throw refused(cause);
  }

  if (asked !== audience) {
    throw unauthorized(
      "BadSpaceAudience",
      "the space audience is not the repo asked for"
    );
  }

  if (token.payload.sub !== space) {
    throw new XrpcError(
      400,
      "InvalidCredential",
      "the space credential is not for this space"
    );
  }

  return { jti: token.payload.jti };
};

/** The MAC of `profile` the request's `Accept-Signature` asks for: every read that vouches for a record or a commit must ask for one. */
const macOf = (headers: Headers, profile: SpaceMacProfile): MacAsked => {
  let asked: MacAsked | undefined;

  try {
    asked = parseMacRequest(
      headers.get("accept-signature") ?? undefined,
      profile
    );
  } catch (cause) {
    throw refused(cause, 400, "InvalidSpaceMac");
  }

  if (asked === undefined) {
    throw new XrpcError(
      400,
      "InvalidSpaceMac",
      `a MAC must be asked for with tag "${profile}"`
    );
  }

  return asked;
};

/** An answer for one reader, kept by no shared cache: with a MAC, its headers, exposed to a browser app. */
const privately = (
  body: Response,
  headers: Record<string, string>,
  profile?: SpaceMacProfile
): Response => {
  body.headers.set("cache-control", "private");
  body.headers.set("vary", "authorization, accept-signature");

  for (const [name, value] of Object.entries(headers)) {
    body.headers.set(name, value);
  }

  if (profile !== undefined) {
    body.headers.set(
      "access-control-expose-headers",
      `${profile}, signature-input, signature`
    );
  }

  return body;
};

/** The space a read names, and the group whose repo it is, once the credential lets the request read it. */
const asked = async (
  env: Env,
  config: Config,
  headers: Headers,
  params: Record<string, unknown>
): Promise<{ space: string; group: string; jti: string }> => {
  const space = String(params["space"]);
  const repo = String(params["repo"]);
  const { jti } = await credential(env, headers, config, space, repo);
  const found = await hostObject(env).find(repo);

  if (found?.did !== repo) {
    throw new XrpcError(400, "RepoNotFound", `no repo ${repo} here`);
  }

  return { space, group: repo, jti };
};

/** One of the reads of the group's repo in a space, `nsid`, with its parameters as its lexicon read them. */
export const spaceRead = async (
  env: Env,
  config: Config,
  headers: Headers,
  nsid: string,
  params: Record<string, unknown>
): Promise<Response> => {
  const { space, group, jti } = await asked(env, config, headers, params);
  const object = groupObject(env, group);
  const text = (name: string): string | undefined =>
    typeof params[name] === "string" ? params[name] : undefined;
  const limit = (fallback: number): number =>
    typeof params["limit"] === "number" ? params["limit"] : fallback;
  const excludeValues = params["excludeValues"] === true;
  const json = async (
    read: Parameters<typeof object.spaceRead>[0],
    profile?: SpaceMacProfile
  ): Promise<Response> => {
    const got = await answered<SpaceReadAnswer>(object.spaceRead(read));

    return privately(Response.json(got.body), got.headers, profile);
  };

  switch (nsid) {
    case "com.atproto.space.getRecord": {
      return json(
        {
          kind: "getRecord",
          space,
          jti,
          collection: String(params["collection"]),
          rkey: String(params["rkey"]),
          mac: macOf(headers, RECORD_MAC_PROFILE)
        },
        RECORD_MAC_PROFILE
      );
    }
    case "com.atproto.space.listRecords": {
      return json({
        kind: "listRecords",
        space,
        jti,
        collection: text("collection"),
        cursor: text("cursor"),
        limit: limit(50),
        excludeValues
      });
    }
    case "com.atproto.space.getLatestCommit": {
      return json(
        {
          kind: "getLatestCommit",
          space,
          jti,
          mac: macOf(headers, COMMIT_MAC_PROFILE)
        },
        COMMIT_MAC_PROFILE
      );
    }
    case "com.atproto.space.listRepoOps": {
      const mac = macOf(headers, COMMIT_MAC_PROFILE);
      const cursor = text("cursor");
      let after = { rev: text("since") ?? "", idx: Number.MAX_SAFE_INTEGER };

      if (cursor !== undefined) {
        const [rev = "", idx = ""] = cursor.split("/");

        if (!/^\d+$/u.test(idx) || rev === "") {
          throw new XrpcError(400, "InvalidCursor", "malformed cursor");
        }

        after = { rev, idx: Number(idx) };
      }

      return json(
        {
          kind: "listRepoOps",
          space,
          jti,
          after,
          limit: limit(100),
          excludeValues,
          mac
        },
        COMMIT_MAC_PROFILE
      );
    }
    case "com.atproto.space.getBlob": {
      const held = await answered<BlobRow>(
        object.spaceBlob({ space, jti, cid: String(params["cid"]) })
      );
      const file = await env.BLOBS.get(blobKey(group, held.cid));

      if (file === null) {
        throw new XrpcError(400, "BlobNotFound", `no blob ${held.cid} here`);
      }

      // As the group's own session is served it: the reader checks the bytes against their CID, and no page runs them, a download named for its CID, as a PDS serves one.
      return privately(
        new Response(file.body, {
          headers: {
            "content-type": held.mimeType,
            "content-length": String(held.size),
            "content-disposition": `attachment; filename="${held.cid}"`,
            "x-content-type-options": "nosniff",
            "content-security-policy": "default-src 'none'; sandbox"
          }
        }),
        {}
      );
    }
    default: {
      const got = await answered<SpaceReadAnswer>(
        object.spaceRead({
          kind: "getRepo",
          space,
          jti,
          mac: macOf(headers, COMMIT_MAC_PROFILE)
        })
      );

      return privately(
        new Response(got.bytes, {
          headers: { "content-type": "application/vnd.dasl.star" }
        }),
        got.headers,
        COMMIT_MAC_PROFILE
      );
    }
  }
};

/** The writer set of a space, to a credential for its authority. */
export const listWriters = async (
  env: Env,
  config: Config,
  headers: Headers,
  params: URLSearchParams
): Promise<unknown> => {
  const space = param(params, "space");
  const at = spaceAt(space);

  if (at === undefined) {
    throw invalid(`not a space: ${space}`);
  }

  const { jti } = await credential(env, headers, config, space, at.authority);

  if ((await hostObject(env).find(at.authority))?.did !== at.authority) {
    throw new XrpcError(400, "SpaceNotFound", "space not found");
  }

  return answered(
    groupObject(env, at.authority).listWriters({
      space,
      jti,
      cursor: params.get("cursor") ?? "",
      limit: page(params, 100, 1000)
    })
  );
};

/** The longest token a syncer registers with, in bytes. */
const TOKEN_AT_MOST = 512;

/** How far ahead a delegation token's `exp` may be, in seconds: an hour, as the reference group host takes one, so a spent token is kept that long at most. */
const DELEGATION_AT_MOST_S = 3600;

/**
 * A space credential for `credentialKey`, a P-256 key of the caller's: to the user a `delegationToken` names (signed by them, for this space's authority as a space host, lasting an hour at most, and for this space), or to anyone, without one, for a space anyone may read; with `notify`, the endpoint registered.
 */
export const authorizeSpaceSync = async (
  env: Env,
  config: Config,
  body: unknown
): Promise<unknown> => {
  const lxm = "com.atproto.space.authorizeSpaceSync";

  checkInput(lxm, body);

  // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- its lexicon has checked it
  const input = body as {
    space: string;
    credentialKey: string;
    delegationToken?: string;
    notify?: { endpoint: string; token: string };
  };
  const at = spaceAt(input.space);

  if (at === undefined) {
    throw invalid(`not a space: ${input.space}`);
  }

  if (!isP256DidKey(input.credentialKey)) {
    throw invalid("credentialKey is a P-256 did:key");
  }

  // An endpoint is a URI, as its lexicon has checked; whether it is one the host asks is for confirming it to find out (`confirmRegistration`).
  if (
    input.notify !== undefined &&
    new TextEncoder().encode(input.notify.token).length > TOKEN_AT_MOST
  ) {
    throw invalid("notify's token is at most 512 bytes");
  }

  const found = await hostObject(env).find(at.authority);

  if (found?.did !== at.authority) {
    throw new XrpcError(400, "SpaceNotFound", "space not found");
  }

  let delegation:
    | { iss: string; sub: string; jti: string; exp: number }
    | undefined;

  if (input.delegationToken !== undefined) {
    try {
      // Its space is compared once it is spent (`GroupDO.authorizeSync`), so one tried for another space is spent all the same.
      const { payload } = await verifySpaceToken(
        "delegation",
        input.delegationToken,
        {
          aud: spaceHostAud(asDid(at.authority)),
          getSigningKey: async (iss, fresh) =>
            signingKey(env, config, iss, fresh)
        }
      );

      if (payload.exp > Math.floor(Date.now() / 1000) + DELEGATION_AT_MOST_S) {
        throw new Error("a delegation token lasts an hour at most");
      }

      delegation = {
        iss: payload.iss,
        sub: payload.sub,
        jti: payload.jti,
        exp: payload.exp
      };
    } catch (cause) {
      throw new XrpcError(
        400,
        "InvalidDelegationToken",
        cause instanceof Error ? cause.message : "a bad delegation token"
      );
    }
  }

  return answered(
    groupObject(env, at.authority).authorizeSync({
      space: input.space,
      credentialKey: input.credentialKey,
      delegation,
      notify: input.notify
    })
  );
};

/** A delegation token the group signs for a space, to a session as the group whose scope reads it, for a member who reads it now: one of the group's own, or another account's, for that space's host (`GroupDO.delegationToken`). */
export const getDelegationToken = async (
  env: Env,
  config: Config,
  headers: Headers,
  params: URLSearchParams
): Promise<unknown> => {
  const token = await acting(
    env,
    config,
    headers,
    "GET",
    "/xrpc/com.atproto.space.getDelegationToken"
  );
  const space = param(params, "space");
  const at = spaceAt(space);

  if (at === undefined) {
    throw new XrpcError(400, "SpaceNotFound", "the group has no such space");
  }

  if (!token.permissions.space(at, undefined, "read")) {
    throw new XrpcError(
      403,
      "ScopeMissing",
      `the token's scope does not hold space:${at.spaceType}?action=read`
    );
  }

  return {
    token: await answered(
      groupObject(env, token.group).delegationToken({
        member: token.grant.member,
        grant: token.grant.id,
        space
      })
    )
  };
};

/** The group's space and its policy, to a session whose scope reads it, for a member who reads it or may change it: `params` as its lexicon has checked them, then, as atproto's `assertSpaceAuthority` asks, the scope (`ScopeMissing`) and the space's authority (`NotAuthorized`). */
export const getSpace = async (
  env: Env,
  config: Config,
  headers: Headers,
  params: Record<string, unknown>
): Promise<unknown> => {
  const token = await acting(
    env,
    config,
    headers,
    "GET",
    "/xrpc/com.atproto.space.getSpace"
  );
  const space = String(params["space"]);
  const at = spaceAt(space);

  if (at === undefined) {
    throw new XrpcError(400, "SpaceNotFound", "the group has no such space");
  }

  if (!token.permissions.space(at, undefined, "read_self")) {
    throw new XrpcError(
      403,
      "ScopeMissing",
      `the token's scope does not hold space:${at.spaceType}?action=read_self`
    );
  }

  if (at.authority !== token.group) {
    throw new XrpcError(
      400,
      "NotAuthorized",
      "the group is not this space's authority"
    );
  }

  return answered(
    groupObject(env, token.group).getSpace(token.grant.member, space)
  );
};
