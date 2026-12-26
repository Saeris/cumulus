/**
 * The group as its spaces' authority and as the repo host of its own repo in each, as the reference group host answers it (`space_api.rs`, `authority_api.rs`, `group_spaces.rs`):
 *
 * - Reads (`com.atproto.space.getRecord`, `listRecords`, `getRepo`, `getLatestCommit`, `listRepoOps`, and `listBlobs` and `getBlob`, the files the group's records there reference) for whoever holds a space credential the group issued, the request signed with the key it is bound to, each answer that vouches for a record or a commit MAC'd under a secret agreed with the group's `#atproto_kem` key for that request; and `getRecord`, `listRecords`, `getLatestCommit` and `listRepoOps` for a session acting as the group, of its own repo in a space it reads, as a PDS answers its account's own session there, with a MAC only if one is asked (the reference's from v0.14.0, `space_api.rs` `asked`).
 * - `authorizeSpaceSync`, which gives such a credential; `listWriters`, the writer set, to a credential for the authority; and, to a session as the group, `getDelegationToken` (a delegation the group signs, to buy a credential as any reader does) and `getSpace`.
 *
 * The credential is checked here, in the Worker; whether it has been revoked since is the group's object's to say, as it answers. A space's authority elsewhere, such as an invitee's PDS, says which of the credentials it issued are revoked (`notifyCredentialsRevoked`), as atproto's PDS takes word of it, so the group's repo there reads to none of them again.
 */
import { getAtprotoVerificationMaterial } from "@atcute/identity";
import {
  getPublicKeyFromDidController,
  P256PublicKey,
  Secp256k1PublicKey
} from "@atcute/crypto";
import { isDid, isNsid } from "@atcute/lexicons/syntax";
import {
  verifySpaceCredential,
  type VerifiedSpaceCredential
} from "@atcute/space/credential";
import {
  COMMIT_MAC_PROFILE,
  isP256DidKey,
  parseMacRequest,
  RECORD_MAC_PROFILE,
  type SpaceMacProfile
} from "@atcute/space/mac";
import {
  SPACE_CREDENTIAL_MAX_AGE_SEC,
  spaceHostAud,
  verifySpaceToken
} from "@atcute/space/token";
import { blobKey, servedAs, type BlobRow } from "./blobs";
import type { Config, Env } from "./config";
import { signerDocument } from "./did-resolver";
import type { GroupDO } from "./group-do";
import { checked, type Sent } from "./lexicons";
import { bySession } from "./migration";
import { attestedClient } from "./oauth-clients";
import { groupObject, hostObject } from "./objects";
import { spaceAt } from "./core/rbac";
import { acting } from "./resource";
import { serviceCaller } from "./service-auth";
import { answered, page, param } from "./xrpc";
import { invalid, XrpcError } from "./core/xrpc-error";

/** A MAC a reader asked for: its label, the key share to agree a secret with, and its parameters, as `parseMacRequest` reads them. */
export interface MacAsked {
  readonly label: string;
  readonly keyShare: string;
  readonly signatureParams: string;
}

/** Who reads the group's repo in a space: a space credential the group issued (its `jti`: whether it was revoked since is the group's object's to say), or a session acting as the group (the member who approved it, and its scope), whose member must read the space at the read, as `Group.readsOwn` asks. */
export type SpaceReader =
  | { readonly kind: "credential"; readonly jti: string }
  | {
      readonly kind: "session";
      readonly member: string;
      readonly scope: string;
    };

/** A read of the group's repo in a space, as its object is asked it: the MAC asked for, which a credential's reader always asks and a session may not. */
export type SpaceReadAsked = {
  readonly space: string;
  readonly reader: SpaceReader;
} & (
  | {
      readonly kind: "getRecord";
      readonly collection: string;
      readonly rkey: string;
      readonly mac: MacAsked | undefined;
    }
  | {
      readonly kind: "listRecords";
      readonly collection: string | undefined;
      readonly cursor: string | undefined;
      readonly limit: number;
      readonly excludeValues: boolean;
    }
  | {
      readonly kind: "getLatestCommit" | "getRepo";
      readonly mac: MacAsked | undefined;
    }
  | {
      readonly kind: "listRepoOps";
      readonly after: { readonly rev: string; readonly idx: number };
      readonly limit: number;
      readonly excludeValues: boolean;
      readonly mac: MacAsked | undefined;
    }
);

/** What the group's object answers a read: JSON or bytes, and the MAC's headers. */
export interface SpaceReadAnswer {
  readonly body?: unknown;
  readonly bytes?: Uint8Array;
  readonly headers: Record<string, string>;
}

/** A DID, as `@atcute/space` types one: `text`, read as one. */
export const asDid = (text: string): `did:${string}:${string}` => {
  if (!isDid(text)) {
    throw invalid(`not a DID: ${text}`);
  }

  return text;
};

/** A space, as `@atcute/space` types one: `text`, read as one. */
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
 * The request's space credential (`Authorization: Atproto-Space-Credential <jwt>`), checked by `verifySpaceCredential`: issued by the space's authority, for a space, unexpired and signed by the authority's key, and the request signed with the key it is bound to. What it is for is `credentialFor`'s to ask, once what the request asks is read.
 */
const credential = async (
  env: Env,
  headers: Headers,
  config: Config
): Promise<VerifiedSpaceCredential> => {
  try {
    return await verifySpaceCredential(headers, {
      audience: null,
      getSigningKey: async (iss, fresh) => signingKey(env, config, iss, fresh)
    });
  } catch (cause) {
    throw refused(cause);
  }
};

/** The `jti` of a credential verified, once it is for `audience` (the repo read, or the authority) and for `space`, as the host has always named those refusals: whether it was revoked is the group's object's to say. */
const credentialFor = (
  verified: VerifiedSpaceCredential,
  space: string,
  audience: string
): string => {
  if (verified.audience !== audience) {
    throw unauthorized(
      "BadSpaceAudience",
      "the space audience is not the repo asked for"
    );
  }

  if (verified.space !== space) {
    throw new XrpcError(
      400,
      "InvalidCredential",
      "the space credential is not for this space"
    );
  }

  return verified.jti;
};

/** The MAC of `profile` the request's `Accept-Signature` asks for: every read by a space credential that vouches for a record or a commit must ask for one; a session as the group may ask for none, as a PDS answers its account's own session. */
const macOf = (
  headers: Headers,
  profile: SpaceMacProfile,
  reader: SpaceReader
): MacAsked | undefined => {
  let asked: MacAsked | undefined;

  try {
    asked = parseMacRequest(
      headers.get("accept-signature") ?? undefined,
      profile
    );
  } catch (cause) {
    throw refused(cause, 400, "InvalidSpaceMac");
  }

  // The key share is the reader's half of the secret the MAC is made under, a P-256 key (HPKE's `enc`): any other is the reader's mistake, not the host's failure.
  if (asked !== undefined && !isP256DidKey(asked.keyShare)) {
    throw new XrpcError(
      400,
      "InvalidSpaceMac",
      "the MAC's keyid is a P-256 did:key"
    );
  }

  if (asked === undefined && reader.kind === "credential") {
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

/** The space a read of `nsid` names, the group whose repo it is, and who reads it: a space credential that lets the request read it; or a session acting as the group, reading the group's own repo (`RepoNotFound` for another's) as far as its scope reads there (`ScopeMissing`), in the reference's order, the member's roles asked by the group's object. */
const asked = async (
  env: Env,
  config: Config,
  headers: Headers,
  nsid: string,
  sent: Sent<Record<string, unknown>>
): Promise<{
  space: string;
  group: string;
  reader: SpaceReader;
  params: Record<string, unknown>;
}> => {
  if (bySession(headers)) {
    const token = await acting(env, config, headers, "GET", `/xrpc/${nsid}`);
    const params = sent();
    const space = String(params["space"]);
    const repo = String(params["repo"]);
    const at = spaceAt(space);

    if (repo !== token.group) {
      throw new XrpcError(400, "RepoNotFound", `no repo ${repo} here`);
    }

    if (
      at === undefined ||
      !token.permissions.space(at, undefined, "read_self")
    ) {
      throw new XrpcError(
        403,
        "ScopeMissing",
        `the token's scope does not hold space:${at?.spaceType ?? "*"}?action=read_self`
      );
    }

    return {
      space,
      group: repo,
      reader: {
        kind: "session",
        member: token.grant.member,
        scope: token.grant.scope
      },
      params
    };
  }

  const verified = await credential(env, headers, config);
  const params = sent();
  const space = String(params["space"]);
  const repo = String(params["repo"]);
  const jti = credentialFor(verified, space, repo);
  const found = await hostObject(env).find(repo);

  if (found?.did !== repo) {
    throw new XrpcError(400, "RepoNotFound", `no repo ${repo} here`);
  }

  return { space, group: repo, reader: { kind: "credential", jti }, params };
};

/** `reader`'s credential: `getRepo`, `listBlobs` and `getBlob` by a session are `ownSpaceRead`'s, which `app.ts` routes them to, so a session here is a mistake of the host's. */
const credentialReader = (
  reader: SpaceReader
): Extract<SpaceReader, { kind: "credential" }> => {
  if (reader.kind !== "credential") {
    throw new Error(
      "a session's getRepo, listBlobs and getBlob are ownSpaceRead's"
    );
  }

  return reader;
};

/** One of the reads of the group's repo in a space, `nsid`, with its parameters as its lexicon read them: by a space credential, or, but for `getRepo`, `listBlobs` and `getBlob` (`ownSpaceRead`), by a session acting as the group. */
export const spaceRead = async (
  env: Env,
  config: Config,
  headers: Headers,
  nsid: string,
  sent: Sent<Record<string, unknown>>
): Promise<Response> => {
  const { space, group, reader, params } = await asked(
    env,
    config,
    headers,
    nsid,
    sent
  );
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
      const mac = macOf(headers, RECORD_MAC_PROFILE, reader);

      return json(
        {
          kind: "getRecord",
          space,
          reader,
          collection: String(params["collection"]),
          rkey: String(params["rkey"]),
          mac
        },
        mac === undefined ? undefined : RECORD_MAC_PROFILE
      );
    }
    case "com.atproto.space.listRecords": {
      return json({
        kind: "listRecords",
        space,
        reader,
        collection: text("collection"),
        cursor: text("cursor"),
        limit: limit(50),
        excludeValues
      });
    }
    case "com.atproto.space.getLatestCommit": {
      const mac = macOf(headers, COMMIT_MAC_PROFILE, reader);

      return json(
        { kind: "getLatestCommit", space, reader, mac },
        mac === undefined ? undefined : COMMIT_MAC_PROFILE
      );
    }
    case "com.atproto.space.listRepoOps": {
      const mac = macOf(headers, COMMIT_MAC_PROFILE, reader);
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
          reader,
          after,
          limit: limit(100),
          excludeValues,
          mac
        },
        mac === undefined ? undefined : COMMIT_MAC_PROFILE
      );
    }
    case "com.atproto.space.listBlobs": {
      const most = limit(500);
      const cids = await answered(
        object.spaceBlobs({
          space,
          jti: credentialReader(reader).jti,
          cursor: text("cursor") ?? "",
          limit: most
        })
      );

      return privately(
        Response.json({
          cids,
          ...(cids.length === most && { cursor: cids.at(-1) })
        }),
        {}
      );
    }
    case "com.atproto.space.getBlob": {
      const held = await answered<BlobRow>(
        object.spaceBlob({
          space,
          jti: credentialReader(reader).jti,
          cid: String(params["cid"])
        })
      );
      const file = await env.BLOBS.get(blobKey(group, held.cid));

      if (file === null) {
        throw new XrpcError(400, "BlobNotFound", `no blob ${held.cid} here`);
      }

      // As the group's own session is served it: the reader checks the bytes against their CID, and no page runs them, a download named for its CID, as a PDS serves one.
      return privately(
        new Response(file.body, {
          headers: {
            "content-type": servedAs(held.mimeType),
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
          reader,
          mac: macOf(headers, COMMIT_MAC_PROFILE, credentialReader(reader))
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
  const verified = await credential(env, headers, config);
  const space = param(params, "space");
  const at = spaceAt(space);

  if (at === undefined) {
    throw invalid(`not a space: ${space}`);
  }

  const jti = credentialFor(verified, space, at.authority);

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

/**
 * A space's authority elsewhere says credentials it issued for its space are revoked, as atproto's PDS takes word of it (`notifyCredentialsRevoked`): by the authority's own service auth (its DID as the issuer, not a service of it, `Forbidden`), for a group here as the audience (`Forbidden` for any other), whose repo in that space then reads to none of them, until they would have lapsed. Kept for a group switched off or taken down too, as a PDS keeps it for any account it holds.
 */
export const notifyCredentialsRevoked = async (
  env: Env,
  config: Config,
  authorization: string | undefined,
  sent: Sent
): Promise<Record<string, never>> => {
  const lxm = "com.atproto.space.notifyCredentialsRevoked";
  // The audience is the repo hosted here, asked after the issuer, as the reference PDS asks it.
  let audience = "";
  const issuer = await serviceCaller(authorization, {
    lxm,
    serviceDid: config.serviceDid,
    plcUrl: config.plcUrl,
    atproto: true,
    audience: (aud) => {
      audience = aud;

      return undefined;
    }
  });
  const body = checked(lxm, sent);
  // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- its lexicon has checked it
  const input = body as { space: string; credentials: string[] };
  const at = spaceAt(input.space);

  if (at === undefined) {
    throw invalid(`not a space: ${input.space}`);
  }

  if (issuer !== at.authority) {
    throw new XrpcError(
      403,
      "Forbidden",
      "Revocation issuer is not the space authority"
    );
  }

  if ((await hostObject(env).find(audience))?.did !== audience) {
    throw new XrpcError(
      403,
      "Forbidden",
      "Revocation audience does not match a repo hosted here"
    );
  }

  await groupObject(env, audience).credentialsRevoked(
    input.space,
    input.credentials,
    Date.now() + SPACE_CREDENTIAL_MAX_AGE_SEC * 1000
  );

  return {};
};

/** The longest token a syncer registers with, in bytes. */
const TOKEN_AT_MOST = 512;

/** How far ahead a delegation token's `exp` may be, in seconds: an hour, as the reference group host takes one, so a spent token is kept that long at most. */
const DELEGATION_AT_MOST_S = 3600;

/**
 * A space credential for `credentialKey`, a P-256 key of the caller's: to the user a `delegationToken` names (signed by them, for this space's authority as a space host, lasting an hour at most, and for this space), or to anyone, without one, for a space anyone may read; under a memberspace naming the apps that may read it, only to one of those, proved by its `clientAttestation`; with `notify`, the endpoint registered. An empty attestation is as none, as the reference PDS reads one.
 */
export const authorizeSpaceSync = async (
  env: Env,
  config: Config,
  sent: Sent
): Promise<unknown> => {
  // Anyone may ask: what they are is in what they send.
  const body = checked("com.atproto.space.authorizeSpaceSync", sent);
  // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- its lexicon has checked it
  const input = body as {
    space: string;
    credentialKey: string;
    delegationToken?: string;
    clientAttestation?: string;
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

  let delegation: Parameters<GroupDO["authorizeSync"]>[0]["delegation"];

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
      // Refused by the group's object, once it has said the group is active and the space not deleted: a syncer that missed the deletion learns of it whatever it sends, as atproto's PDS and the reference answer it.
      delegation = {
        refused:
          cause instanceof Error ? cause.message : "a bad delegation token"
      };
    }
  }

  // One that does not verify is refused by the group's object, once it has spent the delegation token, as the reference has it.
  let attested: Parameters<GroupDO["authorizeSync"]>[0]["attested"];

  if (input.clientAttestation !== undefined && input.clientAttestation !== "") {
    try {
      attested = await attestedClient(
        input.clientAttestation,
        spaceHostAud(asDid(at.authority)),
        Date.now()
      );
    } catch (cause) {
      if (!(cause instanceof XrpcError)) {
        throw cause;
      }

      attested = { refused: cause.message };
    }
  }

  return answered(
    groupObject(env, at.authority).authorizeSync({
      space: input.space,
      credentialKey: input.credentialKey,
      delegation,
      attested,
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
  sent: Sent<Record<string, unknown>>
): Promise<unknown> => {
  const token = await acting(
    env,
    config,
    headers,
    "GET",
    "/xrpc/com.atproto.space.getSpace"
  );
  const params = sent();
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
