/**
 * Who calls one of the host's own methods: the account their service auth names, a JWT their own PDS signed for them (`com.atproto.server.getServiceAuth`), for this host and this method.
 *
 * The verification is adapted from `verifyForeignServiceJwt` in Cirrus's `packages/pds/src/spaces.ts` (https://github.com/ascorbic/cirrus, MIT, © Matt Kane): its claims checked, then its signature against the `#atproto` key of the issuer's DID document. Changed here: refusals are named as the reference group host names them (`AuthMissing`, `BadJwt`, `BadJwtAudience`, `BadJwtIss`, `BadJwtLexiconMethod`), the audience is checked (Cirrus's caller did that), and there is no document cache to refresh on a bad signature.
 */
import { getPublicKeyFromDidController, verifySig } from "@atcute/crypto";
import { getAtprotoVerificationMaterial } from "@atcute/identity";
import { fromBase64Url } from "@atcute/multibase";
import { decodeUtf8From, encodeUtf8 } from "@atcute/uint8array";
import { resolveDid } from "./did-resolver";
import { unauthorized, type XrpcError } from "./xrpc";

/** How far a token's expiry may lag this clock, in seconds. */
const SKEW = 5;

export interface Claims {
  readonly iss: string;
  readonly aud: string;
  readonly exp: number;
  readonly lxm?: string;
}

/** Whether a token for `aud` is for the host whose DID is `serviceDid`: its DID, or one of its services (`<did>#atgrp`), as a PDS proxying to it names it. */
export const forHost = (serviceDid: string, aud: string): boolean =>
  aud === serviceDid || aud.startsWith(`${serviceDid}#`);

/** A JWT's part, decoded: a JSON object. */
const jsonPart = (part: string): Record<string, unknown> => {
  try {
    const value: unknown = JSON.parse(decodeUtf8From(fromBase64Url(part)));

    if (typeof value === "object" && value !== null && !Array.isArray(value)) {
      return Object.fromEntries(Object.entries(value));
    }
  } catch {
    // refused below
  }

  throw unauthorized("BadJwt", "a JWT's parts are base64url JSON objects");
};

/** A JWT's header and claims, unverified, and what its signature covers. */
export const parseJwt = (
  token: string
): {
  header: Record<string, unknown>;
  claims: Claims;
  signed: Uint8Array<ArrayBuffer>;
  sig: Uint8Array<ArrayBuffer>;
} => {
  const parts = token.split(".");
  const [header = "", payload = "", sig = ""] = parts;

  if (parts.length !== 3) {
    throw unauthorized("BadJwt", "a JWT is three parts");
  }

  const claims = jsonPart(payload);
  const { iss, aud, exp, lxm } = claims;

  if (
    typeof iss !== "string" ||
    typeof aud !== "string" ||
    typeof exp !== "number"
  ) {
    throw unauthorized("BadJwt", "a service JWT names its iss, aud and exp");
  }

  let signature: Uint8Array<ArrayBuffer>;

  try {
    signature = fromBase64Url(sig);
  } catch {
    throw unauthorized("BadJwt", "a JWT's signature is base64url");
  }

  return {
    header: jsonPart(header),
    claims: { iss, aud, exp, ...(typeof lxm === "string" && { lxm }) },
    signed: encodeUtf8(`${header}.${payload}`),
    sig: signature
  };
};

/**
 * The account calling `lxm` by the service auth in `authorization`, which must be for `lxm`, unexpired, signed with the issuer's `#atproto` key, and for the host at `serviceDid`; or, where `audience` is given, for an audience it takes, its refusal of any other said as it says it (a space's authority, not the host, is who a repo host tells of a write).
 */
export const serviceCaller = async (
  authorization: string | null | undefined,
  {
    lxm,
    serviceDid,
    plcUrl,
    audience
  }: {
    lxm: string;
    serviceDid: string;
    plcUrl: string;
    audience?: (aud: string) => XrpcError | undefined;
  }
): Promise<string> => {
  const token = authorization?.startsWith("Bearer ")
    ? authorization.slice(7)
    : undefined;

  if (token === undefined) {
    throw unauthorized("AuthMissing", "service auth is required");
  }

  const { header, claims, signed, sig } = parseJwt(token);

  if (claims.lxm !== lxm) {
    throw unauthorized("BadJwtLexiconMethod", `a token not for ${lxm}`);
  }

  const refused =
    audience === undefined
      ? forHost(serviceDid, claims.aud)
        ? undefined
        : unauthorized(
            "BadJwtAudience",
            `a token for ${claims.aud}, not this host`
          )
      : audience(claims.aud);

  if (refused !== undefined) {
    throw refused;
  }

  if (claims.exp < Math.floor(Date.now() / 1000) - SKEW) {
    throw unauthorized("BadJwt", "the token has expired");
  }

  // The account, without the service a token may name it by (`did#atproto_labeler`).
  const [account = ""] = claims.iss.split("#");
  const doc = await resolveDid(plcUrl, account);
  const material =
    doc === undefined ? undefined : getAtprotoVerificationMaterial(doc);

  if (material === undefined) {
    throw unauthorized("BadJwtIss", `no #atproto key found for ${account}`);
  }

  let verified: boolean;

  try {
    const key = getPublicKeyFromDidController(material);

    // Signed as the key signs, and malleable signatures allowed, as atproto's own servers allow them in service auth.
    verified =
      header.alg === key.jwtAlg &&
      (await verifySig(key, sig, signed, { allowMalleableSig: true }));
  } catch {
    verified = false;
  }

  if (!verified) {
    throw unauthorized("BadJwt", "the token's signature is not its issuer's");
  }

  return account;
};
