/**
 * Who calls one of the host's own methods: the account their service auth names, a JWT their own PDS signed for them (`com.atproto.server.getServiceAuth`), for this host and this method.
 *
 * The verification is adapted from `verifyForeignServiceJwt` in Cirrus's `packages/pds/src/spaces.ts` (https://github.com/ascorbic/cirrus, MIT, © Matt Kane): its claims checked, then its signature against the `#atproto` key of the issuer's DID document. Changed here: refusals are named as the reference group host names them (`AuthMissing`, `BadJwt`, `BadJwtAudience`, `BadJwtIss`, `BadJwtLexiconMethod`, `BadJwtType`), an OAuth or DPoP token is refused as atproto's `verifyJwt` refuses it, the issuer is answered as written, the audience is checked (Cirrus's caller did that), and the issuer's document is one kept a few minutes (`signerDocument`), read afresh once when the signature fails against it, as a key may have been rotated.
 */
import { getPublicKeyFromDidController, verifySig } from "@atcute/crypto";
import { getAtprotoVerificationMaterial } from "@atcute/identity";
import { fromBase64Url } from "@atcute/multibase";
import { decodeUtf8From, encodeUtf8 } from "@atcute/uint8array";
import { signerDocument } from "./did-resolver";
import { unauthorized } from "./xrpc";
import type { XrpcError } from "./core/xrpc-error";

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

/** What a token typed as an OAuth access token, a refresh token or a DPoP proof is signed for: something else than calling one method at one host, so no service auth, as atproto's `verifyJwt` refuses it. Any other `typ`, or none, is taken. */
const NOT_SERVICE_AUTH = new Set(["at+jwt", "refresh+jwt", "dpop+jwt"]);

/** The account an issuer is, or is a service of (`did#atproto_labeler`). */
export const accountOf = (iss: string): string => {
  const [account = ""] = iss.split("#");

  return account;
};

/**
 * The issuer calling `lxm` by the service auth in `authorization`, as its token writes it: an account's DID, or a service of the account (`did#atproto_labeler`), which is checked against the account's own `#atproto` key all the same. A method a person calls for themselves takes a service of theirs as them (`accountOf`), as the reference group host does; one only the account itself may call, as a repo host says its account wrote, compares the issuer as written, as the reference PDS does. The token must be no OAuth or DPoP token (`BadJwtType`), for `lxm`, unexpired, signed with that key, and for the host at `serviceDid`; or, where `audience` is given, for an audience it takes, its refusal of any other said as it says it (a space's authority, not the host, is who a repo host tells of a write). For one of atproto's own methods (`atproto`), called by atproto's servers, a refusal is named as atproto's `verifyJwt` names it (`MissingJwt`, `JwtExpired`, `AuthenticationRequired` for a key not found, `BadJwtSignature`); the `org.atgrp.*` methods keep the reference group host's names.
 */
export const serviceCaller = async (
  authorization: string | null | undefined,
  {
    lxm,
    serviceDid,
    plcUrl,
    audience,
    atproto = false
  }: {
    lxm: string;
    serviceDid: string;
    plcUrl: string;
    audience?: (aud: string) => XrpcError | undefined;
    atproto?: boolean;
  }
): Promise<string> => {
  const named = (ours: string, theirs: string): string =>
    atproto ? theirs : ours;
  const token = authorization?.startsWith("Bearer ")
    ? authorization.slice(7)
    : undefined;

  if (token === undefined) {
    throw unauthorized(
      named("AuthMissing", "MissingJwt"),
      "service auth is required"
    );
  }

  const { header, claims, signed, sig } = parseJwt(token);

  if (typeof header.typ === "string" && NOT_SERVICE_AUTH.has(header.typ)) {
    throw unauthorized("BadJwtType", `Invalid jwt type "${header.typ}"`);
  }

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
    throw unauthorized(named("BadJwt", "JwtExpired"), "the token has expired");
  }

  // The account, without the service a token may name it by (`did#atproto_labeler`).
  const account = accountOf(claims.iss);
  /** Whether the `#atproto` key of `account`'s document, kept or read `fresh`, signed the token. */
  const signedBy = async (fresh: boolean): Promise<boolean> => {
    const doc = await signerDocument(plcUrl, account, fresh);
    const material =
      doc === undefined ? undefined : getAtprotoVerificationMaterial(doc);

    if (material === undefined) {
      throw unauthorized(
        named("BadJwtIss", "AuthenticationRequired"),
        `no #atproto key found for ${account}`
      );
    }

    try {
      const key = getPublicKeyFromDidController(material);

      // Signed as the key signs, and malleable signatures allowed, as atproto's own servers allow them in service auth.
      return (
        header.alg === key.jwtAlg &&
        (await verifySig(key, sig, signed, { allowMalleableSig: true }))
      );
    } catch {
      return false;
    }
  };

  // A key may have been rotated since the document was kept: read afresh once, as `verifySpaceToken` does.
  if (!(await signedBy(false)) && !(await signedBy(true))) {
    throw unauthorized(
      named("BadJwt", "BadJwtSignature"),
      "the token's signature is not its issuer's"
    );
  }

  return claims.iss;
};
