/**
 * DPoP (RFC 9449): the proof a client sends with a request, binding a token to a key it holds, as the reference group host checks it (`oauth_dpop.rs`, and atproto's `dpop.rs`).
 *
 * A proof is a JWT typed `dpop+jwt`, signed ES256 or ES256K with the public key in its header, for this request's method and URL, at most a minute old with ten seconds' skew, and, to a resource, carrying `ath`, the hash of the access token it is sent with (and none to anywhere else). It carries the host's nonce: an HMAC of the time's three-minute step under a key derived from the host's rotation key, so a nonce is checked without being kept, and the step either side is taken too. Its `jti` is good once: what keeps it spent is the caller's (`spentUntil`).
 */
import { P256PublicKey, Secp256k1PublicKey } from "@atcute/crypto";
import { fromBase16, fromBase64Url, toBase64Url } from "@atcute/multibase";
import { decodeUtf8From, encodeUtf8 } from "@atcute/uint8array";

/** How long a nonce lasts: its own step, and one either side. */
const NONCE_STEP_MS = 3 * 60_000;

/** How old a proof may be, and how far ahead a client's clock may be, in seconds. */
export const PROOF_MAX_AGE = 60;
export const CLOCK_SKEW = 10;

/** A refusal of a proof, named as OAuth names it: `invalid_dpop_proof`, or `use_dpop_nonce` for one without the host's nonce. */
export class DpopError extends Error {
  override readonly name = "DpopError";
  readonly error: "invalid_dpop_proof" | "use_dpop_nonce";

  constructor(error: DpopError["error"], message: string) {
    super(message);
    this.error = error;
  }
}

const invalid = (message: string): DpopError =>
  new DpopError("invalid_dpop_proof", message);

/** A proof checked: the thumbprint of the key that signed it, and its `jti`, to be spent until the proof could be used no more. */
export interface Proof {
  readonly jkt: string;
  readonly jti: string;
  /** In milliseconds since the epoch. */
  readonly spentUntil: number;
}

export const hmac = async (
  key: Uint8Array,
  message: string
): Promise<Uint8Array> => {
  const imported = await crypto.subtle.importKey(
    "raw",
    new Uint8Array(key),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );

  return new Uint8Array(
    await crypto.subtle.sign("HMAC", imported, encodeUtf8(message))
  );
};

/** `text`'s SHA-256, as base64url: a token's hash as `ath` carries it, and as a token is kept. */
export const sha256 = async (text: string): Promise<string> =>
  toBase64Url(
    new Uint8Array(await crypto.subtle.digest("SHA-256", encodeUtf8(text)))
  );

/** `bytes` random bytes, as base64url. */
export const random = (bytes: number): string =>
  toBase64Url(crypto.getRandomValues(new Uint8Array(bytes)));

/** The nonce of the step `step`, under a key of its own derived from the rotation key (as hex): that key itself signs nothing but PLC operations. */
const nonceAt = async (rotationKey: string, step: number): Promise<string> =>
  toBase64Url(
    await hmac(
      await hmac(fromBase16(rotationKey), "group-host dpop nonce key"),
      `dpop-nonce/${String(step)}`
    )
  );

/** The nonce a client is to put in its next proof. */
export const dpopNonce = async (
  rotationKey: string,
  now: number
): Promise<string> => nonceAt(rotationKey, Math.floor(now / NONCE_STEP_MS));

const nonceOk = async (
  rotationKey: string,
  nonce: string,
  now: number
): Promise<boolean> => {
  const step = Math.floor(now / NONCE_STEP_MS);
  const near = await Promise.all(
    [step - 1, step, step + 1].map(async (at) => nonceAt(rotationKey, at))
  );

  return near.includes(nonce);
};

/** A URL as a proof's `htu` is compared: no query or fragment, its scheme and host in lower case, and the scheme's own port left out. */
const normal = (url: string): string | undefined => {
  const [bare = ""] = url.split(/[?#]/u);
  const at = bare.indexOf("://");

  if (at < 0) {
    return undefined;
  }

  const scheme = bare.slice(0, at).toLowerCase();
  const port = scheme === "http" ? ":80" : scheme === "https" ? ":443" : "";

  if (port === "") {
    return undefined;
  }

  const rest = bare.slice(at + 3);
  const slash = rest.indexOf("/");
  const authority = (slash < 0 ? rest : rest.slice(0, slash)).toLowerCase();
  const path = slash < 0 ? "/" : rest.slice(slash);

  if (authority === "" || authority.includes("@")) {
    return undefined;
  }

  return `${scheme}://${authority.endsWith(port) ? authority.slice(0, -port.length) : authority}${path}`;
};

const object = (text: string, what: string): Record<string, unknown> => {
  try {
    const value: unknown = JSON.parse(decodeUtf8From(fromBase64Url(text)));

    if (typeof value === "object" && value !== null && !Array.isArray(value)) {
      return Object.fromEntries(Object.entries(value));
    }
  } catch {
    // refused below
  }

  throw invalid(`bad JSON in a JWT ${what}`);
};

/** A JWK's coordinate: 32 bytes. */
const coordinate = (jwk: Record<string, unknown>, name: string): Uint8Array => {
  const text = jwk[name];

  try {
    const bytes = fromBase64Url(typeof text === "string" ? text : "");

    if (bytes.length === 32) {
      return bytes;
    }
  } catch {
    // refused below
  }

  throw invalid(`a JWK whose ${name} is not 32 bytes`);
};

/** secp256k1's field prime. */
const P = 2n ** 256n - 2n ** 32n - 977n;

const bigint = (bytes: Uint8Array): bigint =>
  bytes.reduce((n, byte) => (n << 8n) + BigInt(byte), 0n);

/** Whether (x, y) is on secp256k1, y² = x³ + 7: a key imported by x alone must have the y its JWK says, which its thumbprint covers. */
const onSecp256k1 = (xBytes: Uint8Array, yBytes: Uint8Array): boolean => {
  const x = bigint(xBytes);
  const y = bigint(yBytes);

  return x < P && y < P && (y * y - (x * x * x + 7n)) % P === 0n;
};

/** The public key a JWK is (a proof's header carries one, and a client's key set lists them), its algorithm, and its thumbprint (RFC 7638). Refused as `invalid_dpop_proof`. */
export const keyOf = async (
  jwk: unknown
): Promise<{
  key: P256PublicKey | InstanceType<typeof Secp256k1PublicKey>;
  alg: string;
  jkt: string;
}> => {
  if (typeof jwk !== "object" || jwk === null || Array.isArray(jwk)) {
    throw invalid("a DPoP proof carries its key as a JWK");
  }

  const fields = Object.fromEntries(Object.entries(jwk));

  if ("d" in fields) {
    throw invalid("a JWK with its private key");
  }

  if (fields["kty"] !== "EC") {
    throw invalid("a JWK that is not an EC key");
  }

  const crv = fields["crv"];

  if (crv !== "P-256" && crv !== "secp256k1") {
    throw invalid(`a JWK on the curve ${String(crv)}`);
  }

  const x = coordinate(fields, "x");
  const y = coordinate(fields, "y");
  let key: P256PublicKey | InstanceType<typeof Secp256k1PublicKey>;

  if (crv === "secp256k1" && !onSecp256k1(x, y)) {
    throw invalid("a JWK that is no point on its curve");
  }

  try {
    key =
      crv === "P-256"
        ? await P256PublicKey.importRaw(new Uint8Array([4, ...x, ...y]))
        : // Compressed, as atcute takes a secp256k1 point: the parity of y, then x.
          await Secp256k1PublicKey.importRaw(
            new Uint8Array([(y.at(-1) ?? 0) % 2 === 0 ? 2 : 3, ...x])
          );
  } catch {
    throw invalid("a JWK that is no point on its curve");
  }

  const canonical = `{"crv":"${crv}","kty":"EC","x":"${toBase64Url(x)}","y":"${toBase64Url(y)}"}`;

  return {
    key,
    alg: crv === "P-256" ? "ES256" : "ES256K",
    jkt: await sha256(canonical)
  };
};

/**
 * The DPoP proof in `proof`, for a request of `method` to `url`, checked: signed by the key it carries, typed, fresh, for this request, carrying the hash of `token` if one is sent (and no `ath` otherwise), and the host's nonce. Refused as `invalid_dpop_proof`, or `use_dpop_nonce`. Spending its `jti` is the caller's.
 */
export const verifyProof = async (
  proof: string,
  {
    method,
    url,
    token,
    rotationKey,
    now
  }: {
    method: string;
    url: string;
    token?: string | undefined;
    rotationKey: string;
    now: number;
  }
): Promise<Proof> => {
  const parts = proof.split(".");

  if (parts.length !== 3) {
    throw invalid("not a compact JWT");
  }

  const [headerPart = "", claimsPart = "", sigPart = ""] = parts;
  const header = object(headerPart, "header");
  const claims = object(claimsPart, "payload");
  const typ = (
    typeof header["typ"] === "string" ? header["typ"] : ""
  ).toLowerCase();

  if (typ.replace(/^application\//u, "") !== "dpop+jwt") {
    throw invalid("a DPoP proof is typed dpop+jwt");
  }

  const { key, alg, jkt } = await keyOf(header["jwk"]);

  if (header["alg"] !== alg) {
    throw invalid(
      `a JWT signed with ${JSON.stringify(header["alg"])} where ${alg} was expected`
    );
  }

  let signature: Uint8Array;

  try {
    signature = fromBase64Url(sigPart);
  } catch {
    throw invalid("bad signature");
  }

  // Either S, as the reference takes either.
  const signed = await key
    .verify(signature, encodeUtf8(`${headerPart}.${claimsPart}`), {
      allowMalleableSig: true
    })
    .catch(() => false);

  if (!signed) {
    throw invalid("bad signature");
  }

  const { iat, jti, nonce, htm, htu, ath } = claims;
  const secs = Math.floor(now / 1000);

  if (typeof iat !== "number" || !Number.isSafeInteger(iat) || iat < 0) {
    throw invalid("a DPoP proof without an iat");
  }

  if (iat < secs - PROOF_MAX_AGE - CLOCK_SKEW || iat > secs + CLOCK_SKEW) {
    throw invalid("a DPoP proof too old, or from the future");
  }

  if (typeof jti !== "string" || jti === "") {
    throw invalid("a DPoP proof without a jti");
  }

  if (nonce !== undefined && typeof nonce !== "string") {
    throw invalid("a DPoP proof whose nonce is not a string");
  }

  if (htm !== method) {
    throw invalid("the DPoP proof's htm is not this request's");
  }

  const asked = normal(typeof htu === "string" ? htu : "");

  if (asked === undefined || asked !== normal(url)) {
    throw invalid("the DPoP proof's htu is not this request's");
  }

  const expected = token === undefined ? undefined : await sha256(token);

  if (ath !== expected) {
    throw invalid("the DPoP proof's ath is not this request's token's");
  }

  if (nonce === undefined || !(await nonceOk(rotationKey, nonce, now))) {
    throw new DpopError(
      "use_dpop_nonce",
      "the authorization server requires a nonce in the DPoP proof"
    );
  }

  return {
    jkt,
    jti,
    // To the end of the last second it is taken in.
    spentUntil: (iat + PROOF_MAX_AGE + CLOCK_SKEW + 1) * 1000
  };
};
