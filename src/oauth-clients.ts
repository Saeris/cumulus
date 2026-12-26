/**
 * OAuth clients, as the reference group host knows them (`oauth_clients.rs`, its checks following `@atproto/oauth-provider`'s): by their metadata document, at the https URL that is their client id, or, for a native app on the person's own machine, the loopback client id `http://localhost`, whose metadata atproto derives from the id itself; and how each authenticates. A public client names itself; a confidential one signs a JWT with a key its metadata lists (`private_key_jwt`), for this host.
 *
 * Unlike the reference, no client's metadata is kept between requests: each is read again when asked.
 */
import { fromBase64Url } from "@atcute/multibase";
import { CLIENT_ATTESTATION_TYP } from "@atcute/space/token";
import { decodeUtf8From, encodeUtf8 } from "@atcute/uint8array";
import type { ClientAuth } from "./grants";
import { DpopError, keyOf } from "./dpop";
import type { Spend } from "./requests";
import { isLocalName, isRedirect } from "./core/redirects";
import { XrpcError } from "./core/xrpc-error";

/** The atproto loopback client's id, before its query. */
const LOOPBACK = "http://localhost";

/** The most bytes a metadata document or key set may be. */
const DOCUMENT_AT_MOST = 64 * 1024;

/** How old a client assertion may be, in seconds. */
const ASSERTION_MAX_AGE = 300;

/** The client assertion type `private_key_jwt` sends. */
export const CLIENT_ASSERTION_TYPE =
  "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

/** An OAuth failure, as the authorization server's endpoints answer it: `{error, error_description}`. */
export class OAuthError extends Error {
  override readonly name = "OAuthError";
  readonly error: string;
  readonly status: number;

  constructor(error: string, description: string, status = 400) {
    super(description);
    this.error = error;
    this.status = status;
  }
}

/** A client, by its id, and what its metadata says of it. */
export interface Client {
  readonly id: string;
  readonly metadata: Readonly<Record<string, unknown>>;
}

const invalidMetadata = (description: string): OAuthError =>
  new OAuthError("invalid_client_metadata", description);

const invalidClient = (description: string): OAuthError =>
  new OAuthError("invalid_client", description);

const strings = (value: unknown): string[] =>
  Array.isArray(value)
    ? value.filter((item): item is string => typeof item === "string")
    : [];

/** The redirects `metadata` registers. */
export const redirectsOf = (metadata: Client["metadata"]): string[] =>
  strings(metadata["redirect_uris"]);

/** Whether `id` is the loopback client's: `http://localhost`, with nothing but its query. One with a port or a path is a document's, as an app run on this machine serves one. */
export const isLoopback = (id: string): boolean => {
  if (!id.startsWith(LOOPBACK)) {
    return false;
  }

  const rest = id.slice(LOOPBACK.length);

  return (
    rest === "" || rest === "/" || rest.startsWith("?") || rest.startsWith("/?")
  );
};

/** What atproto takes the loopback client `id` to have registered: the redirects and scope its query names, or `http://127.0.0.1/` and `http://[::1]/` and `atproto`; a public native client. Named as the host names it to the person letting it in. */
export const loopbackMetadata = (id: string): Record<string, unknown> => {
  const query = new URLSearchParams(id.split("?")[1] ?? "");
  const redirects = query.getAll("redirect_uri");
  const scopes = query.getAll("scope");

  if (scopes.length > 1) {
    throw invalidMetadata("a loopback client names one scope");
  }

  if (
    !redirects.every(
      (uri) => uri.startsWith("http:") && isRedirect(id, true, uri, false)
    )
  ) {
    throw invalidMetadata(
      "a loopback client redirects to 127.0.0.1 or [::1], over http"
    );
  }

  return {
    client_id: id,
    client_name: "An app on this device",
    response_types: ["code"],
    grant_types: ["authorization_code", "refresh_token"],
    scope: scopes[0] ?? "atproto",
    redirect_uris:
      redirects.length > 0 ? redirects : ["http://127.0.0.1/", "http://[::1]/"],
    token_endpoint_auth_method: "none",
    application_type: "native",
    dpop_bound_access_tokens: true
  };
};

/** `metadata`, once it is what an atproto client registers, at `id`; its redirects at a local name only with `local`. */
const validate = (
  id: string,
  metadata: Record<string, unknown>,
  local: boolean | undefined
): Record<string, unknown> => {
  const m = metadata;

  if (m["client_id"] !== id) {
    throw invalidMetadata("its client_id is not the id it is at");
  }

  if (m["jwks"] !== undefined && m["jwks_uri"] !== undefined) {
    throw invalidMetadata("jwks or jwks_uri, not both");
  }

  const scope = typeof m["scope"] === "string" ? m["scope"] : "";

  if (!scope.split(" ").includes("atproto")) {
    throw invalidMetadata("its scope has no atproto");
  }

  const grants = strings(m["grant_types"]);
  const other = grants.find(
    (grant) => grant !== "authorization_code" && grant !== "refresh_token"
  );

  if (other !== undefined) {
    throw invalidMetadata(`the grant type ${other} is not one here`);
  }

  if (
    !strings(m["response_types"]).includes("code") ||
    !grants.includes("authorization_code")
  ) {
    throw invalidMetadata("a client takes a code");
  }

  if (m["dpop_bound_access_tokens"] !== true) {
    throw invalidMetadata("dpop_bound_access_tokens is true");
  }

  const kind = m["application_type"];

  if (kind !== undefined && kind !== "web" && kind !== "native") {
    throw invalidMetadata("application_type is web or native");
  }

  const redirects: unknown[] = Array.isArray(m["redirect_uris"])
    ? m["redirect_uris"]
    : [];

  if (redirects.length === 0) {
    throw invalidMetadata("a client has a redirect_uri");
  }

  if (
    local !== undefined &&
    !redirects.every(
      (uri) =>
        typeof uri === "string" && isRedirect(id, kind === "native", uri, local)
    )
  ) {
    throw invalidMetadata("every redirect_uri is one the client may have");
  }

  const signing = m["token_endpoint_auth_signing_alg"];
  const method = m["token_endpoint_auth_method"];

  if (method === "none") {
    if (signing !== undefined) {
      throw invalidMetadata(
        "a public client has no token_endpoint_auth_signing_alg"
      );
    }

    return metadata;
  }

  if (method === "private_key_jwt") {
    if (m["jwks"] === undefined && m["jwks_uri"] === undefined) {
      throw invalidMetadata("private_key_jwt needs jwks or jwks_uri");
    }

    if (signing === undefined) {
      throw invalidMetadata(
        "private_key_jwt needs token_endpoint_auth_signing_alg"
      );
    }

    if (kind === "native") {
      throw invalidMetadata("a native client is a public one");
    }

    return metadata;
  }

  throw invalidMetadata(
    `the token_endpoint_auth_method ${JSON.stringify(method)} is not one here`
  );
};

/** The JSON object at `url`, an https address, of at most 64 KiB: a client's metadata or its key set. */
const fetchJson = async (
  url: string,
  what: string
): Promise<Record<string, unknown>> => {
  const unreadable = (why: string): OAuthError =>
    invalidMetadata(`${what} at ${url}: ${why}`);

  if (!url.startsWith("https://")) {
    throw unreadable("not an https address");
  }

  let response: Response;

  try {
    response = await fetch(url, {
      headers: { accept: "application/json" },
      redirect: "manual"
    });
  } catch (cause) {
    throw unreadable(String(cause));
  }

  if (!response.ok) {
    await response.body?.cancel();

    throw unreadable(`answered ${String(response.status)}`);
  }

  const bytes = new Uint8Array(await response.arrayBuffer());

  if (bytes.length > DOCUMENT_AT_MOST) {
    throw unreadable("too large");
  }

  try {
    const value: unknown = JSON.parse(decodeUtf8From(bytes));

    if (typeof value === "object" && value !== null && !Array.isArray(value)) {
      return Object.fromEntries(Object.entries(value));
    }
  } catch {
    // refused below
  }

  throw unreadable("not a JSON object");
};

/** The client `id` names, its metadata fetched and checked, or derived from the id for the loopback client. `issuer` is this host's own URL: only one at a local name itself, as in a sandbox, sends a code to another. With none, the app asks for no code, only to be known (`attestedClient`), and where one would be sent is not judged. */
export const clientOf = async (
  id: string,
  issuer?: string
): Promise<Client> => ({
  id,
  metadata: isLoopback(id)
    ? loopbackMetadata(id)
    : validate(
        id,
        await fetchJson(id, "client metadata"),
        issuer === undefined ? undefined : isLocalName(new URL(issuer).hostname)
      )
});

/** Whether `client` registered the redirect `uri`: exactly, or at a loopback address on whatever port the app listens on now (RFC 8252 § 7.3), as a native app registers it without one. */
export const registered = ({ id, metadata }: Client, uri: string): boolean => {
  const uris = redirectsOf(metadata);

  if (uris.includes(uri)) {
    return true;
  }

  if (
    !uri.startsWith("http:") ||
    !isRedirect(id, metadata["application_type"] === "native", uri, false)
  ) {
    return false;
  }

  const at = new URL(uri);

  at.port = "";

  return uris.includes(at.href);
};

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

  throw invalidClient("a client assertion's parts are base64url JSON objects");
};

/** The thumbprint of the key among `keys`, by `kid` if the assertion names one, that signed `assertion`: none if no key did. */
const signedBy = async (
  keys: Record<string, unknown>,
  kid: unknown,
  assertion: string
): Promise<string | undefined> => {
  const [header = "", claims = "", sig = ""] = assertion.split(".");
  const listed: unknown[] = Array.isArray(keys["keys"]) ? keys["keys"] : [];
  const alg = jsonPart(header)["alg"];
  let signature: Uint8Array;

  try {
    signature = fromBase64Url(sig);
  } catch {
    return undefined;
  }

  for (const jwk of listed) {
    if (
      typeof jwk !== "object" ||
      jwk === null ||
      (kid !== undefined && Reflect.get(jwk, "kid") !== kid)
    ) {
      continue;
    }

    try {
      // Only what a public key is: a key set may say more of its keys (`use`, `key_ops`) than a thumbprint reads. The keys one at a time, until one signed it.
      const imported = keyOf({
        kty: Reflect.get(jwk, "kty"),
        crv: Reflect.get(jwk, "crv"),
        x: Reflect.get(jwk, "x"),
        y: Reflect.get(jwk, "y")
      });
      // oxlint-disable-next-line eslint/no-await-in-loop -- as above
      const { key, alg: keyAlg, jkt } = await imported;

      if (
        keyAlg === alg &&
        // oxlint-disable-next-line eslint/no-await-in-loop -- the keys one at a time, until one signed it
        (await key
          .verify(signature, encodeUtf8(`${header}.${claims}`), {
            allowMalleableSig: true
          })
          .catch(() => false))
      ) {
        return jkt;
      }
    } catch (cause) {
      if (!(cause instanceof DpopError)) {
        throw cause;
      }
    }
  }

  return undefined;
};

/** The keys `client`'s metadata lists, or the key set at its `jwks_uri`. */
const keysOf = async (client: Client): Promise<Record<string, unknown>> => {
  const inline = client.metadata["jwks"];

  return typeof inline === "object" && inline !== null
    ? Object.fromEntries(Object.entries(inline))
    : fetchJson(String(client.metadata["jwks_uri"]), "the client's keys");
};

/** How far ahead a client attestation's `exp` may be, in seconds, as the reference group host takes one, so a spent one is kept that long at most. */
const ATTESTATION_AT_MOST_S = 3600;

/** A client attestation refused, as the spaces' lexicons name it. */
export const unattested = (why: string): XrpcError =>
  new XrpcError(400, "InvalidClientAttestation", why);

/** An app a client attestation proves is asking, by its client id, and what is to be spent so the attestation is taken once. */
export interface Attested {
  readonly client: string;
  readonly jti: string;
  readonly until: number;
}

/**
 * The app `attestation` proves is asking, for a space whose host is `audience` (`<did>#atproto_pds`), as the reference group host (`attested`) and atproto's PDS check a `clientAttestation`: the client's own, typed as one and for this space's host, lapsing within the hour, signed by a key its metadata lists. Any other is `InvalidClientAttestation`. Whether it was used before is asked where it is spent.
 */
export const attestedClient = async (
  attestation: string,
  audience: string,
  now: number
): Promise<Attested> => {
  try {
    const parts = attestation.split(".");
    const header = jsonPart(parts[0] ?? "");
    const { iss, sub, aud, jti, exp } = jsonPart(parts[1] ?? "");
    const secs = Math.floor(now / 1000);

    if (
      parts.length !== 3 ||
      header["typ"] !== CLIENT_ATTESTATION_TYP ||
      typeof iss !== "string" ||
      sub !== iss ||
      aud !== audience ||
      typeof jti !== "string" ||
      jti === "" ||
      typeof exp !== "number" ||
      exp <= secs ||
      exp > secs + ATTESTATION_AT_MOST_S
    ) {
      throw unattested(
        "not an attestation of a client's, lasting, for this space's host"
      );
    }

    const keys = await keysOf(await clientOf(iss));

    if ((await signedBy(keys, header["kid"], attestation)) === undefined) {
      throw unattested("no key of the client signed it");
    }

    return { client: iss, jti, until: exp * 1000 };
  } catch (cause) {
    throw cause instanceof OAuthError ? unattested(cause.message) : cause;
  }
};

/**
 * How `client` authenticates on a request whose form is `form`, to this host at `issuer`: as itself alone, if public; with an assertion signed by one of its keys, for this host, if confidential. Answers how, and the assertion's `jti` to spend, which the caller spends where the request is kept.
 */
export const authenticateClient = async (
  client: Client,
  form: URLSearchParams,
  issuer: string,
  now: number
): Promise<{ auth: ClientAuth; spend?: Spend }> => {
  const assertion = form.get("client_assertion");

  if (client.metadata["token_endpoint_auth_method"] === "none") {
    if (assertion !== null) {
      throw invalidClient("a public client sends no client assertion");
    }

    return { auth: { method: "none" } };
  }

  if (
    assertion === null ||
    form.get("client_assertion_type") !== CLIENT_ASSERTION_TYPE
  ) {
    throw invalidClient("this client authenticates with private_key_jwt");
  }

  const parts = assertion.split(".");

  if (parts.length !== 3) {
    throw invalidClient("a client assertion is a compact JWT");
  }

  const header = jsonPart(parts[0] ?? "");
  const claims = jsonPart(parts[1] ?? "");
  const jkt = await signedBy(await keysOf(client), header["kid"], assertion);

  if (jkt === undefined) {
    throw invalidClient("no key of the client signed this");
  }

  const audiences = [issuer, `${issuer}/oauth/token`, `${issuer}/oauth/par`];
  const aud = claims["aud"];
  const forUs =
    typeof aud === "string"
      ? audiences.includes(aud)
      : strings(aud).some((one) => audiences.includes(one));

  if (claims["iss"] !== client.id || claims["sub"] !== client.id || !forUs) {
    throw invalidClient(
      "a client assertion is the client's own, for this host"
    );
  }

  const secs = Math.floor(now / 1000);
  const exp =
    typeof claims["exp"] === "number" ? claims["exp"] : Number.MAX_SAFE_INTEGER;
  const iat = typeof claims["iat"] === "number" ? claims["iat"] : 0;

  if (exp <= secs || iat < secs - ASSERTION_MAX_AGE || iat > secs + 10) {
    throw invalidClient("a client assertion too old, or from the future");
  }

  const jti = claims["jti"];

  if (typeof jti !== "string" || jti === "") {
    throw invalidClient("a client assertion without a jti");
  }

  return {
    auth: { method: "private_key_jwt", jkt },
    spend: {
      kind: `client:${client.id}`,
      key: jti,
      // To the end of the last second it is taken in, by when it says it was signed: a clock ahead of this one dates it ahead.
      until: Math.ceil(Math.min(exp, iat + ASSERTION_MAX_AGE + 1)) * 1000
    }
  };
};
