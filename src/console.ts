/**
 * Signing a person in to the console, as themselves, as the reference group host does it (`console_login.rs`): the host is a confidential OAuth client of each person's own PDS, under a client id of its own (`CONSOLE_URL/oauth-client-metadata.json`, the path at which the reference authorization server's consent screen names a client by its hostname alone), its key derived from the host's rotation key. The request is pushed, the browser sent to approve it, the code redeemed, and the tokens taken only once the account's own authorization server, followed again from its DID, is the one that issued them. It asks for `atproto` alone: the console's methods act as the group, never as the person, so the host needs only to know who they are. Once their PDS says so, it revokes what it was given, and keeps nothing of theirs.
 *
 * A sign-in waiting for the browser to come back is kept in the host's object by its `state` (`src/requests.ts`), so any instance answers the callback. It is answered only in the browser that started it, by a cookie naming that state, so a link to someone else's approval can't sign a person in as them.
 *
 * The browser holds only a cookie the host signed with an HMAC, naming the person and when it lapses (30 days on): HttpOnly, SameSite=Lax, and where the console is on https, Secure and named `__Host-` first. The host keeps no session, only when each person last signed out: a cookie signed before then names no one. A request whose `Origin` isn't the console's names no one, whatever cookie it carries, and signs no one in or out; a browser another site sent to `/console/login`, a navigation that carries no `Origin`, is refused by its `Sec-Fetch-Site`, so no page elsewhere can sign its reader in as an account of its own. A browser can be signed in to several accounts: the others' cookies are kept in a second cookie, the one used last first, which `/console/switch` swaps for the one in use.
 *
 * Unlike the reference, it has no sign-up (`SIGNUP_PDS`) and no account moves, so its client metadata names its sign-in callback alone and asks for `atproto` alone.
 */
import { P256PrivateKeyExportable } from "@atcute/crypto";
import { getPdsEndpoint } from "@atcute/identity";
import { isDid } from "@atcute/lexicons/syntax";
import { fromBase16, fromBase64Url, toBase64Url } from "@atcute/multibase";
import { decodeUtf8From, encodeUtf8 } from "@atcute/uint8array";
import type { Config, Env } from "./config";
import { resolveDid, resolveHandle } from "./did-resolver";
import { hmac, random, sha256 } from "./dpop";
import { CLIENT_ASSERTION_TYPE } from "./oauth-clients";
import { hostObject } from "./objects";
import { invalid, XrpcError } from "./core/xrpc-error";

/** The cookies, as named before `__Host-`: the session, a sign-in under way, and the other accounts a browser is signed in to. */
const SESSION = "group_host_session";
const STARTED = "group_host_login";
const OTHERS = "group_host_accounts";

/** How many other accounts a browser stays signed in to. */
const MOST = 4;

/** How long a sign-in lasts, and how long approving one may take. */
const LASTS_MS = 30 * 86_400_000;
const TAKES_MS = 10 * 60_000;

/** The console's key, as its client metadata names it. */
const KID = "console";

const TOOK_TOO_LONG =
  "this browser did not start that sign-in, or it took too long";

/** A sign-in refused, as the browser is told. */
class SignInRefusedError extends Error {
  override readonly name = "SignInRefusedError";
  readonly status: number;

  constructor(status: number, why: string) {
    super(why);
    this.status = status;
  }
}

const refused = (cause: unknown): Response => {
  if (cause instanceof SignInRefusedError) {
    return new Response(`Signing in failed: ${cause.message}`, {
      status: cause.status
    });
  }

  throw cause;
};

const b64 = (bytes: Uint8Array): string => toBase64Url(bytes);
const b64json = (value: unknown): string =>
  b64(encodeUtf8(JSON.stringify(value)));

/** The key the host signs its client assertions with, as the console: P-256, from the rotation key. */
const consoleKey = async (config: Config): Promise<P256PrivateKeyExportable> =>
  P256PrivateKeyExportable.importRaw(
    await hmac(fromBase16(config.rotationKey), "group-host console client key")
  );

/** A public key as a JWK says it: its curve and coordinates alone. */
const publicJwk = async (
  key: P256PrivateKeyExportable
): Promise<Record<string, unknown>> => {
  const { kty, crv, x, y } = await key.exportPublicKey("jwk");

  return { kty, crv, x, y };
};

/** A compact JWS of `claims` under `header`, signed ES256 by `key`. */
const jws = async (
  key: P256PrivateKeyExportable,
  header: Record<string, unknown>,
  claims: Record<string, unknown>
): Promise<string> => {
  const signed = `${b64json(header)}.${b64json(claims)}`;

  return `${signed}.${b64(await key.sign(encodeUtf8(signed)))}`;
};

const clientId = (config: Config): string =>
  `${config.consoleUrl}/oauth-client-metadata.json`;

const callbackUrl = (config: Config): string =>
  `${config.consoleUrl}/console/callback`;

/** The console's client metadata, at its client id: a confidential web client's, which only a console on https at a public name can have. */
export const clientMetadata = async (
  config: Config
): Promise<Record<string, unknown>> => ({
  client_id: clientId(config),
  client_name: "Group host",
  client_uri: config.consoleUrl,
  redirect_uris: [callbackUrl(config)],
  scope: "atproto",
  grant_types: ["authorization_code", "refresh_token"],
  response_types: ["code"],
  application_type: "web",
  token_endpoint_auth_method: "private_key_jwt",
  token_endpoint_auth_signing_alg: "ES256",
  dpop_bound_access_tokens: true,
  jwks: {
    keys: [
      {
        ...(await publicJwk(await consoleKey(config))),
        kid: KID,
        alg: "ES256",
        use: "sig"
      }
    ]
  }
});

/** How far back a client assertion is dated, in seconds: the reference PDS (`@atproto/oauth-provider`, through jose) refuses one whose `iat` is past its own current second, with no tolerance, so a host whose clock runs even a few milliseconds ahead of a person's PDS would have its sign-in refused whenever the two straddle a second. A second back covers a lead of up to a second, and is well inside the minute such an assertion may be old. */
export const ASSERTION_BACKDATED = 1;

/** A client assertion for the authorization server `issuer`, as the console: issued a second back (`ASSERTION_BACKDATED`), good for a minute from now. */
export const assertion = async (
  config: Config,
  issuer: string
): Promise<string> => {
  const now = Math.floor(Date.now() / 1000);

  return jws(
    await consoleKey(config),
    { alg: "ES256", kid: KID, typ: "JWT" },
    {
      iss: clientId(config),
      sub: clientId(config),
      aud: issuer,
      jti: random(16),
      iat: now - ASSERTION_BACKDATED,
      exp: now + 60
    }
  );
};

/** The JSON object at `url`, or a refusal saying what of whom couldn't be read. */
const json = async (
  url: string,
  init?: RequestInit
): Promise<{ response: Response; body: Record<string, unknown> }> => {
  let response: Response;

  try {
    response = await fetch(url, init);
  } catch (cause) {
    throw new SignInRefusedError(
      502,
      `${url} answered nothing: ${String(cause)}`
    );
  }

  const body: unknown = await response.json().catch(() => undefined);

  if (typeof body !== "object" || body === null || Array.isArray(body)) {
    throw new SignInRefusedError(502, `${url} answered no JSON object`);
  }

  return { response, body: Object.fromEntries(Object.entries(body)) };
};

const string = (value: unknown, what: string): string => {
  if (typeof value !== "string" || value === "") {
    throw new SignInRefusedError(502, `no ${what}`);
  }

  return value;
};

/** The authorization server of the account `did`, as its DID document leads to it: its PDS, the PDS's protected resource metadata, and the server's own. */
const serverOf = async (
  config: Config,
  did: string
): Promise<Record<string, unknown> & { issuer: string }> => {
  const doc = await resolveDid(config.plcUrl, did);
  const pds = doc === undefined ? undefined : getPdsEndpoint(doc);

  if (pds === undefined) {
    throw new SignInRefusedError(
      400,
      `no account we can find: ${did} has no PDS`
    );
  }

  const { body: resource } = await json(
    `${pds}/.well-known/oauth-protected-resource`
  );
  const [issuer] = Array.isArray(resource["authorization_servers"])
    ? resource["authorization_servers"]
    : [];
  const at = string(issuer, `authorization server for ${pds}`);
  const { body: server } = await json(
    `${at}/.well-known/oauth-authorization-server`
  );

  if (server["issuer"] !== at) {
    throw new SignInRefusedError(502, `${at} names another issuer`);
  }

  return { ...server, issuer: at };
};

/** What a sign-in waiting for the browser keeps. */
interface Pending {
  readonly did: string;
  readonly issuer: string;
  readonly tokenEndpoint: string;
  readonly revocationEndpoint?: string;
  readonly verifier: string;
  /** The DPoP key, as hex, and the server's last nonce. */
  readonly dpopKey: string;
  readonly nonce?: string;
  readonly back: string;
}

/** A form posted to the authorization server with a DPoP proof by `key`, once more with its nonce if it asks for one: the answer, and its nonce. */
const proved = async (
  key: P256PrivateKeyExportable,
  url: string,
  form: () => Promise<Record<string, string>>,
  nonce: string | undefined
): Promise<{
  status: number;
  body: Record<string, unknown>;
  nonce?: string;
}> => {
  let held = nonce;
  const jwk = await publicJwk(key);

  for (let tries = 0; ; tries++) {
    // oxlint-disable-next-line eslint/no-await-in-loop -- a retry needs the nonce the first answer gave
    const proof = await jws(
      key,
      { typ: "dpop+jwt", alg: "ES256", jwk },
      {
        jti: random(16),
        htm: "POST",
        htu: url,
        iat: Math.floor(Date.now() / 1000),
        ...(held !== undefined && { nonce: held })
      }
    );
    // oxlint-disable-next-line eslint/no-await-in-loop -- as above
    const { response, body } = await json(url, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        dpop: proof
      },
      // oxlint-disable-next-line eslint/no-await-in-loop -- a fresh client assertion each time
      body: new URLSearchParams(await form())
    });

    held = response.headers.get("dpop-nonce") ?? held;

    if (tries > 0 || body["error"] !== "use_dpop_nonce") {
      return {
        status: response.status,
        body,
        ...(held !== undefined && { nonce: held })
      };
    }
  }
};

/** Whether the console is on https, where its cookies are Secure and `__Host-`. */
const secure = (config: Config): boolean =>
  config.consoleUrl.startsWith("https://");

const cookieName = (config: Config, name: string): string =>
  secure(config) ? `__Host-${name}` : name;

/** A cookie, as the host sets one: for the whole site, HttpOnly, Lax, and Secure where the console is on https. */
const cookie = (
  config: Config,
  name: string,
  value: string,
  maxAgeMs: number
): string =>
  `${cookieName(config, name)}=${value}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${String(Math.floor(maxAgeMs / 1000))}${secure(config) ? "; Secure" : ""}`;

/** The value of the cookie `name` a request carries. */
const cookieOf = (
  config: Config,
  headers: Headers,
  name: string
): string | undefined => {
  const wanted = cookieName(config, name);

  for (const pair of (headers.get("cookie") ?? "").split(";")) {
    const at = pair.indexOf("=");

    if (at > 0 && pair.slice(0, at).trim() === wanted) {
      return pair.slice(at + 1).trim();
    }
  }

  return undefined;
};

/** Whether a request says it comes from a page somewhere other than the console. */
const askedElsewhere = (config: Config, headers: Headers): boolean => {
  const origin = headers.get("origin");

  return origin !== null && origin !== new URL(config.consoleUrl).origin;
};

/** A page of the console's to go back to: a path there, never elsewhere. */
const backTo = (asked: string | null): string =>
  asked !== null &&
  asked.startsWith("/") &&
  !asked.startsWith("//") &&
  !asked.includes("\\") &&
  // A control character (a line break, a tab), which a browser may drop and so read another address.
  !/\p{Cc}/u.test(asked)
    ? asked
    : "/";

const cookieKey = async (config: Config): Promise<Uint8Array> =>
  hmac(fromBase16(config.rotationKey), "group-host console cookie key");

/** A session cookie's value, naming `did`, signed `now`. */
const sessionCookie = async (
  config: Config,
  did: string,
  now: number
): Promise<string> => {
  const claims = b64json({ did, iat: now, exp: now + LASTS_MS });

  return `${claims}.${b64(await hmac(await cookieKey(config), claims))}`;
};

/** Who the session cookie `value` names, while it lasts and they have not signed out since it was signed. */
const sessionOf = async (
  env: Env,
  config: Config,
  value: string
): Promise<string | undefined> => {
  const [claims = "", sig, ...more] = value.split(".");

  if (
    sig === undefined ||
    more.length > 0 ||
    b64(await hmac(await cookieKey(config), claims)) !== sig
  ) {
    return undefined;
  }

  // Signed by the host, so its claims are the host's: all there.
  // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- as above
  const { did, iat, exp } = JSON.parse(
    decodeUtf8From(fromBase64Url(claims))
  ) as { did: string; iat: number; exp: number };
  const out = await hostObject(env).signedOut(did);

  return exp > Date.now() && (out === undefined || iat > out) ? did : undefined;
};

/** Who a request's session cookie names, while it lasts and they have not signed out since it was signed: no one for a request from a page elsewhere. */
export const consoleCaller = async (
  env: Env,
  config: Config,
  headers: Headers
): Promise<string | undefined> => {
  if (askedElsewhere(config, headers)) {
    return undefined;
  }

  const value = cookieOf(config, headers, SESSION);

  return value === undefined ? undefined : sessionOf(env, config, value);
};

/** The other accounts a request's cookies hold, with their session cookies, the one used last first: only those that still hold, each once, and never `but`. */
export const consoleOthers = async (
  env: Env,
  config: Config,
  headers: Headers,
  but: string | undefined
): Promise<Array<[did: string, value: string]>> => {
  const found: Array<[string, string]> = [];

  for (const value of (cookieOf(config, headers, OTHERS) ?? "").split("~")) {
    // oxlint-disable-next-line eslint/no-await-in-loop -- a few, one at a time
    const did = value === "" ? undefined : await sessionOf(env, config, value);

    if (
      did !== undefined &&
      did !== but &&
      found.every(([one]) => one !== did)
    ) {
      found.push([did, value]);
    }
  }

  return found;
};

/** The `Set-Cookie` keeping `others`, as many as a browser keeps: none clears it. */
const othersCookie = (
  config: Config,
  others: ReadonlyArray<[string, string]>
): string => {
  const kept = others.slice(0, MOST).map(([, value]) => value);

  return cookie(
    config,
    OTHERS,
    kept.join("~"),
    kept.length === 0 ? 0 : LASTS_MS
  );
};

/** Where the browser goes next, setting `cookies`: `{url}` to a request in JSON, whose page goes there itself, else a redirect. Kept by no cache, and naming no page it came from. */
const sent = (
  asJson: boolean,
  to: string,
  cookies: readonly string[]
): Response => {
  const headers = new Headers({
    "cache-control": "no-store",
    "referrer-policy": "no-referrer"
  });

  for (const set of cookies) {
    headers.append("set-cookie", set);
  }

  if (asJson) {
    return Response.json({ url: to }, { headers });
  }

  headers.set("location", to);

  return new Response(null, { status: 303, headers });
};

/** What a page of the console's posted, and whether it was JSON: a form unless its type says so. */
const posted = async (
  request: Request
): Promise<{ form: URLSearchParams; asJson: boolean }> => {
  const asJson =
    request.headers.get("content-type")?.startsWith("application/json") ??
    false;
  const text = await request.text();

  if (!asJson || text === "") {
    return { form: new URLSearchParams(text), asJson };
  }

  const form = new URLSearchParams();
  let body: unknown;

  try {
    body = JSON.parse(text);
  } catch {
    // Refused below.
  }

  if (typeof body !== "object" || body === null || Array.isArray(body)) {
    throw invalid("That form isn't one this takes.");
  }

  for (const [name, value] of Object.entries(body)) {
    if (typeof value === "string") {
      form.set(name, value);
    } else if (["did", "handle", "input"].includes(name) && value !== null) {
      throw invalid("That form isn't one this takes.");
    }
  }

  return { form, asJson };
};

/** Refuses what only the console's own pages may ask: signing in, to another account, or out. */
const elsewhere = (): XrpcError =>
  new XrpcError(403, "Forbidden", "That came from another site.");

/**
 * `/console/login`, its `handle` and `back` in the query, or posted by a page of the console's: starts signing someone in. Their handle (or DID) leads to their PDS and its authorization server; the request is pushed there, and the browser sent to approve it, holding a cookie naming the sign-in.
 */
export const login = async (
  env: Env,
  config: Config,
  request: Request
): Promise<Response> => {
  const { headers } = request;
  const post = request.method === "POST";

  if (
    post
      ? askedElsewhere(config, headers)
      : ["cross-site", "same-site"].includes(
          headers.get("sec-fetch-site") ?? ""
        )
  ) {
    throw elsewhere();
  }

  const { form, asJson } = post
    ? await posted(request)
    : { form: new URL(request.url).searchParams, asJson: false };

  try {
    const typed = (form.get("input") ?? form.get("handle") ?? "")
      .trim()
      .replace(/^@+/u, "");
    const input = typed.startsWith("did:") ? typed : typed.toLowerCase();

    if (input === "") {
      throw new SignInRefusedError(400, "say who you are");
    }

    const did = isDid(input) ? input : await resolveHandle(input);

    if (did === undefined) {
      throw new SignInRefusedError(400, `no account we can find: ${input}`);
    }

    const server = await serverOf(config, did);
    const par = string(
      server["pushed_authorization_request_endpoint"],
      `pushed request endpoint at ${server.issuer}`
    );
    const authorize = string(
      server["authorization_endpoint"],
      `authorization endpoint at ${server.issuer}`
    );
    const key = await P256PrivateKeyExportable.createKeypair();
    const verifier = random(32);
    const state = random(16);
    const pushed = await proved(
      key,
      par,
      async () => ({
        client_id: clientId(config),
        response_type: "code",
        redirect_uri: callbackUrl(config),
        scope: "atproto",
        state,
        code_challenge: await sha256(verifier),
        code_challenge_method: "S256",
        login_hint: input,
        client_assertion_type: CLIENT_ASSERTION_TYPE,
        client_assertion: await assertion(config, server.issuer)
      }),
      undefined
    );
    const requestUri = pushed.body["request_uri"];

    if (pushed.status >= 300 || typeof requestUri !== "string") {
      throw new SignInRefusedError(
        400,
        `${server.issuer} refused the sign-in: ${String(pushed.body["error_description"] ?? pushed.body["error"])}`
      );
    }

    const revocation = server["revocation_endpoint"];
    const pending: Pending = {
      did,
      issuer: server.issuer,
      tokenEndpoint: string(
        server["token_endpoint"],
        `token endpoint at ${server.issuer}`
      ),
      ...(typeof revocation === "string" && { revocationEndpoint: revocation }),
      verifier,
      dpopKey: await key.exportPrivateKey("rawHex"),
      ...(pushed.nonce !== undefined && { nonce: pushed.nonce }),
      back: backTo(form.get("back"))
    };
    const now = Date.now();

    await hostObject(env).putLogin(
      state,
      JSON.stringify(pending),
      now,
      now - TAKES_MS
    );

    const to = new URL(authorize);

    to.searchParams.set("client_id", clientId(config));
    to.searchParams.set("request_uri", requestUri);

    return sent(asJson, to.href, [cookie(config, STARTED, state, TAKES_MS)]);
  } catch (cause) {
    return refused(cause);
  }
};

/** Gives back, unkept, the tokens a sign-in was given: what the host wanted was only to know who signed in. Best effort: a server that won't revoke them lets them lapse. */
const discard = async (
  config: Config,
  pending: Pending,
  key: P256PrivateKeyExportable,
  tokens: Record<string, unknown>
): Promise<void> => {
  const revocation = pending.revocationEndpoint;
  const presented = tokens["refresh_token"] ?? tokens["access_token"];

  if (revocation === undefined || typeof presented !== "string") {
    return;
  }

  try {
    await proved(
      key,
      revocation,
      async () => ({
        token: presented,
        client_id: clientId(config),
        client_assertion_type: CLIENT_ASSERTION_TYPE,
        client_assertion: await assertion(config, pending.issuer)
      }),
      pending.nonce
    );
  } catch {
    // Left to lapse.
  }
};

/**
 * `/console/callback`: the browser comes back from approving. Only in the browser that started the sign-in, the code is exchanged, the account is the one the sign-in was for and its own authorization server issued the tokens, the tokens are given back, and the host signs them in: its cookie, the account in use before kept beside it.
 */
export const callbackFrom = async (
  env: Env,
  config: Config,
  headers: Headers,
  url: URL
): Promise<Response> => {
  try {
    const state = url.searchParams.get("state");

    if (state === null || cookieOf(config, headers, STARTED) !== state) {
      throw new SignInRefusedError(400, TOOK_TOO_LONG);
    }

    const taken = await hostObject(env).takeLogin(state);

    if (taken === undefined || taken.started < Date.now() - TAKES_MS) {
      throw new SignInRefusedError(400, TOOK_TOO_LONG);
    }

    // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- JSON this host kept
    const pending = JSON.parse(taken.pending) as Pending;

    if (url.searchParams.get("iss") !== pending.issuer) {
      throw new SignInRefusedError(
        403,
        "the answer is not from the server asked"
      );
    }

    const failed = url.searchParams.get("error");

    if (failed !== null) {
      throw new SignInRefusedError(
        403,
        `${pending.issuer} answered ${failed}${url.searchParams.has("error_description") ? `: ${String(url.searchParams.get("error_description"))}` : ""}`
      );
    }

    const key = await P256PrivateKeyExportable.importRaw(
      fromBase16(pending.dpopKey)
    );
    const tokens = await proved(
      key,
      pending.tokenEndpoint,
      async () => ({
        grant_type: "authorization_code",
        code: url.searchParams.get("code") ?? "",
        redirect_uri: callbackUrl(config),
        code_verifier: pending.verifier,
        client_id: clientId(config),
        client_assertion_type: CLIENT_ASSERTION_TYPE,
        client_assertion: await assertion(config, pending.issuer)
      }),
      pending.nonce
    );

    if (tokens.status !== 200) {
      throw new SignInRefusedError(
        403,
        `${pending.issuer} refused the code: ${String(tokens.body["error_description"] ?? tokens.body["error"])}`
      );
    }

    const kept = {
      ...pending,
      ...(tokens.nonce !== undefined && { nonce: tokens.nonce })
    };
    const did = tokens.body["sub"];
    const scope = tokens.body["scope"];
    const scopes = typeof scope === "string" ? scope.split(" ") : [];
    const ok =
      did === pending.did &&
      tokens.body["token_type"] === "DPoP" &&
      scopes.includes("atproto") &&
      (await serverOf(config, pending.did)).issuer === pending.issuer;

    await discard(config, kept, key, tokens.body);

    if (!ok) {
      throw new SignInRefusedError(
        403,
        `${pending.issuer} signed in someone other than ${pending.did}, or isn't their server`
      );
    }

    const now = Date.now();
    const before = await consoleCaller(env, config, headers);
    const current = cookieOf(config, headers, SESSION);
    const others = await consoleOthers(env, config, headers, pending.did);

    if (
      before !== undefined &&
      before !== pending.did &&
      current !== undefined
    ) {
      others.unshift([before, current]);
    }

    return sent(false, pending.back, [
      cookie(
        config,
        SESSION,
        await sessionCookie(config, pending.did, now),
        LASTS_MS
      ),
      cookie(config, STARTED, "", 0),
      ...(others.length > 0 || cookieOf(config, headers, OTHERS) !== undefined
        ? [
            othersCookie(
              config,
              others.filter(([one]) => one !== pending.did)
            )
          ]
        : [])
    ]);
  } catch (cause) {
    return refused(cause);
  }
};

/** `/console/switch`: switches the browser to `did`, another account it is signed in to, and back to the page `back`. */
export const switchTo = async (
  env: Env,
  config: Config,
  request: Request
): Promise<Response> => {
  const { headers } = request;

  if (askedElsewhere(config, headers)) {
    throw elsewhere();
  }

  const { form, asJson } = await posted(request);
  const to = form.get("did") ?? "";
  const back = backTo(form.get("back"));
  const current = await consoleCaller(env, config, headers);

  // Signed in as them already: nothing to switch.
  if (to !== "" && current === to) {
    return sent(asJson, back, []);
  }

  const others = await consoleOthers(env, config, headers, current);
  const at = others.findIndex(([did]) => did === to);
  const [found] = at < 0 ? [] : others.splice(at, 1);

  if (found === undefined) {
    throw invalid("That account isn't signed in here.");
  }

  const was = cookieOf(config, headers, SESSION);

  if (current !== undefined && was !== undefined) {
    others.unshift([current, was]);
  }

  return sent(asJson, back, [
    cookie(config, SESSION, found[1], LASTS_MS),
    othersCookie(config, others)
  ]);
};

/** `/console/logout`: signs out this cookie's person, and every cookie of theirs signed before now. The browser goes on as the other account it used last, if it is signed in to one. */
export const logout = async (
  env: Env,
  config: Config,
  request: Request
): Promise<Response> => {
  const { headers } = request;

  if (askedElsewhere(config, headers)) {
    throw elsewhere();
  }

  const { form, asJson } = await posted(request);
  const who = await consoleCaller(env, config, headers);

  if (who !== undefined) {
    await hostObject(env).signOut(who, Date.now());
  }

  // Read once they are signed out, so none of their cookies is left.
  const others = await consoleOthers(env, config, headers, who);
  const [next] = others.splice(0, 1);

  return sent(asJson, backTo(form.get("back")), [
    next === undefined
      ? cookie(config, SESSION, "", 0)
      : cookie(config, SESSION, next[1], LASTS_MS),
    ...(cookieOf(config, headers, OTHERS) === undefined
      ? []
      : [othersCookie(config, others)])
  ]);
};
