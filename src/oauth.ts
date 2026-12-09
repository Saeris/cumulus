/**
 * The OAuth authorization server apps sign in to a group with, as atproto profiles OAuth and the reference group host answers it (`oauth.rs`): pushed requests (required), PKCE with S256, DPoP-bound tokens with the host's nonces, clients known by their metadata documents (`src/oauth-clients.ts`).
 *
 * A group has no password: whoever signs in as one is a member, acting with their roles. So there is no sign-in form here. The authorization endpoint sends the browser to the console (`CONSOLE_URL/authorize`), where the member, signed in as themselves, picks the group and approves; the console tells the host with `org.atgrp.internal.approveAuthorization` (`src/authorization.ts`), and the browser goes back to the app with a code.
 *
 * A pushed request lives in the host's object until it is answered (no group is named before then); its code, the grant it is exchanged for and that grant's tokens live in the group's (`src/grants.ts`), each leading there by its prefix (`tokenFor`). Tokens are opaque and kept as their hashes, so a grant ends the moment it is revoked or its member is put out. Lifetimes are the reference's: a request waits five minutes, a code one, an access token lasts an hour, and a grant unrefreshed two weeks for a public client or three months for a confidential one.
 */
import type { Config, Env } from "./config";
import {
  DpopError,
  dpopNonce,
  random,
  sha256,
  verifyProof,
  type Proof
} from "./dpop";
import { groupOfToken, tokenFor, type ClientAuth } from "./grants";
import {
  authenticateClient,
  clientOf,
  OAuthError,
  registered,
  type Client
} from "./oauth-clients";
import { groupObject, hostObject } from "./objects";
import type { Parameters, Pushed, Spend } from "./requests";
import { XrpcError } from "./core/xrpc-error";

export const REQUEST_URI_PREFIX = "urn:ietf:params:oauth:request_uri:";

/** How long a pushed request waits on a member, and a code on its client. */
const REQUEST_MS = 5 * 60_000;

/** How long an access token lasts, and a grant without a refresh: a public client's two weeks, a confidential one's three months. */
const ACCESS_MS = 60 * 60_000;
const PUBLIC_MS = 14 * 86_400_000;
const CONFIDENTIAL_MS = 90 * 86_400_000;

/** A PKCE challenge or verifier, as RFC 7636 has one. */
const PKCE = /^[\w.~-]{43,128}$/u;

/** What the authorization server is, for a client to find its endpoints, as the reference describes it. */
export const serverMetadata = (config: Config): Record<string, unknown> => {
  const base = config.publicUrl;

  return {
    issuer: base,
    authorization_endpoint: `${base}/oauth/authorize`,
    token_endpoint: `${base}/oauth/token`,
    pushed_authorization_request_endpoint: `${base}/oauth/par`,
    revocation_endpoint: `${base}/oauth/revoke`,
    require_pushed_authorization_requests: true,
    scopes_supported: ["atproto"],
    subject_types_supported: ["public"],
    response_types_supported: ["code"],
    response_modes_supported: ["query", "fragment"],
    grant_types_supported: ["authorization_code", "refresh_token"],
    code_challenge_methods_supported: ["S256"],
    ui_locales_supported: ["en-US"],
    display_values_supported: ["page"],
    request_parameter_supported: false,
    request_uri_parameter_supported: true,
    require_request_uri_registration: true,
    authorization_response_iss_parameter_supported: true,
    token_endpoint_auth_methods_supported: ["none", "private_key_jwt"],
    token_endpoint_auth_signing_alg_values_supported: ["ES256", "ES256K"],
    dpop_signing_alg_values_supported: ["ES256", "ES256K"],
    client_id_metadata_document_supported: true,
    protected_resources: [base]
  };
};

/** An answer from the authorization server: never kept, and with the nonce for the client's next proof. */
const answer = async (
  config: Config,
  status: number,
  body: unknown
): Promise<Response> =>
  Response.json(body, {
    status,
    headers: {
      "cache-control": "no-store",
      "dpop-nonce": await dpopNonce(config.rotationKey, Date.now())
    }
  });

/** A failure as the authorization server answers it: an OAuth refusal, or a refusal from a group's object named as OAuth names it, as `{error, error_description}`. Anything else is thrown on. */
const failed = async (config: Config, cause: unknown): Promise<Response> => {
  if (cause instanceof OAuthError) {
    return answer(config, cause.status, {
      error: cause.error,
      error_description: cause.message
    });
  }

  if (cause instanceof XrpcError && cause.status < 500) {
    return answer(config, 400, {
      error: cause.error,
      error_description: cause.message
    });
  }

  throw cause;
};

const invalidRequest = (description: string): OAuthError =>
  new OAuthError("invalid_request", description);

/** A request's form: `application/x-www-form-urlencoded`. */
const formOf = async (request: Request): Promise<URLSearchParams> => {
  if (
    !(request.headers.get("content-type") ?? "").startsWith(
      "application/x-www-form-urlencoded"
    )
  ) {
    throw invalidRequest("the request is a form");
  }

  return new URLSearchParams(await request.text());
};

/** The form's field `name`, which the endpoint needs. */
const need = (form: URLSearchParams, name: string): string => {
  const value = form.get(name);

  if (value === null || value === "") {
    throw invalidRequest(`${name} is required`);
  }

  return value;
};

/** The DPoP proof on a request to `path`, checked, as `invalid_dpop_proof`, or `use_dpop_nonce`. Spending it is the caller's. */
const proofOf = async (
  config: Config,
  headers: Headers,
  path: string,
  now: number
): Promise<Proof> => {
  const proof = headers.get("dpop");

  if (proof === null) {
    throw new OAuthError("invalid_dpop_proof", "DPoP proof required");
  }

  if (proof.includes(",")) {
    throw new OAuthError("invalid_dpop_proof", "one DPoP proof, not several");
  }

  try {
    return await verifyProof(proof, {
      method: "POST",
      url: `${config.publicUrl}${path}`,
      rotationKey: config.rotationKey,
      now
    });
  } catch (cause) {
    if (cause instanceof DpopError) {
      throw new OAuthError(cause.error, cause.message);
    }

    throw cause;
  }
};

/** The client a form names, authenticated, and the DPoP proof its request carries: what both endpoints ask first. What it may use once is the caller's to spend. */
const clientAndKey = async (
  config: Config,
  headers: Headers,
  form: URLSearchParams,
  path: string,
  now: number
): Promise<{
  client: Client;
  auth: ClientAuth;
  proof: Proof;
  assertion: Spend | undefined;
}> => {
  const clientId = need(form, "client_id");
  const proof = await proofOf(config, headers, path, now);
  const client = await clientOf(clientId);
  const { auth, spend } = await authenticateClient(
    client,
    form,
    config.publicUrl,
    now
  );

  return { client, auth, proof, assertion: spend };
};

/** `/oauth/par`: a client pushes what it asks for, before it sends the browser here. */
export const par = async (
  env: Env,
  config: Config,
  request: Request
): Promise<Response> => {
  try {
    const form = await formOf(request);
    const now = Date.now();
    const { client, auth, proof, assertion } = await clientAndKey(
      config,
      request.headers,
      form,
      "/oauth/par",
      now
    );

    if (form.has("request")) {
      throw new OAuthError(
        "request_not_supported",
        "request objects are not taken here"
      );
    }

    if (form.get("response_type") !== "code") {
      throw new OAuthError(
        "unsupported_response_type",
        "response_type is code"
      );
    }

    const uris = Array.isArray(client.metadata["redirect_uris"])
      ? client.metadata["redirect_uris"].filter(
          (uri): uri is string => typeof uri === "string"
        )
      : [];
    const redirect =
      form.get("redirect_uri") ?? (uris.length === 1 ? uris[0] : undefined);

    if (redirect === undefined || !registered(uris, redirect)) {
      throw invalidRequest("redirect_uri is not one the client registered");
    }

    const challenge = form.get("code_challenge");

    if (
      challenge === null ||
      !PKCE.test(challenge) ||
      form.get("code_challenge_method") !== "S256"
    ) {
      throw invalidRequest("PKCE with S256 is required");
    }

    const mode = form.get("response_mode") ?? "query";

    if (mode !== "query" && mode !== "fragment") {
      throw invalidRequest(`the response_mode ${mode} is not one here`);
    }

    const bound = form.get("dpop_jkt");

    if (bound !== null && bound !== proof.jkt) {
      throw new OAuthError(
        "invalid_dpop_key_binding",
        "dpop_jkt is not the DPoP proof's key"
      );
    }

    const declared =
      typeof client.metadata["scope"] === "string"
        ? client.metadata["scope"]
        : "";
    const scope = (form.get("scope") ?? declared)
      .split(" ")
      .filter((one) => one !== "");

    if (!scope.includes("atproto")) {
      throw new OAuthError("invalid_scope", "the atproto scope is required");
    }

    const undeclared = scope.filter(
      (one) => !declared.split(" ").includes(one)
    );

    if (undeclared.length > 0) {
      throw new OAuthError(
        "invalid_scope",
        `not in the client's metadata: ${undeclared.join(" ")}`
      );
    }

    const state = form.get("state");
    const hint = form.get("login_hint");
    const prompt = form.get("prompt");
    const parameters: Parameters = {
      redirect_uri: redirect,
      scope: scope.join(" "),
      code_challenge: challenge,
      response_mode: mode,
      dpop_jkt: proof.jkt,
      ...(state !== null && { state }),
      ...(hint !== null && { login_hint: hint }),
      ...(prompt !== null && { prompt })
    };
    const id = `req-${random(16)}`;
    const pushed: Pushed = {
      id,
      clientId: client.id,
      clientAuth: auth,
      parameters,
      createdAt: now,
      expiresAt: now + REQUEST_MS
    };
    const fresh = await hostObject(env).pushRequest(
      pushed,
      [
        {
          kind: `dpop:${proof.jkt}`,
          key: proof.jti,
          until: proof.spentUntil
        },
        ...(assertion === undefined ? [] : [assertion])
      ],
      now
    );

    if (!fresh) {
      throw new OAuthError(
        "invalid_dpop_proof",
        "a DPoP proof, or a client assertion, used before"
      );
    }

    return await answer(config, 201, {
      request_uri: `${REQUEST_URI_PREFIX}${id}`,
      expires_in: REQUEST_MS / 1000 - 1
    });
  } catch (cause) {
    return failed(config, cause);
  }
};

/** The request `requestUri` names, while it waits on a member. */
export const pendingRequest = async (
  env: Env,
  requestUri: string
): Promise<Pushed | undefined> =>
  requestUri.startsWith(REQUEST_URI_PREFIX)
    ? hostObject(env).pendingRequest(
        requestUri.slice(REQUEST_URI_PREFIX.length),
        Date.now()
      )
    : undefined;

/** The URL the browser goes back to the client with: a code, or an error, its state, and this issuer, in its query or its fragment as the client asked. */
export const redirectTo = (
  config: Config,
  parameters: Parameters,
  values: ReadonlyArray<[string, string]>
): string => {
  const url = new URL(parameters.redirect_uri);
  const pairs = new URLSearchParams([...values]);

  if (parameters.state !== undefined) {
    pairs.append("state", parameters.state);
  }

  pairs.append("iss", config.publicUrl);

  if (parameters.response_mode === "fragment") {
    url.hash = pairs.toString();
  } else {
    for (const [key, value] of pairs) {
      url.searchParams.append(key, value);
    }
  }

  return url.href;
};

/** `/oauth/authorize`: the browser comes here from the client, and goes on to the console to approve. */
export const authorize = async (
  env: Env,
  config: Config,
  url: URL
): Promise<Response> => {
  const uri = url.searchParams.get("request_uri") ?? "";
  const pending = await pendingRequest(env, uri);

  if (
    pending === undefined ||
    url.searchParams.get("client_id") !== pending.clientId
  ) {
    return new Response(
      "This sign-in request is unknown or has expired. Go back to the app and try again.",
      { status: 400 }
    );
  }

  const to = new URL(`${config.consoleUrl}/authorize`);

  to.searchParams.set("request_uri", uri);

  // See Other, as the reference answers it.
  return Response.redirect(to.href, 303);
};

/** The S256 challenge of `verifier`: none for one RFC 7636 wouldn't take. */
const challengeOf = async (verifier: string | null): Promise<string> =>
  verifier !== null && PKCE.test(verifier) ? sha256(verifier) : "";

/** A grant's new tokens, made `now` for a client authenticating as `auth`: the tokens, for the group they lead to, and their hashes and lapses to keep. */
const newTokens = async (
  config: Config,
  group: string,
  auth: ClientAuth,
  now: number
): Promise<{
  access: string;
  refresh: string;
  kept: {
    id: string;
    accessHash: string;
    refreshHash: string;
    accessExpires: number;
    expiresAt: number;
  };
}> => {
  const access = await tokenFor(config.rotationKey, group);
  const refresh = await tokenFor(config.rotationKey, group);

  return {
    access,
    refresh,
    kept: {
      id: `tok-${random(16)}`,
      accessHash: await sha256(access),
      refreshHash: await sha256(refresh),
      accessExpires: now + ACCESS_MS,
      expiresAt: now + (auth.method === "none" ? PUBLIC_MS : CONFIDENTIAL_MS)
    }
  };
};

/** `/oauth/token`: a code or a refresh token, exchanged for tokens. The answer names the group in `sub` and, as the reference adds, the member who approved the grant in `member`. */
export const token = async (
  env: Env,
  config: Config,
  request: Request
): Promise<Response> => {
  try {
    const form = await formOf(request);
    const now = Date.now();
    const { client, auth, proof, assertion } = await clientAndKey(
      config,
      request.headers,
      form,
      "/oauth/token",
      now
    );
    const grantType = form.get("grant_type");

    if (grantType !== "authorization_code" && grantType !== "refresh_token") {
      throw new OAuthError(
        "unsupported_grant_type",
        `the grant_type ${JSON.stringify(grantType)} is not one here`
      );
    }

    const presented = need(
      form,
      grantType === "authorization_code" ? "code" : "refresh_token"
    );
    const group = await groupOfToken(config.rotationKey, presented);

    if (group === undefined) {
      throw new OAuthError(
        "invalid_grant",
        grantType === "authorization_code"
          ? "an unknown code"
          : "an unknown or lapsed refresh token"
      );
    }

    const tokens = await newTokens(config, group, auth, now);
    const asked = {
      clientId: client.id,
      clientAuth: auth,
      jkt: proof.jkt,
      jti: proof.jti,
      spentUntil: proof.spentUntil,
      assertion:
        assertion === undefined
          ? undefined
          : { jti: assertion.key, until: assertion.until },
      tokens: tokens.kept,
      now
    };
    const object = groupObject(env, group);
    const got =
      grantType === "authorization_code"
        ? await object.exchangeCode({
            ...asked,
            codeHash: await sha256(presented),
            redirectUri: form.get("redirect_uri") ?? undefined,
            challenge: await challengeOf(form.get("code_verifier"))
          })
        : await object.refreshGrant({
            ...asked,
            refreshHash: await sha256(presented)
          });

    if ("refused" in got) {
      throw new OAuthError(got.refused.error, got.refused.message);
    }

    return await answer(config, 200, {
      access_token: tokens.access,
      token_type: "DPoP",
      expires_in: ACCESS_MS / 1000,
      refresh_token: tokens.refresh,
      scope: got.value.scope,
      sub: group,
      // The reference host's own: the member who approved the grant, whose roles bound it.
      member: got.value.member
    });
  } catch (cause) {
    return failed(config, cause);
  }
};

/** `/oauth/revoke`: ends the grant an access or refresh token is of, as RFC 7009 lets a client revoke either. Answered the same whether there was one. */
export const revoke = async (
  env: Env,
  config: Config,
  request: Request
): Promise<Response> => {
  let form: URLSearchParams;

  try {
    form = await formOf(request);
  } catch (cause) {
    return failed(config, cause);
  }

  const presented = form.get("token");
  const group =
    presented === null
      ? undefined
      : await groupOfToken(config.rotationKey, presented);

  if (presented !== null && group !== undefined) {
    await groupObject(env, group).revokeToken(await sha256(presented));
  }

  return answer(config, 200, {});
};
