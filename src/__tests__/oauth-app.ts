/**
 * An app signing in as a group at the host, by hand, as atproto OAuth has a client do it: a DPoP key of its own, PKCE, a pushed request, and the code exchanged for tokens, each request to the authorization server once more with its nonce when it asks for one. By hand, so a test can send what a library never would. `src/__tests__/oauth-client.spec.ts` runs the same flow with atproto's own client.
 */
import {
  createHash,
  generateKeyPairSync,
  randomBytes,
  sign
} from "node:crypto";
import type { Account } from "@saeris/terrarium";
import { prover, type Prover } from "./as-group";
import { HOST_URL, serviceAuth, type HostReach } from "./sandbox";

const b64 = (bytes: Buffer | string): string =>
  Buffer.from(bytes).toString("base64url");

/** A PKCE verifier and its S256 challenge. */
export const pkce = (): { verifier: string; challenge: string } => {
  const verifier = b64(randomBytes(32));

  return {
    verifier,
    challenge: b64(createHash("sha256").update(verifier).digest())
  };
};

/** The loopback client id an app on this machine signs in with, for `scope`, coming back to `redirect`. */
export const loopbackClient = (scope: string, redirect: string): string =>
  `http://localhost?${new URLSearchParams({ redirect_uri: redirect, scope }).toString()}`;

/** A confidential client's signing key, and the assertions it signs for the host. */
export interface Signer {
  readonly jwk: Record<string, unknown>;
  assertion(clientId: string, claims?: Record<string, unknown>): string;
}

export const signer = (kid = "app"): Signer => {
  const keys = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const jwk = {
    ...keys.publicKey.export({ format: "jwk" }),
    kid,
    alg: "ES256",
    use: "sig"
  };

  return {
    jwk,
    assertion(clientId, claims = {}) {
      const now = Math.floor(Date.now() / 1000);
      const header = { alg: "ES256", kid, typ: "JWT" };
      const body = {
        iss: clientId,
        sub: clientId,
        aud: HOST_URL,
        jti: b64(randomBytes(12)),
        iat: now,
        exp: now + 60,
        ...claims
      };
      const signed = `${b64(JSON.stringify(header))}.${b64(JSON.stringify(body))}`;

      return `${signed}.${b64(sign("sha256", Buffer.from(signed), { key: keys.privateKey, dsaEncoding: "ieee-p1363" }))}`;
    }
  };
};

/** A form posted to the authorization server at `path`, proved by `key`, once more with the host's nonce if it asks for one: its status, body and nonce. */
export const toServer = async (
  sandbox: HostReach,
  key: Prover | undefined,
  path: string,
  form: Record<string, string>
): Promise<{
  status: number;
  body: Record<string, unknown>;
  headers: Headers;
}> => {
  for (let tries = 0; ; tries++) {
    // oxlint-disable-next-line eslint/no-await-in-loop -- a retry needs the nonce the first answer gave
    const response = await sandbox.fetch(path, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        ...(key !== undefined && { dpop: key.proof("POST", path, key.nonce) })
      },
      body: new URLSearchParams(form)
    });
    // oxlint-disable-next-line eslint/no-await-in-loop -- as above
    const body = await response.json<Record<string, unknown>>();

    if (key !== undefined) {
      key.nonce = response.headers.get("dpop-nonce") ?? key.nonce;
    }

    if (tries > 0 || body["error"] !== "use_dpop_nonce") {
      return { status: response.status, body, headers: response.headers };
    }
  }
};

/** An app's sign-in under way: its key, its PKCE verifier, and the request it pushed. */
export interface Started {
  readonly key: Prover;
  readonly verifier: string;
  readonly requestUri: string;
  readonly state: string;
}

/** Pushes a request for `clientId` with `form` besides PKCE, a state and the code response type: the sign-in started. Throws if the host refuses it. */
export const push = async (
  sandbox: HostReach,
  clientId: string,
  form: Record<string, string>,
  key = prover(sandbox.url)
): Promise<Started> => {
  const { verifier, challenge } = pkce();
  const state = b64(randomBytes(8));
  const pushed = await toServer(sandbox, key, "/oauth/par", {
    client_id: clientId,
    response_type: "code",
    code_challenge: challenge,
    code_challenge_method: "S256",
    state,
    ...form
  });

  if (pushed.status !== 201) {
    throw new Error(
      `the host refused the request: ${JSON.stringify(pushed.body)}`
    );
  }

  return {
    key,
    verifier,
    requestUri: String(pushed.body["request_uri"]),
    state
  };
};

/** `nsid` asked of the host by `member`, with their own service auth: a GET with `params`, or a POST of `body`. Its status and body. */
export const asMember = async (
  sandbox: HostReach,
  member: Account,
  nsid: string,
  { params, body }: { params?: Record<string, string>; body?: unknown }
): Promise<{ status: number; body: Record<string, unknown> }> => {
  const authorization = `Bearer ${await serviceAuth(sandbox, member, nsid)}`;
  const response =
    body === undefined
      ? await sandbox.fetch(
          `/xrpc/${nsid}?${new URLSearchParams(params).toString()}`,
          { headers: { authorization } }
        )
      : await sandbox.fetch(`/xrpc/${nsid}`, {
          method: "POST",
          headers: { authorization, "content-type": "application/json" },
          body: JSON.stringify(body)
        });

  const text = await response.text();

  return {
    status: response.status,
    // A procedure whose lexicon declares no output answers nothing: read as `{}`, as `asGroup` reads it.
    body: text === "" ? {} : (JSON.parse(text) as Record<string, unknown>)
  };
};

/** `member` approves the request for `group`: where the browser goes back to the app. Throws if the host refuses it. */
export const approve = async (
  sandbox: HostReach,
  member: Account,
  requestUri: string,
  group: string
): Promise<URL> => {
  const approved = await asMember(
    sandbox,
    member,
    "org.atgrp.internal.approveAuthorization",
    { body: { requestUri, group } }
  );

  if (approved.status !== 200) {
    throw new Error(
      `the host refused the approval: ${JSON.stringify(approved.body)}`
    );
  }

  return new URL(String(approved.body["redirectUrl"]));
};

/** The code an approval sent the browser back with exchanged, by the app that started the sign-in: the token endpoint's answer. */
export const exchange = async (
  sandbox: HostReach,
  started: Started,
  back: URL,
  form: Record<string, string>
): Promise<{ status: number; body: Record<string, unknown> }> =>
  toServer(sandbox, started.key, "/oauth/token", {
    grant_type: "authorization_code",
    code: back.searchParams.get("code") ?? "",
    code_verifier: started.verifier,
    ...form
  });

/** Where the loopback apps here come back to. */
const CALLBACK = "http://127.0.0.1/callback";

/**
 * A session for an app on this machine signed in as `group`, asking `scope`, approved by `member` with their own service auth: its token and key (as `asGroup` takes them), and the token response. Throws if any step is refused.
 */
export const groupSession = async (
  sandbox: HostReach,
  member: Account,
  group: string,
  scope: string
): Promise<{ token: string; key: Prover; body: Record<string, unknown> }> => {
  const app = loopbackClient(scope, CALLBACK);
  const started = await push(sandbox, app, {
    redirect_uri: CALLBACK,
    scope,
    login_hint: group
  });
  const back = await approve(sandbox, member, started.requestUri, group);
  const tokens = await exchange(sandbox, started, back, {
    client_id: app,
    redirect_uri: CALLBACK
  });

  if (tokens.status !== 200) {
    throw new Error(`no session: ${JSON.stringify(tokens.body)}`);
  }

  return {
    token: String(tokens.body["access_token"]),
    key: started.key,
    body: tokens.body
  };
};
