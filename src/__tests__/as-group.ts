/**
 * An app acting as a group, as Terrarium's `writeAsGroup` (and the reference's console) does it: a DPoP key of its own, a group token from `getGroupAuth` bought with a member's service auth, and each request proved by that key, once more with the host's nonce when it asks for one.
 *
 * Kept beside Terrarium's own `writeAsGroup`, which these tests use where it is the same thing (`spec/groups.ts` `admit`): that one makes one batch of writes in one space, ends its token and throws on a refusal, while these tests keep a token to send several requests with it (writes, reads, the host's own methods, a proof spent twice), and read the host's refusals as answers.
 */
import {
  createHash,
  generateKeyPairSync,
  randomBytes,
  sign
} from "node:crypto";
import type { Account } from "@saeris/terrarium";
import { HOST_URL, serviceAuth, type HostReach } from "./sandbox";

const b64 = (bytes: Buffer | string): string =>
  Buffer.from(bytes).toString("base64url");

/** A DPoP key, and the proofs it signs for requests to the host at `origin`. */
export interface Prover {
  readonly origin: string;
  proof(
    method: string,
    path: string,
    nonce?: string,
    token?: string,
    claims?: Record<string, unknown>
  ): string;
  nonce: string | undefined;
}

export const prover = (origin = HOST_URL): Prover => {
  const keys = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const jwk = keys.publicKey.export({ format: "jwk" });

  return {
    origin,
    nonce: undefined,
    proof(method, path, nonce, token, claims = {}) {
      const header = { typ: "dpop+jwt", alg: "ES256", jwk };
      const body = {
        jti: b64(randomBytes(12)),
        htm: method,
        htu: `${origin}${path}`,
        iat: Math.floor(Date.now() / 1000),
        ...(nonce !== undefined && { nonce }),
        ...(token !== undefined && {
          ath: b64(createHash("sha256").update(token).digest())
        }),
        ...claims
      };
      const signed = `${b64(JSON.stringify(header))}.${b64(JSON.stringify(body))}`;

      return `${signed}.${b64(sign("sha256", Buffer.from(signed), { key: keys.privateKey, dsaEncoding: "ieee-p1363" }))}`;
    }
  };
};

/** A request to the host with a fresh proof from `key`, once more with the host's nonce if it asks for one. */
export const proven = async (
  sandbox: HostReach,
  key: Prover,
  path: string,
  {
    method = "POST",
    headers = {},
    body,
    token
  }: {
    method?: string;
    headers?: Record<string, string>;
    body?: BodyInit;
    token?: string;
  }
): Promise<Response> => {
  for (let tries = 0; ; tries++) {
    // oxlint-disable-next-line eslint/no-await-in-loop -- a retry needs the nonce the first answer gave
    const response = await sandbox.fetch(path, {
      method,
      headers: {
        ...headers,
        dpop: key.proof(method, path.split("?")[0] ?? path, key.nonce, token),
        ...(token !== undefined && { authorization: `DPoP ${token}` })
      },
      ...(body !== undefined && { body })
    });

    key.nonce = response.headers.get("dpop-nonce") ?? key.nonce;

    if (
      tries > 0 ||
      !(response.headers.get("www-authenticate") ?? "").includes(
        "use_dpop_nonce"
      )
    ) {
      return response;
    }
  }
};

export const GET_GROUP_AUTH = "org.atgrp.internal.getGroupAuth";

/** `getGroupAuth` for `member` in `space` of `group`, with `key`: the answer. */
export const askGroupAuth = async (
  sandbox: HostReach,
  key: Prover,
  member: Account,
  group: string,
  space: string
): Promise<Response> =>
  proven(sandbox, key, `/xrpc/${GET_GROUP_AUTH}`, {
    headers: {
      "content-type": "application/json",
      authorization: `Bearer ${await serviceAuth(sandbox, member, GET_GROUP_AUTH)}`
    },
    body: JSON.stringify({ group, space })
  });

/** A group token for `member` in `space` of `group`, and the key it is bound to. */
export const groupToken = async (
  sandbox: HostReach,
  member: Account,
  group: string,
  space: string
): Promise<{ token: string; key: Prover; scope: string }> => {
  const key = prover(sandbox.url);
  const response = await askGroupAuth(sandbox, key, member, group, space);

  if (!response.ok) {
    throw new Error(
      `no group token for ${member.handle}: ${await response.text()}`
    );
  }

  const { accessJwt, scope } = await response.json<{
    accessJwt: string;
    scope: string;
  }>();

  return { token: accessJwt, key, scope };
};

/** `nsid` asked as the group with `token`: a GET with `params`, or a POST of `body` as JSON. Its status and body. */
export const asGroup = async (
  sandbox: HostReach,
  { token, key }: { token: string; key: Prover },
  nsid: string,
  { params, body }: { params?: Record<string, string>; body?: unknown }
): Promise<{ status: number; body: Record<string, unknown> }> => {
  const response =
    body === undefined
      ? await proven(
          sandbox,
          key,
          `/xrpc/${nsid}?${new URLSearchParams(params).toString()}`,
          { method: "GET", token }
        )
      : await proven(sandbox, key, `/xrpc/${nsid}`, {
          headers: { "content-type": "application/json" },
          body: JSON.stringify(body),
          token
        });
  const text = await response.text();

  return {
    status: response.status,
    body: text === "" ? {} : (JSON.parse(text) as Record<string, unknown>)
  };
};
