/**
 * The word a group owes others as its spaces' authority, sent as the reference group host sends it (`authority.rs`): `notifySpaceUpdate` to a syncer's endpoint, of a change to a space's writer set, a lapsed registration or a space deleted; `notifyCredentialsRevoked` to the PDS of a writer elsewhere, as the group, by service auth; and `confirmRegistration`, which a syncer's endpoint must answer before it is registered. And the word it owes as a writer in a space elsewhere (an invitee's inbox): `notifyRepoUpdate` to the PDS of the space's authority, as the group, by service auth for that authority as a space host (`<did>#atproto_pds`).
 */
import { getPdsEndpoint } from "@atcute/identity";
import { toBase64Url } from "@atcute/multibase";
import { spaceHostAud } from "@atcute/space/token";
import { encodeUtf8 } from "@atcute/uint8array";
import { configFrom, type Env } from "./config";
import type { Notice, Registration } from "./credentials";
import { random } from "./dpop";
import { resolveDid } from "./did-resolver";
import { asDid } from "./space-reads";
import { XrpcError } from "./core/xrpc-error";

/** How long an endpoint has to confirm, and the most of its answer read. */
const CONFIRM_MS = 10_000;
const CONFIRMATION_AT_MOST = 4096;

/** How long a notice's request may take. */
const SEND_MS = 10_000;

/** What sending a notice came to: delivered, may land later, or never will. */
export type Delivery = "done" | "retry" | "failed";

/** Something that signs as the group, with its `#atproto` key. */
interface Signer {
  readonly jwtAlg: string;
  sign(data: Uint8Array): Promise<Uint8Array>;
}

const b64 = (value: unknown): string =>
  toBase64Url(encodeUtf8(JSON.stringify(value)));

/** Service auth the group signs for `aud`, for `lxm`, good for a minute unless `exp` (in seconds since the epoch) says otherwise. */
export const serviceJwt = async (
  signer: Signer,
  {
    exp,
    ...claims
  }: {
    iss: string;
    aud: string;
    lxm: string;
    exp?: number | undefined;
  }
): Promise<string> => {
  const iat = Math.floor(Date.now() / 1000);
  const signed = `${b64({ typ: "JWT", alg: signer.jwtAlg })}.${b64({ ...claims, iat, exp: exp ?? iat + 60, jti: random(16) })}`;

  return `${signed}.${toBase64Url(await signer.sign(encodeUtf8(signed)))}`;
};

/** Where a syncer's `endpoint` is asked and told, as the reference has it: at its origin, its path and query unused, so it is a server answering the protocol's own paths that confirms. None for one the host won't ask: not https (http only while the host at `publicUrl` is on http itself), or naming a user. */
const originOf = (endpoint: string, publicUrl: string): string | undefined => {
  if (!URL.canParse(endpoint)) {
    return undefined;
  }

  const url = new URL(endpoint);
  const asked =
    url.protocol === "https:" ||
    (url.protocol === "http:" && publicUrl.startsWith("http://"));

  return asked && url.username === "" && url.password === ""
    ? url.origin
    : undefined;
};

/** What an answer's status says of delivering what was sent. */
const delivery = (status: number): Delivery =>
  status >= 200 && status < 300
    ? "done"
    : [408, 425, 429].includes(status) || status >= 500
      ? "retry"
      : "failed";

const post = async (
  url: string,
  body: unknown,
  authorization?: string
): Promise<Delivery> => {
  const response = await fetch(url, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      ...(authorization !== undefined && { authorization })
    },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(SEND_MS)
  });

  await response.body?.cancel();

  return delivery(response.status);
};

/** Sends `notice`, owed by `group`, once: what came of it. A host not reached may be later. */
export const deliverNotice = async (
  env: Env,
  group: string,
  signer: Signer,
  notice: Notice
): Promise<Delivery> => {
  try {
    if (notice.kind === "notifySpaceUpdate") {
      const origin = originOf(notice.target, configFrom(env).publicUrl);

      return origin === undefined
        ? "failed"
        : await post(`${origin}/xrpc/com.atproto.space.notifySpaceUpdate`, {
            space: notice.space,
            token: notice.token,
            update: notice.body
          });
    }

    const repoUpdate = notice.kind === "notifyRepoUpdate";
    const lxm = repoUpdate
      ? "com.atproto.space.notifyRepoUpdate"
      : "com.atproto.space.notifyCredentialsRevoked";
    const doc = await resolveDid(configFrom(env).plcUrl, notice.target);
    const pds = doc === undefined ? undefined : getPdsEndpoint(doc);

    // An authority not found, or naming no PDS yet, may be found later.
    if (pds === undefined) {
      return "retry";
    }

    const aud = repoUpdate ? spaceHostAud(asDid(notice.target)) : notice.target;

    return await post(
      `${pds.replace(/\/+$/u, "")}/xrpc/${lxm}`,
      notice.body,
      `Bearer ${await serviceJwt(signer, { iss: group, aud, lxm })}`
    );
  } catch {
    return "retry";
  }
};

/** Asks the endpoint `to` names, at its origin, to confirm it asked to hear of `space`: it echoes a challenge, within ten seconds, as JSON. `RegistrationNotConfirmed` otherwise, and for one the host won't ask, which is sent nothing. */
export const confirmRegistration = async (
  space: string,
  to: Registration,
  publicUrl: string
): Promise<void> => {
  const origin = originOf(to.endpoint, publicUrl);
  const challenge = random(16);
  let echoed: unknown;

  try {
    if (origin !== undefined) {
      const response = await fetch(
        `${origin}/xrpc/com.atproto.space.confirmRegistration`,
        {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ space, token: to.token, challenge }),
          redirect: "manual",
          signal: AbortSignal.timeout(CONFIRM_MS)
        }
      );
      const text = await response.text();
      // A server that reflects what it is sent echoes the challenge too: only JSON, the method's own answer, confirms.
      const json =
        response.headers
          .get("content-type")
          ?.split(";")[0]
          ?.trim()
          .toLowerCase() === "application/json";

      const said: unknown =
        response.ok && json && text.length <= CONFIRMATION_AT_MOST
          ? JSON.parse(text)
          : undefined;

      echoed =
        typeof said === "object" && said !== null
          ? (Reflect.get(said, "challenge") as unknown)
          : undefined;
    }
  } catch {
    echoed = undefined;
  }

  if (echoed !== challenge) {
    throw new XrpcError(
      400,
      "RegistrationNotConfirmed",
      "the notify endpoint did not confirm the registration"
    );
  }
};
