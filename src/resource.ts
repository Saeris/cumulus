/**
 * The resource server's half of acting as the group, as the reference group host has it (`oauth_resource.rs` `acting`): a request to one of the group's PDS methods made with a token this host issued, `Authorization: DPoP <token>`, and a proof of the request that hashes the token, signed by the key the token is bound to. A refusal is 401 with a `WWW-Authenticate` challenge and the nonce for the next proof.
 *
 * What it answers is the grant the token is of: the group, the member who approved it, and its scope. It says nothing of what the member may do now: every write asks that again of their current roles, in the group's object, so a member demoted or put out after the token was issued loses the power at once. A grant from the next slice's OAuth is kept and checked the same way, its `clientId` and `source` telling it apart.
 */
import type { Config, Env } from "./config";
import { DpopError, dpopNonce, sha256, verifyProof, type Proof } from "./dpop";
import { groupOfToken, type Grant } from "./grants";
import { groupObject } from "./objects";
import { Permissions } from "./core/scopes";
import { answered, OAUTH_ERRORS, TokenRefusalError } from "./xrpc";
import { XrpcError } from "./core/xrpc-error";

/** A request made with a token: the group it acts as, the grant it is of, and what its scope lets it do. */
export interface Acting {
  readonly group: string;
  readonly grant: Grant;
  readonly permissions: Permissions;
}

/** A refusal of a token or its proof, with the nonce for the client's next proof. */
export const refuseToken = async (
  config: Config,
  error: string,
  message: string
): Promise<TokenRefusalError> =>
  new TokenRefusalError(
    error,
    message,
    await dpopNonce(config.rotationKey, Date.now())
  );

/** `cause` as it is answered: an OAuth refusal from a group's object made a token refusal, anything else as it is. */
const asRefusal = async (config: Config, cause: unknown): Promise<unknown> =>
  cause instanceof XrpcError && OAUTH_ERRORS.has(cause.error)
    ? refuseToken(config, cause.error, cause.message)
    : Promise.resolve(cause);

/** `asked`'s answer, an OAuth refusal among its refusals answered as one. */
export const tokenAnswered = async <T>(
  config: Config,
  asked: Parameters<typeof answered<T>>[0]
): Promise<T> => {
  try {
    return await answered(asked);
  } catch (cause) {
    throw await asRefusal(config, cause);
  }
};

/** The DPoP proof on a request of `method` to `path` here, checked, for `token` if one is sent: refused if there is none, or several, or it doesn't hold up. Spending it is the group's object's. */
export const proved = async (
  headers: Headers,
  config: Config,
  method: string,
  path: string,
  token?: string
): Promise<Proof> => {
  const proof = headers.get("dpop");

  if (proof === null) {
    throw await refuseToken(
      config,
      "invalid_dpop_proof",
      "DPoP proof required"
    );
  }

  // Several are joined with commas, which no compact JWT holds.
  if (proof.includes(",")) {
    throw await refuseToken(
      config,
      "invalid_dpop_proof",
      "one DPoP proof, not several"
    );
  }

  try {
    return await verifyProof(proof, {
      method,
      url: `${config.publicUrl}${path}`,
      token,
      rotationKey: config.rotationKey,
      now: Date.now()
    });
  } catch (cause) {
    if (cause instanceof DpopError) {
      throw await refuseToken(config, cause.error, cause.message);
    }

    throw cause;
  }
};

/**
 * The grant the token on a request of `method` to `path` is of, once the token is current and the request proved by its key.
 */
export const acting = async (
  env: Env,
  config: Config,
  headers: Headers,
  method: string,
  path: string
): Promise<Acting> => {
  const authorization = headers.get("authorization") ?? "";
  const space = authorization.indexOf(" ");

  if (space < 0) {
    throw new XrpcError(401, "AuthMissing", "a token is required");
  }

  const scheme = authorization.slice(0, space).toLowerCase();
  const token = authorization.slice(space + 1);

  // An app password's session, which this host doesn't have yet.
  if (scheme === "bearer") {
    throw new XrpcError(401, "InvalidToken", "the token is invalid");
  }

  if (scheme !== "dpop") {
    throw await refuseToken(
      config,
      "invalid_token",
      "a token is DPoP or Bearer"
    );
  }

  const group = await groupOfToken(config.rotationKey, token);

  if (group === undefined) {
    throw await refuseToken(
      config,
      "invalid_token",
      "an unknown or lapsed token"
    );
  }

  const { jkt, jti, spentUntil } = await proved(
    headers,
    config,
    method,
    path,
    token
  );
  const grant = await tokenAnswered(
    config,
    groupObject(env, group).authenticate({
      accessHash: await sha256(token),
      jkt,
      jti,
      spentUntil,
      now: Date.now()
    })
  );

  return {
    group,
    grant,
    permissions: new Permissions(grant.scope.split(" "), group)
  };
};
