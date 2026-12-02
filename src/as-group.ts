/**
 * Acting as the group with a token, over HTTP, as the reference group host answers it (`group_tokens.rs`, `token_writes.rs`, `oauth.rs`): `org.atgrp.internal.getGroupAuth`, which gives a member a token for the group; `com.atproto.server.getSession`, which says who a token acts as; and `/oauth/revoke`, which ends one.
 */
import type { Config, Env } from "./config";
import { random, sha256 } from "./dpop";
import { groupNotFound } from "./group";
import { groupOfToken, tokenFor } from "./grants";
import { groupObject, hostObject } from "./groups";
import { checkInput } from "./lexicons";
import { spaceAt } from "./rbac";
import { acting, proved, tokenAnswered } from "./resource";
import { serviceCaller } from "./service-auth";
import { answered, invalid, XrpcError } from "./xrpc";

/** The method itself. */
export const GET_GROUP_AUTH = "org.atgrp.internal.getGroupAuth";

/**
 * A token to act as the group in one of its spaces, for the caller's DPoP key, as far as their roles there let them write: `getGroupAuth`. The caller is who their service auth says; the group must be here and switched on; the space one of its own (someone's inbox, where the reference also issues one to invite them, comes with invites).
 */
export const getGroupAuth = async (
  env: Env,
  config: Config,
  headers: Headers,
  body: unknown
): Promise<Record<string, unknown>> => {
  checkInput(GET_GROUP_AUTH, body);

  const me = await serviceCaller(headers.get("authorization"), {
    lxm: GET_GROUP_AUTH,
    serviceDid: config.serviceDid,
    plcUrl: config.plcUrl
  });
  // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- its lexicon has checked both are there
  const { group, space } = body as { group: string; space: string };
  const found = await hostObject(env).find(group);

  if (found?.did !== group) {
    throw groupNotFound();
  }

  if (found.status !== "active") {
    throw new XrpcError(400, "RepoDeactivated", `${group} is deactivated`);
  }

  if (spaceAt(space)?.authority !== group) {
    throw invalid("not one of this group's spaces");
  }

  const { jkt, jti, spentUntil } = await proved(
    headers,
    config,
    "POST",
    `/xrpc/${GET_GROUP_AUTH}`
  );
  const token = await tokenFor(config.rotationKey, group);
  const issued = await tokenAnswered(
    config,
    groupObject(env, group).issueToken({
      member: me,
      space,
      jkt,
      jti,
      spentUntil,
      id: `tok-${random(16)}`,
      accessHash: await sha256(token),
      now: Date.now()
    })
  );

  return {
    did: group,
    accessJwt: token,
    pds: config.publicUrl,
    collections: issued.collections.map((collection) => ({ collection })),
    repoCollections: issued.repoCollections.map((collection) => ({
      collection
    })),
    scope: issued.scope,
    expiresAt: new Date(issued.expiresAt).toISOString()
  };
};

/** Who a token acts as: the group, its handle, and whether it is switched on. */
export const getSession = async (
  env: Env,
  config: Config,
  headers: Headers
): Promise<Record<string, unknown>> => {
  const { group } = await acting(
    env,
    config,
    headers,
    "GET",
    "/xrpc/com.atproto.server.getSession"
  );
  const found = await hostObject(env).find(group);
  const active = found?.status === "active";

  return {
    did: group,
    handle: found?.handle ?? "",
    active,
    ...(!active && { status: found?.status ?? "deleted" })
  };
};

/** Ends the grant of the token a form names (RFC 7009): answered the same whether there was one or not. */
export const revoke = async (
  env: Env,
  config: Config,
  form: FormData
): Promise<void> => {
  const token = form.get("token");

  if (typeof token !== "string") {
    return;
  }

  const group = await groupOfToken(config.rotationKey, token);

  if (group !== undefined) {
    await groupObject(env, group).revokeToken(await sha256(token));
  }
};

/** `com.atproto.space.createSpace`, `updateSpace` or `deleteSpace`, as the group, with its input as the standard's lexicon describes it: what the group's object answers. */
export const manageSpace = async (
  env: Env,
  config: Config,
  headers: Headers,
  nsid:
    | "com.atproto.space.createSpace"
    | "com.atproto.space.updateSpace"
    | "com.atproto.space.deleteSpace",
  body: unknown
): Promise<Record<string, unknown>> => {
  checkInput(nsid, body);

  const token = await acting(env, config, headers, "POST", `/xrpc/${nsid}`);
  const group = groupObject(env, token.group);
  const { member, scope } = token.grant;
  // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- its lexicon has checked it
  const asked = body as {
    space: string;
    spaceType: string;
    skey?: string;
    policy: unknown;
  };

  if (nsid === "com.atproto.space.createSpace") {
    return {
      space: await answered(
        group.createSpace(member, scope, {
          spaceType: asked.spaceType,
          skey: asked.skey,
          policy: asked.policy
        })
      )
    };
  }

  await answered(
    nsid === "com.atproto.space.updateSpace"
      ? group.updateSpace(member, scope, asked.space, asked.policy)
      : group.deleteSpace(member, scope, asked.space)
  );

  // No output is declared: an empty object, as the reference answers.
  return {};
};
