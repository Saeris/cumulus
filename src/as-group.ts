/**
 * Acting as the group with a token, over HTTP, as the reference group host answers it (`group_tokens.rs`, `token_writes.rs`): `org.atgrp.internal.getGroupAuth`, which gives a member a token for the group; and `com.atproto.server.getSession`, which says who a token acts as. Ending one is `/oauth/revoke`'s (`src/oauth.ts`).
 */
import type { Config, Env } from "./config";
import { random, sha256 } from "./dpop";
import { groupNotFound } from "./group";
import { tokenFor } from "./grants";
import { groupObject, hostObject } from "./objects";
import { checked, type Sent } from "./lexicons";
import { isInbox } from "./core/invites";
import { spaceAt } from "./core/rbac";
import { signedIn } from "./membership";
import { acting, proved, tokenAnswered } from "./resource";
import { answered, inactive } from "./xrpc";
import { invalid } from "./core/xrpc-error";

/** The method itself. */
export const GET_GROUP_AUTH = "org.atgrp.internal.getGroupAuth";

/**
 * A token to act as the group in one of its spaces, for the caller's DPoP key, as far as their roles there let them write: `getGroupAuth`. The caller is who their service auth says, or with none sent the console's cookie, as the reference's `signed_in` reads them: how its console writes as the group from its forms. The group must be here and switched on; the space one of its own, or someone's inbox, where a member whose roles hold `invite` is given one to write the group's invite to them, as the reference issues one.
 */
export const getGroupAuth = async (
  env: Env,
  config: Config,
  headers: Headers,
  sent: Sent
): Promise<Record<string, unknown>> => {
  const me = await signedIn(
    {
      env,
      config,
      authorization: headers.get("authorization") ?? undefined,
      headers
    },
    GET_GROUP_AUTH
  );
  const body = checked(GET_GROUP_AUTH, sent);
  // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- its lexicon has checked both are there
  const { group, space } = body as { group: string; space: string };
  const found = await hostObject(env).find(group);

  if (found?.did !== group) {
    throw groupNotFound();
  }

  if (found.status !== "active") {
    throw inactive(group, found.status);
  }

  const at = spaceAt(space);

  if (at === undefined || (at.authority !== group && !isInbox(at))) {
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

/** `com.atproto.space.createSpace`, `updateSpace`, `deleteSpace` or `removeWriter`, as the group, with its input as the standard's lexicon describes it: what the group's object answers. */
export const manageSpace = async (
  env: Env,
  config: Config,
  headers: Headers,
  nsid:
    | "com.atproto.space.createSpace"
    | "com.atproto.space.updateSpace"
    | "com.atproto.space.deleteSpace"
    | "com.atproto.space.removeWriter",
  sent: Sent
): Promise<Record<string, unknown>> => {
  const token = await acting(env, config, headers, "POST", `/xrpc/${nsid}`);
  const body = checked(nsid, sent);
  const group = groupObject(env, token.group);
  const { member, scope, clientId } = token.grant;
  const as = { scope, clientId };
  // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- its lexicon has checked it
  const asked = body as {
    space: string;
    spaceType: string;
    skey?: string;
    policy: unknown;
    repo: string;
  };

  if (nsid === "com.atproto.space.createSpace") {
    return {
      space: await answered(
        group.createSpace(member, as, {
          spaceType: asked.spaceType,
          skey: asked.skey,
          policy: asked.policy
        })
      )
    };
  }

  await answered(
    nsid === "com.atproto.space.updateSpace"
      ? group.updateSpace(member, as, asked.space, asked.policy)
      : nsid === "com.atproto.space.removeWriter"
        ? group.removeWriter(member, as, asked.space, asked.repo)
        : group.deleteSpace(member, as, asked.space)
  );

  // No output is declared: the route answers nothing.
  return {};
};
