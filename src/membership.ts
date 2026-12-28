/**
 * Joining, leaving and reading a group, its invites, and a repo host telling a group of a write in one of its spaces: the `org.atgrp.*` membership methods, the host's own invite methods, and inbound `com.atproto.space.notifyRepoUpdate`, as the reference group host answers them (`group_join.rs`, `group_invites.rs`, `group_members.rs`, `group_api.rs`, `actors.rs`, `authority_api.rs`).
 *
 * A caller is who their service auth says, for this host and the method: their own PDS signs it for them. With no `Authorization` sent, as the reference has it, the console's session cookie names them instead (`src/console.ts`).
 */
import { isDid, isTid } from "@atcute/lexicons/syntax";
import { fromBase64 } from "@atcute/multibase";
import type { Config, Env } from "./config";
import { consoleCaller } from "./console";
import { actorView, resolveHandle } from "./did-resolver";
import type { GroupView, Joined } from "./group";
import { groupNotFound } from "./group";
import { checked, type Sent } from "./lexicons";
import { didRkey } from "./core/member-writes";
import { groupObject, hostObject } from "./objects";
import { spaceAt } from "./core/rbac";
import { acting } from "./resource";
import { accountOf, forHost, serviceCaller } from "./service-auth";
import { answered, unauthorized } from "./xrpc";
import { invalid, XrpcError } from "./core/xrpc-error";

/** The request's headers (its `Authorization`, and the console's cookie and the page's `Origin`), and what each method is told of the host. */
export interface Asking {
  readonly env: Env;
  readonly config: Config;
  readonly authorization: string | undefined;
  readonly headers: Headers;
}

/** Who calls `lxm`: by their service auth for this host, from them or a service of theirs (`did#atproto_labeler`), as the reference group host takes it, or else the console's session cookie; none without either. */
export const caller = async (
  { env, config, authorization, headers }: Asking,
  lxm: string
): Promise<string | undefined> =>
  authorization === undefined
    ? consoleCaller(env, config, headers)
    : accountOf(
        await serviceCaller(authorization, {
          lxm,
          serviceDid: config.serviceDid,
          plcUrl: config.plcUrl
        })
      );

/** Who calls `lxm`, who must say. */
export const signedIn = async (
  asking: Asking,
  lxm: string
): Promise<string> => {
  const who = await caller(asking, lxm);

  if (who === undefined) {
    throw unauthorized("AuthMissing", "service auth is required");
  }

  return who;
};

/** A group here, by its DID, its handle as the registry has it, or `GroupNotFound`, without waking an object for a DID that is no group's. */
export const groupAt = async (
  env: Env,
  did: string
): Promise<{ did: string; handle: string }> => {
  const found = await hostObject(env).find(did);

  if (found?.did !== did) {
    throw groupNotFound();
  }

  return found;
};

/** A body's text field `key`, which its lexicon has checked. */
export const text = (body: unknown, key: string): string | undefined => {
  const value: unknown =
    typeof body === "object" && body !== null
      ? Reflect.get(body, key)
      : undefined;

  return typeof value === "string" ? value : undefined;
};

/** The group a body or a query names, which the method needs. */
const named = (group: string | undefined): string => {
  if (group === undefined) {
    throw invalid("group is required");
  }

  return group;
};

export const requestJoin = async (
  asking: Asking,
  sent: Sent
): Promise<Joined> => {
  const lxm = "org.atgrp.requestJoin";

  const me = await signedIn(asking, lxm);
  const body = checked(lxm, sent);
  const { did } = await groupAt(asking.env, named(text(body, "group")));

  return answered(
    groupObject(asking.env, did).requestJoin(me, {
      message: text(body, "message"),
      invite: text(body, "invite")
    })
  );
};

export const cancelJoinRequest = async (
  asking: Asking,
  sent: Sent
): Promise<Record<string, never>> => {
  const lxm = "org.atgrp.cancelJoinRequest";

  const me = await signedIn(asking, lxm);
  const body = checked(lxm, sent);
  const { did } = await groupAt(asking.env, named(text(body, "group")));

  await answered(groupObject(asking.env, did).cancelJoinRequest(me));

  return {};
};

export const leaveGroup = async (
  asking: Asking,
  sent: Sent
): Promise<Record<string, never>> => {
  const lxm = "org.atgrp.leaveGroup";

  const me = await signedIn(asking, lxm);
  const body = checked(lxm, sent);
  const { did } = await groupAt(asking.env, named(text(body, "group")));

  await answered(groupObject(asking.env, did).leave(me));

  return {};
};

/**
 * Who calls `lxm`, one of the spec's methods for running a group, sent with HTTP `verb`, and for which group, as the reference's `doing` has it: an app signed in as the group (a DPoP token), whose scope holds `rpc:lxm` for this host or any, in its session's group, which the `group` sent, if one is, must be; or a member, by their own service auth or the console's cookie, naming `group`. The spec's way is the first; the second is the reference host's addition. Whether the member holds the action the method asks is the group's object's to ask, at this call.
 */
export const doing = async <T>(
  asking: Asking,
  verb: string,
  lxm: string,
  sent: Sent<T>
): Promise<{ did: string; me: string; sent: T }> => {
  if (/^dpop /iu.test(asking.authorization ?? "")) {
    const token = await acting(
      asking.env,
      asking.config,
      asking.headers,
      verb,
      `/xrpc/${lxm}`
    );
    const read = sent();
    const group = text(read, "group");

    if (group !== undefined && group !== token.group) {
      throw new XrpcError(403, "Forbidden", "a session for another group");
    }

    if (
      !token.permissions.calls(lxm, (aud) =>
        forHost(asking.config.serviceDid, aud)
      )
    ) {
      throw new XrpcError(
        403,
        "ScopeMissing",
        `the token's scope does not hold rpc:${lxm}`
      );
    }

    const { did } = await groupAt(asking.env, token.group);

    return { did, me: token.grant.member, sent: read };
  }

  const me = await signedIn(asking, lxm);
  const read = sent();
  const { did } = await groupAt(asking.env, named(text(read, "group")));

  return { did, me, sent: read };
};

export const denyJoinRequest = async (
  asking: Asking,
  sent: Sent
): Promise<Record<string, never>> => {
  const lxm = "org.atgrp.denyJoinRequest";

  const {
    did,
    me,
    sent: body
  } = await doing(asking, "POST", lxm, () => checked(lxm, sent));

  await answered(
    groupObject(asking.env, did).denyJoinRequest(
      me,
      text(body, "member") ?? "",
      asking.config.serviceDid
    )
  );

  return {};
};

/** `test.cumulus.forgetMember`, a method of this host's own: the spec has none by which a host forgets someone. */
export const forgetMember = async (
  asking: Asking,
  sent: Sent
): Promise<Record<string, never>> => {
  const lxm = "test.cumulus.forgetMember";

  const {
    did,
    me,
    sent: body
  } = await doing(asking, "POST", lxm, () => checked(lxm, sent));

  await answered(
    groupObject(asking.env, did).forgetMember(
      me,
      text(body, "member") ?? "",
      asking.config.serviceDid
    )
  );

  return {};
};

export const listJoinRequests = async (
  asking: Asking,
  sent: Sent<Record<string, unknown>>
): Promise<unknown> => {
  const lxm = "org.atgrp.listJoinRequests";
  const { did, me, sent: params } = await doing(asking, "GET", lxm, sent);
  const cursor =
    typeof params["cursor"] === "string" ? params["cursor"] : undefined;
  const before = cursor === undefined ? undefined : Number.parseInt(cursor, 10);

  if (
    before !== undefined &&
    (!Number.isSafeInteger(before) || String(before) !== cursor)
  ) {
    throw new XrpcError(400, "InvalidCursor", "a cursor this host gave");
  }

  return answered(
    groupObject(asking.env, did).listJoinRequests(
      me,
      before,
      typeof params["limit"] === "number" ? params["limit"] : 50,
      asking.config.serviceDid
    )
  );
};

/** The group's invites waiting, newest first, each naming whom it invites: to an app signed in as the group whose scope holds the method's `rpc:` permission, or a member by their service auth or the console's cookie naming the group; either way for a member holding `invite`, or whose roles grant the method's `rpc:` permission. */
export const listInvites = async (
  asking: Asking,
  sent: Sent<Record<string, unknown>>
): Promise<unknown> => {
  const lxm = "org.atgrp.internal.listInvites";
  const { did, me, sent: params } = await doing(asking, "GET", lxm, sent);
  const cursor =
    typeof params["cursor"] === "string" ? params["cursor"] : undefined;
  const before = cursor === undefined ? undefined : Number.parseInt(cursor, 10);

  if (
    before !== undefined &&
    (!Number.isSafeInteger(before) || String(before) !== cursor)
  ) {
    throw new XrpcError(400, "InvalidCursor", "a cursor this host gave");
  }

  // RPC types the page's open records as unknown: it is the page the object answered.
  const page = await answered<{
    invites: Array<Record<string, unknown>>;
    cursor?: string;
  }>(
    groupObject(asking.env, did).listInvites(
      me,
      before,
      typeof params["limit"] === "number" ? params["limit"] : 50,
      asking.config.serviceDid
    )
  );

  return {
    ...page,
    invites: await Promise.all(
      page.invites.map(async (invite) => ({
        ...invite,
        actor: await actorView(asking.config.plcUrl, String(invite["invitee"]))
      }))
    )
  };
};

/** The caller's own invites waiting, from the groups here, newest first; with `group`, that group's only. */
export const getActorInvites = async (
  asking: Asking,
  sent: Sent<Record<string, unknown>>
): Promise<unknown> => {
  const me = await signedIn(asking, "org.atgrp.internal.getActorInvites");
  const params = sent();
  const only =
    typeof params["group"] === "string" ? params["group"] : undefined;
  const groups = (await hostObject(asking.env).invitersOf(me)).filter(
    (group) => only === undefined || group === only
  );
  const invites = await Promise.all(
    groups.map(async (group) =>
      answered<Record<string, unknown> | undefined>(
        groupObject(asking.env, group).actorInvite(me)
      )
    )
  );

  return {
    invites: invites
      .filter((invite) => invite !== undefined)
      .toSorted((a, b) =>
        String(b["createdAt"]).localeCompare(String(a["createdAt"]))
      )
  };
};

/** The caller turns down a group's invite: it goes from the group's list and their inbox. */
export const declineInvite = async (
  asking: Asking,
  sent: Sent
): Promise<Record<string, never>> => {
  const lxm = "org.atgrp.internal.declineInvite";

  const me = await signedIn(asking, lxm);
  const body = checked(lxm, sent);
  const { did } = await groupAt(asking.env, named(text(body, "group")));

  await answered(groupObject(asking.env, did).declineInvite(me));

  return {};
};

export const getJoinRequest = async (
  asking: Asking,
  sent: Sent<Record<string, unknown>>
): Promise<unknown> => {
  const me = await signedIn(asking, "org.atgrp.internal.getJoinRequest");
  const params = sent();
  const { did } = await groupAt(asking.env, String(params["group"]));

  return answered(groupObject(asking.env, did).getJoinRequest(me));
};

/**
 * One group in full, as the caller may see it. To no one signed in, only its DID and handle, whatever its meta space's policy says.
 */
export const getGroup = async (
  asking: Asking,
  sent: Sent<Record<string, unknown>>
): Promise<GroupView> => {
  const me = await caller(asking, "org.atgrp.internal.getGroup");
  const { did, handle } = await groupAt(asking.env, String(sent()["group"]));

  if (me === undefined) {
    return { group: { did, handle } };
  }

  // RPC types a view's open records as unknown: it is the GroupView the object answered.
  const view = await answered<GroupView>(groupObject(asking.env, did).view(me));

  if (view.joinRequests === undefined) {
    return view;
  }

  return {
    ...view,
    joinRequests: await Promise.all(
      view.joinRequests.map(async (request) => ({
        ...request,
        actor: await actorView(asking.config.plcUrl, request.member)
      }))
    )
  };
};

/**
 * A group's roster, each member with their roles and whether they have confirmed, to one who may read its members space (those who haven't confirmed only to one who may change or end memberships, `Group.members`): a page at a time, in the order of their DIDs (the keys of their memberships), those after the cursor; with `q`, only those whose handle or DID holds it, in any case. Each page's people are named from their DID documents at once, a page and one more at a time, until a page and one are found.
 */
export const listMembers = async (
  asking: Asking,
  sent: Sent<Record<string, unknown>>
): Promise<unknown> => {
  const me = await signedIn(asking, "org.atgrp.internal.listMembers");
  const params = sent();
  const { did } = await groupAt(asking.env, String(params["group"]));
  const group = groupObject(asking.env, did);

  await answered(group.ensure());

  const limit = typeof params["limit"] === "number" ? params["limit"] : 50;
  const after = typeof params["cursor"] === "string" ? params["cursor"] : "";
  const q =
    typeof params["q"] === "string" ? params["q"].trim().toLowerCase() : "";
  const left = await answered(group.members(me, after));
  const found: Array<{ key: string; view: unknown }> = [];

  for (
    let start = 0;
    start < left.length && found.length <= limit;
    start += limit + 1
  ) {
    const some = left.slice(start, start + limit + 1);
    // oxlint-disable-next-line eslint/no-await-in-loop -- a page at a time, until a page and one are found
    const actors = await Promise.all(
      some.map(async ({ did: member }) =>
        actorView(asking.config.plcUrl, member)
      )
    );

    some.forEach(({ did: member, roles, accepted }, index) => {
      const actor = actors[index] ?? { did: member };

      if (
        actor.did.toLowerCase().includes(q) ||
        (actor.handle ?? "").toLowerCase().includes(q)
      ) {
        found.push({
          key: didRkey(member),
          view: { actor, roles: roles.map((role) => ({ role })), accepted }
        });
      }
    });
  }

  const more = found.length > limit;
  const page = found.slice(0, limit);
  const last = page.at(-1);

  return {
    members: page.map(({ view }) => view),
    ...(more && last !== undefined && { cursor: last.key })
  };
};

/**
 * The groups here someone is in: every one of the caller's own, and of anyone else's only those the caller is in too, a group's members being its members' alone to know. By DID, a page at a time, from the host's index of members.
 */
export const getActorGroups = async (
  asking: Asking,
  sent: Sent<Record<string, unknown>>
): Promise<unknown> => {
  const me = await signedIn(asking, "org.atgrp.internal.getActorGroups");
  const params = sent();
  const asked = String(params["actor"]).replace(/^@/u, "").toLowerCase();
  const actor = asked.startsWith("did:") ? asked : await resolveHandle(asked);

  if (actor === undefined) {
    throw new XrpcError(400, "ActorNotFound", "no such actor");
  }

  const limit = typeof params["limit"] === "number" ? params["limit"] : 50;
  const after = typeof params["cursor"] === "string" ? params["cursor"] : "";
  const host = hostObject(asking.env);
  const mine = new Set(await host.groupsOf(me));
  const theirs = (await host.groupsOf(actor))
    .filter((group) => mine.has(group) && group > after)
    .toSorted();
  const page = theirs.slice(0, limit);
  const groups = await Promise.all(
    page.map(async (group) =>
      answered(groupObject(asking.env, group).basic(me))
    )
  );

  return {
    groups,
    ...(theirs.length > limit && { cursor: page.at(-1) })
  };
};

/** A `{ $bytes }` value's bytes, as atproto's JSON writes them: base64, unpadded or padded. */
const bytesOf = (value: unknown): Uint8Array | undefined => {
  const encoded: unknown =
    typeof value === "object" &&
    value !== null &&
    Object.keys(value).length === 1
      ? Reflect.get(value, "$bytes")
      : undefined;

  if (typeof encoded !== "string") {
    return undefined;
  }

  try {
    return fromBase64(encoded.replace(/[=]+$/u, ""));
  } catch {
    return undefined;
  }
};

/**
 * A repo host says a repo of one of its accounts was written in a space of a group here: kept in the space's writer set if the space lets the account write, by the service auth of the account itself (its DID as the issuer, not a service of it), for the space's authority.
 */
export const notifyRepoUpdate = async (
  asking: Asking,
  sent: Sent
): Promise<Record<string, never>> => {
  const lxm = "com.atproto.space.notifyRepoUpdate";
  // The audience is the space's authority, known only from the input, so it is asked after the input and the issuer, as the reference PDS asks it.
  let audience = "";
  const issuer = await serviceCaller(asking.authorization, {
    lxm,
    serviceDid: asking.config.serviceDid,
    plcUrl: asking.config.plcUrl,
    atproto: true,
    audience: (aud) => {
      audience = aud;

      return undefined;
    }
  });
  const body = sent();
  const uri = text(body, "space");

  if (uri === undefined) {
    throw invalid("space is required");
  }

  const space = spaceAt(uri);

  if (space === undefined || !isDid(space.authority)) {
    throw invalid(`not a space: ${uri}`);
  }

  const repo = text(body, "repo");
  const rev = text(body, "repoRev");

  if (repo === undefined) {
    throw invalid("repo is required");
  }

  if (rev === undefined || !isTid(rev)) {
    throw invalid("repoRev is a TID");
  }

  const data = bytesOf(
    typeof body === "object" && body !== null
      ? Reflect.get(body, "data")
      : undefined
  );

  if (data === undefined) {
    throw invalid("data is bytes");
  }

  // A repo host speaks for its own accounts alone, as its token's issuer names one: a service of the account (`did#atproto_labeler`) is not the account, as the reference PDS and group host have it.
  if (issuer !== repo) {
    throw new XrpcError(
      403,
      "Forbidden",
      "notifyRepoUpdate's issuer is not the repo"
    );
  }

  if (
    audience !== space.authority &&
    audience !== `${space.authority}#atproto_pds`
  ) {
    throw new XrpcError(
      403,
      "Forbidden",
      "notifyRepoUpdate is not for this space's authority"
    );
  }

  const found = await hostObject(asking.env).find(space.authority);

  if (found?.did !== space.authority) {
    throw new XrpcError(400, "SpaceNotFound", "space not found");
  }

  await answered(
    groupObject(asking.env, space.authority).notifyRepoUpdate(
      uri,
      repo,
      rev,
      data
    )
  );

  return {};
};
