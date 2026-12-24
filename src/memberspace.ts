/**
 * A memberspace's member list, as a group keeps it through atproto's own methods (`com.atproto.memberspace.putMembers`, `removeMembers`, `listMembers`), by a session as the group, as the reference host has them (`memberspace.rs`): each member a DID, reading, writing, or both. Changing it takes what `updateSpace` takes; listing it, what `getSpace` takes (`Group.putMembers`, `removeMembers`, `listMembers`).
 */
import type { Config, Env } from "./config";
import { checked, type Sent } from "./lexicons";
import { groupObject } from "./objects";
import { acting } from "./resource";
import type { SpaceMember } from "./spaces";
import { answered } from "./xrpc";

const PUT = "com.atproto.memberspace.putMembers";
const REMOVE = "com.atproto.memberspace.removeMembers";
const LIST = "com.atproto.memberspace.listMembers";

/** `com.atproto.memberspace.putMembers` or `removeMembers`, as the group, with its input as its lexicon describes it: answered with nothing. */
export const changeMembers = async (
  env: Env,
  config: Config,
  headers: Headers,
  nsid: typeof PUT | typeof REMOVE,
  sent: Sent
): Promise<Record<string, never>> => {
  const token = await acting(env, config, headers, "POST", `/xrpc/${nsid}`);
  const body = checked(nsid, sent);
  const group = groupObject(env, token.group);
  const { member, scope, clientId } = token.grant;
  // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- its lexicon has checked it
  const asked = body as {
    space: string;
    members?: SpaceMember[];
    dids?: string[];
  };

  await answered(
    nsid === PUT
      ? group.putMembers(
          member,
          { scope, clientId },
          asked.space,
          (asked.members ?? []).map(({ did, read, write }) => ({
            did,
            read,
            write
          }))
        )
      : group.removeMembers(
          member,
          { scope, clientId },
          asked.space,
          asked.dids ?? []
        )
  );

  return {};
};

/** `com.atproto.memberspace.listMembers`, as the group: `params` as its lexicon has read them. */
export const listSpaceMembers = async (
  env: Env,
  config: Config,
  headers: Headers,
  sent: Sent<Record<string, unknown>>
): Promise<unknown> => {
  const token = await acting(env, config, headers, "GET", `/xrpc/${LIST}`);
  const params = sent();

  return answered(
    groupObject(env, token.group).listSpaceMembers(
      token.grant.member,
      token.grant.scope,
      String(params["space"]),
      typeof params["cursor"] === "string" ? params["cursor"] : "",
      typeof params["limit"] === "number" ? params["limit"] : 100
    )
  );
};
