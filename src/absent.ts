/**
 * The reference host's own methods for what this host does not have, which its console asks as it draws its pages: AI apps a member connected over MCP (`mcp.rs`), app passwords (`app_passwords.rs`), an account moved in from the console (`account_move.rs`) and a typeahead service to find accounts by (`actor_search.rs`). None is the spec's, and none is faked: each answers what is true here, that there are none, or refuses what can't apply in the method's own words, after asking who calls and of which group as the reference asks.
 */
import { checked, type Sent } from "./lexicons";
import { groupAt, signedIn, text, type Asking } from "./membership";
import { groupObject } from "./objects";
import { answered } from "./xrpc";
import { XrpcError } from "./core/xrpc-error";

const INTERNAL = "org.atgrp.internal";

/** The AI apps the caller connected to the group: none, as this host has no MCP server to connect one to. */
export const listConnectedApps = async (
  asking: Asking,
  sent: Sent<Record<string, unknown>>
): Promise<{ apps: never[] }> => {
  await signedIn(asking, `${INTERNAL}.listConnectedApps`);
  const params = sent();
  await groupAt(asking.env, String(params["group"]));

  return { apps: [] };
};

/** Disconnects an AI app the caller connected to the group: none is, so none is left connected, as the reference answers for one it doesn't know. */
export const revokeConnectedApp = async (
  asking: Asking,
  sent: Sent
): Promise<Record<string, never>> => {
  const lxm = `${INTERNAL}.revokeConnectedApp`;

  await signedIn(asking, lxm);
  const body = checked(lxm, sent);
  await groupAt(asking.env, String(text(body, "group")));

  return {};
};

/** Whether the caller configures the group, and whether they write every collection of its public repo as it. */
const standing = async (
  asking: Asking,
  group: string,
  me: string
): Promise<{ configures: boolean; issues: boolean }> =>
  answered(groupObject(asking.env, group).appPasswordStanding(me));

/** The group's app passwords, to one who configures it or may make one: none, as this host makes none. */
export const listAppPasswords = async (
  asking: Asking,
  sent: Sent<Record<string, unknown>>
): Promise<{ passwords: never[] }> => {
  const me = await signedIn(asking, `${INTERNAL}.listAppPasswords`);
  const params = sent();
  const { did } = await groupAt(asking.env, String(params["group"]));
  const { configures, issues } = await standing(asking, did, me);

  if (!configures && !issues) {
    throw new XrpcError(403, "Forbidden", "missing group.configure");
  }

  return { passwords: [] };
};

/** An app password, for one who may make one, refused as the reference refuses one past the most a group holds: here, none. */
export const createAppPassword = async (
  asking: Asking,
  sent: Sent
): Promise<never> => {
  const lxm = `${INTERNAL}.createAppPassword`;

  const me = await signedIn(asking, lxm);
  const body = checked(lxm, sent);
  const { did } = await groupAt(asking.env, String(text(body, "group")));
  const { issues } = await standing(asking, did, me);

  if (!issues) {
    throw new XrpcError(
      403,
      "Forbidden",
      "an app password is for whoever may do anything as the group"
    );
  }

  // Its lexicon has held it to 64 bytes: blank is all it can be besides.
  if ((text(body, "name") ?? "").trim() === "") {
    throw new XrpcError(400, "InvalidName", "a name of 1 to 64 characters");
  }

  throw new XrpcError(
    400,
    "TooManyAppPasswords",
    "a group holds no app passwords here: this host makes none"
  );
};

/** Revokes one of the group's app passwords: there is none by any name. */
export const revokeAppPassword = async (
  asking: Asking,
  sent: Sent
): Promise<never> => {
  const lxm = `${INTERNAL}.revokeAppPassword`;

  await signedIn(asking, lxm);
  const body = checked(lxm, sent);
  await groupAt(asking.env, String(text(body, "group")));

  throw new XrpcError(400, "NotFound", "no app password by that name");
};

/** The account the caller signed in to move here from the console: none, as this host signs no account in to move (`/console/move/login`). */
export const getAccountMove = async (
  asking: Asking
): Promise<Record<string, never>> => {
  await signedIn(asking, `${INTERNAL}.getAccountMove`);

  return {};
};

/** Starting, finishing or stopping the move of the account the caller signed in to move: there is none, so each is refused as the reference refuses it with none signed in. */
export const accountMove = async (
  asking: Asking,
  lxm: `${typeof INTERNAL}.${"startAccountMove" | "finishAccountMove" | "cancelAccountMove"}`,
  sent?: Sent
): Promise<never> => {
  await signedIn(asking, lxm);

  if (sent !== undefined) {
    checked(lxm, sent);
  }

  throw new XrpcError(
    400,
    "NotFound",
    "no account is signed in for you to move: this host moves none in from the console"
  );
};

/** Accounts whose handle matches what is typed: none, as its lexicon says a host that cannot look answers, this host having no typeahead service or directory to look in. Anyone may ask. */
export const searchActors = (): { actors: never[] } => ({ actors: [] });
