/**
 * The grants that act as a group and what they did as it, as the reference group host shows them on its console's page of a group's apps (`group_tokens.rs`): `org.atgrp.internal.listGroupTokens`, to one who configures the group, and `revokeGroupToken`, which ends one. Reference additions, none of them the spec's.
 */
import { isNsid } from "@atcute/lexicons/syntax";
import { actorView } from "./did-resolver";
import { isInbox } from "./core/invites";
import { checked, type Sent } from "./lexicons";
import { groupAt, signedIn, text, type Asking } from "./membership";
import { groupObject } from "./objects";
import { spaceAt } from "./core/rbac";
import { answered } from "./xrpc";

/** A time, as a view says it. */
const iso = (at: number): string => new Date(at).toISOString();

/** How much of the activity log `listGroupTokens` shows, as the reference shows it. */
const ACTIVITY_SHOWN = 20;

const INTERNAL = "org.atgrp.internal";

/** The words the log says a write in, each with its operation. */
const WRITES: Readonly<Record<string, string>> = {
  created: "create",
  updated: "update",
  deleted: "delete"
};

/** What a write in the log was, as its words say it (`created <collection>/<rkey> in <space>`), as the reference reads it back (`write_of`): its operation, the record's collection and key, and the space, if one; and the DID of whom it is about, if anyone's: one keying the record (a membership), or the one whose inbox it was written in (an invite). Nothing, for what was no write. */
export const writeOf = (
  action: string
):
  | {
      write: {
        operation: string;
        collection: string;
        rkey: string;
        space?: string;
      };
      about?: string;
    }
  | undefined => {
  const [done = "", ...words] = action.split(" ");
  const operation = WRITES[done];
  const rest = words.join(" ");
  const [path = "", ...within] = rest.split(" in ");
  const space = within.length === 0 ? undefined : within.join(" in ");
  const slash = path.indexOf("/");
  const collection = path.slice(0, slash);
  const rkey = path.slice(slash + 1);

  if (operation === undefined || slash < 0 || !isNsid(collection)) {
    return undefined;
  }

  const at = space === undefined ? undefined : spaceAt(space);
  const about = rkey.startsWith("did:")
    ? rkey
    : at !== undefined && isInbox(at)
      ? at.authority
      : undefined;

  return {
    write: {
      operation,
      collection,
      rkey,
      ...(space !== undefined && { space })
    },
    ...(about !== undefined && { about })
  };
};

/** The words the log says a change to one of the group's spaces in, each with its operation, and, for one that opened it to anyone or closed it to those its policy names, whether anyone may read it now. */
const SPACE_CHANGES: Readonly<
  Record<string, { operation: string; publicRead?: boolean }>
> = {
  created: { operation: "create" },
  updated: { operation: "update" },
  deleted: { operation: "delete" },
  opened: { operation: "update", publicRead: true },
  closed: { operation: "update", publicRead: false }
};

/** What a change to one of the group's spaces in the log was, as its words say it (`opened space <uri>`), as the reference reads it back (`space_of`). Nothing, for what was not one. */
export const spaceOf = (
  action: string
): { space: string; operation: string; publicRead?: boolean } | undefined => {
  const [done = "", ...uri] = action.split(" space ");
  const change = SPACE_CHANGES[done];

  return change === undefined || uri.length === 0
    ? undefined
    : { space: uri.join(" space "), ...change };
};

/**
 * Every grant that acts as the group and what grants did as it lately, to a member who configures it (`group.configure`), by their service auth or the console's cookie, as the reference's `listGroupTokens` answers: each grant (an app's OAuth grant, or a token a member took with `getGroupAuth`, the console's among them) with who let it in, and the latest 20 rows of the group's activity log (`src/activity.ts`), each write and change to a space read back into its parts as the reference reads them. Whom each names is shown by their handle where their DID document gives one. What this host never reads is left out: an app's client metadata (`client`) and what another app's kind of record is (`description`).
 */
export const listGroupTokens = async (
  asking: Asking,
  sent: Sent<Record<string, unknown>>
): Promise<{ sessions: unknown[]; activity: unknown[] }> => {
  const me = await signedIn(asking, `${INTERNAL}.listGroupTokens`);
  const params = sent();
  const { did } = await groupAt(asking.env, String(params["group"]));
  const { sessions, activity } = await answered(
    groupObject(asking.env, did).groupTokens(me, ACTIVITY_SHOWN, Date.now())
  );
  const writes = activity.map(({ action }) => writeOf(action));
  const named = new Set([
    ...sessions.map(({ member }) => member),
    ...activity.map(({ member }) => member),
    ...writes.flatMap((write) => write?.about ?? [])
  ]);
  const actors = new Map(
    await Promise.all(
      [...named].map(
        async (person) =>
          [person, await actorView(asking.config.plcUrl, person)] as const
      )
    )
  );
  return {
    sessions: sessions.map((grant) => ({
      tokenId: grant.id,
      clientId: grant.clientId,
      member: grant.member,
      actor: actors.get(grant.member),
      source: grant.source,
      scope: grant.scope,
      grantedAt: iso(grant.createdAt),
      expiresAt: iso(grant.expiresAt),
      ...(grant.usedAt !== undefined && { lastUsedAt: iso(grant.usedAt) })
    })),
    activity: activity.map((act, index) => {
      const written = writes[index];
      const space = spaceOf(act.action);

      return {
        member: act.member,
        actor: actors.get(act.member),
        action: act.action,
        at: iso(act.at),
        ...(act.clientId !== undefined && { clientId: act.clientId }),
        ...(written !== undefined && { write: written.write }),
        ...(written?.about !== undefined && {
          subject: actors.get(written.about)
        }),
        ...(space !== undefined && { space })
      };
    })
  };
};

/** Ends one grant that acts as the group, for a member who configures it, by their service auth or the console's cookie, as the reference's `revokeGroupToken` does: what it bought of the group's spaces ends with it, and the log says who ended it. `NotFound` for a grant the group has not. */
export const revokeGroupToken = async (
  asking: Asking,
  sent: Sent
): Promise<Record<string, never>> => {
  const lxm = `${INTERNAL}.revokeGroupToken`;

  const me = await signedIn(asking, lxm);
  const body = checked(lxm, sent);
  const { did } = await groupAt(asking.env, String(text(body, "group")));

  await answered(
    groupObject(asking.env, did).revokeGroupToken(
      me,
      String(text(body, "tokenId"))
    )
  );

  return {};
};
