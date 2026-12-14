/**
 * What an invite is, apart from the host's list of them (`src/invites.ts`): the record's collection, the inbox it is written in, and what a group token for someone's inbox may do there.
 */
import { NS, spaceUri } from "./rbac";
import type { SpaceAt } from "./scopes";

/** The invite record's collection. */
export const INVITE = `${NS}.invite`;
/** The space type of someone's inbox. */
export const INBOX = `${NS}.inbox`;

/** Someone's inbox, where groups write their invites to them. */
export const inboxOf = (did: string): string => spaceUri(did, INBOX, "self");

/** Whether `at` is someone's inbox. */
export const isInbox = (at: SpaceAt): boolean => at.spaceType === INBOX;

/** The scope a group token for `inbox`, someone's, carries: writing invites there, and only there. */
export const invitingScope = (inbox: SpaceAt): string =>
  `atproto space:${INBOX}?authority=${inbox.authority}&skey=${inbox.skey}&collection=${INVITE}&action=create&action=update&action=delete`;
