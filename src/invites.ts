/**
 * A group's invites, as the reference group host keeps them (`group_invites.rs`, `store.rs`). An invite is an `org.atgrp.invite` record the group writes in its own repo in the invitee's inbox, `at:space/<invitee>/org.atgrp.inbox/self`: a space of the invitee's, at their own PDS, which is its authority. The group's repo there is kept with its repos in its own spaces (`spaces.ts`), and each write to it is owed to that PDS (`com.atproto.space.notifyRepoUpdate`). Beside it the host keeps its own list of what the group sent, which is what redeems an invite, as the inbox is its owner's to read, not the group's: one waiting invite to each person at a time, with whoever sent it and when it lapses, if it does.
 */
import { NS, spaceUri } from "./rbac";
import type { SpaceAt } from "./scopes";
import { integer, text } from "./sql";

export const INVITES_SCHEMA = `
  CREATE TABLE IF NOT EXISTS invite (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    invitee TEXT NOT NULL UNIQUE,
    rkey TEXT NOT NULL,
    by_member TEXT NOT NULL,
    message TEXT,
    created_at INTEGER NOT NULL,
    expires_at INTEGER
  );
  CREATE INDEX IF NOT EXISTS invite_expires ON invite (expires_at);
`;

/** The invite record's collection. */
export const INVITE = `${NS}.invite`;
/** The space type of someone's inbox. */
export const INBOX = `${NS}.inbox`;

/** Someone's inbox, where groups write their invites to them. */
export const inboxOf = (did: string): string => spaceUri(did, INBOX, "self");

/** Whether `at` is someone's inbox. */
export const isInbox = (at: SpaceAt): boolean => at.spaceType === INBOX;

/**
 * An invite the group sent, waiting, as the host keeps it. It has one state, waiting, while its row is here, from when the group writes it (`Group.#writeInvite`, to someone not a member) until it is gone, by any of: redeemed (`requestJoin`); spent by any membership written for its invitee, created, changed or deleted, in that membership's own transaction (`Group.#write`); declined; deleted by the group, which revokes it; or lapsed (`sweepInvites`). Gone, it is gone: an invite after it is another, written only to someone not a member then. So none outlives its invitee's first membership, and none admits them again once they are put out.
 */
export interface Invite {
  readonly seq: number;
  readonly invitee: string;
  readonly rkey: string;
  /** The member whose session wrote it. */
  readonly by: string;
  readonly message: string | undefined;
  readonly createdAt: number;
  readonly expiresAt: number | undefined;
}

/** Where `invite` is: the group's record in the invitee's inbox. */
export const inviteUri = (group: string, invite: Invite): string =>
  `${inboxOf(invite.invitee)}/${group}/${INVITE}/${invite.rkey}`;

/** The scope a group token for `inbox`, someone's, carries: writing invites there, and only there. */
export const invitingScope = (inbox: SpaceAt): string =>
  `atproto space:${INBOX}?authority=${inbox.authority}&skey=${inbox.skey}&collection=${INVITE}&action=create&action=update&action=delete`;

/** An invite as `listInvites` shows it (`org.atgrp.internal.defs#inviteView`), before whom it invites is named. */
export const inviteView = (
  group: string,
  invite: Invite
): Record<string, unknown> => ({
  uri: inviteUri(group, invite),
  invitee: invite.invitee,
  createdAt: new Date(invite.createdAt).toISOString(),
  ...(invite.message !== undefined && { message: invite.message }),
  ...(invite.expiresAt !== undefined && {
    expiresAt: new Date(invite.expiresAt).toISOString()
  })
});

const inviteOf = (row: Record<string, SqlStorageValue>): Invite => ({
  seq: integer(row["seq"]),
  invitee: text(row["invitee"]),
  rkey: text(row["rkey"]),
  by: text(row["by_member"]),
  message: row["message"] === null ? undefined : text(row["message"]),
  createdAt: integer(row["created_at"]),
  expiresAt: row["expires_at"] === null ? undefined : integer(row["expires_at"])
});

/** The group's own list of the invites it sent that wait. */
export class Invites {
  readonly #sql: SqlStorage;

  constructor(sql: SqlStorage) {
    this.#sql = sql;
    sql.exec(INVITES_SCHEMA);
  }

  /** The invite to `invitee`, lapsed or not. */
  to(invitee: string): Invite | undefined {
    const [row] = this.#sql
      .exec("SELECT * FROM invite WHERE invitee = ?", invitee)
      .toArray();

    return row === undefined ? undefined : inviteOf(row);
  }

  /** Keeps `invite`, in place of any to the same person. */
  keep(invite: Omit<Invite, "seq">): void {
    this.#sql.exec("DELETE FROM invite WHERE invitee = ?", invite.invitee);
    this.#sql.exec(
      "INSERT INTO invite (invitee, rkey, by_member, message, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)",
      invite.invitee,
      invite.rkey,
      invite.by,
      invite.message ?? null,
      invite.createdAt,
      invite.expiresAt ?? null
    );
  }

  /** Forgets the invite to `invitee`. */
  forget(invitee: string): void {
    this.#sql.exec("DELETE FROM invite WHERE invitee = ?", invitee);
  }

  /** The invites waiting at `now`, newest first, those before the cursor `before` (a `seq`). */
  waiting(before: number | undefined, now: number, limit: number): Invite[] {
    return this.#sql
      .exec(
        "SELECT * FROM invite WHERE (expires_at IS NULL OR expires_at > ?) AND seq < ? ORDER BY seq DESC LIMIT ?",
        now,
        before ?? Number.MAX_SAFE_INTEGER,
        limit
      )
      .toArray()
      .map(inviteOf);
  }

  /** The invites lapsed by `now`, a round at a time. */
  lapsed(now: number, limit: number): Invite[] {
    return this.#sql
      .exec(
        "SELECT * FROM invite WHERE expires_at IS NOT NULL AND expires_at <= ? ORDER BY expires_at LIMIT ?",
        now,
        limit
      )
      .toArray()
      .map(inviteOf);
  }

  /** When the next invite lapses, if one does. */
  nextLapse(): number | undefined {
    const [row] = this.#sql
      .exec("SELECT MIN(expires_at) AS at FROM invite")
      .toArray();
    const at = row?.["at"];

    return typeof at === "number" ? at : undefined;
  }

  /** Forgets every invite: the group is gone. */
  forgetAll(): void {
    this.#sql.exec("DELETE FROM invite");
  }
}
