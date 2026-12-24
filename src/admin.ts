/**
 * What the host's operators, the accounts `HOST_ADMINS` names, may do to a group's account, as a PDS's operator does to an account (`com.atproto.admin.*`): take it down and put it back (`updateSubjectStatus`, or the reference's own `takeDownGroup` and `restoreGroup`, from v0.16.0), and read whether it is (`getSubjectStatus`). So the group account, like any account, stays subject to takedowns from the wider network: whoever acts for it asks the host's operators, as they would ask a PDS's. They call by their own service auth, or the console's cookie, as the reference's operators read its logs and stats (`admin.rs`); a PDS takes its admin password, or its moderation service's service auth, instead.
 *
 * Only an account is taken down here. A record's content in the group's spaces is the group's own `!takedown` labels' to take out. A group is switched off (`deactivated`) by its own stewards, as it moves to another host (`src/migration.ts`), not by the host's operators; a takedown and being switched off are kept apart, so lifting one never lifts the other.
 */
import { checked, type Sent } from "./lexicons";
import { groupAt, signedIn, text, type Asking } from "./membership";
import { groupObject, hostObject } from "./objects";
import { answered } from "./xrpc";
import { invalid, XrpcError } from "./core/xrpc-error";

const ADMIN = "com.atproto.admin";

/** The subject of an account, as atproto's admin methods name one. */
const REPO_REF = `${ADMIN}.defs#repoRef`;

/** A takedown, or an account switched off, as atproto's admin methods say one: applied or not, and by what. */
interface StatusAttr {
  readonly applied: boolean;
  readonly ref?: string;
}

/** The caller of `lxm`, refused unless they are one of the host's operators. */
export const operator = async (
  asking: Asking,
  lxm: string
): Promise<string> => {
  const me = await signedIn(asking, lxm);

  if (!asking.config.hostAdmins.includes(me)) {
    throw new XrpcError(
      403,
      "Forbidden",
      "only this host's operators may do this"
    );
  }

  return me;
};

/** The group `did` is, here and not deleted, taken down or not; `NotFound` otherwise, as a PDS answers of a subject it doesn't hold. */
const groupHere = async (asking: Asking, did: string): Promise<void> => {
  const found = await hostObject(asking.env).find(did);

  if (found?.did !== did) {
    throw new XrpcError(400, "NotFound", "subject not found");
  }
};

/** A group's account as the subject of an admin method. */
const subjectOf = (did: string): Record<string, unknown> => ({
  $type: REPO_REF,
  did
});

/**
 * Takes a group down, or puts it back, for one of the host's operators: its status and the firehose say so, it answers no read of its repo or its spaces and makes no write while it is, and the sessions acting as it end. A takedown with no `ref` is named by when it was applied, as a PDS names one.
 */
export const updateSubjectStatus = async (
  asking: Asking,
  sent: Sent
): Promise<Record<string, unknown>> => {
  const lxm = `${ADMIN}.updateSubjectStatus`;

  await operator(asking, lxm);
  const body = checked(lxm, sent);

  // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- its lexicon has checked it
  const asked = body as {
    subject: { $type?: string; did?: string };
    takedown?: StatusAttr;
    deactivated?: StatusAttr;
  };
  const did = asked.subject.did;

  if (asked.subject.$type !== REPO_REF || did === undefined) {
    throw invalid(
      "only a group's account is taken down here: content in its spaces is its own labels' to take down"
    );
  }

  if (asked.deactivated !== undefined) {
    throw invalid("a group is not switched off by this host's operators");
  }

  await groupHere(asking, did);

  const group = groupObject(asking.env, did);
  const { takedown } = asked;
  const now =
    takedown === undefined
      ? await answered(group.subjectStatus())
      : await answered(
          group.takedown(
            takedown.applied
              ? (takedown.ref ?? new Date().toISOString())
              : undefined
          )
        );

  return { subject: subjectOf(did), takedown: now };
};

/** Takes a group down, for one of the host's operators, as `updateSubjectStatus` does, by the reference's own method: one down already stays as it was taken down. */
export const takeDownGroup = async (
  asking: Asking,
  sent: Sent
): Promise<Record<string, never>> => {
  const lxm = "org.atgrp.internal.takeDownGroup";

  await operator(asking, lxm);

  const body = checked(lxm, sent);
  const { did } = await groupAt(asking.env, String(text(body, "group")));
  const group = groupObject(asking.env, did);

  if (!(await answered(group.subjectStatus())).applied) {
    await answered(group.takedown(new Date().toISOString()));
  }

  return {};
};

/** Brings back a group taken down, for one of the host's operators, by the reference's own method: as it was, so still switched off if it was; and one not down, left as it is. */
export const restoreGroup = async (
  asking: Asking,
  sent: Sent
): Promise<Record<string, never>> => {
  const lxm = "org.atgrp.internal.restoreGroup";

  await operator(asking, lxm);

  const body = checked(lxm, sent);
  const { did } = await groupAt(asking.env, String(text(body, "group")));

  await answered(groupObject(asking.env, did).takedown(undefined));

  return {};
};

/** Whether a group is taken down, and switched off, for one of the host's operators. Of an account alone, as only one is taken down here. */
export const getSubjectStatus = async (
  asking: Asking,
  sent: Sent<Record<string, unknown>>
): Promise<Record<string, unknown>> => {
  await operator(asking, `${ADMIN}.getSubjectStatus`);
  const params = sent();

  const did = params["did"];

  if (
    typeof did !== "string" ||
    params["uri"] !== undefined ||
    params["blob"] !== undefined
  ) {
    throw invalid("only a group's account, by its did, is taken down here");
  }

  await groupHere(asking, did);

  const group = groupObject(asking.env, did);

  return {
    subject: subjectOf(did),
    takedown: await answered(group.subjectStatus()),
    deactivated: { applied: await group.isDeactivated() }
  };
};
