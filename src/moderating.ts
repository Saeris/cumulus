/**
 * The `org.atgrp.mod.*` methods, as the reference group host answers them (`moderation.rs`): a person's own (reporting, appealing and reading what the group did to them), by their service auth or the console's cookie, and a moderator's (reading the queue and a subject's history, and changing a subject), by a group account session whose scope holds the method's `rpc:` permission, as the spec has it, or, as the reference adds, a member's own service auth naming the group. Either way the member must hold the action the method asks (`mod.read`, `mod.resolve`), or their roles the method's `rpc:` permission, at that call. The queue itself is the group's object's (`src/moderation.ts`).
 */
import { actorView } from "./did-resolver";
import { checked, type Sent } from "./lexicons";
import { doing, groupAt, signedIn, text, type Asking } from "./membership";
import { groupObject } from "./objects";
import { answered } from "./xrpc";
import { invalid, XrpcError } from "./core/xrpc-error";

const NS = "org.atgrp.mod";

/** A query's text parameter, which its lexicon has checked. */
const textParam = (
  params: Record<string, unknown>,
  key: string
): string | undefined =>
  typeof params[key] === "string" ? params[key] : undefined;

/** A query's page size, which its lexicon has checked: 50 unless asked. */
const limitOf = (params: Record<string, unknown>): number =>
  typeof params["limit"] === "number" ? params["limit"] : 50;

/** The order `sort` asks for among `known`, the first unless it says. */
const sortOf = <T extends string>(
  params: Record<string, unknown>,
  known: readonly [T, ...T[]]
): T => {
  const asked = textParam(params, "sort");

  if (asked === undefined) {
    return known[0];
  }

  const found = known.find((one) => one === asked);

  if (found === undefined) {
    throw invalid(`sort is one of ${known.join(", ")}`);
  }

  return found;
};

const invalidCursor = (): XrpcError =>
  new XrpcError(400, "InvalidCursor", "a cursor this host gave");

/** The event a page of a history starts after, as its cursor names it. */
const afterEvent = (params: Record<string, unknown>): number | undefined => {
  const cursor = textParam(params, "cursor");

  if (cursor === undefined) {
    return undefined;
  }

  const seq = Number.parseInt(cursor, 10);

  if (!Number.isSafeInteger(seq) || String(seq) !== cursor) {
    throw invalidCursor();
  }

  return seq;
};

/** A body's list of strings `key`, which its lexicon has checked. */
const strings = (body: unknown, key: string): string[] => {
  const value: unknown =
    typeof body === "object" && body !== null
      ? Reflect.get(body, key)
      : undefined;

  return Array.isArray(value)
    ? value.filter((item): item is string => typeof item === "string")
    : [];
};

/** The account a subject is, or whose record it is: a record's author, after its space, in its URI. */
const accountIn = (subject: string): string =>
  subject.startsWith("at:space/")
    ? (subject.split("/")[4] ?? subject)
    : subject;

export const submitReport = async (
  asking: Asking,
  sent: Sent
): Promise<unknown> => {
  const lxm = `${NS}.submitReport`;

  const me = await signedIn(asking, lxm);
  const body = checked(lxm, sent);
  const { did } = await groupAt(asking.env, text(body, "group") ?? "");

  return answered(
    groupObject(asking.env, did).report(me, {
      subject: text(body, "subject") ?? "",
      cid: text(body, "cid"),
      reasonType: text(body, "reasonType") ?? "",
      reason: text(body, "reason"),
      rule: text(body, "rule")
    })
  );
};

export const submitAppeal = async (
  asking: Asking,
  sent: Sent
): Promise<unknown> => {
  const lxm = `${NS}.submitAppeal`;

  const me = await signedIn(asking, lxm);
  const body = checked(lxm, sent);
  const { did } = await groupAt(asking.env, text(body, "group") ?? "");

  return answered(
    groupObject(asking.env, did).appeal(me, {
      subject: text(body, "subject") ?? "",
      note: text(body, "note")
    })
  );
};

export const querySelfHistory = async (
  asking: Asking,
  sent: Sent<Record<string, unknown>>
): Promise<unknown> => {
  const me = await signedIn(asking, `${NS}.querySelfHistory`);
  const params = sent();
  const { did } = await groupAt(asking.env, textParam(params, "group") ?? "");

  return answered(
    groupObject(asking.env, did).selfHistory(me, {
      subject: textParam(params, "subject"),
      newest: sortOf(params, ["newest", "oldest"]) === "newest",
      after: afterEvent(params),
      limit: limitOf(params)
    })
  );
};

export const querySubjects = async (
  asking: Asking,
  sent: Sent<Record<string, unknown>>
): Promise<unknown> => {
  const lxm = `${NS}.querySubjects`;
  const { did, me, sent: params } = await doing(asking, "GET", lxm, sent);
  const sort = sortOf(params, ["oldest", "newest", "updated"] as const);
  const cursor = textParam(params, "cursor");
  let after: { at: number; subject: string } | undefined;

  if (cursor !== undefined) {
    const [at = "", ...rest] = cursor.split(":");
    const time = Number.parseInt(at, 10);

    if (!Number.isSafeInteger(time) || String(time) !== at) {
      throw invalidCursor();
    }

    after = { at: time, subject: rest.join(":") };
  }

  // RPC types the page's open records as unknown: it is the page the object answered.
  const page = await answered<{
    subjects: Array<Record<string, unknown>>;
    cursor?: string;
  }>(
    groupObject(asking.env, did).querySubjects(
      me,
      {
        status: textParam(params, "status"),
        tags: Array.isArray(params["tags"]) ? strings(params, "tags") : [],
        sort,
        after,
        limit: limitOf(params)
      },
      asking.config.serviceDid
    )
  );

  return {
    ...page,
    subjects: await Promise.all(
      page.subjects.map(async (subject) => ({
        ...subject,
        actor: await actorView(
          asking.config.plcUrl,
          accountIn(String(subject["subject"]))
        )
      }))
    )
  };
};

export const querySubjectHistory = async (
  asking: Asking,
  sent: Sent<Record<string, unknown>>
): Promise<unknown> => {
  const lxm = `${NS}.querySubjectHistory`;
  const { did, me, sent: params } = await doing(asking, "GET", lxm, sent);
  // RPC types the page's open records as unknown: it is the page the object answered.
  const page = await answered<{
    events: Array<Record<string, unknown>>;
    cursor?: string;
  }>(
    groupObject(asking.env, did).subjectHistory(
      me,
      textParam(params, "subject") ?? "",
      {
        cid: textParam(params, "cid"),
        newest: sortOf(params, ["newest", "oldest"]) === "newest",
        after: afterEvent(params),
        limit: limitOf(params)
      },
      asking.config.serviceDid
    )
  );

  return {
    ...page,
    events: await Promise.all(
      page.events.map(async (event) =>
        typeof event["createdBy"] === "string"
          ? {
              ...event,
              creator: await actorView(asking.config.plcUrl, event["createdBy"])
            }
          : event
      )
    )
  };
};

export const updateSubject = async (
  asking: Asking,
  sent: Sent
): Promise<unknown> => {
  const lxm = `${NS}.updateSubject`;

  const {
    did,
    me,
    sent: body
  } = await doing(asking, "POST", lxm, () => checked(lxm, sent));
  const status = text(body, "status");
  // RPC types the view's open record as unknown: it is the view the object answered.
  const subject = await answered<Record<string, unknown>>(
    groupObject(asking.env, did).updateSubject(
      me,
      {
        subject: text(body, "subject") ?? "",
        cid: text(body, "cid"),
        status: status === "open" || status === "resolved" ? status : undefined,
        note: text(body, "note"),
        addTags: strings(body, "addTags"),
        removeTags: strings(body, "removeTags")
      },
      asking.config.serviceDid
    )
  );

  return {
    ...subject,
    actor: await actorView(
      asking.config.plcUrl,
      accountIn(String(subject["subject"]))
    )
  };
};
