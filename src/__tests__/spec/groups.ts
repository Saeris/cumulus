/**
 * What the conformance tests ask of the host in its sandbox (`../sandbox.ts`): a group made as its founder's app makes one, a method read as anyone reads it, people joining and writing in its spaces from their own PDSes, a member's app writing as the group with a group token (`../as-group.ts`), and a group's spaces read as any reader reads them, with `@atproto/lex-space`'s own `SpaceReader` and a delegation from the reader's own PDS.
 */
import type { DidDocument } from "@atcute/identity";
import { l } from "@atproto/lex-schema";
import { SpaceReader } from "@atproto/lex-space";
import {
  membersSpace,
  writeAsGroup as stewardWrites,
  type Account
} from "@saeris/terrarium";
import { asGroup, groupToken } from "../as-group";
import {
  createGroup,
  hostClient,
  serviceAuth,
  type HostReach
} from "../sandbox";

export interface Group {
  readonly did: string;
  readonly handle: string;
}

/** A group at `label` under the host's handle domain, made by `founder` (an account's name in the sandbox). */
export const makeGroup = async (
  sandbox: HostReach,
  founder: string,
  label: string,
  input: Record<string, unknown> = {}
): Promise<Group> => {
  const account = sandbox.accounts[founder];

  if (account === undefined) {
    throw new Error(`the sandbox has no ${founder}`);
  }

  const handle = `${label}${sandbox.handleDomain}`;
  const response = await createGroup(sandbox, account, {
    handle,
    displayName: label,
    ...input
  });

  if (!response.ok) {
    throw new Error(`no group ${handle}: ${await response.text()}`);
  }

  const { did } = await response.json<{ did: string }>();

  return { did, handle: handle.toLowerCase() };
};

/** A query to the host, as anyone asks it. */
export const query = async (
  sandbox: HostReach,
  nsid: string,
  params: Record<string, string> = {}
): Promise<Response> =>
  sandbox.fetch(`/xrpc/${nsid}?${new URLSearchParams(params).toString()}`);

/** `did`'s document, as the sandbox's PLC directory serves it. */
export const didDocument = async (
  sandbox: HostReach,
  did: string
): Promise<DidDocument> =>
  (
    await sandbox.terrarium.fetch(new Request(`https://plc.directory/${did}`))
  ).json<DidDocument>();

// â”€â”€ A group's spaces, by URI â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

export const spaceOf = (did: string, type: string, skey = "self"): string =>
  `at:space/${did}/${type}/${skey}`;
export const metaOf = (did: string): string => spaceOf(did, "org.atgrp.meta");
/** Terrarium's `membersSpace`. */
export const membersOf = membersSpace;

// â”€â”€ People, as themselves â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

/** An answer: its status, and its body as JSON (`{}` for none). */
export interface Answer {
  readonly status: number;
  readonly body: Record<string, unknown>;
}

const answerOf = async (response: Response): Promise<Answer> => {
  const text = await response.text();

  return {
    status: response.status,
    // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- an XRPC answer's JSON body
    body: text === "" ? {} : (JSON.parse(text) as Record<string, unknown>)
  };
};

/** A session at `person`'s own PDS, signed in with their password. */
export const session = async (
  sandbox: HostReach,
  person: Account
): Promise<string> => {
  const response = await sandbox.terrarium.fetch(
    new Request(`${person.endpoint}/xrpc/com.atproto.server.createSession`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        identifier: person.did,
        password: person.password
      })
    })
  );

  return (await response.json<{ accessJwt: string }>()).accessJwt;
};

/** A method of the host's that a person calls as themselves, with service auth from their own PDS: a GET with `params`, or a POST of `body` as JSON. */
export const call = async (
  sandbox: HostReach,
  who: Account,
  lxm: string,
  { params, body }: { params?: Record<string, string>; body?: unknown } = {}
): Promise<Answer> => {
  const authorization = `Bearer ${await serviceAuth(sandbox, who, lxm)}`;

  return answerOf(
    body === undefined
      ? await sandbox.fetch(
          `/xrpc/${lxm}?${new URLSearchParams(params).toString()}`,
          { headers: { authorization } }
        )
      : await sandbox.fetch(`/xrpc/${lxm}`, {
          method: "POST",
          headers: { authorization, "content-type": "application/json" },
          body: JSON.stringify(body)
        })
  );
};

/** `person` asking to join `group`. */
export const requestJoin = async (
  sandbox: HostReach,
  person: Account,
  group: string
): Promise<Answer> =>
  call(sandbox, person, "org.atgrp.requestJoin", { body: { group } });

/** A record of `person`'s own in `space`, written at their own PDS, which tells the space's authority: the PDS's answer. */
export const writeOwn = async (
  sandbox: HostReach,
  person: Account,
  space: string,
  collection: string,
  rkey: string,
  record: Record<string, unknown>
): Promise<Answer> =>
  answerOf(
    await sandbox.terrarium.fetch(
      new Request(`${person.endpoint}/xrpc/com.atproto.space.putRecord`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${await session(sandbox, person)}`
        },
        body: JSON.stringify({
          repo: person.did,
          space,
          collection,
          rkey,
          record: { $type: collection, ...record }
        })
      })
    )
  );

/** `person`'s confirmation of their membership of `group`, written by their own PDS in its members space. */
export const confirm = async (
  sandbox: HostReach,
  person: Account,
  group: string
): Promise<Answer> =>
  writeOwn(
    sandbox,
    person,
    membersOf(group),
    "org.atgrp.confirmation",
    "self",
    { createdAt: new Date().toISOString() }
  );

// â”€â”€ Writing as the group â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

export type Token = Awaited<ReturnType<typeof groupToken>>;

/** A write of `applyWrites`, as its lexicon has one. */
export const create = (
  collection: string,
  rkey: string,
  value: Record<string, unknown>
): Record<string, unknown> => ({
  $type: "com.atproto.space.applyWrites#create",
  collection,
  rkey,
  value: { $type: collection, ...value }
});

export const update = (
  collection: string,
  rkey: string,
  value: Record<string, unknown>
): Record<string, unknown> => ({
  ...create(collection, rkey, value),
  $type: "com.atproto.space.applyWrites#update"
});

export const remove = (
  collection: string,
  rkey: string
): Record<string, unknown> => ({
  $type: "com.atproto.space.applyWrites#delete",
  collection,
  rkey
});

/** A membership, as the group writes one. */
export const membership = (
  roles: readonly string[]
): Record<string, unknown> => ({
  roles: [...roles],
  createdAt: new Date().toISOString()
});

/** `writes` to the group's repo in `space`, with `token`: the answer. */
export const writeAsGroup = async (
  sandbox: HostReach,
  token: Token,
  group: string,
  space: string,
  writes: readonly Record<string, unknown>[]
): Promise<Answer> =>
  asGroup(sandbox, token, "com.atproto.space.applyWrites", {
    body: { repo: group, space, writes }
  });

/** `writes` in `group`'s `space` with a token `who` buys for it then: the answer, or the refusal of the token itself. */
export const writeAs = async (
  sandbox: HostReach,
  who: Account,
  group: string,
  space: string,
  writes: readonly Record<string, unknown>[]
): Promise<Answer> => {
  let token: Token;

  try {
    token = await groupToken(sandbox, who, group, space);
  } catch (cause) {
    return { status: 403, body: { error: "NoToken", message: String(cause) } };
  }

  return writeAsGroup(sandbox, token, group, space, writes);
};

/** `people`, who are asked to ask to join `group`, admitted by `steward` with `roles`. */
export const admit = async (
  sandbox: HostReach,
  steward: Account,
  group: string,
  people: readonly Account[],
  roles: readonly string[] = ["member"]
): Promise<void> => {
  for (const person of people) {
    // oxlint-disable-next-line eslint/no-await-in-loop -- each asks in turn
    await requestJoin(sandbox, person, group);
  }

  // As Terrarium's `writeAsGroup` writes as the group, which throws with the host's refusal.
  await stewardWrites(
    hostClient(sandbox),
    steward,
    group,
    membersOf(group),
    people.map((person) => ({
      action: "create",
      collection: "org.atgrp.membership",
      rkey: person.did,
      value: { $type: "org.atgrp.membership", ...membership(roles) }
    }))
  );
};

/** `createSpace`, `updateSpace` or `deleteSpace` of the space `space`, as the group, with a token `who` buys for it. */
export const manage = async (
  sandbox: HostReach,
  who: Account,
  group: string,
  space: string,
  nsid:
    | "com.atproto.space.createSpace"
    | "com.atproto.space.updateSpace"
    | "com.atproto.space.deleteSpace",
  body: Record<string, unknown>
): Promise<Answer> => {
  let token: Token;

  try {
    token = await groupToken(sandbox, who, group, space);
  } catch (cause) {
    return { status: 403, body: { error: "NoToken", message: String(cause) } };
  }

  return asGroup(sandbox, token, nsid, { body });
};

// â”€â”€ Moderation â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

export const LABEL = "com.atproto.label.record";

/** A label on `uri`, of `val`, as the group writes one now: `create`'s value, `$type` aside. */
export const labelOn = (
  uri: string,
  val: string,
  extra: Record<string, unknown> = {}
): Record<string, unknown> => ({
  uri,
  val,
  cts: new Date().toISOString(),
  ...extra
});

/** A record of `author`'s in the space at `space`, by its URI. */
export const recordIn = (
  space: string,
  author: string,
  collection: string,
  rkey: string
): string => `${space}/${author}/${collection}/${rkey}`;

// â”€â”€ Invites â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

/** `person`'s inbox, where groups write their invites to them. */
export const inboxOf = (did: string): string => spaceOf(did, "org.atgrp.inbox");

/** `person`'s inbox, made by their app at their own PDS as the spec has it: under the baseline `com.atproto.memberspace.policy`, with `publicWrite` and no members. Of `spaceType`, for an inbox of another kind than for invites. The PDS's answer. */
export const makeInbox = async (
  sandbox: HostReach,
  person: Account,
  spaceType = "org.atgrp.inbox"
): Promise<Answer> =>
  answerOf(
    await sandbox.terrarium.fetch(
      new Request(`${person.endpoint}/xrpc/com.atproto.space.createSpace`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${await session(sandbox, person)}`
        },
        body: JSON.stringify({
          spaceType,
          skey: "self",
          policy: {
            $type: "com.atproto.memberspace.policy",
            publicWrite: true
          }
        })
      })
    )
  );

/** An invite as the group writes one, now, with `extra` beside its date. */
export const inviteRecord = (
  extra: Record<string, unknown> = {}
): Record<string, unknown> => ({
  $type: "org.atgrp.invite",
  createdAt: new Date().toISOString(),
  ...extra
});

/** `steward`'s app inviting `invitee` to `group`: a group token for the invitee's inbox, and `com.atproto.space.createRecord` there as the group. The answer, or the refusal of the token itself. */
export const invite = async (
  sandbox: HostReach,
  steward: Account,
  group: string,
  invitee: string,
  record: Record<string, unknown> = inviteRecord()
): Promise<Answer> => {
  const inbox = inboxOf(invitee);
  let token: Token;

  try {
    token = await groupToken(sandbox, steward, group, inbox);
  } catch (cause) {
    return { status: 403, body: { error: "NoToken", message: String(cause) } };
  }

  return asGroup(sandbox, token, "com.atproto.space.createRecord", {
    body: {
      repo: group,
      space: inbox,
      collection: "org.atgrp.invite",
      record
    }
  });
};

/** `steward`'s app taking the group's invite at `uri` back: `com.atproto.space.deleteRecord` as the group, in the invitee's inbox. */
export const uninvite = async (
  sandbox: HostReach,
  steward: Account,
  group: string,
  uri: string
): Promise<Answer> => {
  const [inbox = "", rkey = ""] = [
    uri.split(`/${group}/`)[0],
    uri.split("/").pop()
  ];
  const token = await groupToken(sandbox, steward, group, inbox);

  return asGroup(sandbox, token, "com.atproto.space.deleteRecord", {
    body: { repo: group, space: inbox, collection: "org.atgrp.invite", rkey }
  });
};

/** `person` asking to join `group`, naming the invite at `uri` if given. */
export const redeem = async (
  sandbox: HostReach,
  person: Account,
  group: string,
  uri?: string
): Promise<Answer> =>
  call(sandbox, person, "org.atgrp.requestJoin", {
    body: { group, ...(uri !== undefined && { invite: uri }) }
  });

// â”€â”€ Reading a group's spaces as any reader does â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

/** Every collection the conformance tests read in a group's spaces, and the experiment's tests in inboxes (`../group-inboxes.spec.ts`), of any shape: the host's records are checked against the spec's lexicons, not here. */
const COLLECTIONS = [
  "org.atgrp.about",
  "org.atgrp.config",
  "org.atgrp.membership",
  "org.atgrp.confirmation",
  "org.atgrp.role",
  "org.atgrp.rule",
  "org.atgrp.labeler",
  "org.atgrp.space",
  "com.atproto.space.policy",
  "com.atproto.label.record",
  "org.atgrp.invite",
  "com.example.forum.post",
  "com.example.forum.settings",
  "com.example.forum.pin",
  "com.example.calendar.request",
  "com.example.calendar.answer",
  "com.example.calendar.decline"
] as const;

const records = COLLECTIONS.map((collection) =>
  l.record("any", collection, l.object({}))
);

type Nsid = `${string}.${string}.${string}`;
type Did = `did:${string}:${string}`;

/** A reader of the space at `uri`, signed in by `delegation` (anyone, signed out, without one), or reading with whatever credential `credentials` gives it. */
export const reader = (
  sandbox: HostReach,
  uri: string,
  delegation?: (space: { toString(): string }) => Promise<string>,
  credentials?: SpaceReader.Options["credentialProvider"]
): SpaceReader =>
  SpaceReader.openSpace(
    // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- the space's type, as its URI names it
    l.space("any", uri.split("/")[2] as Nsid, records),
    // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- a space's URI
    uri as `at:space/${Did}/${Nsid}/${string}`,
    {
      fetch: async (input, init) =>
        sandbox.terrarium.fetch(
          input instanceof Request && init === undefined
            ? input
            : new Request(input, init)
        ),
      ...(delegation !== undefined && { delegationTokenProvider: delegation }),
      ...(credentials !== undefined && { credentialProvider: credentials })
    }
  );

/** Delegation tokens from `person`'s own PDS, for whatever space a reader asks. */
export const fromPds =
  (sandbox: HostReach, person: Account) =>
  async (space: { toString(): string }): Promise<string> => {
    const response = await sandbox.terrarium.fetch(
      new Request(
        `${person.endpoint}/xrpc/com.atproto.space.getDelegationToken?space=${encodeURIComponent(space.toString())}`,
        {
          headers: {
            authorization: `Bearer ${await session(sandbox, person)}`
          }
        }
      )
    );

    if (!response.ok) {
      throw new Error(
        `no delegation from ${person.handle}'s PDS: ${await response.text()}`
      );
    }

    return (await response.json<{ token: string }>()).token;
  };

/** The space at `uri` read by `person`, with a delegation from their own PDS; by anyone, signed out, if `person` is left out. */
export const readerFor = (
  sandbox: HostReach,
  uri: string,
  person?: Account
): SpaceReader =>
  reader(
    sandbox,
    uri,
    person === undefined ? undefined : fromPds(sandbox, person)
  );

/** The error a reader's request was refused with. */
const refusal = (cause: unknown): string => {
  const error: unknown =
    typeof cause === "object" && cause !== null
      ? Reflect.get(cause, "error")
      : undefined;

  return typeof error === "string" ? error : String(cause);
};

/** Whether `person` (anyone, signed out, if left out) is given a credential to read the space at `uri`: `true`, or the error the host refused them with. */
export const mayRead = async (
  sandbox: HostReach,
  uri: string,
  person?: Account
): Promise<true | string> => {
  try {
    await readerFor(sandbox, uri, person).authorize();

    return true;
  } catch (cause) {
    return refusal(cause);
  }
};

/** The group's own record at `collection/rkey` in the space at `uri`, as `person` reads it with a credential, checked against the group's MAC: its value, or `undefined` if there is none. */
export const readRecord = async (
  sandbox: HostReach,
  uri: string,
  group: string,
  collection: string,
  rkey: string,
  person?: Account
): Promise<Record<string, unknown> | undefined> => {
  try {
    const { body } = await readerFor(sandbox, uri, person).getRecord(
      // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- an NSID
      collection as Nsid,
      rkey,
      // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- a DID
      { repo: group as Did }
    );

    return body.value;
  } catch (cause) {
    if (refusal(cause) === "RecordNotFound") {
      return undefined;
    }

    throw cause;
  }
};

/** Every record of `repo` in the space at `uri`, as `person` reads them with a credential, by `collection/rkey`. */
export const readRepo = async (
  sandbox: HostReach,
  uri: string,
  repo: string,
  person?: Account
): Promise<Map<string, Record<string, unknown>>> => {
  const found = new Map<string, Record<string, unknown>>();

  for await (const record of readerFor(sandbox, uri, person).records({
    // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- a DID
    repo: repo as Did
  })) {
    found.set(`${record.collection}/${record.rkey}`, { ...record.value });
  }

  return found;
};

/** The repos in the writer set of the space at `uri` now, as `person` lists it with a credential. */
export const writers = async (
  sandbox: HostReach,
  uri: string,
  person: Account
): Promise<string[]> => {
  const now = new Map<string, boolean>();

  for await (const writer of readerFor(sandbox, uri, person).writers()) {
    now.set(writer.repo, writer.$type === "com.atproto.space.defs#repoWrite");
  }

  return [...now].filter(([, written]) => written).map(([repo]) => repo);
};

/** Waits up to five seconds for `check` to hold: what a PDS tells the host it tells in its own time. */
export const eventually = async (
  check: () => Promise<boolean>
): Promise<boolean> => {
  for (let tries = 0; tries < 50; tries++) {
    // oxlint-disable-next-line eslint/no-await-in-loop -- asked again until it holds
    if (await check()) {
      return true;
    }

    // oxlint-disable-next-line eslint/no-await-in-loop -- a pause between askings
    await new Promise((resolve) => {
      setTimeout(resolve, 100);
    });
  }

  return false;
};
