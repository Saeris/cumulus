/**
 * A group's spaces read as any reader reads them, for the conformance tests and the host's own: with `@atproto/lex-space`'s own `SpaceReader` and a delegation from the reader's own PDS, or whatever credential a test gives it.
 */
import { l } from "@atproto/lex-schema";
import { SpaceReader } from "@atproto/lex-space";
import type { Account } from "@saeris/terrarium";
import type { HostReach } from "../sandbox";
import { session } from "./groups";

/** Every collection the conformance tests read in a group's spaces, and the tests of spaces under atproto's own policies (`../space-policies.spec.ts`), of any shape: the host's records are checked against the spec's lexicons, not here. */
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
  "com.example.calendar.answer"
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
