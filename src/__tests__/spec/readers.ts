/**
 * A group's spaces read as any reader reads them, for the conformance tests and the host's own: with `@atcute/space-client`'s `SpaceReader` and a delegation from the reader's own PDS, or whatever credential a test gives it. (`../space-reads.spec.ts` reads the same answers with `@atproto/lex-space`'s reader too, so two readers written apart hold the host to the wire.)
 */
import {
  CompositeDidDocumentResolver,
  PlcDidDocumentResolver,
  WebDidDocumentResolver
} from "@atcute/identity-resolver";
import type { Did, Nsid, SpaceRef } from "@atcute/lexicons/syntax";
import {
  XrpcSpaceCredentialResolver,
  type DelegationTokenProvider,
  type SpaceCredential
} from "@atcute/space-client/credentials";
import {
  SpaceReader,
  type SpaceRecordListEntry
} from "@atcute/space-client/reader";
import type { Account } from "@saeris/terrarium";
import type { HostReach } from "../sandbox";
import { session } from "./groups";

/** A reader of the space at `uri`, signed in by `delegation` (anyone, signed out, without one), or reading with whatever credential `credential` gives it, everything it sends going through the sandbox (or whatever stands in for its `fetch`). */
export const reader = (
  sandbox: { readonly terrarium: Pick<HostReach["terrarium"], "fetch"> },
  uri: string,
  delegation?: DelegationTokenProvider,
  credential?: () => Promise<SpaceCredential>
): SpaceReader => {
  const fetch: typeof globalThis.fetch = async (input, init) =>
    sandbox.terrarium.fetch(
      input instanceof Request && init === undefined
        ? input
        : new Request(input, init)
    );
  const didResolver = new CompositeDidDocumentResolver({
    methods: {
      plc: new PlcDidDocumentResolver({ fetch }),
      web: new WebDidDocumentResolver({ fetch })
    }
  });

  return new SpaceReader({
    // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- a space's URI
    space: uri as SpaceRef,
    didResolver,
    fetch,
    credentialResolver:
      credential === undefined
        ? new XrpcSpaceCredentialResolver({
            didResolver,
            fetch,
            ...(delegation !== undefined && {
              delegationTokenProvider: delegation
            })
          })
        : { resolve: credential }
  });
};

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

/** The error a host refused a reader's request with, however the reader carries it: on the response's error, or on the error that is its cause. */
export const refusal = (cause: unknown): string => {
  for (
    let at: unknown = cause;
    typeof at === "object" && at !== null;
    at = Reflect.get(at, "cause")
  ) {
    const error: unknown = Reflect.get(at, "error");

    if (typeof error === "string") {
      return error;
    }
  }

  return String(cause);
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
): Promise<Record<string, unknown> | undefined> =>
  (
    await readerFor(sandbox, uri, person).getRecord(
      // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- a DID
      group as Did,
      // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- an NSID
      collection as Nsid,
      rkey
    )
  )?.value;

/** Every record of `repo` in the space `read` reads, as `listRecords` lists them, page by page. */
export const listAll = async (
  read: SpaceReader,
  repo: string
): Promise<SpaceRecordListEntry[]> => {
  const found: SpaceRecordListEntry[] = [];
  let cursor: string | undefined;

  do {
    // oxlint-disable-next-line eslint/no-await-in-loop -- each page after the one before
    const page = await read.listRecords(
      // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- a DID
      repo as Did,
      cursor === undefined ? {} : { cursor }
    );

    found.push(...page.records);
    // A host answering the same cursor again is at its end.
    cursor = page.cursor === cursor ? undefined : page.cursor;
  } while (cursor !== undefined);

  return found;
};

/** Every record of `repo` in the space at `uri`, as `person` reads them with a credential, by `collection/rkey`. */
export const readRepo = async (
  sandbox: HostReach,
  uri: string,
  repo: string,
  person?: Account
): Promise<Map<string, Record<string, unknown>>> =>
  new Map(
    (await listAll(readerFor(sandbox, uri, person), repo)).map((record) => [
      `${record.collection}/${record.rkey}`,
      { ...record.value }
    ])
  );

/** Every record of every repo in the writer set of the space `read` reads, each repo read whole and checked against its commit's MAC, as JSON. */
export const allRecords = async (
  read: SpaceReader
): Promise<
  { repo: string; collection: string; rkey: string; value: unknown }[]
> => {
  const { writers: set } = await read.getWriterSet();
  const repos = await Promise.all(
    set.map(async ({ repo }) => ({ repo, ...(await read.getRepo(repo)) }))
  );

  return repos.flatMap(({ repo, records }) =>
    records.map(({ collection, rkey, value }) => ({
      repo,
      collection,
      rkey,
      // oxlint-disable-next-line unicorn/prefer-structured-clone -- not a clone: the round trip runs the links' and bytes' `toJSON`, which structuredClone doesn't, and makes JSON
      value: JSON.parse(JSON.stringify(value)) as unknown
    }))
  );
};

/** The repos in the writer set of the space at `uri` now, as `person` lists it with a credential. */
export const writers = async (
  sandbox: HostReach,
  uri: string,
  person: Account
): Promise<string[]> =>
  (await readerFor(sandbox, uri, person).getWriterSet()).writers.map(
    ({ repo }) => repo
  );
