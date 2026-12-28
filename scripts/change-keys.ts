/**
 * What the commands that change a host's keys do (`cumulus.ts`), each a page of groups at a time until there are no more:
 *
 * - `cumulus group-keys change` gives every group whose keys were made before a time new ones, or only says how they stand (`test.cumulus.changeGroupKeys`).
 * - `cumulus rotation-key change` puts the host's rotation key (`PLC_ROTATION_KEY`) in the place of the one before it (`PLC_ROTATION_KEY_PREVIOUS`) in the DID document of every group that lists that still, or only says which list which (`test.cumulus.changeRotationKey`).
 *
 * The operator signs in at their own PDS, which signs them service auth for the one method. Either may be stopped and run again, the first with the same time: what is done stays done.
 */
import type { Operator } from "./group-keys.ts";

const CHANGE_KEYS = "test.cumulus.changeGroupKeys";
const CHANGE_ROTATION = "test.cumulus.changeRotationKey";

/** The states in which there is nothing left to do for a group: `src/change-keys.ts` says what each is. */
const SETTLED: readonly string[] = ["current", "elsewhere", "ended"];

/** A page, as either method answers it, naming each group it can't change as `Uncontrolled`: their lexicons are in `lexicons/test/cumulus/`. */
interface Page<Uncontrolled = string> {
  readonly groups: number;
  readonly states: ReadonlyArray<{ state: string; groups: number }>;
  readonly arriving: readonly string[];
  readonly elsewhere: ReadonlyArray<{ did: string; status: string }>;
  readonly uncontrolled: readonly Uncontrolled[];
  readonly failed: ReadonlyArray<{ did: string; message: string }>;
  readonly cursor?: string;
}

/** What is asked of the groups: the keys made before `before`, of `group` alone if one is named, changing nothing if `check`. */
export interface Asked {
  readonly before: string;
  readonly group?: string | undefined;
  readonly check: boolean;
}

/** Every page together: `done` when there is nothing left for this host to do for any group. That says nothing of those `elsewhere`: whether each was moved there or taken, only its stewards know. */
interface Every<Uncontrolled> {
  readonly groups: number;
  readonly states: Readonly<Record<string, number>>;
  readonly arriving: readonly string[];
  readonly elsewhere: ReadonlyArray<{ did: string; status: string }>;
  readonly uncontrolled: readonly Uncontrolled[];
  readonly failed: ReadonlyArray<{ did: string; message: string }>;
  readonly done: boolean;
}

/** What became of the groups' own keys, those from before `before` changed. */
export interface Report extends Every<string> {
  readonly before: string;
}

/** The host's two rotation keys, as `did:key`s, and which each group's DID document lists. `others` are the groups that list one of the two and a key that is neither. Whose it is only their stewards know, so it says nothing of `done`. */
interface Rotation {
  readonly current: string;
  readonly previous?: string;
}
interface Listing {
  readonly did: string;
  readonly rotationKeys: readonly string[];
}
interface Others {
  readonly others: readonly Listing[];
}
export type RotationPage = Page<Listing> & Rotation & Others;
export type RotationReport = Rotation & Every<Listing> & Others;

/** Every page `ask` answers, each asked by the cursor of the one before. */
const everyPage = async <P extends { readonly cursor?: string }>(
  ask: (cursor?: string) => Promise<P>
): Promise<P[]> => {
  const pages = [await ask()];

  for (
    let cursor = pages[0]?.cursor;
    cursor !== undefined;
    cursor = pages.at(-1)?.cursor
  ) {
    // oxlint-disable-next-line eslint/no-await-in-loop -- each page after the one before, by its cursor
    pages.push(await ask(cursor));
  }

  return pages;
};

const together = <Uncontrolled>(
  pages: ReadonlyArray<Page<Uncontrolled>>
): Every<Uncontrolled> => {
  const states: Record<string, number> = {};
  const failed = pages.flatMap((page) => page.failed);

  for (const { state, groups } of pages.flatMap((page) => page.states)) {
    states[state] = (states[state] ?? 0) + groups;
  }

  return {
    groups: pages.reduce((sum, { groups }) => sum + groups, 0),
    states,
    arriving: pages.flatMap((page) => page.arriving),
    elsewhere: pages.flatMap((page) => page.elsewhere),
    uncontrolled: pages.flatMap((page) => page.uncontrolled),
    failed,
    done:
      failed.length === 0 &&
      Object.keys(states).every((state) => SETTLED.includes(state))
  };
};

/** Asks the method that changes groups' keys of every group, a page at a time by `ask`. */
export const everyGroup = async (
  ask: (input: Asked & { cursor?: string }) => Promise<Page>,
  asked: Asked
): Promise<Report> => ({
  before: asked.before,
  ...together(
    await everyPage(async (cursor) =>
      ask({ ...asked, ...(cursor !== undefined && { cursor }) })
    )
  )
});

/** Asks the method that changes the host's rotation key of every group, a page at a time by `ask`. */
export const everyRotation = async (
  ask: (input: { check: boolean; cursor?: string }) => Promise<RotationPage>,
  check: boolean
): Promise<RotationReport> => {
  const pages = await everyPage(async (cursor) =>
    ask({ check, ...(cursor !== undefined && { cursor }) })
  );
  const { current = "", previous } = pages.at(-1) ?? {};
  const { done, ...every } = together(pages);

  return {
    current,
    ...(previous !== undefined && { previous }),
    ...every,
    others: pages.flatMap((page) => page.others),
    done
  };
};

/** `response`'s JSON, or its refusal thrown. */
const json = async <T>(response: Response): Promise<T> => {
  if (!response.ok) {
    throw new Error(
      `${response.url} answered ${String(response.status)}: ${await response.text()}`
    );
  }

  // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- the method's own answer
  return (await response.json()) as T;
};

/** Calls `lxm` on `host` as `operator`, signed in at their own PDS once, with service auth from it signed anew for each call, as one would lapse before the last of many. */
const signedIn = async (
  host: string,
  { pds, identifier, password }: Operator,
  fetcher: typeof fetch
): Promise<<T>(lxm: string, input: unknown) => Promise<T>> => {
  const { id: aud } = await json<{ id: string }>(
    await fetcher(new URL("/.well-known/did.json", host))
  );
  const { accessJwt } = await json<{ accessJwt: string }>(
    await fetcher(new URL("/xrpc/com.atproto.server.createSession", pds), {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ identifier, password })
    })
  );

  return async <T>(lxm: string, input: unknown) => {
    const { token } = await json<{ token: string }>(
      await fetcher(
        new URL(
          `/xrpc/com.atproto.server.getServiceAuth?${new URLSearchParams({ aud, lxm }).toString()}`,
          pds
        ),
        { headers: { authorization: `Bearer ${accessJwt}` } }
      )
    );

    return json<T>(
      await fetcher(new URL(`/xrpc/${lxm}`, host), {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${token}`
        },
        body: JSON.stringify(input)
      })
    );
  };
};

/** Changes the keys of the groups on `host`, signed in as `operator`. */
export const changeGroups = async (
  host: string,
  asked: Asked,
  operator: Operator,
  fetcher: typeof fetch = fetch
): Promise<Report> => {
  const call = await signedIn(host, operator, fetcher);

  return everyGroup(async (input) => call<Page>(CHANGE_KEYS, input), asked);
};

/** Changes the rotation key of `host` in its groups' DID documents, signed in as `operator`. */
export const changeRotation = async (
  host: string,
  check: boolean,
  operator: Operator,
  fetcher: typeof fetch = fetch
): Promise<RotationReport> => {
  const call = await signedIn(host, operator, fetcher);

  return everyRotation(
    async (input) => call<RotationPage>(CHANGE_ROTATION, input),
    check
  );
};
