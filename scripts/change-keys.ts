/**
 * Changes a host's keys, by the kind of key named first. docs/keys.md says when each is done, and what it ends.
 *
 * `groups` gives every group whose keys were made before a time new ones, or only says how they stand (`--check`), page by page until there are no more (`test.cumulus.changeGroupKeys`):
 *
 *     OPERATOR_PDS=https://pds.example OPERATOR=me.example OPERATOR_PASSWORD=… node scripts/change-keys.ts groups https://groups.example --before 2026-12-26T12:00:00Z [--group did:plc:…] [--check]
 *
 * Run by one of the host's operators (`HOST_ADMINS`), who signs in at their own PDS (an app password will do), which signs them service auth for the one method. It may be stopped and run again with the same `--before`: what is done stays done. It exits 1 unless every group's keys were made since, and are those its DID document names.
 */
import { parseArgs } from "node:util";
import type { Operator } from "./group-keys.ts";

const CHANGE_KEYS = "test.cumulus.changeGroupKeys";

/** The states in which there is nothing left to do for a group: `src/change-keys.ts` says what each is. */
const SETTLED: readonly string[] = ["current", "elsewhere", "ended"];

/** A page, as the method answers it: its lexicon is `lexicons/test/cumulus/changeGroupKeys.json`. */
interface Page {
  readonly groups: number;
  readonly states: ReadonlyArray<{ state: string; groups: number }>;
  readonly arriving: readonly string[];
  readonly uncontrolled: readonly string[];
  readonly failed: ReadonlyArray<{ did: string; message: string }>;
  readonly cursor?: string;
}

/** What is asked of the groups: the keys made before `before`, of `group` alone if one is named, changing nothing if `check`. */
export interface Asked {
  readonly before: string;
  readonly group?: string | undefined;
  readonly check: boolean;
}

/** Every page together: `done` when no group is left with keys from before. */
export interface Report {
  readonly before: string;
  readonly groups: number;
  readonly states: Readonly<Record<string, number>>;
  readonly arriving: readonly string[];
  readonly uncontrolled: readonly string[];
  readonly failed: ReadonlyArray<{ did: string; message: string }>;
  readonly done: boolean;
}

/** Asks the method of every group, a page at a time by `ask`. */
export const everyGroup = async (
  ask: (input: Asked & { cursor?: string }) => Promise<Page>,
  asked: Asked
): Promise<Report> => {
  const states: Record<string, number> = {};
  const arriving: string[] = [];
  const uncontrolled: string[] = [];
  const failed: Array<{ did: string; message: string }> = [];
  let groups = 0;
  let page = await ask(asked);

  for (;;) {
    groups += page.groups;
    arriving.push(...page.arriving);
    uncontrolled.push(...page.uncontrolled);
    failed.push(...page.failed);

    for (const { state, groups: count } of page.states) {
      states[state] = (states[state] ?? 0) + count;
    }

    if (page.cursor === undefined) {
      break;
    }

    // oxlint-disable-next-line eslint/no-await-in-loop -- each page after the one before, by its cursor
    page = await ask({ ...asked, cursor: page.cursor });
  }

  return {
    before: asked.before,
    groups,
    states,
    arriving,
    uncontrolled,
    failed,
    done:
      failed.length === 0 &&
      Object.keys(states).every((state) => SETTLED.includes(state))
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

const USAGE =
  "usage: node scripts/change-keys.ts groups <host> --before <datetime> [--group <did>] [--check]";

/** What each kind of key's arguments run: its report, and whether it is done. */
const COMMANDS: Readonly<
  Record<
    string,
    (
      args: readonly string[],
      operator: Operator
    ) => Promise<{ readonly done: boolean }>
  >
> = {
  async groups(args, operator) {
    const {
      positionals: [host = "", ...rest],
      values: { before = "", group, check = false }
    } = parseArgs({
      args: [...args],
      allowPositionals: true,
      options: {
        before: { type: "string" },
        group: { type: "string" },
        check: { type: "boolean" }
      }
    });

    if (!URL.canParse(host) || before === "" || rest.length > 0) {
      throw new Error(USAGE);
    }

    return changeGroups(host, { before, group, check }, operator);
  }
};

if (import.meta.main) {
  const [kind = "", ...args] = process.argv.slice(2);
  const {
    OPERATOR_PDS: pds = "",
    OPERATOR: identifier = "",
    OPERATOR_PASSWORD: password = ""
  } = process.env;
  const command = COMMANDS[kind];

  if (command === undefined) {
    throw new Error(USAGE);
  }

  if (pds === "" || identifier === "" || password === "") {
    throw new Error("OPERATOR_PDS, OPERATOR and OPERATOR_PASSWORD are needed");
  }

  const report = await command(args, { pds, identifier, password });

  process.stdout.write(`${JSON.stringify(report, undefined, 2)}\n`);
  process.exitCode = report.done ? 0 : 1;
}
