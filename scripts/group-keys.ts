/**
 * Stores every group's private keys on a host as its settings say now, or only says how they are stored (`--check`), page by page until there are no more (`gg.saeris.cumulus.resealGroupKeys`), and says whether the previous key-encryption key is still needed. docs/keys.md says when it is run.
 *
 *     OPERATOR_PDS=https://pds.example OPERATOR=me.example OPERATOR_PASSWORD=… node scripts/group-keys.ts https://groups.example [--check]
 *
 * Run by one of the host's operators (`HOST_ADMINS`), who signs in at their own PDS (an app password will do), which signs them service auth for this one method. It may be stopped and run again: what is done stays done. It exits 1 unless every group's keys were read and are stored as the host's settings say.
 */
const RESEAL = "gg.saeris.cumulus.resealGroupKeys";

/** A page, as the method answers it: its lexicon is `lexicons/gg/saeris/cumulus/resealGroupKeys.json`. */
interface Page {
  readonly storing: string;
  readonly previous?: string;
  readonly groups: number;
  readonly stored: ReadonlyArray<{ under: string; groups: number }>;
  readonly failed: ReadonlyArray<{ did: string; message: string }>;
  readonly cursor?: string;
}

/** Every page together: `done` when every group's keys were read and are stored as the host's settings say. */
export interface Report {
  readonly storing: string;
  readonly previous: string | undefined;
  readonly groups: number;
  readonly stored: Readonly<Record<string, number>>;
  readonly failed: ReadonlyArray<{ did: string; message: string }>;
  readonly done: boolean;
}

/** Asks the method of every group, a page at a time by `ask`, changing nothing if `check`. */
export const everyGroup = async (
  ask: (input: { check: boolean; cursor?: string }) => Promise<Page>,
  check: boolean
): Promise<Report> => {
  const stored: Record<string, number> = {};
  const failed: Array<{ did: string; message: string }> = [];
  let groups = 0;
  let page = await ask({ check });

  for (;;) {
    groups += page.groups;
    failed.push(...page.failed);

    for (const { under, groups: count } of page.stored) {
      stored[under] = (stored[under] ?? 0) + count;
    }

    if (page.cursor === undefined) {
      break;
    }

    // oxlint-disable-next-line eslint/no-await-in-loop -- each page after the one before, by its cursor
    page = await ask({ check, cursor: page.cursor });
  }

  return {
    storing: page.storing,
    previous: page.previous,
    groups,
    stored,
    failed,
    done:
      failed.length === 0 &&
      Object.keys(stored).every((under) => under === page.storing)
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

/** The operator, and their own PDS, which signs them in. */
export interface Operator {
  readonly pds: string;
  readonly identifier: string;
  readonly password: string;
}

/** The operator's service auth for the method at `host`, good for ten minutes, from their own PDS. */
const operatorAuth = async (
  host: string,
  { pds, identifier, password }: Operator,
  fetcher: typeof fetch
): Promise<string> => {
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
  const { token } = await json<{ token: string }>(
    await fetcher(
      new URL(
        `/xrpc/com.atproto.server.getServiceAuth?${new URLSearchParams({
          aud,
          lxm: RESEAL,
          exp: String(Math.floor(Date.now() / 1000) + 600)
        }).toString()}`,
        pds
      ),
      { headers: { authorization: `Bearer ${accessJwt}` } }
    )
  );

  return token;
};

/** Asks the method of every group on `host`, signed in as `operator`. */
export const run = async (
  host: string,
  check: boolean,
  operator: Operator,
  fetcher: typeof fetch = fetch
): Promise<Report> => {
  const token = await operatorAuth(host, operator, fetcher);

  return everyGroup(
    async (input) =>
      json<Page>(
        await fetcher(new URL(`/xrpc/${RESEAL}`, host), {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${token}`
          },
          body: JSON.stringify(input)
        })
      ),
    check
  );
};

if (import.meta.main) {
  const [host = "", flag] = process.argv.slice(2);
  const {
    OPERATOR_PDS: pds = "",
    OPERATOR: identifier = "",
    OPERATOR_PASSWORD: password = ""
  } = process.env;

  if (!URL.canParse(host) || (flag !== undefined && flag !== "--check")) {
    throw new Error("usage: node scripts/group-keys.ts <host> [--check]");
  }

  if (pds === "" || identifier === "" || password === "") {
    throw new Error("OPERATOR_PDS, OPERATOR and OPERATOR_PASSWORD are needed");
  }

  const report = await run(host, flag === "--check", {
    pds,
    identifier,
    password
  });

  process.stdout.write(`${JSON.stringify(report, undefined, 2)}\n`);
  process.exitCode = report.done ? 0 : 1;
}
