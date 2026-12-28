import * as valicon from "@saeris/valicon";
import * as v from "valibot";

/** What a build of the host is known by, as `_health` answers it. */
export interface Release {
  readonly version: string;
  /** The commit the project it was built in was at, where that has git. */
  readonly commit: string | null;
  /** The build's own stamp, which no other build has. */
  readonly build: string | null;
  /** The generation of what it stores (`src/storage.ts`). */
  readonly storage: number;
}

/** What a host says of itself, to anyone. */
export interface HostSays extends Release {
  readonly did: string;
  /** The key its DID document names, as a `did:key`. */
  readonly signingKey: string;
}

/** How long one request may take. */
export const REQUEST_MS = 10_000;

const did = v.pipe(v.string(), valicon.did());
const health = v.object({
  version: v.string(),
  commit: v.nullable(v.string()),
  build: v.nullable(v.string()),
  // A host from before it said so is of the first.
  storage: v.optional(v.pipe(v.number(), v.integer(), v.minValue(1)), 1)
});
const server = v.object({ did });
const document = v.object({
  id: did,
  verificationMethod: v.looseTuple([
    v.object({ publicKeyMultibase: v.string() })
  ])
});

const ask = async <const Schema extends v.GenericSchema>(
  url: URL,
  schema: Schema,
  fetcher: typeof fetch
): Promise<v.InferOutput<Schema>> => {
  const response = await fetcher(url, {
    signal: AbortSignal.timeout(REQUEST_MS)
  });

  if (!response.ok) {
    await response.body?.cancel();

    throw new Error(`${url.href} answered ${String(response.status)}`);
  }

  const parsed = v.safeParse(schema, await response.json());

  if (!parsed.success) {
    throw new Error(`${url.href} answered something else than a host does`);
  }

  return parsed.output;
};

/** Asks the host at `url` what it runs and who it is, by its DID document and by `describeServer`, which must agree. */
export const askHost = async (
  url: string,
  fetcher: typeof fetch
): Promise<HostSays> => {
  const [release, { id, verificationMethod }, described] = await Promise.all([
    ask(new URL("/xrpc/_health", url), health, fetcher),
    ask(new URL("/.well-known/did.json", url), document, fetcher),
    ask(
      new URL("/xrpc/com.atproto.server.describeServer", url),
      server,
      fetcher
    )
  ]);

  if (described.did !== id) {
    throw new Error(
      `${url} is ${id} by its DID document, and ${described.did} by describeServer`
    );
  }

  return {
    ...release,
    did: id,
    signingKey: `did:key:${verificationMethod[0].publicKeyMultibase}`
  };
};
