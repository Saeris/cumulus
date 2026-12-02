/**
 * Other accounts' DID documents, as read.
 *
 * Adapted from Cirrus's `packages/pds/src/did-resolver.ts` (https://github.com/ascorbic/cirrus, MIT, © Matt Kane). Its cache is left out: Cirrus keeps documents in `caches.default`, which always misses on celld, and nothing here reads a document often enough yet to need another home for one.
 */
import type { DidDocument } from "@atcute/identity";
import { getAtprotoHandle } from "@atcute/identity";
import {
  CompositeDidDocumentResolver,
  CompositeHandleResolver,
  DohJsonHandleResolver,
  PlcDidDocumentResolver,
  WebDidDocumentResolver,
  WellKnownHandleResolver
} from "@atcute/identity-resolver";
import type { Did } from "@atcute/lexicons/syntax";
import { isDid, isHandle } from "@atcute/lexicons/syntax";

/** How long a document may take to read before it counts as not found. */
const TIMEOUT_MS = 3000;

/** `fetch` read at call time, not captured when the resolvers are made, so it is the one the Worker has when it asks. */
const fetchNow: typeof fetch = async (input, init) => fetch(input, init);

const isPlcOrWeb = (did: string): did is Did<"plc" | "web"> =>
  isDid(did) && (did.startsWith("did:plc:") || did.startsWith("did:web:"));

/**
 * `did`'s document, from the PLC directory at `plcUrl` or its own host for a `did:web`, or `undefined` where it can't be read, or names another DID.
 */
export const resolveDid = async (
  plcUrl: string,
  did: string
): Promise<DidDocument | undefined> => {
  if (!isPlcOrWeb(did)) {
    return undefined;
  }

  const resolver = new CompositeDidDocumentResolver({
    methods: {
      plc: new PlcDidDocumentResolver({ apiUrl: plcUrl, fetch: fetchNow }),
      web: new WebDidDocumentResolver({ fetch: fetchNow })
    }
  });

  try {
    const doc = await resolver.resolve(did, {
      signal: AbortSignal.timeout(TIMEOUT_MS)
    });

    return doc.id === did ? doc : undefined;
  } catch {
    return undefined;
  }
};

/** Where a handle's `_atproto` TXT record is read, over DNS-over-HTTPS: a Worker has no resolver of its own. */
const DOH_URL = "https://cloudflare-dns.com/dns-query";

/** The DID `handle` names, by its DNS record or its `/.well-known/atproto-did`, whichever answers first; `undefined` where neither does. */
export const resolveHandle = async (
  handle: string
): Promise<string | undefined> => {
  if (!isHandle(handle)) {
    return undefined;
  }

  const resolver = new CompositeHandleResolver({
    methods: {
      dns: new DohJsonHandleResolver({ dohUrl: DOH_URL, fetch: fetchNow }),
      http: new WellKnownHandleResolver({ fetch: fetchNow })
    }
  });

  try {
    return await resolver.resolve(handle, {
      signal: AbortSignal.timeout(TIMEOUT_MS)
    });
  } catch {
    return undefined;
  }
};

/** A person as a view names them: their DID, and the handle their DID document names, when it can be read. */
export const actorView = async (
  plcUrl: string,
  did: string
): Promise<{ did: string; handle?: string }> => {
  const doc = await resolveDid(plcUrl, did);
  const handle = doc === undefined ? undefined : getAtprotoHandle(doc);

  return typeof handle === "string" ? { did, handle } : { did };
};
