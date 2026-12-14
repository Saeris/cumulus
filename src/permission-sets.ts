/**
 * Other apps' permission sets, as an app signing in as a group asks for one (`include:com.example.authFull`), and the types of space an app asks for, as the approval page names them, resolved as atproto publishes lexicons and as the reference host resolves them (`permission_sets.rs`): the `_lexicon` TXT record of the set's authority names a DID, and that DID's repo, at its PDS, holds the lexicon as the record `com.atproto.lexicon.schema/<nsid>`, its proof checked against the DID's key. A Worker has no DNS of its own, so the TXT record is asked over DNS-over-HTTPS.
 *
 * The resolving is `@getcirrus/oauth-provider`'s (`createAtcutePermissionSetResolver`, over `@atcute/lexicon-resolver`). What it resolved, or found missing, is kept in the host's object for a few minutes: not in the Cache API, which always misses on celld.
 */
import { createAtcutePermissionSetResolver } from "@getcirrus/oauth-provider";
import {
  CompositeDidDocumentResolver,
  PlcDidDocumentResolver,
  WebDidDocumentResolver
} from "@atcute/identity-resolver";
import { isNsid, type Nsid } from "@atcute/lexicons/syntax";
import type { Config, Env } from "./config";
import { mainOf } from "./lexicons";
import { hostObject } from "./objects";
import { otherInclude, type OtherSet } from "./core/scopes";

/** Where a lexicon authority's `_lexicon` TXT record is read. */
const DOH_URL = "https://cloudflare-dns.com/dns-query";

/** How long a set resolved, or found missing, is kept before it is resolved again. */
const KEEP_MS = 5 * 60_000;

/** `fetch` read at call time, so it is the one the Worker has when it asks. */
const fetchNow: typeof fetch = async (input, init) => fetch(input, init);

/** The resolver of other apps' lexicons, reading their publishers' DID documents at `config`'s PLC directory. */
const resolverOf = (
  config: Config
): ReturnType<typeof createAtcutePermissionSetResolver> =>
  createAtcutePermissionSetResolver({
    dohUrl: DOH_URL,
    // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- atcute's resolver of a later major, which resolves as the one Cirrus names does
    didDocumentResolver: new CompositeDidDocumentResolver({
      methods: {
        plc: new PlcDidDocumentResolver({
          apiUrl: config.plcUrl,
          fetch: fetchNow
        }),
        web: new WebDidDocumentResolver({ fetch: fetchNow })
      }
    }) as never,
    fetch: fetchNow
  });

/** The set `nsid`'s lexicon's `main`, if it is a permission set that resolves: kept, or resolved now and kept. */
const permissionSet = async (
  env: Env,
  config: Config,
  nsid: string
): Promise<OtherSet | undefined> => {
  const host = hostObject(env);
  const now = Date.now();
  const kept = await host.lexicon(nsid, now - KEEP_MS);

  if (kept !== undefined) {
    // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- a set this host resolved and kept
    return kept === null ? undefined : (JSON.parse(kept) as OtherSet);
  }

  let set: OtherSet | undefined;

  try {
    // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- an NSID, as the include scope that named it was read
    set = (await resolverOf(config).resolve(nsid as Nsid)) ?? undefined;
  } catch (cause) {
    // oxlint-disable-next-line no-console -- said in the log; the set is withheld
    console.info(`no permission set ${nsid}`, cause);
  }

  await host.keepLexicon(
    nsid,
    set === undefined ? null : JSON.stringify(set),
    now
  );

  return set;
};

/** The sets of other apps `requested` asks for that resolve, each by the `include:` scope that asked for it. */
export const permissionSets = async (
  env: Env,
  config: Config,
  requested: readonly string[]
): Promise<Record<string, OtherSet>> => {
  const asked = requested.flatMap((scope) => {
    const include = otherInclude(scope);

    return include === undefined ? [] : [[scope, include.nsid] as const];
  });
  const resolved = await Promise.all(
    asked.map(
      async ([scope, nsid]) =>
        [scope, await permissionSet(env, config, nsid)] as const
    )
  );

  return Object.fromEntries(
    resolved.flatMap(([scope, set]) =>
      set === undefined ? [] : [[scope, set]]
    )
  );
};

/** A type of space as its lexicon declares it, as `org.atgrp.internal.getAuthorization#space` names it: what it is called, and the collections a scope for it that names none writes. */
export interface SpaceDeclaration {
  readonly nsid: string;
  readonly title?: string;
  readonly collections: ReadonlyArray<{ readonly collection: string }>;
}

/** `main`, a lexicon's main def, as a space's declaration, if it is one. */
const declared = (
  nsid: string,
  main: unknown
): SpaceDeclaration | undefined => {
  if (typeof main !== "object" || main === null) {
    return undefined;
  }

  const type: unknown = Reflect.get(main, "type");
  const title: unknown = Reflect.get(main, "title");
  const collections: unknown = Reflect.get(main, "collections");

  return type === "space" && Array.isArray(collections)
    ? {
        nsid,
        ...(typeof title === "string" && { title }),
        collections: collections.flatMap((collection: unknown) =>
          typeof collection === "string" ? [{ collection }] : []
        )
      }
    : undefined;
};

/** The space type `nsid` as its lexicon declares it, this host's own or another app's, resolved now (its publisher's record's proof checked) and not kept, as the approval page asks it once: none unless its lexicon is a space's and resolves, as the reference answers (`space_declaration`, from v0.11.0). */
export const spaceDeclaration = async (
  config: Config,
  nsid: string
): Promise<SpaceDeclaration | undefined> => {
  const own = mainOf(nsid);

  if (own !== undefined) {
    return declared(nsid, own);
  }

  if (!isNsid(nsid)) {
    return undefined;
  }

  try {
    const main = await resolverOf(config).resolveSpaceDeclaration?.(nsid);

    return declared(nsid, main);
  } catch (cause) {
    // oxlint-disable-next-line no-console -- said in the log; the page shows the type's NSID
    console.info(`no space type ${nsid}`, cause);

    return undefined;
  }
};
