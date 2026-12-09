/**
 * What the group's moderation queue may hold, apart from the queue itself (`src/moderation.ts`): a subject of the group's, and a moderator's tag.
 */
import { isDid, isNsid, isRecordKey } from "@atcute/lexicons/syntax";
import { spaceUri } from "./rbac";

/** What a subject is: an account, or a record in one of the group's spaces, by its author. */
export type Subject =
  | { readonly kind: "account"; readonly did: string }
  | {
      readonly kind: "record";
      readonly space: string;
      readonly author: string;
      readonly collection: string;
      readonly rkey: string;
    };

/**
 * `uri` as a subject of `group`'s: an account's DID, or a record's URI in one of the group's spaces, `at:space/<group>/<type>/<skey>/<author>/<collection>/<rkey>`, each part what it says. Anything else, a record in another authority's space or in a public repo among them, is none.
 */
export const subjectOf = (group: string, uri: string): Subject | undefined => {
  if (isDid(uri)) {
    return { kind: "account", did: uri };
  }

  if (!uri.startsWith("at:space/")) {
    return undefined;
  }

  const parts = uri.slice("at:space/".length).split("/");
  const [authority, type, skey, author, collection, rkey] = parts;

  if (
    parts.length !== 6 ||
    authority !== group ||
    type === undefined ||
    !isNsid(type) ||
    skey === undefined ||
    !isRecordKey(skey) ||
    author === undefined ||
    !isDid(author) ||
    collection === undefined ||
    !isNsid(collection) ||
    rkey === undefined ||
    !isRecordKey(rkey)
  ) {
    return undefined;
  }

  return {
    kind: "record",
    space: spaceUri(authority, type, skey),
    author,
    collection,
    rkey
  };
};

/** The account a subject is, or whose record it is. */
export const accountOf = (subject: Subject): string =>
  subject.kind === "account" ? subject.did : subject.author;

/** A tag a moderator gives a subject: label value syntax, lowercase letters and hyphens. */
export const isTag = (tag: string): boolean => /^[a-z-]+$/u.test(tag);
