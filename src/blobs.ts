/**
 * Where a group's blobs are kept in R2 (`BLOBS`), once the routes that upload and read them arrive: under the group's DID, so its blobs are listed and deleted together, by prefix.
 *
 * The layout is Cirrus's (`packages/pds/src/repo/blobs.ts`, https://github.com/ascorbic/cirrus, MIT, © Matt Kane): an upload lands under `staged/`, served by nothing, until a record first references it, when it is copied to its own key, which `com.atproto.sync.getBlob` serves.
 */

/** An upload no record references yet. */
export const stagedBlobKey = (did: string, cid: string): string =>
  `${did}/staged/${cid}`;

/** A blob a record references. */
export const blobKey = (did: string, cid: string): string => `${did}/${cid}`;
