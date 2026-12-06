/**
 * A group's pictures for a page to draw, at `/img/<did>/<cid>`, as the reference group host serves them (`blobs.rs`): its console draws every group's avatar from here, and reads the avatar back from here to save a group's profile whole, its about record written again with the picture as this answers it. The reference's own route, not the spec's: a client that follows the spec reads a group's files with `com.atproto.sync.getBlob` or a space credential, and never asks here.
 *
 * Who asks is who the console's cookie names, or nobody, as the reference reads it: an image needs no `Authorization`. A file is served to whoever may see a record of the group's that references it (`GroupDO.seenFile`), and only an image; anything else, a group taken down or switched off among it, is `404` with nothing more, as the reference refuses. Bytes as they were uploaded, of the type they were uploaded as, never sniffed or run as a page, and kept by the browser alone, as a CID's bytes never change.
 */
import { blobKey } from "./blobs";
import type { Config, Env } from "./config";
import { consoleCaller } from "./console";
import { groupObject, hostObject } from "./objects";

/** The kinds of image a page is given, as the reference's `IMAGES`. */
const IMAGES: readonly string[] = [
  "image/png",
  "image/jpeg",
  "image/webp",
  "image/gif",
  "image/avif"
];

/** `did`'s image `cid`, for whoever the request's cookie names: nothing for anyone who may not see it. */
export const image = async (
  env: Env,
  config: Config,
  headers: Headers,
  did: string,
  cid: string
): Promise<Response> => {
  const found = await hostObject(env).find(did);
  const held =
    found?.did === did && found.status === "active"
      ? await groupObject(env, did).seenFile(
          await consoleCaller(env, config, headers),
          cid
        )
      : undefined;
  const file =
    held === undefined || !IMAGES.includes(held.mimeType)
      ? null
      : await env.BLOBS.get(blobKey(did, held.cid));

  if (held === undefined || file === null) {
    return new Response(null, { status: 404 });
  }

  return new Response(file.body, {
    headers: {
      "content-type": held.mimeType,
      "content-length": String(held.size),
      "x-content-type-options": "nosniff",
      "content-security-policy": "default-src 'none'; sandbox",
      "cache-control": "private, max-age=31536000, immutable"
    }
  });
};
