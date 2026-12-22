/**
 * Why an archive a group arriving brings is refused, where its reader says only that it is no archive: one naming a space with a fragment (`at:space/<did>/<type>/<key>#/x`), which atproto's own readers let through to be refused by name, as the reference PDS and, from v0.15.0, the reference group host refuse it (`space_archive.rs`), and `@atcute/space`'s refuse as they read it.
 */
import { isSpaceRef } from "@atcute/lexicons/syntax";
import { SPACE_META_STAR_LIMITS } from "@atcute/space/meta";
import * as STAR from "@atcute/star";
import { XrpcError } from "./core/xrpc-error";

/** The refusal of `star`, whose reader refused it, if what it names is a space with a fragment: `InvalidSpaceUri`, or, for a repo that isn't `group`'s, `RepoMismatch`, which is asked first. */
export const misnamed = async (
  star: Uint8Array<ArrayBuffer>,
  group: string | undefined
): Promise<XrpcError | undefined> => {
  let header: unknown;

  try {
    header = await STAR.fromStream(
      new Blob([star]).stream(),
      SPACE_META_STAR_LIMITS
    ).meta();
  } catch {
    return undefined;
  }

  if (typeof header !== "object" || header === null) {
    return undefined;
  }

  const space: unknown = Reflect.get(header, "space");
  const repo: unknown = Reflect.get(header, "repo");
  const [named, ...fragment] =
    typeof space === "string" ? space.split("#") : [];

  if (fragment.length === 0 || !isSpaceRef(named)) {
    return undefined;
  }

  return repo !== undefined && repo !== group
    ? new XrpcError(400, "RepoMismatch", `the repo is not ${String(group)}'s`)
    : new XrpcError(400, "InvalidSpaceUri", `not a space: ${String(space)}`);
};
