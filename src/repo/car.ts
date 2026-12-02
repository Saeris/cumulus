import { writeCarStream } from "@atcute/car";
import * as CID from "@atcute/cid";
import { concat } from "@atcute/uint8array";

/** A CAR file rooted at `root`, of `blocks` in the order given, each once. */
export const writeCar = async (
  root: string,
  blocks: Iterable<readonly [cid: string, bytes: Uint8Array]>
): Promise<Uint8Array<ArrayBuffer>> => {
  const seen = new Set<string>();
  const entries: Array<{ cid: Uint8Array; data: Uint8Array }> = [];

  for (const [cid, data] of blocks) {
    if (!seen.has(cid)) {
      seen.add(cid);
      entries.push({ cid: CID.fromString(cid).bytes, data });
    }
  }

  const chunks: Uint8Array[] = [];

  for await (const chunk of writeCarStream([{ $link: root }], entries)) {
    chunks.push(chunk);
  }

  return concat(chunks);
};
