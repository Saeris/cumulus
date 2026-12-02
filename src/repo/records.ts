/**
 * Records as the repo keeps them: JSON in atproto's data model, kept as DRISL (DAG-CBOR) under its CID.
 */
import { decode, encode } from "@atcute/cbor";
import * as CID from "@atcute/cid";
import { isNsid, isRecordKey } from "@atcute/lexicons/syntax";
import { invalid } from "../xrpc";

/** A value as JSON holds it: what a record is as XRPC answers it. */
export type JsonValue =
  | null
  | boolean
  | number
  | string
  | JsonValue[]
  | { [key: string]: JsonValue };

/**
 * A change to one record of a repo. A `put` is whichever of a create or an update the record there makes it, and changes nothing when it puts the record there already.
 */
export type Write =
  | {
      readonly action: "create" | "update" | "put";
      readonly collection: string;
      readonly rkey: string;
      readonly value: unknown;
    }
  | {
      readonly action: "delete";
      readonly collection: string;
      readonly rkey: string;
    };

/** A write made, as `put`s resolve: a create or an update by what was there, or a delete. */
export type Made =
  | {
      readonly action: "create" | "update";
      readonly collection: string;
      readonly rkey: string;
      readonly value: unknown;
    }
  | {
      readonly action: "delete";
      readonly collection: string;
      readonly rkey: string;
    };

/** A record encoded: its CID, and its bytes. */
export interface Encoded {
  readonly cid: string;
  readonly bytes: Uint8Array<ArrayBuffer>;
}

/** Whether `value` holds only what atproto's data model holds: no floats, nothing undefined, CIDs that parse. */
const checkValue = (value: unknown, at: string): void => {
  if (
    value === null ||
    typeof value === "boolean" ||
    typeof value === "string"
  ) {
    return;
  }

  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) {
      throw invalid(
        `${at} is a number atproto's data model doesn't hold: integers only`
      );
    }

    return;
  }

  if (Array.isArray(value)) {
    value.forEach((item: unknown, index) => {
      checkValue(item, `${at}/${String(index)}`);
    });

    return;
  }

  if (typeof value !== "object") {
    throw invalid(
      `${at} is ${typeof value}, which atproto's data model doesn't hold`
    );
  }

  const entries = Object.entries(value);

  if (entries.length === 1 && entries[0]?.[0] === "$link") {
    try {
      CID.fromString(String(entries[0][1]));
    } catch {
      throw invalid(`${at} is a link to no CID`);
    }

    return;
  }

  for (const [key, item] of entries) {
    checkValue(item, `${at}/${key}`);
  }
};

/** Whether `collection/rkey` is a record's path. */
export const checkPath = (collection: string, rkey: string): string => {
  if (!isNsid(collection) || !isRecordKey(rkey)) {
    throw invalid(`${collection}/${rkey} is not a record's path`);
  }

  return `${collection}/${rkey}`;
};

/**
 * A record of `collection` as kept: an object in the data model whose `$type` is its collection, encoded.
 */
export const encodeRecord = async (
  collection: string,
  value: unknown
): Promise<Encoded> => {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw invalid(`a record is an object`);
  }

  if ((value as { $type?: unknown }).$type !== collection) {
    throw invalid(`a record in ${collection} has $type ${collection}`);
  }

  checkValue(value, "Input/record");

  const bytes = encode(value);

  return { cid: CID.toString(await CID.create(CID.CODEC_DCBOR, bytes)), bytes };
};

/** A kept record as JSON: its links as `{$link}` and its bytes as `{$bytes}`, as XRPC answers it. */
export const recordJson = (bytes: Uint8Array): JsonValue =>
  // oxlint-disable-next-line unicorn/prefer-structured-clone, typescript/no-unsafe-type-assertion -- not a clone: the round trip runs the links' and bytes' `toJSON`, which structuredClone doesn't, and makes JSON
  JSON.parse(JSON.stringify(decode(bytes))) as JsonValue;

/** The CIDs of the blobs a record's JSON references. */
export const blobRefs = (value: unknown): string[] => {
  const found = new Set<string>();
  const walk = (item: unknown): void => {
    if (Array.isArray(item)) {
      item.forEach(walk);
    } else if (typeof item === "object" && item !== null) {
      const { $type, ref } = item as {
        $type?: unknown;
        ref?: { $link?: unknown };
      };

      if ($type === "blob" && typeof ref?.$link === "string") {
        found.add(ref.$link);
      } else {
        Object.values(item).forEach(walk);
      }
    }
  };

  walk(value);

  return [...found];
};
