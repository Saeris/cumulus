/**
 * Writing as the group over HTTP, with a token a member approved, as the reference group host answers it (`token_writes.rs`): records in its repo in each of its spaces (`com.atproto.space.createRecord`, `putRecord`, `deleteRecord`, `applyWrites`) and in its public repo (`com.atproto.repo.*` and `uploadBlob`).
 *
 * Here the token is checked, the input against the standard's own lexicon, and the repo it names against the group the token acts as; the group's object then asks each write of the token's scope and of the member's roles as they are now, and makes it as the host keeps such a record. In the members space, that is how a member is admitted, their roles changed, or put out, from an app.
 */
import * as CID from "@atcute/cid";
import * as TID from "@atcute/tid";
import { BLOB_UPLOAD_LIMIT, blobKey } from "./blobs";
import type { Config, Env } from "./config";
import { checked, lexicons, type Sent } from "./lexicons";
import { groupObject, hostObject } from "./objects";
import { LABEL } from "./core/rbac";
import type { Committed } from "./repo/engine";
import { encodeRecord, type Made, type Write } from "./repo/records";
import { acting, type Acting } from "./resource";
import { answered, inactive } from "./xrpc";
import { invalid, XrpcError } from "./core/xrpc-error";

const tooLarge = (): XrpcError =>
  new XrpcError(
    400,
    "BlobTooLarge",
    `a blob is ${String(BLOB_UPLOAD_LIMIT)} bytes at most`
  );

/** The most writes one `applyWrites` makes. */
const WRITES_AT_MOST = 200;

const field = (value: unknown, key: string): unknown =>
  typeof value === "object" && value !== null
    ? (Reflect.get(value, key) as unknown)
    : undefined;

const text = (value: unknown, key: string): string => {
  const found = field(value, key);

  if (typeof found !== "string") {
    throw invalid(`${key} is required`);
  }

  return found;
};

/** Whether a record of `collection` is one the host reads by its lexicon: the group's own, or a label. */
const validationOf = (collection: string): "valid" | "unknown" =>
  (collection.startsWith("org.atgrp.") || collection === LABEL) &&
  lexicons[collection]?.["main"]?.kind === "schema"
    ? "valid"
    : "unknown";

/** A record's CID, as it is kept. */
const cidOf = async (collection: string, record: unknown): Promise<string> =>
  (await encodeRecord(collection, record)).cid;

/** The collections a space's configuration is published to, which only the host writes, from that configuration, as atproto's PDS has them (`PUBLISHED_COLLECTIONS`). */
const PUBLISHED_COLLECTIONS: readonly string[] = [
  "com.atproto.space.policy",
  "com.atproto.memberspace.member"
];

/** A record to be written in a space as a PDS takes it: one with no `$type` takes its collection's (`prepareWrite`). */
const typed = (collection: string, record: unknown): unknown =>
  typeof record === "object" &&
  record !== null &&
  !Array.isArray(record) &&
  !("$type" in record)
    ? { ...record, $type: collection }
    : record;

/** `validate` as a space write asks it, of `collections`: `true` refuses a record whose lexicon the host doesn't know, as a PDS refuses one (`validateRecord`). Whether a write's result says how it was validated: not when `validate` is `false`. */
const validation = (body: unknown, collections: readonly string[]): boolean => {
  const validate = field(body, "validate");
  const unknown = collections.find(
    (collection) => validationOf(collection) === "unknown"
  );

  if (validate === true && unknown !== undefined) {
    throw invalid(`Unknown lexicon type: ${unknown}`);
  }

  return validate !== false;
};

/** The token on a request to `nsid`, and its input, once it is as the standard's lexicon describes it and the repo it names is the group the token acts as. */
const writer = async (
  env: Env,
  config: Config,
  headers: Headers,
  nsid: string,
  sent: Sent
): Promise<{ token: Acting; body: unknown }> => {
  const token = await acting(env, config, headers, "POST", `/xrpc/${nsid}`);
  const body = checked(nsid, sent);
  const found = await hostObject(env).find(text(body, "repo"));

  if (found?.did !== token.group) {
    throw new XrpcError(
      403,
      "Forbidden",
      "a token writes only its own group's repo"
    );
  }

  return { token, body };
};

/** The writes an `applyWrites` body lists, of `com.atproto.<kind>.applyWrites`. */
const listed = (kind: "space" | "repo", body: unknown): Write[] => {
  const writes = field(body, "writes");

  if (!Array.isArray(writes) || writes.length > WRITES_AT_MOST) {
    throw invalid(`at most ${String(WRITES_AT_MOST)} writes at once`);
  }

  return writes.map((write: unknown): Write => {
    const collection = text(write, "collection");
    const rkey = field(write, "rkey");
    const which = String(field(write, "$type")).replace(
      `com.atproto.${kind}.applyWrites#`,
      ""
    );

    if (which === "create") {
      return {
        action: "create",
        collection,
        rkey: typeof rkey === "string" ? rkey : TID.now(),
        value: field(write, "value")
      };
    }

    if (typeof rkey !== "string") {
      throw invalid(`an ${which} names its rkey`);
    }

    if (which === "update") {
      return {
        action: "update",
        collection,
        rkey,
        value: field(write, "value")
      };
    }

    if (which === "delete") {
      return { action: "delete", collection, rkey };
    }

    throw invalid(`not a write: ${which}`);
  });
};

/** A write's result, as `applyWrites` lists them: saying how it was validated unless `validated` is `false`. */
const result = async (
  kind: "space" | "repo",
  uri: string,
  write: Write,
  validated = true
): Promise<Record<string, unknown>> =>
  write.action === "delete"
    ? { $type: `com.atproto.${kind}.applyWrites#deleteResult` }
    : {
        $type: `com.atproto.${kind}.applyWrites#${write.action === "create" ? "createResult" : "updateResult"}`,
        uri,
        cid: await cidOf(write.collection, write.value),
        ...(validated && { validationStatus: validationOf(write.collection) })
      };

// ── The group's repos in its spaces ──────────────────────────────────

/** Makes the `writes` its input asks in the space it names as the group, as `token` reaches and its member's roles now let them: the space, the group, the writes as asked (each record with its `$type`), those as made, and whether their results say how they were validated. A write of a collection only the host publishes is refused first, as a PDS refuses it before the token's scope is asked. */
const spaceWrites = async (
  env: Env,
  config: Config,
  headers: Headers,
  nsid: string,
  sent: Sent,
  writes: (body: unknown) => Write[],
  ensure: boolean
): Promise<{
  space: string;
  group: string;
  asked: Write[];
  made: readonly Made[];
  validated: boolean;
}> => {
  const { token, body } = await writer(env, config, headers, nsid, sent);
  const space = text(body, "space");
  const given = writes(body);
  const published = given.find((write) =>
    PUBLISHED_COLLECTIONS.includes(write.collection)
  );

  if (published !== undefined) {
    throw invalid(
      `${published.collection} records are published by the host from a space's configuration and cannot be written directly`
    );
  }

  const asked = given.map((write): Write =>
    write.action === "delete"
      ? write
      : { ...write, value: typed(write.collection, write.value) }
  );
  const validated = validation(
    body,
    asked
      .filter((write) => write.action !== "delete")
      .map((write) => write.collection)
  );
  const made = await answered(
    groupObject(env, token.group).writeWithToken(
      token.grant.member,
      space,
      asked,
      { scope: token.grant.scope, clientId: token.grant.clientId, ensure }
    )
  );

  return { space, group: token.group, asked, made, validated };
};

const spaceUri = (
  space: string,
  group: string,
  collection: string,
  rkey: string
): string => `${space}/${group}/${collection}/${rkey}`;

/** A space record's view: its URI, CID and, unless `validate` was `false`, its validation. The record is the one made, if it was made at another key than asked (an invite written while the group's other one to the same person waits is that one, answered), and the one asked otherwise. */
const spaceRecord = async ({
  space,
  group,
  asked,
  made,
  validated
}: Awaited<ReturnType<typeof spaceWrites>>): Promise<
  Record<string, unknown>
> => {
  const [write] = asked;
  const [first] = made;
  const rkey = write?.rkey ?? "";
  const other =
    first !== undefined && first.action !== "delete" && first.rkey !== rkey
      ? first
      : undefined;
  const collection = write?.collection ?? "";

  return {
    uri: spaceUri(space, group, collection, other?.rkey ?? rkey),
    cid: await cidOf(
      collection,
      other?.value ?? (write?.action === "delete" ? undefined : write?.value)
    ),
    ...(validated && { validationStatus: validationOf(collection) })
  };
};

/** The key a record made is asked at, or a new one. */
const newKey = (body: unknown): string => {
  const asked = field(body, "rkey");

  return typeof asked === "string" ? asked : TID.now();
};

export const spaceCreateRecord = async (
  env: Env,
  config: Config,
  headers: Headers,
  sent: Sent
): Promise<Record<string, unknown>> => {
  const written = await spaceWrites(
    env,
    config,
    headers,
    "com.atproto.space.createRecord",
    sent,
    (body) => [
      {
        action: "create",
        collection: text(body, "collection"),
        rkey: newKey(body),
        value: field(body, "record")
      }
    ],
    false
  );

  return spaceRecord(written);
};

export const spacePutRecord = async (
  env: Env,
  config: Config,
  headers: Headers,
  sent: Sent
): Promise<Record<string, unknown>> => {
  const written = await spaceWrites(
    env,
    config,
    headers,
    "com.atproto.space.putRecord",
    sent,
    (body) => [
      {
        action: "put",
        collection: text(body, "collection"),
        rkey: text(body, "rkey"),
        value: field(body, "record")
      }
    ],
    true
  );

  return spaceRecord(written);
};

export const spaceDeleteRecord = async (
  env: Env,
  config: Config,
  headers: Headers,
  sent: Sent
): Promise<Record<string, never>> => {
  await spaceWrites(
    env,
    config,
    headers,
    "com.atproto.space.deleteRecord",
    sent,
    (body) => [
      {
        action: "delete",
        collection: text(body, "collection"),
        rkey: text(body, "rkey")
      }
    ],
    true
  );

  return {};
};

export const spaceApplyWrites = async (
  env: Env,
  config: Config,
  headers: Headers,
  sent: Sent
): Promise<Record<string, unknown>> => {
  const { space, group, asked, validated } = await spaceWrites(
    env,
    config,
    headers,
    "com.atproto.space.applyWrites",
    sent,
    (body) => listed("space", body),
    false
  );

  return {
    results: await Promise.all(
      asked.map(async (write) =>
        result(
          "space",
          spaceUri(space, group, write.collection, write.rkey),
          write,
          validated
        )
      )
    )
  };
};

/** Clears the group's own repo in the space `body` names, as `token` reaches and its member's roles now let them, as `Group.clear` has it: as atproto's PDS answers `clearRecords` for an account, and the reference host for the group. */
export const spaceClearRecords = async (
  env: Env,
  config: Config,
  headers: Headers,
  sent: Sent
): Promise<Record<string, never>> => {
  const { token, body } = await writer(
    env,
    config,
    headers,
    "com.atproto.space.clearRecords",
    sent
  );

  await answered(
    groupObject(env, token.group).clearWithToken(
      token.grant.member,
      text(body, "space"),
      { scope: token.grant.scope, clientId: token.grant.clientId }
    )
  );

  return {};
};

// ── The group's public repo ──────────────────────────────────────────

/** What a body asks of the repo as it stands: the commit it must be at, and the record its first write's path must hold (`null` for none). */
const swaps = (
  body: unknown
): { swapCommit?: string; swapRecord?: string | null } => {
  const commit = field(body, "swapCommit");
  const record = field(body, "swapRecord");

  if (record !== undefined && record !== null && typeof record !== "string") {
    throw invalid("swapRecord is a CID, or null");
  }

  return {
    ...(typeof commit === "string" && { swapCommit: commit }),
    ...(record !== undefined && { swapRecord: record })
  };
};

/** Makes the `writes` its input asks to the group's public repo, as its token reaches and its member's roles now let them: the group, the writes as asked, and the commit, if one was made. */
const repoWrites = async (
  env: Env,
  config: Config,
  headers: Headers,
  nsid: string,
  sent: Sent,
  writes: (body: unknown) => Write[],
  ensure: boolean
): Promise<{
  group: string;
  asked: Write[];
  commit?: { cid: string; rev: string };
}> => {
  const { token, body } = await writer(env, config, headers, nsid, sent);
  const asked = writes(body);
  const committed: Committed = await answered(
    groupObject(env, token.group).writePublic(
      token.grant.member,
      asked,
      { scope: token.grant.scope, clientId: token.grant.clientId, ensure },
      swaps(body)
    )
  );

  return {
    group: token.group,
    asked,
    ...(committed.ops.length > 0 && {
      commit: { cid: committed.cid, rev: committed.rev }
    })
  };
};

const repoUri = (group: string, collection: string, rkey: string): string =>
  `at://${group}/${collection}/${rkey}`;

/** One write to the public repo, as its answer views it. */
const repoRecord = async ({
  group,
  asked: [write],
  commit
}: Awaited<ReturnType<typeof repoWrites>>): Promise<
  Record<string, unknown>
> => {
  if (write === undefined || write.action === "delete") {
    throw new Error("a record's view is of one made");
  }

  return {
    uri: repoUri(group, write.collection, write.rkey),
    cid: await cidOf(write.collection, write.value),
    ...(commit !== undefined && { commit }),
    validationStatus: validationOf(write.collection)
  };
};

export const repoCreateRecord = async (
  env: Env,
  config: Config,
  headers: Headers,
  sent: Sent
): Promise<Record<string, unknown>> =>
  repoRecord(
    await repoWrites(
      env,
      config,
      headers,
      "com.atproto.repo.createRecord",
      sent,
      (body) => [
        {
          action: "create",
          collection: text(body, "collection"),
          rkey: newKey(body),
          value: field(body, "record")
        }
      ],
      false
    )
  );

export const repoPutRecord = async (
  env: Env,
  config: Config,
  headers: Headers,
  sent: Sent
): Promise<Record<string, unknown>> =>
  repoRecord(
    await repoWrites(
      env,
      config,
      headers,
      "com.atproto.repo.putRecord",
      sent,
      (body) => [
        {
          action: "put",
          collection: text(body, "collection"),
          rkey: text(body, "rkey"),
          value: field(body, "record")
        }
      ],
      true
    )
  );

export const repoDeleteRecord = async (
  env: Env,
  config: Config,
  headers: Headers,
  sent: Sent
): Promise<Record<string, unknown>> => {
  const { commit } = await repoWrites(
    env,
    config,
    headers,
    "com.atproto.repo.deleteRecord",
    sent,
    (body) => [
      {
        action: "delete",
        collection: text(body, "collection"),
        rkey: text(body, "rkey")
      }
    ],
    true
  );

  return commit === undefined ? {} : { commit };
};

export const repoApplyWrites = async (
  env: Env,
  config: Config,
  headers: Headers,
  sent: Sent
): Promise<Record<string, unknown>> => {
  const { group, asked, commit } = await repoWrites(
    env,
    config,
    headers,
    "com.atproto.repo.applyWrites",
    sent,
    (body) => listed("repo", body),
    false
  );

  return {
    ...(commit !== undefined && { commit }),
    results: await Promise.all(
      asked.map(async (write) =>
        result("repo", repoUri(group, write.collection, write.rkey), write)
      )
    )
  };
};

/**
 * A file for the group's records, of a type the token's scope takes, for a member whose roles still let them write something as the group: kept in R2 at once, and temporary until a record references it, as the reference keeps one.
 */
export const uploadBlob = async (
  env: Env,
  config: Config,
  request: Request
): Promise<Record<string, unknown>> => {
  const token = await acting(
    env,
    config,
    request.headers,
    "POST",
    "/xrpc/com.atproto.repo.uploadBlob"
  );
  const found = await hostObject(env).find(token.group);

  if (found?.status !== "active") {
    throw inactive(token.group, found?.status ?? "deleted");
  }

  const group = groupObject(env, token.group);

  const named = request.headers.get("content-type")?.split(";")[0]?.trim();
  const mimeType =
    named === undefined || named === "" ? "application/octet-stream" : named;

  await answered(group.mayUpload(token.grant.member, mimeType));

  if (!token.permissions.blob(mimeType)) {
    throw new XrpcError(
      403,
      "ScopeMissing",
      `the token's scope does not hold blob:${mimeType}`
    );
  }

  const declared = Number(request.headers.get("content-length") ?? "0");
  if (declared > BLOB_UPLOAD_LIMIT) {
    throw tooLarge();
  }

  const bytes = new Uint8Array(await request.arrayBuffer());

  if (bytes.length > BLOB_UPLOAD_LIMIT) {
    throw tooLarge();
  }

  const cid = CID.toString(await CID.create(CID.CODEC_RAW, bytes));

  await group.expectUpload(cid);
  await env.BLOBS.put(blobKey(token.group, cid), bytes, {
    httpMetadata: { contentType: mimeType }
  });
  await group.keepUpload(cid, mimeType, bytes.length);

  return {
    blob: {
      $type: "blob",
      ref: { $link: cid },
      mimeType,
      size: bytes.length
    }
  };
};
