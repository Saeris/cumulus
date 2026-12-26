/**
 * Reading every repo in a group's space, as the reference group host answers it from its index (`index.rs`, `index_api.rs`): `org.atgrp.internal.listSpaceRecords`, the reference's own method, which its console asks to take a label back and an app may ask to show a space without reading each member's repo itself; and the read of a member's repo at their PDS that keeps the index (`src/space-index.ts`).
 *
 * A repo is read as any syncer reads it (`@atcute/space-client`'s `SpaceReader`), with a credential the group issues itself: on from the revision the index is at, by its op log, or else whole. Each read is checked against the commit its host vouches for, and one that does not check out is not kept.
 */
import { encode } from "@atcute/cbor";
import * as CID from "@atcute/cid";
import { P256PrivateKeyExportable, type PrivateKey } from "@atcute/crypto";
import type { DidDocument } from "@atcute/identity";
import {
  SpaceReader,
  type SpaceReaderOptions
} from "@atcute/space-client/reader";
import { createSpaceCredential, parseSpaceToken } from "@atcute/space/token";
import type { Sent } from "./lexicons";
import { resolveDid } from "./did-resolver";
import type { IndexedPage } from "./group";
import { signedIn, type Asking } from "./membership";
import { groupObject, hostObject } from "./objects";
import type { Found, IndexHead } from "./space-index";
import { asDid, asSpace } from "./space-reads";
import { answered } from "./xrpc";
import { invalid, XrpcError } from "./core/xrpc-error";

/** How long a member's PDS has to answer a read of their repo, whole. */
const READ_MS = 30_000;

/** The most a read of a member's repo takes in, in bytes: what the group's object, of 128 MB in all, can hold decoded. */
const READ_AT_MOST = 16 * 1024 * 1024;

/** `fetch`, taking in at most `READ_AT_MOST` bytes across every answer. */
const bounded = (): typeof fetch => {
  let left = READ_AT_MOST;

  return async (input, init) => {
    const response = await fetch(input, init);
    const body = response.body?.pipeThrough(
      new TransformStream<Uint8Array, Uint8Array>({
        transform(chunk, controller): void {
          left -= chunk.byteLength;

          if (left < 0) {
            controller.error(
              new Error(`more than ${String(READ_AT_MOST)} bytes of a repo`)
            );
          } else {
            controller.enqueue(chunk);
          }
        }
      })
    );

    return new Response(body, response);
  };
};

/** The group's credential to its own `space`, which it signs with `keypair`, for a key made for it alone. */
const ownCredential =
  (
    group: string,
    space: string,
    keypair: PrivateKey
  ): SpaceReaderOptions["credentialResolver"]["resolve"] =>
  async () => {
    const holder = await P256PrivateKeyExportable.createKeypair();
    const keyId = await holder.exportPublicKey("did");
    const token = await createSpaceCredential({
      iss: asDid(group),
      sub: asSpace(space),
      keyId,
      keypair
    });
    const { iat, exp } = parseSpaceToken("credential", token).payload;

    return {
      token,
      space: asSpace(space),
      keypair: holder,
      keyId,
      issuedAt: iat * 1000,
      expiresAt: exp * 1000,
      renewAt: exp * 1000
    };
  };

/** `did`'s repo in `group`'s `space`, read from their PDS, on from `from`: what it holds that the index does not. Thrown if it can't be read, or doesn't check out. */
export const readRepo = async (asked: {
  readonly plcUrl: string;
  readonly group: string;
  readonly signer: PrivateKey;
  readonly space: string;
  readonly did: string;
  readonly from: IndexHead | undefined;
}): Promise<Found> => {
  const reader = new SpaceReader({
    space: asSpace(asked.space),
    fetch: bounded(),
    credentialResolver: {
      resolve: ownCredential(asked.group, asked.space, asked.signer)
    },
    didResolver: {
      resolve: async (did): Promise<DidDocument> => {
        const doc = await resolveDid(asked.plcUrl, did);

        if (doc === undefined) {
          throw new Error(`no document for ${did}`);
        }

        return doc;
      }
    }
  });
  const read = await reader.syncRepo(asDid(asked.did), {
    signal: AbortSignal.timeout(READ_MS),
    ...(asked.from !== undefined && { head: asked.from })
  });

  if (read.type === "empty") {
    throw new Error(`${asked.did}'s host has no repo of theirs there`);
  }

  const head = { rev: read.commit.rev, state: read.state };

  if (read.type === "snapshot") {
    return {
      head,
      whole: true,
      changes: read.records.map(({ collection, rkey, cid, value }) => ({
        collection,
        rkey,
        put: { cid: CID.toString(cid), bytes: encode(value) }
      }))
    };
  }

  return {
    head,
    whole: false,
    changes: (read.type === "changes" ? read.changes : []).map((change) => ({
      collection: change.collection,
      rkey: change.rkey,
      put:
        change.type === "put"
          ? { cid: change.cid, bytes: encode(change.value) }
          : undefined
    }))
  };
};

/** The records of a group's space, every writer's, from the host's index of it, to someone signed in whom its policy lets read it (`Group.listIndexed`). As its lexicon names them: `NotFound` for a group not here or not active, a space not one of its own, or a `uri` that is no record there; `NotAuthorized` for one it doesn't let read. */
export const listSpaceRecords = async (
  asking: Asking,
  sent: Sent<Record<string, unknown>>
): Promise<IndexedPage> => {
  const me = await signedIn(asking, "org.atgrp.internal.listSpaceRecords");
  const params = sent();
  const group = String(params["group"]);
  const text = (name: string): string | undefined =>
    typeof params[name] === "string" ? params[name] : undefined;
  const cursor = text("cursor");

  if (cursor !== undefined && !/^\d{1,15}$/u.test(cursor)) {
    throw invalid("a cursor this host gave");
  }

  if ((await hostObject(asking.env).find(group))?.did !== group) {
    throw new XrpcError(400, "NotFound", "unknown group");
  }

  // RPC types a record's open value as unknown: it is the page the object answered.
  return answered<IndexedPage>(
    groupObject(asking.env, group).listIndexed(me, String(params["space"]), {
      collection: text("collection"),
      field: text("field"),
      equals: text("equals"),
      uri: text("uri"),
      before: cursor === undefined ? undefined : Number(cursor),
      limit: typeof params["limit"] === "number" ? params["limit"] : 50
    })
  );
};
