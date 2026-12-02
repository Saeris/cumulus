import type { PrivateKey } from "@atcute/crypto";
import {
  deriveDidFromGenesisOp,
  signOperation,
  signTombstone,
  type DidKeyString,
  type Operation,
  type UnsignedOperation
} from "@atcute/did-plc";
import { XrpcError } from "./xrpc";

/**
 * The PLC directory (`PLC_URL`): where a group's identity is published, as the reference host publishes it.
 */

export interface Genesis {
  /** The group's signing key, its `#atproto` verification method. */
  readonly signingKey: DidKeyString;
  /** The P-256 key a space's syncer agrees a secret with, its `#atproto_kem` verification method. */
  readonly kemKey: DidKeyString;
  /** The handle it is known as. */
  readonly handle: string;
  /** Its PDS: this host. */
  readonly pds: string;
  /** The host's rotation key, the only one: it signs every operation for its groups. */
  readonly rotationKey: PrivateKey;
}

/**
 * A group's genesis operation, signed with the host's rotation key, and the DID it makes. Everything an atproto account's genesis names, and the `atproto_kem` key besides.
 */
export const genesis = async ({
  signingKey,
  kemKey,
  handle,
  pds,
  rotationKey
}: Genesis): Promise<{ did: string; operation: Operation }> => {
  const unsigned: UnsignedOperation = {
    type: "plc_operation",
    prev: null,
    rotationKeys: [await rotationKey.exportPublicKey("did")],
    verificationMethods: { atproto: signingKey, atproto_kem: kemKey },
    alsoKnownAs: [`at://${handle}`],
    services: {
      atproto_pds: { type: "AtprotoPersonalDataServer", endpoint: pds }
    }
  };
  const operation = await signOperation(unsigned, rotationKey);

  return { did: await deriveDidFromGenesisOp(operation), operation };
};

/**
 * Publishes `did`'s operation. The directory not taking it, or not answering, is the caller's `AccountCreationFailed`, saying what the directory said.
 */
export const publish = async (
  plcUrl: string,
  did: string,
  operation: Operation
): Promise<void> => {
  const failed = (why: string): XrpcError =>
    new XrpcError(502, "AccountCreationFailed", `${did}'s operation: ${why}`);
  let response: Response;

  try {
    response = await fetch(`${plcUrl}/${did}`, {
      method: "POST",
      // A genesis carries no `If-Match` (Cirrus's plc.ts): that header is for a DID that exists.
      headers: { "content-type": "application/json" },
      body: JSON.stringify(operation)
    });
  } catch (cause) {
    throw failed(cause instanceof Error ? cause.message : String(cause));
  }

  if (!response.ok) {
    const said = await response.text().catch(() => "");

    throw failed(
      `the PLC directory refused it (${String(response.status)}): ${said}`
    );
  }
};

/** An entry of a DID's audit log, as the directory answers `/log/audit`: its operation, and that operation's CID. */
interface Audited {
  readonly cid: string;
  readonly nullified?: boolean;
  readonly operation: {
    readonly type: string;
    readonly rotationKeys?: readonly string[];
  };
}

/**
 * Ends `did` in the directory, as only this host's rotation key can: a tombstone after its last operation. Whether it is ended, as it is already when asked again. A DID someone else holds a rotation key to (a steward's recovery key) is theirs to keep, and is left alone, as the reference leaves it. The directory unreachable or refusing is thrown.
 */
export const tombstone = async (
  plcUrl: string,
  did: string,
  rotationKey: PrivateKey
): Promise<boolean> => {
  const response = await fetch(`${plcUrl}/${did}/log/audit`);

  if (!response.ok) {
    throw new Error(
      `the PLC directory gave no log of ${did} (${String(response.status)})`
    );
  }

  const log = await response.json<readonly Audited[]>();
  const last = log.findLast((entry) => entry.nullified !== true);

  if (last === undefined) {
    throw new Error(`the PLC directory has no operation of ${did}`);
  }

  if (last.operation.type === "plc_tombstone") {
    return true;
  }

  const ours = await rotationKey.exportPublicKey("did");

  if ((last.operation.rotationKeys ?? []).some((key) => key !== ours)) {
    return false;
  }

  const ended = await fetch(`${plcUrl}/${did}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(
      await signTombstone(
        { type: "plc_tombstone", prev: last.cid },
        rotationKey
      )
    )
  });

  if (!ended.ok) {
    throw new Error(
      `the PLC directory refused ${did}'s tombstone (${String(ended.status)}): ${await ended.text()}`
    );
  }

  return true;
};
