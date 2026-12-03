import type { PrivateKey } from "@atcute/crypto";
import {
  defs,
  deriveDidFromGenesisOp,
  normalizeOp,
  signOperation,
  signTombstone,
  validateIncomingOp,
  type CompatibleOperation,
  type DidKeyString,
  type Operation,
  type UnsignedOperation
} from "@atcute/did-plc";
import * as v from "valibot";
import { invalid, XrpcError } from "./xrpc";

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

/** The last operation of `did` the directory holds, nullified ones aside: its operation and that operation's CID. The directory unreachable or refusing is thrown. */
const lastEntry = async (plcUrl: string, did: string): Promise<Audited> => {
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

  return last;
};

/** What an update operation changes of the DID's document, as `com.atproto.identity.signPlcOperation` asks it: each part named, the rest as the last operation has it. */
export interface Change {
  readonly rotationKeys?: readonly string[] | undefined;
  readonly alsoKnownAs?: readonly string[] | undefined;
  readonly verificationMethods?: unknown;
  readonly services?: unknown;
}

/**
 * The operation after `did`'s last, as a PDS's `signPlcOperation` makes one: what `change` names in place of what the last operation has, signed with this host's rotation key, which must be one the last operation lists for the directory to take it. Nothing is kept that `change` does not keep: a rotation key named by neither is gone. Refused as `InvalidRequest` if the DID is ended, or the operation would not be one the directory takes.
 */
export const updateOperation = async (
  plcUrl: string,
  did: string,
  rotationKey: PrivateKey,
  change: Change
): Promise<Operation> => {
  const last = await lastEntry(plcUrl, did);

  if (last.operation.type === "plc_tombstone") {
    throw invalid(`${did} is tombstoned`);
  }

  // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- an operation the directory holds, not a tombstone
  const was = normalizeOp(last.operation as unknown as CompatibleOperation);
  const asked = v.safeParse(defs.unsignedOperation, {
    type: "plc_operation",
    prev: last.cid,
    rotationKeys: change.rotationKeys ?? was.rotationKeys,
    alsoKnownAs: change.alsoKnownAs ?? was.alsoKnownAs,
    verificationMethods: change.verificationMethods ?? was.verificationMethods,
    services: change.services ?? was.services
  });

  if (!asked.success) {
    throw invalid(`not a PLC operation: ${asked.issues[0].message}`);
  }

  const operation = await signOperation(asked.output, rotationKey);

  try {
    validateIncomingOp(operation);
  } catch (cause) {
    throw invalid(
      `not a PLC operation the directory takes: ${cause instanceof Error ? cause.message : String(cause)}`
    );
  }

  return operation;
};

/**
 * Sends `operation`, signed already, to the directory as `did`'s next: what a PDS's `com.atproto.identity.submitPlcOperation` does with the operation its account's old host signed. The directory refusing it is `InvalidRequest`, saying what the directory said; not answering, `UpstreamFailure`.
 */
export const submit = async (
  plcUrl: string,
  did: string,
  operation: Operation
): Promise<void> => {
  let response: Response;

  try {
    response = await fetch(`${plcUrl}/${did}`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(operation)
    });
  } catch (cause) {
    throw new XrpcError(
      502,
      "UpstreamFailure",
      `the PLC directory: ${cause instanceof Error ? cause.message : String(cause)}`
    );
  }

  if (!response.ok) {
    throw invalid(
      `the PLC directory refused ${did}'s operation (${String(response.status)}): ${await response.text().catch(() => "")}`
    );
  }
};

/**
 * Ends `did` in the directory, as only this host's rotation key can: a tombstone after its last operation. Whether it is ended, as it is already when asked again. A DID someone else holds a rotation key to (a steward's recovery key) is theirs to keep, and is left alone, as the reference leaves it. The directory unreachable or refusing is thrown.
 */
export const tombstone = async (
  plcUrl: string,
  did: string,
  rotationKey: PrivateKey
): Promise<boolean> => {
  const last = await lastEntry(plcUrl, did);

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
