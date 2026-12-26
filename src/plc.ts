import { encode } from "@atcute/cbor";
import * as CID from "@atcute/cid";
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
import { invalid, XrpcError } from "./core/xrpc-error";
import { listedKey, type RotationKeys } from "./rotation-keys";

/**
 * The PLC directory (`PLC_URL`): where a group's identity is published, as the reference host publishes it.
 */

/** How long a request to the directory may take: a group's writes wait on those made in its serial section (signing, withdrawing, submitting an operation, switching it on), so a directory that hangs holds them no longer than this. */
export const PLC_MS = 10_000;

export interface Genesis {
  /** The group's signing key, its `#atproto` verification method. */
  readonly signingKey: DidKeyString;
  /** The P-256 key a space's syncer agrees a secret with, its `#atproto_kem` verification method. */
  readonly kemKey: DidKeyString;
  /** The handle it is known as. */
  readonly handle: string;
  /** Its PDS: this host. */
  readonly pds: string;
  /** The host's rotation key as it is now, the only one the DID is given. */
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
      body: JSON.stringify(operation),
      signal: AbortSignal.timeout(PLC_MS)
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
  readonly createdAt: string;
  readonly operation: {
    readonly type: string;
    readonly rotationKeys?: readonly string[];
    readonly prev?: string | null;
  };
}

/** The operations of `did` the directory holds, nullified ones aside, in order. The directory unreachable or refusing is thrown. */
const auditLog = async (
  plcUrl: string,
  did: string
): Promise<readonly Audited[]> => {
  const response = await fetch(`${plcUrl}/${did}/log/audit`, {
    signal: AbortSignal.timeout(PLC_MS)
  });

  if (!response.ok) {
    throw new Error(
      `the PLC directory gave no log of ${did} (${String(response.status)})`
    );
  }

  return (await response.json<readonly Audited[]>()).filter(
    (entry) => entry.nullified !== true
  );
};

/** The last operation of `did` the directory holds, nullified ones aside: its operation and that operation's CID. The directory unreachable or refusing is thrown. */
const lastEntry = async (plcUrl: string, did: string): Promise<Audited> => {
  const last = (await auditLog(plcUrl, did)).at(-1);

  if (last === undefined) {
    throw new Error(`the PLC directory has no operation of ${did}`);
  }

  return last;
};

/** A DID's last operation, as another is built on it: its CID, the operation it was built on, and what it says, unless it ended the DID. */
export interface Latest {
  readonly cid: string;
  readonly prev: string | null;
  readonly says: ReturnType<typeof normalizeOp> | undefined;
}

/** `did`'s last operation the directory holds. The directory unreachable or refusing is thrown. */
export const latest = async (plcUrl: string, did: string): Promise<Latest> => {
  const { cid, operation } = await lastEntry(plcUrl, did);

  return {
    cid,
    prev: operation.prev ?? null,
    says:
      operation.type === "plc_tombstone"
        ? undefined
        : // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- an operation the directory holds, not a tombstone
          normalizeOp(operation as unknown as CompatibleOperation)
  };
};

/** The CID the directory knows `operation` by. */
export const operationCid = async (operation: Operation): Promise<string> =>
  CID.toString(await CID.create(CID.CODEC_DCBOR, encode(operation)));

/** Whether the directory has taken the operation `cid` of `did`'s, and nobody has undone it. The directory unreachable or refusing is thrown. */
export const taken = async (
  plcUrl: string,
  did: string,
  cid: string
): Promise<boolean> =>
  (await auditLog(plcUrl, did)).some((entry) => entry.cid === cid);

/** What an update operation changes of the DID's document, as `com.atproto.identity.signPlcOperation` asks it: each part named, the rest as the last operation has it. */
export interface Change {
  readonly rotationKeys?: readonly string[] | undefined;
  readonly alsoKnownAs?: readonly string[] | undefined;
  readonly verificationMethods?: unknown;
  readonly services?: unknown;
}

/** The operation after the one at `cid`, which says `was`: `nextOperation`'s, where the caller has read the last one already and must build on that one and no other. */
export const operationAfter = async (
  cid: string,
  was: NonNullable<Latest["says"]>,
  keys: RotationKeys,
  change: Change
): Promise<Operation> => {
  const asked = v.safeParse(defs.unsignedOperation, {
    type: "plc_operation",
    prev: cid,
    rotationKeys: change.rotationKeys ?? was.rotationKeys,
    alsoKnownAs: change.alsoKnownAs ?? was.alsoKnownAs,
    verificationMethods: change.verificationMethods ?? was.verificationMethods,
    services: change.services ?? was.services
  });

  if (!asked.success) {
    throw invalid(`not a PLC operation: ${asked.issues[0].message}`);
  }

  const { key } = listedKey(keys, was.rotationKeys) ?? keys.current;
  const operation = await signOperation(asked.output, key);

  try {
    validateIncomingOp(operation);
  } catch (cause) {
    throw invalid(
      `not a PLC operation the directory takes: ${cause instanceof Error ? cause.message : String(cause)}`
    );
  }

  return operation;
};

/** How many rotation keys the directory's server takes of an operation (`MAX_ROTATION_ENTRIES`, did-method-plc's `constraints.ts`), as `validateIncomingOp` holds one to: twice the five the did:plc spec names. */
const ROTATION_KEYS_AT_MOST = 10;

/**
 * `change`, asked of a DID whose last operation says `was`, with the rotation keys others hold to it kept where it moves: if the operation would name another PDS than `here` and other rotation keys, each key listed now that is none of this host's and that `change` doesn't name goes ahead of those it does, in the order they rank now. The credentials a new host recommends name its own rotation key alone, and a migration tool passes them on as they are, so its stewards would lose their keys to the group by moving it, with nobody told. One that stays here is as asked, which is how a key is taken off. Refused as `InvalidRequest` if that makes more than the directory takes, as which to leave out is not this host's to choose.
 */
const keepingOthers = (
  was: NonNullable<Latest["says"]>,
  keys: RotationKeys,
  change: Change,
  here: string
): Change => {
  const { rotationKeys: named, services = was.services } = change;
  const pds: unknown =
    typeof services === "object" && services !== null
      ? Reflect.get(services, "atproto_pds")
      : undefined;
  const endpoint: unknown =
    typeof pds === "object" && pds !== null
      ? Reflect.get(pds, "endpoint")
      : undefined;

  if (named === undefined || endpoint === here) {
    return change;
  }

  const kept = was.rotationKeys.filter(
    (key) => listedKey(keys, [key]) === undefined && !named.includes(key)
  );

  if (kept.length > 0 && kept.length + named.length > ROTATION_KEYS_AT_MOST) {
    throw invalid(
      `the operation names ${String(named.length)} rotation keys, and ${String(kept.length)} more that others hold to the group are kept as it moves: the PLC directory takes ${String(ROTATION_KEYS_AT_MOST)} at most, so take some off before moving it`
    );
  }

  return { ...change, rotationKeys: [...kept, ...named] };
};

/**
 * The operation after `did`'s last, as a PDS's `signPlcOperation` makes one: what `change` names in place of what the last operation has, signed with whichever of this host's rotation keys the last operation lists, which it must for the directory to take it (`applicable`: an operation signed by a key it doesn't list never can be). Nothing is kept that `change` does not keep, a rotation key it doesn't name gone, but for the keys others hold to a DID that moves away from `here`, this host's address (`keepingOthers`). Refused as `InvalidRequest` if the DID is ended, or the operation would not be one the directory takes.
 */
export const nextOperation = async (
  plcUrl: string,
  did: string,
  keys: RotationKeys,
  change: Change,
  here: string
): Promise<{ operation: Operation; applicable: boolean }> => {
  const last = await latest(plcUrl, did);
  const was = last.says;

  if (was === undefined) {
    throw invalid(`${did} is tombstoned`);
  }

  return {
    operation: await operationAfter(
      last.cid,
      was,
      keys,
      keepingOthers(was, keys, change, here)
    ),
    applicable: listedKey(keys, was.rotationKeys) !== undefined
  };
};

/** `nextOperation`'s operation alone. */
export const updateOperation = async (
  plcUrl: string,
  did: string,
  keys: RotationKeys,
  change: Change,
  here: string
): Promise<Operation> =>
  (await nextOperation(plcUrl, did, keys, change, here)).operation;

/** How long after an operation one signed by a key of higher priority may still displace it, as plc.directory has it. */
const RECOVERY_MS = 72 * 60 * 60 * 1000;

/** An operation this host signed for a group and handed out: its CID, and the CID of the operation it was built on. */
export interface Outstanding {
  readonly cid: string;
  readonly prev: string;
}

/**
 * Makes `signed`, an operation a rotation key of this host's signed for `did` and handed out, one the directory can never take, unless it has taken it already. By the directory's own rules an operation is taken only on top of the DID's latest, or in place of an operation after the one it was built on that a key of lower priority than its own signed, within 72 hours of it: so while `signed` is built on the latest, an operation of this host's own on top of it, signed by the same key, ends it. That operation changes nothing: it says again what the latest says.
 *
 * `"applied"`: the directory took `signed`, so the group's identity is no longer this host's to change, and nothing is sent. `"withdrawn"`: it can never be taken now, by what was sent or what the directory holds already. A time: it may still displace the operation after the one it was built on, which a key of lower priority than this host's signed (none this host writes), until then, when it is looked at again. The directory unreachable or refusing is thrown, for the caller to try again.
 */
export const withdraw = async (
  plcUrl: string,
  did: string,
  keys: RotationKeys,
  signed: Outstanding,
  now: number
): Promise<"applied" | "withdrawn" | number> => {
  const log = await auditLog(plcUrl, did);

  if (log.some(({ cid }) => cid === signed.cid)) {
    return "applied";
  }

  const at = log.findIndex(({ cid }) => cid === signed.prev);
  const built = log[at];
  const after = log[at + 1];

  // Built on nothing the directory holds now (it was nullified), or on a tombstone: never takeable.
  if (built?.operation.type !== "plc_operation") {
    return "withdrawn";
  }

  const listed = built.operation.rotationKeys ?? [];
  const ours = listedKey(keys, listed);

  if (after !== undefined) {
    const closes = Date.parse(after.createdAt) + RECOVERY_MS;

    // No key below this host's to have signed what came after, or too late to displace it.
    return (ours !== undefined && listed.at(-1) === ours.did) || closes <= now
      ? "withdrawn"
      : closes;
  }

  // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- an operation the directory holds, not a tombstone
  const was = normalizeOp(built.operation as unknown as CompatibleOperation);
  const again = await signOperation(
    {
      type: "plc_operation",
      prev: built.cid,
      rotationKeys: was.rotationKeys,
      alsoKnownAs: was.alsoKnownAs,
      verificationMethods: was.verificationMethods,
      services: was.services
    },
    (ours ?? keys.current).key
  );
  const response = await fetch(`${plcUrl}/${did}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(again),
    signal: AbortSignal.timeout(PLC_MS)
  });

  if (!response.ok) {
    throw new Error(
      `the PLC directory refused ${did}'s operation withdrawing ${signed.cid} (${String(response.status)}): ${await response.text().catch(() => "")}`
    );
  }

  return "withdrawn";
};

/** Sends `operation` to the directory as `did`'s next: none once it is taken, or the status and words it was refused with. The directory not answering is `UpstreamFailure`, thrown. */
export const offer = async (
  plcUrl: string,
  did: string,
  operation: Operation
): Promise<{ status: number; message: string } | undefined> => {
  let response: Response;

  try {
    response = await fetch(`${plcUrl}/${did}`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(operation),
      signal: AbortSignal.timeout(PLC_MS)
    });
  } catch (cause) {
    throw new XrpcError(
      502,
      "UpstreamFailure",
      `the PLC directory: ${cause instanceof Error ? cause.message : String(cause)}`
    );
  }

  return response.ok
    ? undefined
    : {
        status: response.status,
        message: `the PLC directory refused ${did}'s operation (${String(response.status)}): ${await response.text().catch(() => "")}`
      };
};

/**
 * Sends `operation`, signed already, to the directory as `did`'s next (`offer`): what a PDS's `com.atproto.identity.submitPlcOperation` does with the operation its account's old host signed. The directory refusing it is `InvalidRequest`, saying what the directory said; not answering, `UpstreamFailure`.
 */
export const submit = async (
  plcUrl: string,
  did: string,
  operation: Operation
): Promise<void> => {
  const refused = await offer(plcUrl, did, operation);

  if (refused !== undefined) {
    throw invalid(refused.message);
  }
};

/**
 * Ends `did` in the directory, as only a rotation key of this host's can: a tombstone after its last operation. Whether it is ended, as it is already when asked again. A DID someone else holds a rotation key to (a steward's recovery key) is theirs to keep, and is left alone, as the reference leaves it. The directory unreachable or refusing is thrown.
 */
export const tombstone = async (
  plcUrl: string,
  did: string,
  keys: RotationKeys
): Promise<boolean> => {
  const last = await lastEntry(plcUrl, did);

  if (last.operation.type === "plc_tombstone") {
    return true;
  }

  const listed = last.operation.rotationKeys ?? [];
  const ours = listedKey(keys, listed);

  if (
    ours === undefined ||
    listed.some((key) => listedKey(keys, [key]) === undefined)
  ) {
    return false;
  }

  const ended = await fetch(`${plcUrl}/${did}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(
      await signTombstone({ type: "plc_tombstone", prev: last.cid }, ours.key)
    ),
    signal: AbortSignal.timeout(PLC_MS)
  });

  if (!ended.ok) {
    throw new Error(
      `the PLC directory refused ${did}'s tombstone (${String(ended.status)}): ${await ended.text()}`
    );
  }

  return true;
};
