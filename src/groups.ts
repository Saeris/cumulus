/**
 * Starting a group: `org.atgrp.internal.createGroup`, as the reference group host answers it (`group_api.rs`, `group.rs`, `repo.rs`, `lifecycle.rs`): its account, its spaces and what they hold from its first day, and its declaration; undoing a group half made; and whether an address is free for one (`checkAddress`, `api.rs`).
 */
import {
  P256PrivateKeyExportable,
  Secp256k1PrivateKey,
  Secp256k1PrivateKeyExportable
} from "@atcute/crypto";
import { fromBase16 } from "@atcute/multibase";
import type { Config, Env } from "./config";
import type { GroupDO } from "./group-do";
import { groupHandle, isGroupAddress } from "./handles";
import type { HostDO } from "./host-do";
import { checkInput } from "./lexicons";
import { genesis, publish, tombstone } from "./plc";
import { answered, invalid, XrpcError } from "./xrpc";

export const CREATE_GROUP = "org.atgrp.internal.createGroup";

/** What a `createGroup` body holds, once its lexicon has checked it. */
interface NewGroup {
  readonly handle: string;
  readonly displayName: string;
  readonly description?: string;
  readonly stewards?: ReadonlyArray<{ readonly did: string }>;
  readonly joinPolicy?: string;
  readonly metaPublicRead?: boolean;
}

/** How a group lets people in, as its config will say it: `approval` unless it says. Anything but the three is refused, as the reference refuses it. */
export const joinPolicy = (
  asked: string | undefined
): "open" | "approval" | "invite" => {
  if (
    asked === undefined ||
    asked === "approval" ||
    asked === "open" ||
    asked === "invite"
  ) {
    return asked ?? "approval";
  }

  throw invalid(`joinPolicy is open, approval or invite, not ${asked}`);
};

export const hostObject = (env: Env): DurableObjectStub<HostDO> =>
  env.HOST.get(env.HOST.idFromName("host"));

export const groupObject = (
  env: Env,
  did: string
): DurableObjectStub<GroupDO> => env.GROUP.get(env.GROUP.idFromName(did));

/**
 * Makes the group's account: its handle held, its keys, its `did:plc` published with the host's rotation key, and an empty repo, its first events sequenced. Its DID.
 */
const createAccount = async (
  env: Env,
  config: Config,
  asked: string
): Promise<string> => {
  const handle = groupHandle(asked, config.handleDomain);
  const host = hostObject(env);

  // Held before anything is sent to the directory, so two groups can't be made at one handle.
  if (!(await host.reserve(handle))) {
    throw new XrpcError(400, "HandleTaken", `${handle} is taken`);
  }

  const signing = await Secp256k1PrivateKeyExportable.createKeypair();
  const kem = await P256PrivateKeyExportable.createKeypair();
  let did: string;

  try {
    const made = await genesis({
      signingKey: await signing.exportPublicKey("did"),
      kemKey: await kem.exportPublicKey("did"),
      handle,
      pds: config.publicUrl,
      rotationKey: await Secp256k1PrivateKey.importRaw(
        fromBase16(config.rotationKey)
      )
    });

    ({ did } = made);
    // Published before the account is kept: if keeping it fails, the DID stays in the directory with no account here behind it, as at the reference.
    await publish(config.plcUrl, did, made.operation);
    await host.register(did, handle);
  } catch (cause) {
    await host.release(handle);
    throw cause;
  }

  try {
    await groupObject(env, did).create({
      did,
      handle,
      signingKey: await signing.exportPrivateKey("raw"),
      kemKey: await kem.exportPrivateKey("raw")
    });
  } catch (cause) {
    // No account here behind the DID: its handle is free again.
    await host.unregister(did);
    throw cause;
  }

  return did;
};

/**
 * Deletes the group at `did`: its DID ended in the directory first, as only this host holds a key to it, then the group forgotten whole, the relays told by its `#account` event, and its handle free again once the host has that event. The directory refusing, the group stays as it was, to be deleted again: a DID nobody else can end would otherwise stay live with nothing behind it.
 */
export const deleteGroup = async (
  env: Env,
  config: Config,
  did: string
): Promise<void> => {
  await tombstone(
    config.plcUrl,
    did,
    await Secp256k1PrivateKey.importRaw(fromBase16(config.rotationKey))
  );
  await groupObject(env, did).forget();
};

/**
 * Whether a new group may take `address`, one label under the host's handle domain, as `createGroup` would take it: not while a group has it or another is being made with it. Anyone may ask, as anyone may resolve a handle. An address no group could have is refused, as the reference refuses one that isn't one label under the domain.
 */
export const checkAddress = async (
  env: Env,
  config: Config,
  params: Record<string, unknown>
): Promise<{ address: string; available: boolean }> => {
  const address = String(params["address"]).toLowerCase();

  if (!isGroupAddress(address, config.handleDomain)) {
    throw invalid(`an address is one label under ${config.handleDomain}`);
  }

  return { address, available: !(await hostObject(env).held(address)) };
};

/**
 * Starts a group for its founder, whom their service auth from their own PDS, or the console's cookie, names (`signedIn`), the founder its first admin beside the stewards it names: its account, its meta and members spaces, what they hold from its first day, and its declaration when anyone may read its meta. Its DID and its two spaces.
 *
 * A group half made is no group: should anything fail once its account exists, the account is deleted, so its handle is free again. Should that fail too, what was asked fails as it did, and the log says why the handle stays taken.
 */
export const createGroup = async (
  env: Env,
  config: Config,
  signedIn: (lxm: string) => Promise<string>,
  body: unknown
): Promise<{ did: string; meta: string; members: string }> => {
  checkInput(CREATE_GROUP, body);

  const founder = await signedIn(CREATE_GROUP);

  if (
    config.groupFounders.length > 0 &&
    !config.groupFounders.includes(founder)
  ) {
    throw new XrpcError(
      403,
      "NotAllowed",
      "this host is not starting groups for you"
    );
  }

  // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- its lexicon has just checked it
  const group = body as NewGroup;
  const policy = joinPolicy(group.joinPolicy);
  const did = await createAccount(env, config, group.handle);
  const object = groupObject(env, did);

  try {
    const spaces = await answered(
      object.setUp({
        founder,
        stewards: (group.stewards ?? []).map((steward) => steward.did),
        displayName: group.displayName,
        description: group.description,
        joinPolicy: policy,
        metaPublicRead: group.metaPublicRead !== false
      })
    );

    // Listed only if there is a face to show: a meta anyone may read.
    if (group.metaPublicRead !== false) {
      await object.write([
        {
          action: "create",
          collection: "org.atgrp.declaration",
          rkey: "self",
          value: { $type: "org.atgrp.declaration" }
        }
      ]);
    }

    return { did, ...spaces };
  } catch (cause) {
    try {
      await deleteGroup(env, config, did);
    } catch (undoing) {
      // oxlint-disable-next-line no-console -- said in the log: the caller is told why the group failed, not why its undoing did
      console.warn(`could not undo ${did}, a group half made`, undoing);
    }

    throw cause;
  }
};
