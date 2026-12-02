/**
 * Starting a group: `org.atgrp.internal.createGroup`, as the reference group host answers it (`group_api.rs`, `group.rs`, `repo.rs`), as far as this host has come.
 */
import {
  P256PrivateKeyExportable,
  Secp256k1PrivateKey,
  Secp256k1PrivateKeyExportable
} from "@atcute/crypto";
import { fromBase16 } from "@atcute/multibase";
import type { Config, Env } from "./config";
import type { GroupDO } from "./group-do";
import { groupHandle } from "./handles";
import type { HostDO } from "./host-do";
import { checkInput } from "./lexicons";
import { genesis, publish } from "./plc";
import { serviceCaller } from "./service-auth";
import { invalid, XrpcError } from "./xrpc";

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
 * Starts a group for its founder, whose service auth from their own PDS says who they are. Answers its DID.
 *
 * Not yet (the next slice): the group's `meta` and `members` spaces with their policies, its `about` and `config` records, its `admin` and `member` roles, its labeler, and the founder's and stewards' memberships; so the answer has no `meta` and `members`, which the lexicon requires.
 */
export const createGroup = async (
  env: Env,
  config: Config,
  authorization: string | undefined,
  body: unknown
): Promise<{ did: string }> => {
  checkInput(CREATE_GROUP, body);

  const founder = await serviceCaller(authorization, {
    lxm: CREATE_GROUP,
    serviceDid: config.serviceDid,
    plcUrl: config.plcUrl
  });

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

  joinPolicy(group.joinPolicy);

  const did = await createAccount(env, config, group.handle);

  // ── The next slice ──────────────────────────────────────────────────
  // Here the reference sets the group up (`Host::set_up`): its meta and members spaces, what they hold from its first day, and the founder's and stewards' memberships. Until then a group is its account and its public repo.

  // Listed only if there is a face to show: a meta anyone may read.
  if (group.metaPublicRead !== false) {
    await groupObject(env, did).write([
      {
        action: "create",
        collection: "org.atgrp.declaration",
        rkey: "self",
        value: { $type: "org.atgrp.declaration" }
      }
    ]);
  }

  return { did };
};
