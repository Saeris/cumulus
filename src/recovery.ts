/**
 * Recovery keys, as the reference host has them (`recovery.rs`): rotation keys of a group's `did:plc` that its stewards hold and this host never sees the private half of. The PLC directory lets a key that ranks above another undo, for 72 hours, what that one signed, and these rank above the host's: so whoever holds one can undo anything this host does to the group's identity, and take the group to another host without it, should the host fail, turn on them, or lose its rotation key to someone else. Holding one has nothing to do with holding a role: the group's roles say who may add and take off keys here, not who has them.
 *
 * Each is by a member's service auth or the console's cookie, for one whose roles configure the group (`group.configure`), and reads the group's last operation from the directory. What is done to them is `GroupDO.changeRecoveryKeys`. Nothing is told the network, as a DID document names no rotation keys.
 */
import { checked, type Sent } from "./lexicons";
import { groupAt, signedIn, text, type Asking } from "./membership";
import { groupObject } from "./objects";
import { answered } from "./xrpc";

const INTERNAL = "org.atgrp.internal";

/** A rotation key the group's DID lists: this host's (`host`), or anyone else's (`steward`), which this host can't tell apart, with who added it here and when, if it was added here. */
export interface RotationKeyView {
  readonly key: string;
  readonly holder: "host" | "steward";
  readonly addedBy?: string;
  readonly addedAt?: string;
}

/** The group's rotation keys, the highest rank first; whether this host's is among them, so that it can change them; and how many recovery keys a group may have. */
export interface RecoveryKeysView {
  readonly keys: readonly RotationKeyView[];
  readonly hostHolds: boolean;
  readonly max: number;
}

export const listRecoveryKeys = async (
  asking: Asking,
  sent: Sent<Record<string, unknown>>
): Promise<RecoveryKeysView> => {
  const me = await signedIn(asking, `${INTERNAL}.listRecoveryKeys`);
  const params = sent();
  const { did } = await groupAt(asking.env, String(params["group"]));

  return answered(groupObject(asking.env, did).recoveryKeys(me));
};

const change = async (
  asking: Asking,
  sent: Sent,
  method: "addRecoveryKey" | "removeRecoveryKey"
): Promise<Record<string, never>> => {
  const lxm = `${INTERNAL}.${method}`;

  const me = await signedIn(asking, lxm);
  const body = checked(lxm, sent);
  const { did } = await groupAt(asking.env, String(text(body, "group")));

  await answered(
    groupObject(asking.env, did).changeRecoveryKeys(
      me,
      method === "addRecoveryKey" ? "add" : "remove",
      String(text(body, "key")),
      Date.now()
    )
  );

  return {};
};

/** Puts a steward's key after the recovery keys there are, and above this host's. */
export const addRecoveryKey = async (
  asking: Asking,
  sent: Sent
): Promise<Record<string, never>> => change(asking, sent, "addRecoveryKey");

/** Takes a recovery key off, whoever added it, the rest keeping their order. */
export const removeRecoveryKey = async (
  asking: Asking,
  sent: Sent
): Promise<Record<string, never>> => change(asking, sent, "removeRecoveryKey");
