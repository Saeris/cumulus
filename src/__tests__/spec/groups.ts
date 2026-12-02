/**
 * What the conformance tests ask of the host in its sandbox (`../sandbox.ts`): a group made as its founder's app makes one, and a method read as anyone reads it.
 */
import type { DidDocument } from "@atcute/identity";
import { createGroup, HANDLE_DOMAIN, type Sandbox } from "../sandbox";

export interface Group {
  readonly did: string;
  readonly handle: string;
}

/** A group at `label` under the host's handle domain, made by `founder` (an account's name in the sandbox). */
export const makeGroup = async (
  sandbox: Sandbox,
  founder: string,
  label: string,
  input: Record<string, unknown> = {}
): Promise<Group> => {
  const account = sandbox.accounts[founder];

  if (account === undefined) {
    throw new Error(`the sandbox has no ${founder}`);
  }

  const handle = `${label}${HANDLE_DOMAIN}`;
  const response = await createGroup(sandbox, account, {
    handle,
    displayName: label,
    ...input
  });

  if (!response.ok) {
    throw new Error(`no group ${handle}: ${await response.text()}`);
  }

  const { did } = await response.json<{ did: string }>();

  return { did, handle: handle.toLowerCase() };
};

/** A query to the host, as anyone asks it. */
export const query = async (
  sandbox: Sandbox,
  nsid: string,
  params: Record<string, string> = {}
): Promise<Response> =>
  sandbox.fetch(`/xrpc/${nsid}?${new URLSearchParams(params).toString()}`);

/** `did`'s document, as the sandbox's PLC directory serves it. */
export const didDocument = async (
  sandbox: Sandbox,
  did: string
): Promise<DidDocument> =>
  (
    await sandbox.terrarium.fetch(new Request(`https://plc.directory/${did}`))
  ).json<DidDocument>();
