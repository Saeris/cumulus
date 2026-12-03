/**
 * A migration tool moving a group between two hosts by the standard account migration flow, as `goat` or the account migration guide drives a PDS account: over the network alone, with the group's session at its old host (an app signed in as the group, `as-group.ts`'s DPoP key) and the session its new host's `createAccount` gives (`Bearer`, as a PDS's legacy session is sent). Each step stops where a test asks, so a move can be left halfway.
 */
import type { Prover } from "./as-group";
import { asGroup, proven } from "./as-group";
import type { HostReach } from "./sandbox";
import { query, type Answer, type Group } from "./spec/groups";

export const CREATE_ACCOUNT = "com.atproto.server.createAccount";
export const CAR = "application/vnd.ipld.car";
export const STAR = "application/vnd.dasl.star";

/** What a migration tool asks of the group's session at its old host: reading every space, writing as an admin does, its files, and what the standard flow asks of the account it moves. */
export const MOVING = [
  "atproto",
  "include:org.atgrp.authManageAdmin",
  "space:*?action=read",
  "repo:*",
  "blob:*/*",
  "identity:*",
  "account:status?action=manage",
  `rpc:${CREATE_ACCOUNT}?aud=*`
].join(" ");

/** A session as the group, at its old host. */
export interface Session {
  token: string;
  key: Prover;
  body: Record<string, unknown>;
}

/** The two hosts a group moves between. */
export interface Hosts {
  readonly from: HostReach;
  readonly to: HostReach;
}

/** Fails the step, or the setting up, unless `answer` is a success. */
export const ok = (what: string, { status, body }: Answer): void => {
  if (status !== 200) {
    throw new Error(`${what} refused: ${JSON.stringify(body)}`);
  }
};

export const bytesOf = async (response: Response): Promise<Uint8Array> =>
  new Uint8Array(await response.arrayBuffer());

export const answerOf = async (response: Response): Promise<Answer> => {
  const text = await response.text();

  return {
    status: response.status,
    // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- an XRPC answer's JSON body
    body: text === "" ? {} : (JSON.parse(text) as Record<string, unknown>)
  };
};

/** A request to `host` with the session `createAccount` gave (`Bearer`, as a PDS's legacy session is sent), or with `token` as any bearer: a GET with `params`, or a POST of JSON or of `bytes` of `type`. */
export const arriving = async (
  host: HostReach,
  token: string | undefined,
  nsid: string,
  {
    params,
    json,
    bytes,
    type
  }: {
    params?: Record<string, string>;
    json?: unknown;
    bytes?: Uint8Array;
    type?: string;
  } = {}
): Promise<Response> =>
  host.fetch(
    `/xrpc/${nsid}${params === undefined ? "" : `?${new URLSearchParams(params).toString()}`}`,
    {
      method: json === undefined && bytes === undefined ? "GET" : "POST",
      headers: {
        ...(token !== undefined && { authorization: `Bearer ${token}` }),
        ...(json !== undefined && { "content-type": "application/json" }),
        ...(bytes !== undefined && { "content-type": type ?? "" })
      },
      ...(json !== undefined && { body: JSON.stringify(json) }),
      ...(bytes !== undefined && { body: bytes })
    }
  );

/** A GET of `nsid` at `host` with a session as the group: the raw answer. */
export const sessionGet = async (
  host: HostReach,
  session: { token: string; key: Prover },
  nsid: string,
  params: Record<string, string> = {}
): Promise<Response> =>
  proven(
    host,
    session.key,
    `/xrpc/${nsid}?${new URLSearchParams(params).toString()}`,
    { method: "GET", token: session.token }
  );

/** A POST of `nsid` with no input, as a procedure taking none is called. */
export const sessionPost = async (
  host: HostReach,
  session: { token: string; key: Prover },
  nsid: string
): Promise<Answer> =>
  answerOf(
    await proven(host, session.key, `/xrpc/${nsid}`, { token: session.token })
  );

/** What a migration tool holds of a move under way: the session the new host gave, each step's answer by its method, and the operation the old host signed. */
export interface Moved {
  token: string;
  answers: Map<string, unknown>;
  operation?: Record<string, unknown>;
}

/** How far a move goes: made at the new host; its repos, spaces and files there; its PLC operation signed by the old host; submitted; switched on there. */
export type Step =
  | "created"
  | "imported"
  | "signed"
  | "submitted"
  | "activated";

const STEPS: readonly Step[] = [
  "created",
  "imported",
  "signed",
  "submitted",
  "activated"
];

/** An answer's JSON, kept under `what`, or the step's refusal thrown. */
const must = async (
  answers: Map<string, unknown>,
  what: string,
  response: Response
): Promise<unknown> => {
  const text = await response.text();

  if (!response.ok) {
    throw new Error(`${what} refused: ${text}`);
  }

  const body: unknown = text === "" ? {} : JSON.parse(text);

  answers.set(what, body);

  return body;
};

/** The group's service auth for `createAccount` at the new host, from its old host. */
export const consent = async (
  { from: old, to: fresh }: Hosts,
  mover: Session
): Promise<string> => {
  const answer = await sessionGet(
    old,
    mover,
    "com.atproto.server.getServiceAuth",
    {
      aud: fresh.did,
      lxm: CREATE_ACCOUNT,
      exp: String(Math.floor(Date.now() / 1000) + 600)
    }
  );

  return (await answer.json<{ token: string }>()).token;
};

/**
 * A migration tool moving `group` from the old host to the new as far as `until`, by the standard flow alone, each step in its order: the group's service auth from its old host and `createAccount` at the new; its public repo, then each space it has a repo in (of its own, the space's state first), then its files, each from where its record is; the credentials the new host recommends, signed by the old host after `requestPlcOperationSignature`; submitted by the new host; switched on there. Switching it off at the old host is the caller's last step.
 */
export const move = async (
  { from: old, to: fresh }: Hosts,
  group: Group,
  mover: Session,
  handle: string,
  until: Step
): Promise<Moved> => {
  const reached = (step: Step): boolean =>
    STEPS.indexOf(step) <= STEPS.indexOf(until);
  const answers = new Map<string, unknown>();

  await must(
    answers,
    "com.atproto.server.getServiceAuth",
    await sessionGet(old, mover, "com.atproto.server.getServiceAuth", {
      aud: fresh.did,
      lxm: CREATE_ACCOUNT
    })
  );

  const { token: auth } = answers.get("com.atproto.server.getServiceAuth") as {
    token: string;
  };
  const { accessJwt: token } = (await must(
    answers,
    CREATE_ACCOUNT,
    await arriving(fresh, auth, CREATE_ACCOUNT, {
      json: { handle, did: group.did }
    })
  )) as { accessJwt: string };
  const moved: Moved = { token, answers };

  if (!reached("imported")) {
    return moved;
  }

  await must(
    answers,
    "com.atproto.repo.importRepo",
    await arriving(fresh, token, "com.atproto.repo.importRepo", {
      bytes: await bytesOf(
        await query(old, "com.atproto.sync.getRepo", { did: group.did })
      ),
      type: CAR
    })
  );

  const { spaces } = (await must(
    answers,
    "com.atproto.space.listSpaces",
    await sessionGet(old, mover, "com.atproto.space.listSpaces")
  )) as { spaces: { space: string }[] };

  /** One space carried across: of the group's own, its state first; then its repo there. */
  const carrySpace = async (space: string): Promise<void> => {
    if (space.startsWith(`at:space/${group.did}/`)) {
      const meta = await sessionGet(
        old,
        mover,
        "com.atproto.space.exportSpaceMeta",
        { space }
      );

      await must(
        answers,
        "com.atproto.space.importSpaceMeta",
        await arriving(fresh, token, "com.atproto.space.importSpaceMeta", {
          bytes: await bytesOf(meta),
          type: STAR
        })
      );
    }

    const repo = await sessionGet(old, mover, "com.atproto.space.getRepo", {
      space,
      repo: group.did
    });

    await must(
      answers,
      "com.atproto.space.importRepo",
      await arriving(fresh, token, "com.atproto.space.importRepo", {
        bytes: await bytesOf(repo),
        type: STAR
      })
    );
  };

  /** One file carried across, from where its record is: a space's, which the session reads, or the public repo's, which anyone does. A record in a space is named `at:space/<authority>/<type>/<skey>/<repo>/<collection>/<rkey>`. */
  const carryFile = async (cid: string, recordUri: string): Promise<void> => {
    const space = recordUri.startsWith("at:space/")
      ? recordUri.split("/").slice(0, 4).join("/")
      : undefined;
    const file =
      space === undefined
        ? await query(old, "com.atproto.sync.getBlob", { did: group.did, cid })
        : await sessionGet(old, mover, "com.atproto.space.getBlob", {
            space,
            repo: group.did,
            cid
          });

    if (!file.ok) {
      throw new Error(`${cid} could not be read: ${await file.text()}`);
    }

    await must(
      answers,
      "com.atproto.repo.uploadBlob",
      await arriving(fresh, token, "com.atproto.repo.uploadBlob", {
        bytes: await bytesOf(file),
        type: file.headers.get("content-type") ?? ""
      })
    );
  };

  for (const { space } of spaces) {
    // oxlint-disable-next-line eslint/no-await-in-loop -- each space in turn, as the tool carries them
    await carrySpace(space);
  }

  const { blobs } = (await must(
    answers,
    "com.atproto.repo.listMissingBlobs",
    await arriving(fresh, token, "com.atproto.repo.listMissingBlobs")
  )) as { blobs: { cid: string; recordUri: string }[] };

  for (const { cid, recordUri } of blobs) {
    // oxlint-disable-next-line eslint/no-await-in-loop -- each file in turn
    await carryFile(cid, recordUri);
  }

  if (!reached("signed")) {
    return moved;
  }

  const recommended = await must(
    answers,
    "com.atproto.identity.getRecommendedDidCredentials",
    await arriving(
      fresh,
      token,
      "com.atproto.identity.getRecommendedDidCredentials"
    )
  );

  ok(
    "requestPlcOperationSignature",
    await sessionPost(
      old,
      mover,
      "com.atproto.identity.requestPlcOperationSignature"
    )
  );

  const signed = await asGroup(
    old,
    mover,
    "com.atproto.identity.signPlcOperation",
    { body: recommended }
  );

  ok("signPlcOperation", signed);
  moved.operation = signed.body["operation"] as Record<string, unknown>;

  if (!reached("submitted")) {
    return moved;
  }

  await must(
    answers,
    "com.atproto.identity.submitPlcOperation",
    await arriving(fresh, token, "com.atproto.identity.submitPlcOperation", {
      json: { operation: moved.operation }
    })
  );

  if (!reached("activated")) {
    return moved;
  }

  await must(
    answers,
    "com.atproto.server.activateAccount",
    await arriving(fresh, token, "com.atproto.server.activateAccount", {
      json: {}
    })
  );

  return moved;
};
