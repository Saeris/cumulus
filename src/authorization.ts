/**
 * Signing an app in as a group, from the member's side, as the reference group host answers it (`authorization.rs`): the console's approval page reads the request (`getAuthorization`), the member picks the group, and approves (`approveAuthorization`) or declines (`declineAuthorization`). The member is whoever their own service auth or the console's cookie names, so who signed an app in is never a guess, and the grant is theirs: it ends when they are put out.
 *
 * An app that asks to make a group (`prompt=create`, the spec's "Creating a group") is answered the same way, but only for a group made since it asked, which the approval page makes first with `createGroup`, the member its founder: the session it gets is the new group's. The spec says no more of how the group is named, so its handle and name are the page's to ask the member, as `createGroup` takes them.
 *
 * What the app gets is narrowed to what the member's roles allow at approval (`src/core/narrow.ts`), in the group's object, and made concrete there. The request waits in the host's object (`src/requests.ts`) until it is answered: the group keeps the code first, then the request is taken, so a request approved twice, or once and declined, gives one answer.
 */
import type { Config, Env } from "./config";
import { sha256 } from "./dpop";
import { tokenFor } from "./grants";
import { groupObject, hostObject } from "./objects";
import { checked, type Sent } from "./lexicons";
import { groupNotFound } from "./group";
import { caller, signedIn, type Asking } from "./membership";
import { consoleOthers } from "./console";
import { actorView } from "./did-resolver";
import { mayFound } from "./founders";
import { clientOf } from "./oauth-clients";
import { pendingRequest, redirectTo } from "./oauth";
import { permissionSets, spaceDeclaration } from "./permission-sets";
import type { Pushed } from "./requests";
import { permissionSetOf, spacePermission, type OtherSet } from "./core/scopes";
import { answered, inactive } from "./xrpc";
import { XrpcError } from "./core/xrpc-error";

const INTERNAL = "org.atgrp.internal";

const expired = (): XrpcError =>
  new XrpcError(
    400,
    "ExpiredRequest",
    "this sign-in request has expired; go back to the app and try again"
  );

const forbidden = (message: string): XrpcError =>
  new XrpcError(403, "Forbidden", message);

/** The request `requestUri` names, while it waits on a member, or `ExpiredRequest`. */
const pending = async (env: Env, requestUri: string): Promise<Pushed> => {
  const found = await pendingRequest(env, requestUri);

  if (found === undefined) {
    throw expired();
  }

  return found;
};

/** What the request asks for, each scope. */
const requested = (request: Pushed): string[] =>
  request.parameters.scope.split(" ");

/** The group an app named in its `login_hint`, by handle or DID, if it is one here and switched on. */
const namedGroup = async (
  env: Env,
  request: Pushed
): Promise<string | undefined> => {
  const hint = request.parameters.login_hint;

  if (hint === undefined) {
    return undefined;
  }

  const found = await hostObject(env).find(
    hint
      .replace(/^at:\/\//u, "")
      .replace(/^@/u, "")
      .toLowerCase()
  );

  return found?.status === "active" ? found.did : undefined;
};

/** Whether `group` was made since `request` was pushed: for an app that asked to make one (`prompt=create`), the only kind of group it may be approved for. */
const madeFor = async (
  env: Env,
  request: Pushed,
  group: string
): Promise<boolean> =>
  ((await hostObject(env).createdAt(group)) ?? 0) >= request.createdAt;

/** Whether `url`, which a client's metadata names as its home page or logo, may be shown for the client `id`: https (http too, for a host on http) on the client id's own origin, with no credentials or fragment. */
const shown = (id: string, url: unknown, httpHere: boolean): boolean => {
  if (typeof url !== "string") {
    return false;
  }

  try {
    const at = new URL(url);
    const client = new URL(id);

    return (
      (at.protocol === "https:" || (httpHere && at.protocol === "http:")) &&
      at.username === "" &&
      at.password === "" &&
      at.hash === "" &&
      at.origin === client.origin
    );
  } catch {
    return false;
  }
};

/** The app as the approval page names it: its id, and its name and home page, as its metadata says. Its logo is left out: the reference draws it from `/img/app`, which this host doesn't serve. */
const appView = (
  config: Config,
  id: string,
  metadata: Readonly<Record<string, unknown>>
): Record<string, unknown> => {
  const httpHere = config.publicUrl.startsWith("http://");
  const name = metadata["client_name"];
  const uri = metadata["client_uri"];

  return {
    clientId: id,
    ...(typeof name === "string" && { name }),
    ...(shown(id, uri, httpHere) && { uri })
  };
};

/** What each permission set among `scopes`, the standard's or another app's in `sets`, is called and says it is for, once each. */
const labels = (
  scopes: readonly string[],
  sets: Readonly<Record<string, OtherSet>>
): Array<Record<string, unknown>> =>
  [...new Set(scopes)].flatMap((scope) => {
    const set: { title?: unknown; detail?: unknown } | undefined =
      permissionSetOf(scope) ?? sets[scope];

    return set === undefined || typeof set.detail !== "string"
      ? []
      : [
          {
            scope,
            ...(typeof set.title === "string" && { title: set.title }),
            text: set.detail
          }
        ];
  });

/** Each type of space `scopes` names, but `*`, as its lexicon declares it, once each, in NSID order: one whose lexicon doesn't resolve, or isn't a space's, is left out, and the page shows its NSID. */
const spaces = async (
  config: Config,
  scopes: readonly string[]
): Promise<unknown[]> => {
  const types = new Set(
    scopes.flatMap((scope) => {
      const type = spacePermission(scope)?.spaceType;

      return type === undefined || type === "*" ? [] : [type];
    })
  );
  const declared = await Promise.all(
    [...types].toSorted().map(async (type) => spaceDeclaration(config, type))
  );

  return declared.filter((one) => one !== undefined);
};

/**
 * An app's pending request to sign in as a group, as the caller would approve it: the app, what it asked for (with each type of space it and what a group would give in its place name, as the reference has it from v0.11.0), and the groups they may sign it in as (the one its `login_hint` names, or every group here where they hold a role), each with what their roles there would let it do.
 */
export const getAuthorization = async (
  asking: Asking,
  sent: Sent<Record<string, unknown>>
): Promise<Record<string, unknown>> => {
  const { env, config } = asking;
  const me = await signedIn(asking, `${INTERNAL}.getAuthorization`);
  const params = sent();
  const request = await pending(env, String(params["requestUri"]));
  const asked = requested(request);
  const metadata = await clientOf(request.clientId, config.publicUrl).then(
    ({ metadata: theirs }) => theirs,
    () => ({})
  );
  const named = await namedGroup(env, request);
  const creating = request.parameters.prompt === "create";
  const theirs =
    named === undefined || creating
      ? await hostObject(env).groupsOf(me)
      : [named];
  const made = await Promise.all(
    theirs.map(async (group) => madeFor(env, request, group))
  );
  // An app making a group is offered only a group made for it.
  const groups = theirs.filter((_, index) => !creating || made[index] === true);
  const sets = await permissionSets(env, config, asked);
  const offered = await Promise.all(
    groups.map(async (group) =>
      answered(
        groupObject(env, group).offer(me, asked, sets, config.serviceDid)
      )
    )
  );
  const granted = offered.flatMap((group) =>
    group.granted.map((one) => one.scope)
  );
  const hint = request.parameters.login_hint;

  return {
    client: appView(config, request.clientId, metadata),
    requested: asked.map((scope) => ({ scope })),
    labels: labels([...asked, ...granted], sets),
    spaces: await spaces(config, [...asked, ...granted]),
    groups: offered,
    ...(hint !== undefined && { loginHint: hint }),
    // cumulus's own: the app asked to make a group (`prompt=create`), which the page makes with createGroup before approving for it.
    ...(creating && { prompt: "create" })
  };
};

/**
 * Approves an app's pending request to sign in as a group: it gets what the caller's roles there allow of what it asked, and the grant is theirs. The URL to send the browser back to the app with, carrying the code.
 */
export const approveAuthorization = async (
  asking: Asking,
  sent: Sent
): Promise<{ redirectUrl: string }> => {
  const lxm = `${INTERNAL}.approveAuthorization`;

  const { env, config } = asking;
  const me = await signedIn(asking, lxm);
  const body = checked(lxm, sent);
  // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- its lexicon has checked both are there
  const { requestUri, group } = body as { requestUri: string; group: string };
  const request = await pending(env, requestUri);
  const found = await hostObject(env).find(group);
  const named = await namedGroup(env, request);

  if (found?.did !== group) {
    throw groupNotFound();
  }

  if (found.status !== "active") {
    throw inactive(group, found.status);
  }

  if (named !== undefined && named !== group) {
    throw forbidden("the app asked to sign in as another group");
  }

  if (
    request.parameters.prompt === "create" &&
    !(await madeFor(env, request, group))
  ) {
    throw forbidden(
      "the app asked to make a group: approve it for a group made since it asked"
    );
  }

  const asked = requested(request);
  const sets = await permissionSets(env, config, asked);
  const code = await tokenFor(config.rotationKey, group);
  const now = Date.now();

  await answered(
    groupObject(env, group).approve({
      member: me,
      requested: asked,
      sets,
      serviceDid: config.serviceDid,
      codeHash: await sha256(code),
      code: {
        clientId: request.clientId,
        clientAuth: request.clientAuth,
        redirectUri: request.parameters.redirect_uri,
        codeChallenge: request.parameters.code_challenge,
        dpopJkt: request.parameters.dpop_jkt
      },
      now
    })
  );

  // Answered once: a request approved or declined meanwhile gives no code here, and the one kept lapses unexchanged.
  if (!(await hostObject(env).takeRequest(request.id, now))) {
    throw expired();
  }

  return {
    redirectUrl: redirectTo(config, request.parameters, [["code", code]])
  };
};

/** Declines an app's pending request: the URL to send the browser back to it with, carrying `access_denied`. */
export const declineAuthorization = async (
  asking: Asking,
  sent: Sent
): Promise<{ redirectUrl: string }> => {
  const lxm = `${INTERNAL}.declineAuthorization`;

  const { env, config } = asking;

  await signedIn(asking, lxm);
  const body = checked(lxm, sent);

  // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- its lexicon has checked it is there
  const { requestUri } = body as { requestUri: string };
  const request = await pending(env, requestUri);

  if (!(await hostObject(env).takeRequest(request.id, Date.now()))) {
    throw expired();
  }

  return {
    redirectUrl: redirectTo(config, request.parameters, [
      ["error", "access_denied"],
      ["error_description", "the request was declined"]
    ])
  };
};

/** Who is asking, by their service auth or the console's cookie, and whether this host starts groups for them; and the other accounts this browser is signed in to, the one used last first. Nothing, for no one. No `signUpAt`: this host signs no one up. */
export const getViewer = async (
  asking: Asking
): Promise<Record<string, unknown>> => {
  const { env, config, headers } = asking;
  const me = await caller(asking, `${INTERNAL}.getViewer`);

  if (me === undefined) {
    return {};
  }

  const others = await consoleOthers(env, config, headers, me);

  return {
    actor: {
      ...(await actorView(config.plcUrl, me)),
      canCreateGroup: await mayFound(env, config, me)
    },
    ...(others.length > 0 && {
      accounts: await Promise.all(
        others.map(async ([did]) => actorView(config.plcUrl, did))
      )
    })
  };
};

/**
 * A person as a view names them, to someone signed in: themselves, with whether this host starts groups for them, or a member of a group here, as the reference's `getActor` shows them (`actors.rs`); `ActorNotFound` for anyone else. The reference also shows someone only asking to join a group, whom this host has no index of: they are not found here.
 */
export const getActor = async (
  asking: Asking,
  sent: Sent<Record<string, unknown>>
): Promise<Record<string, unknown>> => {
  const { env, config } = asking;
  const me = await signedIn(asking, `${INTERNAL}.getActor`);
  const params = sent();
  const actor = String(params["actor"]);

  if (actor !== me && (await hostObject(env).groupsOf(actor)).length === 0) {
    throw new XrpcError(400, "ActorNotFound", `no one here by ${actor}`);
  }

  return {
    ...(await actorView(config.plcUrl, actor)),
    ...(actor === me && { canCreateGroup: await mayFound(env, config, me) })
  };
};

/** How this host shows itself: as the console's own, since it reads none of the reference's branding settings (`SERVICE_NAME`, `LOGO_URL` and the rest). */
export const getBrand = (): Record<string, unknown> => ({
  links: {},
  backgrounds: {},
  colors: {}
});
