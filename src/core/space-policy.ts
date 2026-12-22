/**
 * The policies a group keeps its spaces under: this host's own, `org.atgrp.policy`, and atproto's baseline policies beside it, as Bluesky's reference host keeps them from v0.14.0 (`space_policy.rs`) and atproto's PDS normalizes them (`space-policy/policy.js`): `com.atproto.personalspace.policy`, which lets in the authority alone; and `com.atproto.memberspace.policy`, which lets in a list of members, each reading, writing or both, and anyone reading or writing if it says so. A group keeps an inbox under the second, open to every writer, as a person keeps theirs.
 *
 * Each of atproto's is kept as given, its defaults filled in and every field its lexicon does not define dropped. None grants a group's roles anything of its own: there, each role holds what its group-wide space permissions reach (`Group.policy`). A memberspace's members are kept beside it (`Spaces.putMember`).
 *
 * A memberspace's `allowedApps` names the apps alone that may read it, by client id, whoever asks: `authorizeSpaceSync` gives a credential only to one proved by its `clientAttestation` (`src/oauth-clients.ts`).
 *
 * `com.atproto.managedspace.policy`, which asks an app each time, is refused (`UnsupportedPolicy`): this host can't yet hold anyone to it, and a policy kept but not held to would let in those it means to keep out.
 */
import type { JsonValue } from "./json";
import { POLICY } from "./rbac";
import { XrpcError } from "./xrpc-error";

export const PERSONAL = "com.atproto.personalspace.policy";
export const MEMBER = "com.atproto.memberspace.policy";
export const MANAGED = "com.atproto.managedspace.policy";
/** A memberspace's member, as published in the authority's repo there. */
export const MEMBER_RECORD = "com.atproto.memberspace.member";

/** A space's policy as kept, by its kind: this host's own, as its record has it; or one of atproto's, normalized. */
export type SpacePolicy =
  | { readonly kind: "group"; readonly policy: Record<string, JsonValue> }
  | { readonly kind: "personal" }
  | {
      readonly kind: "member";
      readonly publicRead: boolean;
      readonly publicWrite: boolean;
      /** The apps alone that may read it, by client id, if it names any. */
      readonly allowedApps?: readonly string[];
      readonly publishPolicy: boolean;
      readonly publishMembers: boolean;
    };

const field = (value: unknown, key: string): unknown =>
  typeof value === "object" && value !== null
    ? (Reflect.get(value, key) as unknown)
    : undefined;

const unsupported = (message: string): XrpcError =>
  new XrpcError(400, "UnsupportedPolicy", message);

/**
 * `asked`, one of atproto's baseline policies as its lexicon has checked it (a method's input, or an archive's reading), as kept: its defaults filled in, and what its lexicon does not define dropped. Any other policy is `UnsupportedPolicy`, as are those this host keeps no space under yet (see above).
 */
export const normalized = (asked: unknown): SpacePolicy => {
  const flag = (name: string): boolean => field(asked, name) === true;

  switch (field(asked, "$type")) {
    case PERSONAL: {
      return { kind: "personal" };
    }
    case MEMBER: {
      const apps = field(asked, "allowedApps");

      return {
        kind: "member",
        publicRead: flag("publicRead"),
        publicWrite: flag("publicWrite"),
        ...(Array.isArray(apps) && { allowedApps: apps.map(String) }),
        publishPolicy: flag("publishPolicy"),
        publishMembers: flag("publishMembers")
      };
    }
    case MANAGED: {
      throw unsupported(
        `this host keeps no space under ${MANAGED}: it asks no managing app`
      );
    }
    default: {
      throw unsupported(
        `a space is kept under ${POLICY}, ${PERSONAL} or ${MEMBER}`
      );
    }
  }
};

/** The policy `stored`, as kept with its space: refused loudly if it is of no kind this host keeps, which nothing writes. */
export const keptAs = (stored: unknown): SpacePolicy => {
  const kind = field(stored, "$type");

  if (kind === POLICY) {
    // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- its lexicon checked it before it was kept
    return { kind: "group", policy: stored as Record<string, JsonValue> };
  }

  if (kind === PERSONAL || kind === MEMBER) {
    return normalized(stored);
  }

  throw new Error(`a space is kept under ${JSON.stringify(kind)}`);
};

/** `policy` as JSON, as it is kept, published and answered: atproto's with each of its fields. */
export const asJson = (policy: SpacePolicy): Record<string, JsonValue> => {
  switch (policy.kind) {
    case "group": {
      return policy.policy;
    }
    case "personal": {
      return { $type: PERSONAL };
    }
    case "member": {
      return {
        $type: MEMBER,
        publicRead: policy.publicRead,
        publicWrite: policy.publicWrite,
        ...(policy.allowedApps !== undefined && {
          allowedApps: [...policy.allowedApps]
        }),
        publishPolicy: policy.publishPolicy,
        publishMembers: policy.publishMembers
      };
    }
    default: {
      throw new Error("a space's policy of no kind this host keeps");
    }
  }
};

/** Whether `policy` is published in its space as the authority's `com.atproto.space.policy/self`: this host's own always, as the spec has it; atproto's when it says `publishPolicy`. */
export const publishesPolicy = (policy: SpacePolicy): boolean =>
  policy.kind === "group" || (policy.kind === "member" && policy.publishPolicy);

/** Whether a memberspace's members are published in it, each as the authority's `com.atproto.memberspace.member`. */
export const publishesMembers = (policy: SpacePolicy): boolean =>
  policy.kind === "member" && policy.publishMembers;
