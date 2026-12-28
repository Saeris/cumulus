import { isHandle } from "@atcute/lexicons/syntax";
import type { GroupDO } from "./group-do";
import { hostHandle } from "./handles.ts";
import type { HostDO } from "./host-do";

/**
 * What the Worker is given: its bindings, the variables named as the reference host names them (so a launcher can map one set onto the other), and the host's two keys as secrets.
 */
export interface Env {
  readonly GROUP: DurableObjectNamespace<GroupDO>;
  readonly HOST: DurableObjectNamespace<HostDO>;
  /** Where the groups' blobs are kept (`blobKey`), once their routes arrive. */
  readonly BLOBS: R2Bucket;
  /** Its origin, with no trailing slash. Required: a Worker has no port to default to. */
  readonly PUBLIC_URL?: string;
  /** The commit it was built from, which the build itself sets (`scripts/worker-config.ts`): not a setting. */
  readonly COMMIT?: string;
  /** The stamp of the build it is, which no other build has, set as the commit is. */
  readonly BUILD?: string;
  /** Its own DID: `did:web:` of the public URL's host unless set. */
  readonly SERVICE_DID?: string;
  /** The PLC directory its groups' identities are published to. */
  readonly PLC_URL?: string;
  /** The domain its groups' handles are made under, with its leading dot: `.groups.example.com`. */
  readonly HANDLE_DOMAIN?: string;
  /** The labels under `HANDLE_DOMAIN` no new group may take, as the deployment uses them for something else, comma-separated, as the reference's `RESERVED_ADDRESSES`: none unless set. */
  readonly RESERVED_ADDRESSES?: string;
  /** Where the console is; the public URL unless set. */
  readonly CONSOLE_URL?: string;
  /** Whether this host starts groups only for its founders: `true` (or `on`) unless `false` (or `off`), for anyone, as the reference's `INVITE_REQUIRED`. */
  readonly INVITE_REQUIRED?: string;
  /** Founders by this host's own setting, comma-separated DIDs, beside those admitted: none when it names none. Only where an invite is required. */
  readonly GROUP_FOUNDERS?: string;
  /** The apps whose word makes someone a founder (`redeemAdmission`), comma-separated DIDs, as the reference's `FOUNDER_ISSUERS`: none unless set. */
  readonly FOUNDER_ISSUERS?: string;
  /** The relays asked to read its firehose, comma-separated. */
  readonly PDS_CRAWLERS?: string;
  /** Who runs this host, comma-separated DIDs: who may take a group down and put it back. */
  readonly HOST_ADMINS?: string;
  /** Whether this host holds one group at most, named by the host's own name: `true` (or `on`), or `false` (or `off`) unless set, for as many groups as come, each under `HANDLE_DOMAIN`. */
  readonly SINGLE_GROUP?: string;
  /** Secret: the K256 key it signs its groups' PLC operations with, as hex. */
  readonly PLC_ROTATION_KEY?: string;
  /** Secret: the one it signed them with before, while it is being changed: it signs for the groups whose DID lists it still. */
  readonly PLC_ROTATION_KEY_PREVIOUS?: string;
  /** Secret: the K256 key of its own `did:web` document, as hex. */
  readonly SIGNING_KEY?: string;
  /** Secret: the AES-256 key each group's private keys are stored sealed under, as hex; or `off`, to store them as they are again, having sealed them. Stored as they are where it isn't set. */
  readonly KEY_ENCRYPTION_KEY?: string;
  /** Secret: the key they were sealed under before, still read while any are. */
  readonly KEY_ENCRYPTION_KEY_PREVIOUS?: string;
}

/** The keys groups' private keys are sealed under, as hex: the one they are stored under now, or none, to store them as they are; and the one before, still read. */
export interface KeyEncryption {
  readonly current: string | undefined;
  readonly previous: string | undefined;
}

export interface Config {
  readonly publicUrl: string;
  readonly serviceDid: string;
  /** The commit it was built from, where the build knew one. */
  readonly commit: string | undefined;
  /** The stamp of the build it is, where it was built with one. */
  readonly build: string | undefined;
  readonly plcUrl: string;
  readonly handleDomain: string;
  /** In lower case. */
  readonly reservedAddresses: readonly string[];
  readonly consoleUrl: string;
  readonly inviteRequired: boolean;
  readonly groupFounders: readonly string[];
  readonly founderIssuers: readonly string[];
  readonly crawlers: readonly string[];
  readonly hostAdmins: readonly string[];
  /** Whether it holds one group at most, whose handle is the host's own name (`src/handles.ts`), as `SINGLE_GROUP` says: `handleDomain` names no group's then. */
  readonly singleGroup: boolean;
  /** As hex, as are the two after it. What a person's session with the console and an app's proofs rest on is derived from it alone. */
  readonly rotationKey: string;
  /** The one before it, while it is being changed: it signs for the groups whose DID lists it still (`src/rotation-keys.ts`), and leads the tokens given out under it to their group (`groupOfToken`), nothing else. */
  readonly previousRotationKey: string | undefined;
  readonly signingKey: string;
  readonly keyEncryption: KeyEncryption;
}

/** The environment doesn't describe a host that can run: said once, in the log, and answered as an internal error. */
export class ConfigError extends Error {
  override readonly name = "ConfigError";
}

const list = (value: string | undefined): string[] =>
  (value ?? "")
    .split(",")
    .map((item) => item.trim())
    .filter((item) => item !== "");

const hex = (
  name: string,
  value: string | undefined,
  kind = "private key"
): string => {
  if (value === undefined || !/^[\da-f]{64}$/iu.test(value)) {
    throw new ConfigError(`${name} is a 32-byte ${kind} as hex`);
  }

  return value.toLowerCase();
};

/**
 * How groups' private keys are stored, refused wherever it could be a mistake rather than guessed at, as a guess would store keys in a way nobody asked for: a value that is no key, one key given as both, or a previous key with nothing said of what to store keys under now, which a secret deleted by accident looks like, and turning sealing off (`off`) doesn't.
 */
const keyEncryptionFrom = (env: Env): KeyEncryption => {
  const { KEY_ENCRYPTION_KEY: now, KEY_ENCRYPTION_KEY_PREVIOUS: before } = env;

  if (now === undefined && before !== undefined) {
    throw new ConfigError(
      "KEY_ENCRYPTION_KEY_PREVIOUS is the key groups' keys were sealed under before, and KEY_ENCRYPTION_KEY doesn't say what to store them under now: set it to a key, or to off to store them unsealed"
    );
  }

  const current =
    now === undefined || now === "off"
      ? undefined
      : hex("KEY_ENCRYPTION_KEY", now, "key");
  const previous =
    before === undefined
      ? undefined
      : hex("KEY_ENCRYPTION_KEY_PREVIOUS", before, "key");

  if (current !== undefined && current === previous) {
    throw new ConfigError(
      "KEY_ENCRYPTION_KEY and KEY_ENCRYPTION_KEY_PREVIOUS are the same key: the previous one is the one replaced"
    );
  }

  return { current, previous };
};

/** The host's rotation key, and the one before it while it is being changed, refused where one key is given as both: the groups that list it would be taken for changed already. */
const rotationFrom = (
  env: Env
): Pick<Config, "rotationKey" | "previousRotationKey"> => {
  const rotationKey = hex("PLC_ROTATION_KEY", env.PLC_ROTATION_KEY);
  const previousRotationKey =
    env.PLC_ROTATION_KEY_PREVIOUS === undefined
      ? undefined
      : hex("PLC_ROTATION_KEY_PREVIOUS", env.PLC_ROTATION_KEY_PREVIOUS);

  if (rotationKey === previousRotationKey) {
    throw new ConfigError(
      "PLC_ROTATION_KEY and PLC_ROTATION_KEY_PREVIOUS are the same key: the previous one is the one replaced"
    );
  }

  return { rotationKey, previousRotationKey };
};

/** A setting that is on (`true`, `on`) or off (`false`, `off`), as the reference reads `INVITE_REQUIRED`, and `unset` when it isn't set. */
const flag = (
  name: string,
  value: string | undefined,
  unset: boolean
): boolean => {
  if (value === undefined) {
    return unset;
  }

  if (value === "true" || value === "on") {
    return true;
  }

  if (value === "false" || value === "off") {
    return false;
  }

  throw new ConfigError(`${name} is true or false, not ${value}`);
};

/** `did:web:` of a host, its port encoded as the method requires. */
export const didWeb = (host: string): string =>
  `did:web:${host.replace(":", "%3A")}`;

/**
 * The config the environment describes, with the reference host's defaults where it has one.
 */
export const configFrom = (env: Env): Config => {
  const publicUrl = (env.PUBLIC_URL ?? "").replace(/\/+$/u, "");
  const host = /^https?:\/\/(?<host>[^/]+)$/u.exec(publicUrl)?.groups?.["host"];

  if (host === undefined) {
    throw new ConfigError(`PUBLIC_URL is no origin: ${publicUrl}`);
  }

  const consoleUrl = (env.CONSOLE_URL ?? publicUrl).replace(/\/+$/u, "");

  // The console's sign-in is at paths of its own on it, so with a path it would name a client id and a callback nothing answers.
  if (
    !URL.canParse(consoleUrl) ||
    new URL(consoleUrl).origin !== consoleUrl ||
    !/^https?:/u.test(consoleUrl)
  ) {
    throw new ConfigError(
      `CONSOLE_URL is an origin on http or https, as https://example.com, not ${consoleUrl}`
    );
  }

  const handleDomain = env.HANDLE_DOMAIN ?? ".test";

  if (!handleDomain.startsWith(".")) {
    throw new ConfigError(`HANDLE_DOMAIN starts with a dot: .${handleDomain}`);
  }

  const reservedAddresses = list(env.RESERVED_ADDRESSES);
  const unlabelled = reservedAddresses.find(
    (item) => !/^[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?$/iu.test(item)
  );

  if (unlabelled !== undefined) {
    throw new ConfigError(
      `RESERVED_ADDRESSES takes labels of letters, digits and dashes, not ${unlabelled}`
    );
  }

  const inviteRequired = flag("INVITE_REQUIRED", env.INVITE_REQUIRED, true);
  const groupFounders = list(env.GROUP_FOUNDERS);

  // A host open to anyone has no one it starts groups for alone: the two settings say opposite things, so neither is guessed at.
  if (!inviteRequired && groupFounders.length > 0) {
    throw new ConfigError(
      "GROUP_FOUNDERS names founders, and INVITE_REQUIRED is off, starting groups for anyone: set one or the other"
    );
  }

  const singleGroup = flag("SINGLE_GROUP", env.SINGLE_GROUP, false);

  // Its one group is named by the host's own name: a domain for groups' handles, set, says otherwise, so neither is guessed at. Unset, HANDLE_DOMAIN's default names nothing.
  if (singleGroup && env.HANDLE_DOMAIN !== undefined) {
    throw new ConfigError(
      "HANDLE_DOMAIN names a domain for groups' handles, and SINGLE_GROUP names its one group by the host's own name: set one or the other"
    );
  }

  if (singleGroup && !isHandle(hostHandle(publicUrl))) {
    throw new ConfigError(
      `SINGLE_GROUP names its group by the host's own name, and ${hostHandle(publicUrl)} is no handle`
    );
  }

  return {
    publicUrl,
    serviceDid: env.SERVICE_DID ?? didWeb(host),
    commit: env.COMMIT,
    build: env.BUILD,
    plcUrl: (env.PLC_URL ?? "https://plc.directory").replace(/\/+$/u, ""),
    handleDomain: handleDomain.toLowerCase(),
    reservedAddresses: reservedAddresses.map((label) => label.toLowerCase()),
    consoleUrl,
    inviteRequired,
    groupFounders,
    founderIssuers: list(env.FOUNDER_ISSUERS),
    // A service's URL is one with or without its trailing slash.
    crawlers: list(env.PDS_CRAWLERS).map((url) => url.replace(/\/+$/u, "")),
    hostAdmins: list(env.HOST_ADMINS),
    singleGroup,
    ...rotationFrom(env),
    signingKey: hex("SIGNING_KEY", env.SIGNING_KEY),
    keyEncryption: keyEncryptionFrom(env)
  };
};
