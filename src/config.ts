import type { GroupDO } from "./group-do";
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
  /** Its own DID: `did:web:` of the public URL's host unless set. */
  readonly SERVICE_DID?: string;
  /** The PLC directory its groups' identities are published to. */
  readonly PLC_URL?: string;
  /** The domain its groups' handles are made under, with its leading dot: `.groups.example.com`. */
  readonly HANDLE_DOMAIN?: string;
  /** Where the console is; the public URL unless set. */
  readonly CONSOLE_URL?: string;
  /** Who this host starts groups for, comma-separated DIDs: anyone when it names none. */
  readonly GROUP_FOUNDERS?: string;
  /** The relays asked to read its firehose, comma-separated. */
  readonly PDS_CRAWLERS?: string;
  /** Who runs this host, comma-separated DIDs: who may take a group down and put it back. */
  readonly HOST_ADMINS?: string;
  /** An experiment of this host's own, no part of the spec: `true` lets a group's spaces be inboxes that accounts outside it write in, and a group write in other accounts' public-write spaces (`src/experimental/inboxes.ts`). Off unless it is `true`. */
  readonly EXPERIMENTAL_GROUP_INBOXES?: string;
  /** Secret: the K256 key it signs its groups' PLC operations with, as hex. */
  readonly PLC_ROTATION_KEY?: string;
  /** Secret: the K256 key of its own `did:web` document, as hex. */
  readonly SIGNING_KEY?: string;
}

export interface Config {
  readonly publicUrl: string;
  readonly serviceDid: string;
  readonly plcUrl: string;
  readonly handleDomain: string;
  readonly consoleUrl: string;
  readonly groupFounders: readonly string[];
  readonly crawlers: readonly string[];
  readonly hostAdmins: readonly string[];
  readonly groupInboxes: boolean;
  readonly rotationKey: string;
  readonly signingKey: string;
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

const hex = (name: string, value: string | undefined): string => {
  if (value === undefined || !/^[\da-f]{64}$/iu.test(value)) {
    throw new ConfigError(`${name} is a 32-byte private key as hex`);
  }

  return value.toLowerCase();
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

  const handleDomain = env.HANDLE_DOMAIN ?? ".test";

  if (!handleDomain.startsWith(".")) {
    throw new ConfigError(`HANDLE_DOMAIN starts with a dot: .${handleDomain}`);
  }

  return {
    publicUrl,
    serviceDid: env.SERVICE_DID ?? didWeb(host),
    plcUrl: (env.PLC_URL ?? "https://plc.directory").replace(/\/+$/u, ""),
    handleDomain: handleDomain.toLowerCase(),
    consoleUrl: (env.CONSOLE_URL ?? publicUrl).replace(/\/+$/u, ""),
    groupFounders: list(env.GROUP_FOUNDERS),
    // A service's URL is one with or without its trailing slash.
    crawlers: list(env.PDS_CRAWLERS).map((url) => url.replace(/\/+$/u, "")),
    hostAdmins: list(env.HOST_ADMINS),
    groupInboxes: env.EXPERIMENTAL_GROUP_INBOXES === "true",
    rotationKey: hex("PLC_ROTATION_KEY", env.PLC_ROTATION_KEY),
    signingKey: hex("SIGNING_KEY", env.SIGNING_KEY)
  };
};
