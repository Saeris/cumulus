/**
 * The host as it runs, inside a sandbox: as `cf build` builds it, run under Miniflare on the real `workerd`, its requests to the network answered by Terrarium (an in-process PLC directory, real Cirrus PDSes, handles), and mounted at `https://cumulus.test` so the sandbox reaches it there. Nothing leaves this machine: anything Terrarium doesn't own is refused.
 */
import { once } from "node:events";
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import type { AddressInfo } from "node:net";
import { basename, dirname } from "node:path";
import { decode, decodeFirst } from "@atcute/cbor";
import {
  P256PrivateKeyExportable,
  Secp256k1PrivateKeyExportable
} from "@atcute/crypto";
import {
  createTerrarium,
  serviceAuth as signedFor,
  type Account,
  type GroupHostClient,
  type Terrarium,
  type TerrariumOptions
} from "@saeris/terrarium";
import { mount, outbound } from "@saeris/terrarium/miniflare";
import {
  Miniflare,
  Response as WorkerResponse,
  type MiniflareOptions,
  type Request as WorkerRequest
} from "miniflare";
import { inject, type ProvidedContext } from "vite-plus/test";
import { genesis } from "../plc";
import { MAIN } from "./build";

export const HOST = "cumulus.test";
export const HOST_URL = `https://${HOST}`;
export const SERVICE_DID = `did:web:${HOST}`;
export const HANDLE_DOMAIN = ".cumulus.test";
/** Where the console is (CONSOLE_URL): an OAuth client of people's own PDSes, at a .internal name, as atproto's OAuth servers fetch no client metadata at a .test one. The host is mounted here too, as the reference's console sends /console/* on to its host. */
export const CONSOLE_HOST = "console.internal";
export const CONSOLE_URL = `https://${CONSOLE_HOST}`;
/** A relay the host is told to ask to crawl it: answered here, not by the sandbox. */
export const RELAY = "https://relay.test";

/** Bytes through JSON, both ways, as the RPC Worker writes them. */
const toJson = (_key: string, value: unknown): unknown =>
  value instanceof Uint8Array ? { __bytes: [...value] } : value;
const fromJson = (_key: string, value: unknown): unknown =>
  typeof value === "object" && value !== null && "__bytes" in value
    ? new Uint8Array((value as { __bytes: number[] }).__bytes)
    : value;

/** Variables as a Worker's config has them. */
const texts = (
  vars: Readonly<Record<string, string>>
): Record<string, { type: "text"; value: string }> =>
  Object.fromEntries(
    Object.entries(vars).map(([name, value]) => [name, { type: "text", value }])
  );

/** A Worker beside the host's that calls a method of one of its objects and answers what it answers, or its error's message. */
const RPC_WORKER = `
const revive = (_key, value) =>
  typeof value === "object" && value !== null && "__bytes" in value ? new Uint8Array(value.__bytes) : value;
const replace = (_key, value) => (value instanceof Uint8Array ? { __bytes: [...value] } : value);

export default {
  async fetch(request, env) {
    const { namespace, name, method, args } = JSON.parse(await request.text(), revive);
    const stub = env[namespace].get(env[namespace].idFromName(name));

    try {
      return new Response(JSON.stringify(await stub[method](...args), replace) ?? "null");
    } catch (error) {
      return new Response(error.message, { status: 500 });
    }
  }
};
`;

/** A group host as the tests reach it, through a sandbox: where it is, its DID (the audience of service auth for its methods), the domain its groups' handles are under, and the sandbox's accounts. This file's own host, or one of a Terrarium sandbox's (`terrariumHost`). */
export interface HostReach {
  readonly terrarium: Terrarium;
  readonly accounts: Readonly<Record<string, Account>>;
  readonly url: string;
  readonly did: string;
  readonly handleDomain: string;
  /** A request to the host, at its address in the sandbox. */
  fetch(path: string, init?: RequestInit): Promise<Response>;
}

/** The group host Terrarium runs under `name` (`groups` unless named), as its addresses are made from its name. */
export const terrariumHost = (
  terrarium: Terrarium,
  accounts: Readonly<Record<string, Account>>,
  name: string
): HostReach => {
  const url = `https://${name}.terrarium.test`;

  return {
    terrarium,
    accounts,
    url,
    did: `did:web:${name}.terrarium.test`,
    handleDomain: `.${name}.test`,
    async fetch(path, init) {
      return terrarium.fetch(new Request(`${url}${path}`, init));
    }
  };
};

/** The Worker as a build has it: its bundled script and its config, as `cf build` wrote them. */
export interface Built {
  readonly script: string;
  readonly worker: ProvidedContext["worker"];
}

export interface Sandbox extends HostReach {
  readonly miniflare: Miniflare;
  /** Where Miniflare listens, for a socket from this process. */
  readonly local: URL;
  /** The host's rotation and signing keys, as `did:key`s. */
  readonly rotationKey: string;
  readonly signingKey: string;
  /** Every `requestCrawl` the host has sent the relay. */
  readonly crawls: unknown[];
  /** While set, answers the host's requests it returns an answer for, before the sandbox does: a directory refusing, or failing. One it answers in time, a promise, holds the request until then: a directory that takes an operation when a test says. */
  intercept:
    | ((
        request: Request
      ) => Response | undefined | Promise<Response | undefined>)
    | undefined;
  /** A method of one of the host's Durable Objects, called as the host's own code calls it, over RPC: the object `name` names in `namespace`. */
  call<T>(
    namespace: "GROUP" | "HOST",
    name: string,
    method: string,
    ...args: unknown[]
  ): Promise<T>;
  /** The host started again holding one group or not (`singleGroup`), and with `secrets` beside its two keys or in place of them (its key-encryption keys, another rotation key), none unless given; its keys otherwise, its other settings and what its objects keep left as they were: an operator changing a setting over a deployment that holds groups already. Reached through the sandbox as before; `local` is then where Miniflare listens now. With `built`, it is that build's Worker from then on, on what the one before stored, as a deploy has it: the one before is stopped first. */
  restart(
    singleGroup: boolean,
    secrets?: Readonly<Record<string, string>>,
    built?: Built
  ): Promise<void>;
  dispose(): Promise<void>;
}

export interface SandboxOptions {
  /** The sandbox's accounts, by name: each on a Cirrus of its own. */
  readonly accounts: readonly string[];
  /** Accounts on the reference PDS (`@atproto/pds`, the spaces beta), which they share, by name. */
  readonly reference?: readonly string[];
  /** Who the host starts groups for, by name (`GROUP_FOUNDERS`, an invite required of anyone else): anyone (`INVITE_REQUIRED=false`) when left out. */
  readonly founders?: readonly string[];
  /** Who runs the host (`HOST_ADMINS`), by name: nobody when left out. */
  readonly admins?: readonly string[];
  /** The Worker's entry, relative to the project: `src/index.ts`, as it deploys, unless a test needs another, which the global setup bundles (`build.ts`). */
  readonly entry?: string;
  /** The Worker as another build has it, in place of this suite's. */
  readonly built?: Built;
  /** The directory the host's objects and files are stored in, for a test that reads them there itself: one of Miniflare's own, gone with the sandbox, when left out. */
  readonly storage?: string;
  /** Group hosts of Terrarium's own beside this one, as its `createTerrarium` takes them: none when left out. */
  readonly groupHost?: TerrariumOptions["groupHost"];
  /** Whether the host holds one group, named by the host's own name (`SINGLE_GROUP`), with no `HANDLE_DOMAIN`, which would contradict it: as many as come, under `HANDLE_DOMAIN`, when left out. */
  readonly singleGroup?: boolean;
}

/** `build`, with its script read. */
const read = async (build: Built): Promise<Built & { contents: string }> => ({
  ...build,
  contents: await readFile(build.script, "utf8")
});

export const startSandbox = async ({
  accounts: names,
  reference = [],
  founders,
  admins,
  entry = MAIN,
  built,
  storage,
  groupHost,
  singleGroup = false
}: SandboxOptions): Promise<Sandbox> => {
  // Bundled once per run, by the global setup.
  const script = built?.script ?? inject("bundles")[entry];

  if (script === undefined) {
    throw new Error(`${entry} is not an entry the global setup bundles`);
  }

  const terrarium = await createTerrarium({ groupHost });
  const accounts: Record<string, Account> = {};

  for (const name of names) {
    // oxlint-disable-next-line eslint/no-await-in-loop -- one at a time, as Terrarium gives each account its own PDS
    accounts[name] = await terrarium.createAccount({ name });
  }

  for (const name of reference) {
    // oxlint-disable-next-line eslint/no-await-in-loop -- one at a time, on the PDS they share
    accounts[name] = await terrarium.createAccount({
      name,
      engine: "reference"
    });
  }

  const rotation = await Secp256k1PrivateKeyExportable.createKeypair();
  const signing = await Secp256k1PrivateKeyExportable.createKeypair();
  const crawls: unknown[] = [];
  const toSandbox = outbound(terrarium, { unowned: "refuse" });
  let running = await read({
    script,
    worker: built?.worker ?? inject("worker")
  });
  const hooks: { intercept: Sandbox["intercept"] } = { intercept: undefined };
  const rotationHex = await rotation.exportPrivateKey("rawHex");
  const signingHex = await signing.exportPrivateKey("rawHex");
  const options = (
    single: boolean,
    secrets: Readonly<Record<string, string>> = {}
  ): MiniflareOptions => ({
    ...(storage !== undefined && { resourcePersistencePath: storage }),
    workers: [
      {
        config: {
          ...running.worker,
          manifest: {
            mainModule: basename(running.script),
            modulesRoot: dirname(running.script),
            modules: {
              [basename(running.script)]: {
                type: "esm",
                contents: running.contents
              }
            }
          },
          env: {
            ...running.worker.env,
            ...texts({
              PUBLIC_URL: HOST_URL,
              ...(single ? { SINGLE_GROUP: "true" } : { HANDLE_DOMAIN }),
              CONSOLE_URL,
              PDS_CRAWLERS: RELAY,
              // Anyone may start a group unless founders are named, as Terrarium runs a group host.
              ...(founders === undefined
                ? { INVITE_REQUIRED: "false" }
                : {
                    GROUP_FOUNDERS: founders
                      .map((name) => accounts[name]?.did ?? name)
                      .join(",")
                  }),
              ...(admins !== undefined && {
                HOST_ADMINS: admins
                  .map((name) => accounts[name]?.did ?? name)
                  .join(",")
              }),
              PLC_ROTATION_KEY: rotationHex,
              SIGNING_KEY: signingHex,
              ...secrets
            })
          }
        },
        dev: {
          outboundService: {
            type: "fetcher",
            handler: async (request: WorkerRequest) => {
              const url = new URL(request.url);

              if (url.origin === RELAY) {
                crawls.push({ path: url.pathname, body: await request.json() });

                return new WorkerResponse("{}", {
                  headers: { "content-type": "application/json" }
                });
              }

              const intercepted = await hooks.intercept?.(
                new Request(request.url, { method: request.method })
              );

              if (intercepted !== undefined) {
                return new WorkerResponse(await intercepted.text(), {
                  status: intercepted.status
                });
              }

              return toSandbox(request);
            }
          }
        }
      },
      {
        // Calls the host's objects over RPC for the tests, as the Worker does: Miniflare's own proxy can't.
        config: {
          name: "rpc",
          compatibilityDate: running.worker.compatibilityDate,
          manifest: {
            mainModule: "rpc.js",
            modules: { "rpc.js": { type: "esm", contents: RPC_WORKER } }
          },
          // The host's own bindings to them.
          env: Object.fromEntries(
            Object.entries(running.worker.env ?? {}).filter(
              ([, binding]) => binding.type === "durable-object"
            )
          )
        }
      }
    ]
  });
  const miniflare = new Miniflare(options(singleGroup));
  let rpc = await miniflare.getWorker("rpc");
  let local = await miniflare.ready;
  const unmount = mount(terrarium, HOST, miniflare);
  const unmountConsole = mount(terrarium, CONSOLE_HOST, miniflare);

  return {
    terrarium,
    miniflare,
    get local() {
      return local;
    },
    accounts,
    url: HOST_URL,
    did: SERVICE_DID,
    handleDomain: HANDLE_DOMAIN,
    rotationKey: await rotation.exportPublicKey("did"),
    signingKey: await signing.exportPublicKey("did"),
    crawls,
    get intercept() {
      return hooks.intercept;
    },
    set intercept(intercept) {
      hooks.intercept = intercept;
    },
    async fetch(path, init) {
      return terrarium.fetch(new Request(`${HOST_URL}${path}`, init));
    },
    async call<T>(
      namespace: string,
      name: string,
      method: string,
      ...args: unknown[]
    ): Promise<T> {
      const response = await rpc.fetch("http://rpc/", {
        method: "POST",
        body: JSON.stringify({ namespace, name, method, args }, toJson)
      });
      const text = await response.text();

      if (!response.ok) {
        throw new Error(text);
      }

      return JSON.parse(text, fromJson) as T;
    },
    async restart(single, secrets, next) {
      running = next === undefined ? running : await read(next);
      // Miniflare keeps its objects' storage across new options, as a deploy keeps a Durable Object's.
      await miniflare.setOptions(options(single, secrets));
      rpc = await miniflare.getWorker("rpc");
      local = await miniflare.ready;
    },
    async dispose() {
      unmount();
      unmountConsole();
      await miniflare.dispose();
      await terrarium.dispose();
    }
  };
};

/** The host as Terrarium's group helpers reach it, through the sandbox: at its address, with `aud` as the audience of the service auth they sign for it. */
export const hostClient = (
  host: HostReach,
  aud = host.did
): GroupHostClient => ({
  fetch: async (request) => host.terrarium.fetch(request),
  host: host.url,
  did: aud
});

/** Service auth for `lxm` at `aud`, as `account`'s own PDS signs it for them: Terrarium's `serviceAuth`. */
export const serviceAuth = async (
  host: HostReach,
  account: Account,
  lxm: string,
  aud = host.did
): Promise<string> => signedFor(hostClient(host, aud), account, lxm);

/** A `did:plc` the test holds the `#atproto` key of, published to the sandbox's directory with no PDS behind it: to sign as that account what no PDS would sign, as anyone holding their own key can. */
export const ownIdentity = async (
  host: HostReach
): Promise<{ did: string; key: Secp256k1PrivateKeyExportable }> => {
  const key = await Secp256k1PrivateKeyExportable.createKeypair();
  const { did, operation } = await genesis({
    signingKey: await key.exportPublicKey("did"),
    kemKey: await (
      await P256PrivateKeyExportable.createKeypair()
    ).exportPublicKey("did"),
    handle: "own.test",
    pds: "https://own.test",
    rotationKey: key
  });
  const published = await host.terrarium.fetch(
    new Request(`https://plc.directory/${did}`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(operation)
    })
  );

  if (!published.ok) {
    throw new Error(await published.text());
  }

  return { did, key };
};

/** `createGroup`, as `founder`'s app asks it. */
export const createGroup = async (
  sandbox: HostReach,
  founder: Account,
  input: Record<string, unknown>
): Promise<Response> =>
  sandbox.fetch("/xrpc/org.atgrp.internal.createGroup", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      authorization: `Bearer ${await serviceAuth(sandbox, founder, "org.atgrp.internal.createGroup")}`
    },
    body: JSON.stringify(input)
  });

/** A firehose frame: its header and body. */
export interface Frame {
  readonly header: { op: number; t?: string };
  readonly body: Record<string, unknown>;
}

/** A firehose reader: every frame as it arrives, in order. */
export interface Subscription {
  /** The next frame, waited for up to five seconds. */
  next(): Promise<Frame>;
  /** Whether no frame arrives within `ms`. */
  quiet(ms: number): Promise<boolean>;
  /** Sends the host `data`, which reads nothing of a reader's. */
  send(data: string): void;
  /** How the host ended it, once it has. */
  readonly closed: Promise<{ code: number; reason: string }>;
  close(): void;
}

export const subscribe = async (
  { local }: Sandbox,
  query = ""
): Promise<Subscription> => {
  const socket = new WebSocket(
    `ws://${local.host}/xrpc/com.atproto.sync.subscribeRepos${query}`
  );
  const frames: Frame[] = [];
  const waiting: ((frame: Frame) => void)[] = [];

  socket.binaryType = "arraybuffer";
  socket.addEventListener("message", ({ data }) => {
    const [header, rest] = decodeFirst(new Uint8Array(data as ArrayBuffer));
    const frame: Frame = {
      header: header as Frame["header"],
      body: decode(rest) as Record<string, unknown>
    };
    const waiter = waiting.shift();

    if (waiter === undefined) {
      frames.push(frame);
    } else {
      waiter(frame);
    }
  });

  const closed = new Promise<{ code: number; reason: string }>((resolve) => {
    socket.addEventListener(
      "close",
      ({ code, reason }) => {
        resolve({ code, reason });
      },
      { once: true }
    );
  });

  await new Promise((resolve, reject) => {
    socket.addEventListener("open", resolve, { once: true });
    socket.addEventListener("error", reject, { once: true });
  });

  return {
    closed,
    send(data) {
      socket.send(data);
    },
    async next() {
      const ready = frames.shift();

      if (ready !== undefined) {
        return ready;
      }

      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          reject(new Error("no frame in 5 seconds"));
        }, 5000);

        waiting.push((frame) => {
          clearTimeout(timer);
          resolve(frame);
        });
      });
    },
    async quiet(ms) {
      await new Promise((resolve) => {
        setTimeout(resolve, ms);
      });

      return frames.length === 0;
    },
    close() {
      socket.close();
    }
  };
};

/** A port nothing listens on, for a sandbox's host whose firehose a test reads itself. */
export const freePort = async (): Promise<number> => {
  const probe = createServer().listen(0, "127.0.0.1");

  await once(probe, "listening");

  const { port } = probe.address() as AddressInfo;

  await new Promise((resolve) => {
    probe.close(resolve);
  });

  return port;
};

/** A firehose event of one repo's: its kind and body. */
export interface Sequenced {
  readonly t?: string | undefined;
  readonly body: Record<string, unknown>;
}

/** Each frame of the firehose of the host at `port` about `did`, read from now as a relay reads it, at the host's own port: `seen` grows as they come. */
export const firehoseAt = async (
  port: number,
  did: string
): Promise<{ seen: Sequenced[]; close: () => void }> => {
  const seen: Sequenced[] = [];
  const socket = new WebSocket(
    `ws://127.0.0.1:${String(port)}/xrpc/com.atproto.sync.subscribeRepos`
  );

  socket.binaryType = "arraybuffer";
  socket.addEventListener("message", ({ data }) => {
    const [header, rest] = decodeFirst(new Uint8Array(data as ArrayBuffer));
    const body = decode(rest) as Record<string, unknown>;

    if (body["did"] === did || body["repo"] === did) {
      seen.push({ t: (header as { t?: string }).t, body });
    }
  });
  await new Promise((resolve, reject) => {
    socket.addEventListener("open", resolve, { once: true });
    socket.addEventListener("error", reject, { once: true });
  });

  return {
    seen,
    close() {
      socket.close();
    }
  };
};
