import { mkdir, readdir, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import * as v from "valibot";
import manifest from "../package.json" with { type: "json" };
import { SETTINGS_FILE, settingsOf } from "./deployment.ts";
import { CONFIG_FILE } from "./project.ts";
import type { Deployment } from "./worker-config.ts";

/** A name of a Worker's or a bucket's, by what both take. */
export const resourceName = v.pipe(
  v.string(),
  v.regex(
    /^[a-z\d][a-z\d-]{1,61}[a-z\d]$/u,
    "3 to 63 lower-case letters, digits and dashes are needed, with a dash at neither end"
  )
);

/** The name `option` was left to have by default: refused where none can be made. */
const defaultName = (option: string, made: string): string => {
  const { success, issues } = v.safeParse(resourceName, made);

  if (!success) {
    throw new Error(
      `${made} can't be its name (${issues[0].message}): give another with --${option}`
    );
  }

  return made;
};

export interface InitOptions {
  readonly dir: string;
  /** The host's address: all else there is to say has a default made from it, but for its founders. */
  readonly url: string;
  /** The DIDs of who may start a group. */
  readonly founders: readonly string[];
  /** The domain its groups' handles are under, on a host for many: it holds one group, named by its own name, without. */
  readonly handleDomain?: string | undefined;
  readonly name?: string | undefined;
  readonly bucket?: string | undefined;
  /** What runs it, as a package manager says in `npm_config_user_agent`, such as `yarn/4.1.0 npm/? node/v24.0.0 linux x64`. */
  readonly userAgent?: string | undefined;
  /** Write nothing, and say what would be written. */
  readonly check: boolean;
}

/** What `cumulus init` says it did. */
export interface InitReport {
  readonly outcome: "written" | "checked";
  readonly dir: string;
  readonly files: readonly string[];
  readonly deployment: Deployment;
  /** What to run in it next, in order: nothing was installed, and nothing run. */
  readonly next: readonly string[];
  /** The files are written; or with `--check`, nothing would stop them being. */
  readonly done: boolean;
}

/** A project's `package.json`, with what `cf` builds it with at the versions this one is known to work with, and the Yarn that made it, where one did: another machine may have another, which would write `yarn.lock` differently. */
const packageOf = (name: string, userAgent = ""): string => {
  const yarn = /^yarn\/(?<version>\S+)/u.exec(userAgent)?.groups?.["version"];

  return `${JSON.stringify(
    {
      name,
      private: true,
      type: "module",
      ...(yarn === undefined ? {} : { packageManager: `yarn@${yarn}` }),
      dependencies: { [manifest.name]: `^${manifest.version}` },
      devDependencies: manifest.peerDependencies
    },
    undefined,
    2
  )}\n`;
};

const CONFIG = `// The Worker, as ${manifest.name} describes it, for the deployment in ${SETTINGS_FILE}. What a new version changes of it, its Durable Object classes among it, comes with the package: leave this as it is.
import { hostConfig } from "${manifest.name}/config";

export default hostConfig(import.meta.dirname);
`;

const ENTRY = `// The host. To change what it answers, wrap its default export here, and keep its two Durable Object classes exported as they are.
export { default, GroupDO, HostDO } from "${manifest.name}";
`;

const settingsFile = ({ name, bucket, vars }: Deployment): string =>
  `// This host's settings, which ${CONFIG_FILE} takes up. Nothing here is secret: the host's keys are set as secrets, never written here.
import type { Deployment } from "${manifest.name}/config";

const deployment: Deployment = {
  // The Worker's name, which every \`cf\` command about it takes. Changing it later makes another Worker, with none of the groups.
  name: ${JSON.stringify(name)},
  // The Cloudflare account, where you have more than one.
  // accountId: "replace-with-the-accounts-id",
  // Where the groups' files are kept: a bucket of this host's own, which the first deploy makes.
  bucket: ${JSON.stringify(bucket)},
  // The variables Cumulus's README lists. PUBLIC_URL is the host's address, for good.
  vars: {
${Object.entries(vars)
  .map(([key, value]) => `    ${key}: ${JSON.stringify(value)}`)
  .join(",\n")},
    // Who runs the host, who may take a group down and ask for its keys to be changed. Leave it out and nobody can.
    // HOST_ADMINS: "did:plc:replace-with-an-operators-did"
  }
};

export default deployment;
`;

/** What git leaves out of the project: above all the file `cumulus keys new` writes, which holds the host's private keys, and what is installed and built. */
const IGNORED = `node_modules
.yarn/install-state.gz
.cloudflare
.wrangler
.dev.vars*
cumulus.secrets.json
`;

/** Yarn's setting for the project. `cf` finds the wrangler it builds with in a \`node_modules\` alone, which Yarn makes only when told to. Other package managers take no notice of the file. */
const YARN = `nodeLinker: node-modules
`;

/** Refuses a directory with anything in it, but for a repository just made: what is there is somebody's, and a project written among it would be neither. */
const expectEmpty = async (dir: string): Promise<void> => {
  let there: string[];

  try {
    there = await readdir(dir);
  } catch (error) {
    if (error instanceof Error && "code" in error && error.code === "ENOENT") {
      return;
    }

    throw error;
  }

  const first = there.find((entry) => entry !== ".git");

  if (first !== undefined) {
    throw new Error(
      `${dir} isn't empty: ${first} is there. Nothing is written over: name a new directory, or an empty one`
    );
  }
};

/** Makes a project for a host of its own in `dir`, which has Cumulus as a package. */
export const init = async ({
  dir: path,
  url,
  founders,
  handleDomain,
  name = defaultName("name", new URL(url).hostname.replaceAll(".", "-")),
  bucket = defaultName("bucket", `${name}-blobs`),
  userAgent,
  check
}: InitOptions): Promise<InitReport> => {
  const dir = resolve(path);
  // Refused here where the host wouldn't start with them, and not at the first deploy.
  const { deployment } = settingsOf(join(dir, SETTINGS_FILE), {
    name,
    bucket,
    vars: {
      PUBLIC_URL: url,
      ...(handleDomain === undefined
        ? { SINGLE_GROUP: "true" }
        : { HANDLE_DOMAIN: handleDomain }),
      GROUP_FOUNDERS: founders.join(",")
    }
  });

  await expectEmpty(dir);

  const files = {
    "package.json": packageOf(name, userAgent),
    [CONFIG_FILE]: CONFIG,
    [SETTINGS_FILE]: settingsFile(deployment),
    "src/index.ts": ENTRY,
    ".gitignore": IGNORED,
    ".yarnrc.yml": YARN
  };

  if (!check) {
    await mkdir(join(dir, "src"), { recursive: true });

    for (const [file, contents] of Object.entries(files)) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- one after the other
      await writeFile(join(dir, file), contents, { flag: "wx" });
    }
  }

  return {
    outcome: check ? "checked" : "written",
    dir,
    files: Object.keys(files),
    deployment,
    next: [
      "yarn install",
      "yarn cumulus deploy --check",
      "yarn cumulus keys new",
      "yarn cf auth login",
      "yarn cumulus deploy --secrets cumulus.secrets.json"
    ],
    done: true
  };
};
