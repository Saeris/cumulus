#!/usr/bin/env node
import {
  argument,
  cli,
  command,
  description,
  env,
  name,
  option,
  parse,
  printErrors,
  printHelp,
  printVersion,
  schema,
  toggle,
  version
} from "@bomb.sh/router";
import * as valicon from "@saeris/valicon";
import * as v from "valibot";
import manifest from "../package.json" with { type: "json" };
import { cfIn } from "./cf.ts";
import { changeGroups, changeRotation } from "./change-keys.ts";
import { deploy } from "./deploy.ts";
import { storeKeys, type Operator } from "./group-keys.ts";
import { newKeys } from "./host-keys.ts";
import { init, resourceName } from "./init.ts";
import { projectAt } from "./project.ts";
import { statusOf } from "./status.ts";

/**
 * `cumulus`: what a host's operators run against it, from their own machine. docs/deploying.md says how a host is put up and looked after with it, and docs/keys.md when its keys are changed, and what that ends.
 *
 * Each command prints its report as JSON, and exits 0 only when that says `done`. It exits 1 when there is more to do, and when it was asked wrongly or failed, which it says on stderr, with nothing on stdout. `deploy`, which can take minutes, also says there what each step came to as it ends.
 */

const host = argument(
  name("host"),
  description("The host's URL, such as https://groups.example.com"),
  schema(v.pipe(v.string("the host's URL is needed"), v.url()))
);

const check = toggle(
  name("check"),
  description("Change nothing: only say how each group stands")
);

const deployment = option(
  name("deployment"),
  env("CUMULUS_DEPLOYMENT"),
  description(
    "The file the deployment's settings are in (default cumulus.deployment.ts, in the project)"
  ),
  schema(v.optional(v.string()))
);

/** A number of seconds, given as text. */
const seconds = v.pipe(
  v.string(),
  v.regex(/^[1-9]\d{0,5}$/u, "a whole number of seconds is needed"),
  v.transform(Number)
);

// The operator is named by the environment alone. `cli` is given names no flag can have, so that a password is never taken from the command line, where others on the machine can see it.
const pds = option(
  name("OPERATOR_PDS"),
  cli(["OPERATOR_PDS"]),
  env("OPERATOR_PDS"),
  description(
    "Environment variable: the URL of the PDS the operator's account is on, where they sign in"
  ),
  schema(
    v.pipe(
      v.string("this environment variable is needed: the URL of your own PDS"),
      v.url()
    )
  )
);

const identifier = option(
  name("OPERATOR"),
  cli(["OPERATOR"]),
  env("OPERATOR"),
  description(
    "Environment variable: the operator's handle or DID, one the host's HOST_ADMINS names"
  ),
  schema(
    v.pipe(
      v.string("this environment variable is needed: your handle or DID"),
      valicon.atIdentifier()
    )
  )
);

const password = option(
  name("OPERATOR_PASSWORD"),
  cli(["OPERATOR_PASSWORD"]),
  env("OPERATOR_PASSWORD"),
  description(
    "Environment variable: their password there; an app password will do"
  ),
  schema(
    v.pipe(
      v.string("this environment variable is needed: your password there"),
      v.nonEmpty("this environment variable is empty")
    )
  )
);

const app = command(
  name("cumulus"),
  description("Look after an Atmosphere Groups host, as one of its operators."),
  version(manifest.version),
  command(
    name("init"),
    description(
      "Make a project for a new host, with its settings filled in. It installs nothing and runs nothing, and says what to run next"
    ),
    argument(
      name("dir"),
      description(
        "The directory to make it in: a new one, or an empty one (default this one)"
      ),
      schema(v.optional(v.string(), "."))
    ),
    option(
      name("url"),
      description(
        "The host's address, for good, such as https://group.example.com"
      ),
      schema(v.pipe(v.string("the host's address is needed"), v.url()))
    ),
    option(
      name("founders"),
      description(
        "Who may start a group: their DIDs, with commas between them"
      ),
      schema(
        v.pipe(
          v.string("the DID of whoever starts the group is needed"),
          v.transform((given) => given.split(",").map((did) => did.trim())),
          v.array(v.pipe(v.string(), valicon.did()))
        )
      )
    ),
    option(
      name("handle-domain"),
      description(
        "Make a host for many groups, with handles under this domain, such as .groups.example.com (default a host for one group, with the host's own name)"
      ),
      schema(
        v.optional(
          v.pipe(
            v.string(),
            v.startsWith(".", "it starts with a dot"),
            // As any group's handle under it would be.
            v.transform((domain) => `group${domain}`),
            valicon.handle(),
            v.transform((handle) => handle.slice("group".length))
          )
        )
      )
    ),
    option(
      name("name"),
      description(
        "The Worker's name in the Cloudflare account (default the address's own, with dashes for its dots)"
      ),
      schema(v.optional(resourceName))
    ),
    option(
      name("bucket"),
      description(
        "The R2 bucket for the groups' files (default the Worker's name, and -blobs)"
      ),
      schema(v.optional(resourceName))
    ),
    toggle(
      name("check"),
      description("Write nothing: only say what would be written")
    )
  ),
  command(
    name("deploy"),
    description(
      "Deploy the host from this project, check that it answers, and go back to the version before if it doesn't and that one can run on what the new one stored. Cloudflare is reached as cf reaches it: by CLOUDFLARE_API_TOKEN, or signed in with cf auth login"
    ),
    deployment,
    option(
      name("secrets"),
      description(
        "The file cumulus keys new wrote: needed the first time, and sent only then. Later the host keeps the secrets it has"
      ),
      schema(v.optional(v.string()))
    ),
    toggle(
      name("check"),
      description("Change nothing: build it, and only say what would happen")
    ),
    option(
      name("wait"),
      description(
        "How many seconds a host that answered before may take to answer as the new version (default 120)"
      ),
      schema(v.optional(seconds, "120"))
    ),
    option(
      name("first-wait"),
      description(
        "How many seconds one that didn't may take, as Cloudflare has its certificate made (default 900)"
      ),
      schema(v.optional(seconds, "900"))
    )
  ),
  command(
    name("status"),
    description(
      "Say what a deployment's host runs, and whether this project has another version or commit of it"
    ),
    deployment
  ),
  command(
    name("keys"),
    description("The host's own keys"),
    command(
      name("new"),
      description(
        "Make a new host's three secrets, in a file for cumulus deploy --secrets, and say the public half of the two that have one"
      ),
      option(
        name("out"),
        description(
          "The file to write, which must not be there yet (default cumulus.secrets.json)"
        ),
        schema(v.optional(v.string(), "cumulus.secrets.json"))
      )
    )
  ),
  command(
    name("group-keys"),
    description("The private keys of the host's groups"),
    command(
      name("store"),
      description(
        "Store every group's keys as the host's settings say now: sealed under KEY_ENCRYPTION_KEY, or unsealed where that is off"
      ),
      host,
      check,
      pds,
      identifier,
      password
    ),
    command(
      name("change"),
      description(
        "Give every group whose keys were made before a time new ones. Run again with the same time, it goes on where it was"
      ),
      host,
      option(
        name("before"),
        description(
          "Change the keys made before this time, such as 2026-12-26T12:00:00Z; those made since are left alone"
        ),
        schema(v.pipe(v.string("a time is needed"), valicon.datetime()))
      ),
      option(
        name("group"),
        description("Only this group, by its DID (default every group)"),
        schema(v.optional(v.pipe(v.string(), valicon.did())))
      ),
      check,
      pds,
      identifier,
      password
    )
  ),
  command(
    name("rotation-key"),
    description("The host's rotation key, which its groups' DIDs list"),
    command(
      name("change"),
      description(
        "Put PLC_ROTATION_KEY in the place of PLC_ROTATION_KEY_PREVIOUS in every group's DID document, once the host has both"
      ),
      host,
      check,
      pds,
      identifier,
      password
    )
  )
);

/** The operator, as the environment names them. */
const operatorOf = (model: {
  readonly OPERATOR_PDS: string;
  readonly OPERATOR: string;
  readonly OPERATOR_PASSWORD: string;
}): Operator => ({
  pds: model.OPERATOR_PDS,
  identifier: model.OPERATOR,
  password: model.OPERATOR_PASSWORD
});

/** What went wrong, in words: a request that never got an answer says why only in its cause. */
const reason = (error: unknown): string => {
  if (!(error instanceof Error)) {
    return String(error);
  }

  return error.cause === undefined
    ? error.message
    : `${error.message}: ${reason(error.cause)}`;
};

/** What `run` does in the project this is run in. */
const inProject = async <T>(run: (root: string) => Promise<T>): Promise<T> =>
  run(projectAt(process.cwd()));

/** Prints what `run` reports. */
const print = async (
  run: Promise<{ readonly done: boolean }>
): Promise<void> => {
  try {
    const report = await run;

    console.log(JSON.stringify(report, undefined, 2));
    process.exitCode = report.done ? 0 : 1;
  } catch (error) {
    console.error(reason(error));
    process.exitCode = 1;
  }
};

const result = parse(app, {
  argv: process.argv.slice(2),
  envs: [{ name: "process", value: process.env }]
});

if (!result.ok) {
  console.error(printErrors(result));
  process.exitCode = 1;
} else if (result.method === "help") {
  console.log(printHelp(result));
} else if (result.method === "version") {
  console.log(printVersion(result));
} else {
  switch (result.route) {
    // These name no operation, and nothing was done.
    case "/":
    case "/group-keys":
    case "/keys":
    case "/rotation-key": {
      console.error(printHelp({ ...result, method: "help" }));
      process.exitCode = 1;
      break;
    }
    case "/init": {
      const { model } = result;

      await print(
        init({
          ...model,
          handleDomain: model["handle-domain"],
          userAgent: process.env["npm_config_user_agent"]
        })
      );
      break;
    }
    case "/deploy": {
      const { model } = result;

      await print(
        inProject(async (root) =>
          deploy(
            {
              deployment: model.deployment,
              secrets: model.secrets,
              check: model.check,
              waitMs: model.wait * 1000,
              firstWaitMs: model["first-wait"] * 1000
            },
            {
              root,
              cf: cfIn(root),
              fetcher: fetch,
              pollMs: 5000,
              say: (line) => {
                console.error(line);
              }
            }
          )
        )
      );
      break;
    }
    case "/status": {
      const { model } = result;

      await print(
        inProject(async (root) => statusOf(root, model.deployment, fetch))
      );
      break;
    }
    case "/keys/new": {
      await print(newKeys(result.model.out));
      break;
    }
    case "/group-keys/store": {
      const { model } = result;

      await print(storeKeys(model.host, model.check, operatorOf(model)));
      break;
    }
    case "/group-keys/change": {
      const { model } = result;
      const { before, group } = model;

      await print(
        changeGroups(
          model.host,
          { before, group, check: model.check },
          operatorOf(model)
        )
      );
      break;
    }
    case "/rotation-key/change": {
      const { model } = result;

      await print(changeRotation(model.host, model.check, operatorOf(model)));
      break;
    }
    default: {
      // The router only parses to the routes above.
      result satisfies never;
    }
  }
}
