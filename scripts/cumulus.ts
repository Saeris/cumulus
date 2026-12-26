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
import { changeGroups, changeRotation } from "./change-keys.ts";
import { storeKeys, type Operator } from "./group-keys.ts";

/**
 * `cumulus`: what a host's operators run against it, from their own machine. docs/keys.md says when each is done, and what it ends.
 *
 * Each command prints its report as JSON, and exits 0 only when that says `done`. It exits 1 when there is more to do, and when it was asked wrongly or failed, which it says on stderr, with nothing on stdout.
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
    case "/rotation-key": {
      console.error(printHelp({ ...result, method: "help" }));
      process.exitCode = 1;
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
