import { spawn } from "node:child_process";
import { once } from "node:events";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { join } from "node:path";
import { text } from "node:stream/consumers";
import * as v from "valibot";

/** What a run of `cf` came to. */
export interface Ran {
  readonly code: number;
  readonly stdout: string;
  readonly stderr: string;
}

/** Cloudflare's CLI, given arguments and what its environment has beside this process's own: the one way anything here reaches Cloudflare, so that a test can stand in for all of it. */
export type Cf = (
  args: readonly string[],
  env?: Readonly<Record<string, string>>
) => Promise<Ran>;

const manifestSchema = v.object({ bin: v.object({ cf: v.string() }) });

/** The script of the `cf` installed for the project in `root`, wherever its package manager put it. */
const scriptOf = (root: string): string => {
  let manifest: string;

  try {
    manifest = createRequire(join(root, "package.json")).resolve(
      "cf/package.json"
    );
  } catch {
    // oxlint-disable-next-line eslint/preserve-caught-error -- it lists where Node looked, which says no more
    throw new Error(
      `cf, Cloudflare's CLI, isn't installed in ${root}: it belongs in the devDependencies of its package.json, with wrangler; install them first`
    );
  }

  const { bin } = v.parse(
    manifestSchema,
    JSON.parse(readFileSync(manifest, "utf8"))
  );

  return join(manifest, "..", bin.cf);
};

/** The project's own `cf`, run from `root`. It is given no terminal, so it asks nothing: what it would ask, it answers by its defaults or gives up on. It finds its credentials by itself, in this process's environment or where `cf auth login` left them. */
export const cfIn =
  (root: string): Cf =>
  async (args, env = {}) => {
    using child = spawn(process.execPath, [scriptOf(root), ...args], {
      cwd: root,
      env: { ...process.env, ...env },
      stdio: ["ignore", "pipe", "pipe"]
    });
    const [stdout, stderr, [code]] = await Promise.all([
      text(child.stdout),
      text(child.stderr),
      once(child, "close")
    ]);

    return { code: typeof code === "number" ? code : 1, stdout, stderr };
  };

const failure = v.object({
  error: v.object({
    message: v.string(),
    errors: v.optional(v.array(v.object({ code: v.number() })), [])
  })
});

/** Why a run of `cf` failed: the codes of Cloudflare's API, where it was that which refused, and all it said on stderr. `cf` ends that with its error as a line of JSON. */
export const failureOf = ({
  stderr
}: Ran): { codes: readonly number[]; says: string } => {
  const last = stderr.trimEnd().split("\n").at(-1) ?? "";
  let read: unknown;

  try {
    read = JSON.parse(last);
  } catch {
    return { codes: [], says: stderr.trim() };
  }

  const { success, output } = v.safeParse(failure, read);

  if (!success) {
    return { codes: [], says: stderr.trim() };
  }

  const before = stderr.trimEnd().slice(0, -last.length).trim();

  return {
    codes: output.error.errors.map(({ code }) => code),
    says: [before, output.error.message]
      .filter((part) => part !== "")
      .join("\n")
  };
};
