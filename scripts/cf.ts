import { spawn } from "node:child_process";
import { once } from "node:events";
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

/** The project's own `cf`, run from `root`. It is given no terminal, so it asks nothing: what it would ask, it answers by its defaults or gives up on. It finds its credentials by itself, in this process's environment or where `cf auth login` left them. */
export const cfIn =
  (root: string): Cf =>
  async (args, env = {}) => {
    using child = spawn(
      process.execPath,
      [join(root, "node_modules/cf/bin/cf"), ...args],
      {
        cwd: root,
        env: { ...process.env, ...env },
        stdio: ["ignore", "pipe", "pipe"]
      }
    );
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
