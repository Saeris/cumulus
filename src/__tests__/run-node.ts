import { execFile } from "node:child_process";

/** How long one command may take. */
export const RUN_MS = 60_000;

export interface Ran {
  readonly code: number;
  readonly stdout: string;
  readonly stderr: string;
}

/** Node, run with `args` in `cwd`, as a process of its own, with nothing in its environment of an operator's, of this suite's, of the package manager's that runs it or of a sandbox's but what `env` has. In any case, as on Windows Vitest has the names in capitals, and of two that differ in that alone the first would be taken. */
export const runNode = async (
  args: readonly string[],
  cwd: string,
  env: Readonly<Record<string, string>> = {}
): Promise<Ran> =>
  new Promise((resolve) => {
    const child = execFile(
      process.execPath,
      [...args],
      {
        cwd,
        env: {
          ...Object.fromEntries(
            Object.entries(process.env).filter(
              ([name]) =>
                !/^(?:CUMULUS|OPERATOR|TERRARIUM|VITEST|npm_config_user_agent$)/iu.test(
                  name
                )
            )
          ),
          ...env
        },
        timeout: RUN_MS
      },
      (_error, stdout, stderr) => {
        resolve({ code: child.exitCode ?? -1, stdout, stderr });
      }
    );
  });
