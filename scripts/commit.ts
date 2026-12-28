import { execFileSync } from "node:child_process";

/**
 * The commit a checkout is at, as the Worker is built with it (`cloudflare.config.ts`) and as `cumulus` compares it with what a host answers: `-dirty` after it where a file git tracks was changed since, as what is built is then no commit's. None where there is no git to ask, as in an archive of the code.
 */
export const commitOf = (root: string): string | undefined => {
  try {
    return execFileSync(
      "git",
      ["describe", "--always", "--dirty", "--abbrev=40", "--exclude", "*"],
      { cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }
    ).trim();
  } catch {
    return undefined;
  }
};
