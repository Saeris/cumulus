import { existsSync } from "node:fs";
import { dirname, join, resolve } from "node:path";

/** The file that makes a directory a project of a host's: what `cf` builds and deploys it by. */
export const CONFIG_FILE = "cloudflare.config.ts";

/** The project `from` is in: the nearest directory with a `cloudflare.config.ts`, itself or one above it, as `cf` finds its own. It is never where this code is, which in a project that has Cumulus from npm is the package's directory, with nothing of the deployment in it. */
export const projectAt = (from: string): string => {
  for (let dir = resolve(from); ; dir = dirname(dir)) {
    if (existsSync(join(dir, CONFIG_FILE))) {
      return dir;
    }

    if (dir === dirname(dir)) {
      throw new Error(
        `there is no ${CONFIG_FILE} in ${resolve(from)}, nor in any directory above it: run this in a host's project, which cumulus init makes`
      );
    }
  }
};
