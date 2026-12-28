import * as v from "valibot";
import manifest from "../package.json" with { type: "json" };
import { commitOf } from "./commit.ts";
import { readDeployment } from "./deployment.ts";
import { askHost, REQUEST_MS, type HostSays, type Release } from "./host.ts";

/** What `cumulus status` says: what a deployment's host answers with, beside what this project has. */
export interface Status {
  readonly url: string;
  readonly host: HostSays;
  /** What is here: the version of Cumulus installed, and the commit the project is at, where it has git. A build's stamp is made as it is built, so nothing here has one to compare. */
  readonly project: Omit<Release, "build" | "storage">;
  /** Whether the host runs another version than is here, or was built from another commit, or might have been: a project with changes not committed always might. Settings git doesn't have are not seen, and without git the version is all there is to go by. */
  readonly differs: boolean;
  /** The latest release of Cumulus, where it is newer than the one here: nothing where it isn't, or where that couldn't be found out. */
  readonly newerRelease: string | null;
  /** The host runs what is here, as far as `differs` can tell. */
  readonly done: boolean;
}

const LATEST = `https://registry.npmjs.org/${manifest.name}/latest`;

const latestSchema = v.object({ version: v.string() });

/** A released version's numbers: none for one that is no release, as `1.0.0-beta.1`. */
const numbersOf = (version: string): readonly number[] | undefined =>
  /^\d+\.\d+\.\d+$/u.test(version) ? version.split(".").map(Number) : undefined;

/** Whether `latest` is a release that comes after `installed`. */
export const isNewer = (latest: string, installed: string): boolean => {
  const [release = "", ...prerelease] = installed.split("-");
  const [to, from] = [numbersOf(latest), numbersOf(release)];

  if (to === undefined || from === undefined) {
    return false;
  }

  const at = to.findIndex((number, index) => number !== from[index]);

  // A release comes after its own prereleases.
  return at === -1 ? prerelease.length > 0 : to[at]! > from[at]!;
};

/** The latest release, asked of the npm registry, where it is newer than the one here. It is a courtesy, so nothing that goes wrong with it is an error: not a registry that can't be reached, nor one with no such package. */
const newerRelease = async (fetcher: typeof fetch): Promise<string | null> => {
  try {
    const response = await fetcher(LATEST, {
      signal: AbortSignal.timeout(REQUEST_MS)
    });

    if (!response.ok) {
      await response.body?.cancel();

      return null;
    }

    const { version } = v.parse(latestSchema, await response.json());

    return isNewer(version, manifest.version) ? version : null;
  } catch {
    return null;
  }
};

/** Asks the host of the deployment in `path`, or in `root`'s own, what it runs, and the npm registry for the latest release. It changes nothing, and asks nothing of Cloudflare. */
export const statusOf = async (
  root: string,
  path: string | undefined,
  fetcher: typeof fetch
): Promise<Status> => {
  const { url } = await readDeployment(root, path);
  const host = await askHost(url, fetcher);
  const project = {
    version: manifest.version,
    commit: commitOf(root) ?? null
  };
  // Code changed since its commit is told apart from other such code by nothing.
  const differs =
    host.version !== project.version ||
    host.commit !== project.commit ||
    project.commit?.endsWith("-dirty") === true;

  return {
    url,
    host,
    project,
    differs,
    newerRelease: await newerRelease(fetcher),
    done: !differs
  };
};
