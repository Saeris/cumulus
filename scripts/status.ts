import manifest from "../package.json" with { type: "json" };
import { commitOf } from "./commit.ts";
import { readDeployment } from "./deployment.ts";
import { askHost, type HostSays, type Release } from "./host.ts";

/** What `cumulus status` says: what a deployment's host answers with, beside what this checkout would deploy to it. */
export interface Status {
  readonly url: string;
  readonly host: HostSays;
  readonly checkout: Release;
  /** Whether a deploy from here would put up something else than the host runs, or might: a checkout with changes not committed always does. */
  readonly differs: boolean;
  /** The release after the one this checkout is at, once Cumulus is published and there is somewhere to ask: until then nothing is asked, and this says nothing. */
  readonly newerRelease: null;
  /** The host runs what is here. */
  readonly done: boolean;
}

/** Asks the host of the deployment in `path`, or in `root`'s own, what it runs. It changes nothing, and asks nothing of Cloudflare. */
export const statusOf = async (
  root: string,
  path: string | undefined,
  fetcher: typeof fetch = fetch
): Promise<Status> => {
  const { url } = await readDeployment(root, path);
  const host = await askHost(url, fetcher);
  const checkout = {
    version: manifest.version,
    commit: commitOf(root) ?? null
  };
  // Code changed since its commit, or from none, is told apart from other such code by nothing.
  const differs =
    host.version !== checkout.version ||
    host.commit !== checkout.commit ||
    !/^[\da-f]+$/u.test(checkout.commit ?? "");

  return { url, host, checkout, differs, newerRelease: null, done: !differs };
};
