/**
 * Whether each step `spec/flows.ts` lists for an example happened in a run of it: a request the sandbox answered, to the address the step names, by the method and path it names. Who sent it isn't seen: the sandbox answers its PDSes, the group host and the examples alike. But each step's target and path are its own: only a PDS fetches the host's `did.json`, or sends on `requestJoin` and `notifyRepoUpdate`; only the browser opens `/oauth/authorize`.
 */
import type { Step } from "../spec/flows";
import type { Seen } from "./harness";
import { GROUP_HOST } from "../src/__tests__/worker-host";

/** Who's where in a run: the group's DID, and the person's own PDS, if one signs in. */
export interface Cast {
  readonly group: string;
  readonly personPds?: string;
}

/** Whether `url` is the address `step.to` names. */
const at = (step: Step, url: URL, cast: Cast): boolean =>
  step.to === "group host"
    ? url.host === GROUP_HOST
    : step.to === "PLC directory"
      ? url.host === "plc.directory"
      : step.to === "person's PDS"
        ? url.origin === cast.personPds
        : // A member's PDS: an account's, not the host's or the directory's.
          url.host.endsWith(".test") && url.host !== GROUP_HOST;

/** The requests `seen` that are `step`. */
export const requestsOf = (
  step: Step,
  seen: readonly Seen[],
  cast: Cast
): Seen[] => {
  const [method, target = ""] = step.call.split(" ");
  const path = target.startsWith("/")
    ? target.replace("<did>", cast.group)
    : `/xrpc/${target}`;

  return seen.filter(
    ({ method: asked, url }) =>
      asked === method &&
      decodeURIComponent(url.pathname) === path &&
      at(step, url, cast)
  );
};
