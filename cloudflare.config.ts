/** The Worker, as `cf` builds, runs and deploys it from this checkout: `scripts/worker-config.ts` says all of it, as it does for a project that has Cumulus from npm. */
import { hostConfig } from "./scripts/worker-config.ts";

// oxlint-disable-next-line import/no-default-export -- cf reads a config from its module's default export
export default hostConfig(import.meta.dirname);
