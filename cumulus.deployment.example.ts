// A deployment for one group, to copy and fill in: docs/deploying.md says how. Copied to cumulus.deployment.ts, git leaves it alone, and cloudflare.config.ts takes it up.
// Nothing here is secret. The two keys the host needs are set as secrets, never written here.
import type { Deployment } from "./scripts/worker-config.ts";

const deployment: Deployment = {
  // The Worker's name, which every `cf` command about it takes. Changing it later makes another Worker, with none of the group.
  name: "cumulus-example",
  // The Cloudflare account, where you have more than one.
  // accountId: "replace-with-the-accounts-id",
  // Where the group's files are kept: a bucket of this host's own, which the first deploy makes.
  bucket: "cumulus-example-blobs",
  vars: {
    // Its address, for good: the Worker answers at this name, the group's handle is this name, and its DID document and every space's readers are sent here.
    PUBLIC_URL: "https://group.example.com",
    // One group, named by the host's own name. HANDLE_DOMAIN stays unset.
    SINGLE_GROUP: "true",
    // Who may start it: the DID of whoever will be its first admin.
    GROUP_FOUNDERS: "did:plc:replace-with-the-first-admins-did"
    // Who runs the host, who may take the group down and ask for its keys to be changed. Leave it out and nobody can.
    // HOST_ADMINS: "did:plc:replace-with-an-operators-did"
  }
};

// oxlint-disable-next-line import/no-default-export -- cloudflare.config.ts reads a deployment from its module's default export
export default deployment;
