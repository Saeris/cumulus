/**
 * The host's Durable Objects, as the Worker and the objects themselves reach them: the host's one, and each group's, by its DID.
 */
import type { Env } from "./config";
import type { GroupDO } from "./group-do";
import type { HostDO } from "./host-do";

export const hostObject = (env: Env): DurableObjectStub<HostDO> =>
  env.HOST.get(env.HOST.idFromName("host"));

export const groupObject = (
  env: Env,
  did: string
): DurableObjectStub<GroupDO> => env.GROUP.get(env.GROUP.idFromName(did));
