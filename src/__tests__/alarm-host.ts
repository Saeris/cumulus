/**
 * The host as it deploys, but for a way to run a group's alarm when a test asks, as the runtime runs it: `alarm` is not callable over RPC, so `runAlarm` calls it. A Worker entry for the tests alone (`startSandbox({ entry })`): the production code has no hook for it.
 */
import { GroupDO as Base } from "../group-do";

export { HostDO } from "../host-do";
// oxlint-disable-next-line import/no-default-export -- a Worker's handlers are its module's default export
export { default } from "../index";

export class GroupDO extends Base {
  /** The group's alarm, now: after anything running in the object that it waits on, as the runtime's would. */
  async runAlarm(): Promise<void> {
    await this.alarm();
  }
}
