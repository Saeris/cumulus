import { fromBase64Url } from "@atcute/multibase";
import { decodeUtf8From } from "@atcute/uint8array";
import { afterEach, describe, expect, it, vi } from "vite-plus/test";
import { configFrom, type Env } from "../config";
import { assertion } from "../console";

/**
 * The console signs a person in at their own PDS as a confidential client, with a client assertion at each request to it. The reference PDS (`@atproto/oauth-provider`, through jose) refuses an assertion whose `iat` is past its own current second, with no tolerance at all. On this machine a Worker's clock (`workerd`) reads a few milliseconds ahead of the reference PDS's (Node's), so an assertion signed just after a second turns, by the host's clock, was now and then refused, and with it the sign-in: the intermittent console sign-in failures under `yarn test:all`. Clocks on two machines on the network differ the same way.
 */

const KEY = "11".repeat(32);
const config = configFrom({
  PUBLIC_URL: "https://host.test",
  PLC_ROTATION_KEY: KEY,
  SIGNING_KEY: KEY
} as unknown as Env);

/** Whether a PDS whose clock reads `pdsNow` takes `jwt`'s `iat`, as jose checks it for `@atproto/oauth-provider`: at or before its current second, and no more than a minute before. */
const pdsTakes = (jwt: string, pdsNow: number): boolean => {
  const [, payload = ""] = jwt.split(".");
  const { iat } = JSON.parse(decodeUtf8From(fromBase64Url(payload))) as {
    iat: number;
  };
  const age = Math.floor(pdsNow / 1000) - iat;

  return age >= 0 && age <= 60;
};

describe("the console's client assertion", () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it.each([1, 13, 500, 999])(
    "is taken by a PDS whose clock is %ims behind the host's, as the host's second turns",
    async (behind) => {
      // The host signs it 5ms into a second; the PDS, behind, is still in the second before.
      const signed = 1_800_000_000_005;

      vi.useFakeTimers({ toFake: ["Date"] });
      vi.setSystemTime(signed);

      const jwt = await assertion(config, "https://pds.test");

      expect(pdsTakes(jwt, signed - behind)).toBe(true);
    }
  );

  it("lasts the minute the reference PDS allows it, from when it is signed", async () => {
    const signed = 1_800_000_000_005;

    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(signed);

    const jwt = await assertion(config, "https://pds.test");
    const [, payload = ""] = jwt.split(".");
    const { exp } = JSON.parse(decodeUtf8From(fromBase64Url(payload))) as {
      exp: number;
    };

    expect(pdsTakes(jwt, signed + 58_000)).toBe(true);
    expect(exp).toBe(Math.floor(signed / 1000) + 60);
  });
});
