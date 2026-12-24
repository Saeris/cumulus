import { generateKeyPairSync, sign as nodeSign } from "node:crypto";
import { fromBase64Url, toBase64Url } from "@atcute/multibase";
import { decodeUtf8From, encodeUtf8 } from "@atcute/uint8array";
import { afterEach, describe, expect, it, vi } from "vite-plus/test";
import { configFrom, type Env } from "../config";
import { assertion } from "../console";
import { authenticateClient, CLIENT_ASSERTION_TYPE } from "../oauth-clients";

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

const part = (value: unknown): string =>
  toBase64Url(encodeUtf8(JSON.stringify(value)));

/**
 * An app's assertion to this host is good once: what it is spent as is forgotten in time (`Grants.spend`, `Requests.spend`), so it must be kept for as long as the host would take the assertion again. A client whose clock runs ahead dates its assertion ahead, which lasts that much longer by the host's clock.
 */
describe("a client assertion the host is sent", () => {
  const ID = "https://app.test/client-metadata.json";
  const HOST = "https://host.test";
  const { publicKey, privateKey } = generateKeyPairSync("ec", {
    namedCurve: "P-256"
  });

  /** What the host makes, at `now`, of an assertion claiming `claims`. */
  const authenticated = async (
    claims: Record<string, unknown>,
    now: number
  ): ReturnType<typeof authenticateClient> => {
    const signed = `${part({ alg: "ES256" })}.${part({ iss: ID, sub: ID, aud: HOST, jti: "once", ...claims })}`;
    const sig = nodeSign("sha256", Buffer.from(signed), {
      key: privateKey,
      dsaEncoding: "ieee-p1363"
    });

    return authenticateClient(
      {
        id: ID,
        metadata: {
          token_endpoint_auth_method: "private_key_jwt",
          jwks: { keys: [publicKey.export({ format: "jwk" })] }
        }
      },
      new URLSearchParams({
        client_assertion_type: CLIENT_ASSERTION_TYPE,
        client_assertion: `${signed}.${toBase64Url(new Uint8Array(sig))}`
      }),
      HOST,
      now
    );
  };

  const at = 1_800_000_000;

  it.each([
    { what: "dated now", claims: { iat: at }, refused: at + 301 },
    {
      what: "dated ten seconds ahead",
      claims: { iat: at + 10 },
      refused: at + 311
    },
    {
      what: "lapsing sooner than its age would have it",
      claims: { iat: at + 10, exp: at + 60 },
      refused: at + 60
    },
    {
      what: "lapsing partway through a second",
      claims: { iat: at, exp: at + 60.5 },
      refused: at + 61
    }
  ])(
    "$what, is to be remembered as spent for as long as it is taken, and no longer",
    async ({ claims, refused }) => {
      const first = await authenticated(claims, at * 1000);

      expect(first.spend?.until).toBe(refused * 1000);
      // Taken until then, but for its having been spent; refused from then on.
      await expect(
        authenticated(claims, refused * 1000 - 1)
      ).resolves.toMatchObject({ auth: { method: "private_key_jwt" } });
      await expect(authenticated(claims, refused * 1000)).rejects.toThrow(
        "a client assertion too old, or from the future"
      );
    }
  );
});
