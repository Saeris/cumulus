import { Secp256k1PrivateKeyExportable } from "@atcute/crypto";
import { toBase64Url } from "@atcute/multibase";
import { encodeUtf8 } from "@atcute/uint8array";
import {
  afterEach,
  beforeEach,
  describe,
  expect,
  it,
  vi
} from "vite-plus/test";
import { serviceCaller } from "../service-auth";

/**
 * Service auth is the only proof of who calls the host's own methods: a token one PDS signed for one host and one method. Anything less than the issuer's own key, this host as its audience and this method as its `lxm` would let a token minted for another purpose start a group as someone, so each is checked, and each refusal is named as the reference host names it.
 */

const SERVICE = "did:web:host.test";
const LXM = "org.atgrp.internal.createGroup";
const ALICE = "did:plc:aliceaaaaaaaaaaaaaaaaaaa";

const b64 = (value: unknown): string =>
  toBase64Url(encodeUtf8(JSON.stringify(value)));

const jwt = async (
  key: Secp256k1PrivateKeyExportable,
  claims: Record<string, unknown>,
  typ = "JWT"
): Promise<string> => {
  const signed = `${b64({ typ, alg: "ES256K" })}.${b64(claims)}`;

  return `${signed}.${toBase64Url(await key.sign(encodeUtf8(signed)))}`;
};

const claims = (
  over: Record<string, unknown> = {}
): Record<string, unknown> => ({
  iss: ALICE,
  aud: SERVICE,
  lxm: LXM,
  exp: Math.floor(Date.now() / 1000) + 60,
  ...over
});

const caller = async (authorization: string | undefined): Promise<string> =>
  serviceCaller(authorization, {
    lxm: LXM,
    serviceDid: SERVICE,
    plcUrl: "https://plc.test"
  });

describe("service auth", () => {
  let alice: Secp256k1PrivateKeyExportable;

  /** The PLC directory, knowing alice's key alone. */
  beforeEach(async () => {
    alice = await Secp256k1PrivateKeyExportable.createKeypair();

    const publicKeyMultibase = await alice.exportPublicKey("multikey");

    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) => {
        const url = new URL(
          input instanceof Request ? input.url : String(input)
        );

        return url.host === "plc.test" &&
          decodeURIComponent(url.pathname) === `/${ALICE}`
          ? Response.json({
              "@context": ["https://www.w3.org/ns/did/v1"],
              id: ALICE,
              alsoKnownAs: ["at://alice.test"],
              verificationMethod: [
                {
                  id: `${ALICE}#atproto`,
                  type: "Multikey",
                  controller: ALICE,
                  publicKeyMultibase
                }
              ],
              service: []
            })
          : new Response("not found", { status: 404 });
      })
    );
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("names the account whose own key signed it", async () => {
    await expect(caller(`Bearer ${await jwt(alice, claims())}`)).resolves.toBe(
      ALICE
    );
  });

  it("is for this host as a PDS proxying to its #atgrp service names it", async () => {
    const token = await jwt(alice, claims({ aud: `${SERVICE}#atgrp` }));

    await expect(caller(`Bearer ${token}`)).resolves.toBe(ALICE);
  });

  /** A service of an account (its labeler, `did#atproto_labeler`) is not the account: a method only the account itself may call, as a repo host says its account wrote (`notifyRepoUpdate`), must see the issuer as the token writes it, not the account it is a service of. Its key is the account's all the same. */
  it("names the issuer as its token writes it, a service of the account and all", async () => {
    const token = await jwt(alice, claims({ iss: `${ALICE}#atproto_labeler` }));

    await expect(caller(`Bearer ${token}`)).resolves.toBe(
      `${ALICE}#atproto_labeler`
    );
  });

  /** An OAuth access token, a refresh token or a DPoP proof is signed for something else than calling one method at one host, so none is service auth, however it is signed: as atproto's `verifyJwt` refuses them. Any other `typ`, or none, is taken. */
  it.each(["at+jwt", "refresh+jwt", "dpop+jwt"])(
    "is refused when it is typed %s",
    async (typ) => {
      await expect(
        caller(`Bearer ${await jwt(alice, claims(), typ)}`)
      ).rejects.toMatchObject({ status: 401, error: "BadJwtType" });
    }
  );

  it.each([
    [
      "is missing",
      async (): Promise<string | undefined> => undefined,
      "AuthMissing"
    ],
    ["is no JWT", async (): Promise<string> => "Bearer nonsense", "BadJwt"],
    [
      "was signed for another method",
      async (): Promise<string> =>
        `Bearer ${await jwt(alice, claims({ lxm: "org.atgrp.internal.deleteGroup" }))}`,
      "BadJwtLexiconMethod"
    ],
    [
      "was signed for another host",
      async (): Promise<string> =>
        `Bearer ${await jwt(alice, claims({ aud: "did:web:elsewhere.test" }))}`,
      "BadJwtAudience"
    ],
    [
      "has expired",
      async (): Promise<string> =>
        `Bearer ${await jwt(alice, claims({ exp: Math.floor(Date.now() / 1000) - 60 }))}`,
      "BadJwt"
    ],
    [
      "names an issuer whose key can't be found",
      async (): Promise<string> =>
        `Bearer ${await jwt(alice, claims({ iss: "did:plc:nobodyaaaaaaaaaaaaaaaaa" }))}`,
      "BadJwtIss"
    ],
    [
      "was signed by another key than the issuer's",
      async (): Promise<string> =>
        `Bearer ${await jwt(await Secp256k1PrivateKeyExportable.createKeypair(), claims())}`,
      "BadJwt"
    ]
  ])("is refused when it %s", async (_why, authorization, error) => {
    await expect(caller(await authorization())).rejects.toMatchObject({
      status: 401,
      error
    });
  });

  /** One of atproto's own methods (a repo host telling of a write, an account arriving) is called by atproto's servers, which read a refusal by the names atproto's `verifyJwt` gives it; the `org.atgrp.*` methods keep the reference group host's. */
  it.each([
    [
      "is missing",
      async (): Promise<string | undefined> => undefined,
      "MissingJwt"
    ],
    [
      "has expired",
      async (): Promise<string> =>
        `Bearer ${await jwt(alice, claims({ exp: Math.floor(Date.now() / 1000) - 60 }))}`,
      "JwtExpired"
    ],
    [
      "names an issuer whose key can't be found",
      async (): Promise<string> =>
        `Bearer ${await jwt(alice, claims({ iss: "did:plc:nobodyaaaaaaaaaaaaaaaaa" }))}`,
      "AuthenticationRequired"
    ],
    [
      "was signed by another key than the issuer's",
      async (): Promise<string> =>
        `Bearer ${await jwt(await Secp256k1PrivateKeyExportable.createKeypair(), claims())}`,
      "BadJwtSignature"
    ]
  ])(
    "for one of atproto's own methods, is refused as atproto names it when it %s",
    async (_why, authorization, error) => {
      await expect(
        serviceCaller(await authorization(), {
          lxm: LXM,
          serviceDid: SERVICE,
          plcUrl: "https://plc.test",
          atproto: true
        })
      ).rejects.toMatchObject({ status: 401, error });
    }
  );
});

/**
 * The issuer's document is read from the directory, which a request waits on: asked at every request, it is most of what checking a caller costs. So a document read is kept a few minutes. But an account may rotate its key at any time, and a caller signing with the new one must not be refused for those minutes, nor a key that was never theirs taken because a document was kept.
 */
describe("the issuer's document, kept", () => {
  const BOB = "did:plc:bobbbbbbbbbbbbbbbbbbbbbb";

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("is asked of the directory once for many requests, again once their key is rotated, and takes no key but theirs", async () => {
    let bob = await Secp256k1PrivateKeyExportable.createKeypair();
    let published = await bob.exportPublicKey("multikey");
    const directory = vi.fn<() => Promise<Response>>(async () =>
      Response.json({
        "@context": ["https://www.w3.org/ns/did/v1"],
        id: BOB,
        alsoKnownAs: ["at://bob.test"],
        verificationMethod: [
          {
            id: `${BOB}#atproto`,
            type: "Multikey",
            controller: BOB,
            publicKeyMultibase: published
          }
        ],
        service: []
      })
    );
    const asBob = async (key: Secp256k1PrivateKeyExportable): Promise<string> =>
      caller(`Bearer ${await jwt(key, claims({ iss: BOB }))}`);

    vi.stubGlobal("fetch", directory);

    for (let request = 0; request < 5; request++) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- one request after another, as a caller makes them
      await expect(asBob(bob)).resolves.toBe(BOB);
    }

    expect(directory).toHaveBeenCalledOnce();

    // Bob rotates his key: his first request with the new one reads his document afresh, once, and is taken.
    bob = await Secp256k1PrivateKeyExportable.createKeypair();
    published = await bob.exportPublicKey("multikey");

    await expect(asBob(bob)).resolves.toBe(BOB);
    await expect(asBob(bob)).resolves.toBe(BOB);
    expect(directory).toHaveBeenCalledTimes(2);

    // A key that is not his is refused, the fresh document read for it saying so all the same.
    await expect(
      asBob(await Secp256k1PrivateKeyExportable.createKeypair())
    ).rejects.toMatchObject({ status: 401, error: "BadJwt" });
    expect(directory).toHaveBeenCalledTimes(3);
  });
});
