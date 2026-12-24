import { generateKeyPairSync, sign as nodeSign } from "node:crypto";
import { toBase64Url } from "@atcute/multibase";
import { encodeUtf8 } from "@atcute/uint8array";
import { describe, expect, it } from "vite-plus/test";
import { dpopNonce, sha256, verifyProof, type DpopError } from "../dpop";

/**
 * A DPoP proof binds a token to its client's key: a proof is taken only for this request, fresh, with the host's nonce, and with the hash of the token it is sent with. Each refusal here is one a stolen proof or token would otherwise get past.
 */

const ROTATION = "11".repeat(32);
const URL = "https://cumulus.test/xrpc/org.atgrp.internal.getGroupAuth";

const b64 = (value: unknown): string =>
  toBase64Url(encodeUtf8(JSON.stringify(value)));

type Signer = (header: object, claims: object) => Promise<string>;

/** A key on `curve`, as Node makes one, and proofs it signs with `alg`. */
const prover = (
  curve: "P-256" | "secp256k1",
  alg: "ES256" | "ES256K"
): { sign: Signer; jwk: Record<string, unknown> } => {
  const keys = generateKeyPairSync("ec", { namedCurve: curve });
  const { kty, crv, x, y } = keys.publicKey.export({ format: "jwk" });
  const jwk = { kty, crv, x, y };

  return {
    jwk,
    sign: async (header, claims) => {
      const body = `${b64({ typ: "dpop+jwt", alg, jwk, ...header })}.${b64(claims)}`;
      const sig = nodeSign("sha256", Buffer.from(body), {
        key: keys.privateKey,
        dsaEncoding: "ieee-p1363"
      });

      return `${body}.${toBase64Url(new Uint8Array(sig))}`;
    }
  };
};

const es256 = async (): Promise<{
  sign: Signer;
  jwk: Record<string, unknown>;
}> => prover("P-256", "ES256");

const es256k = (): Signer => prover("secp256k1", "ES256K").sign;

const claims = async (
  extra: Record<string, unknown> = {}
): Promise<Record<string, unknown>> => ({
  jti: crypto.randomUUID(),
  htm: "POST",
  htu: URL,
  iat: Math.floor(Date.now() / 1000),
  nonce: await dpopNonce(ROTATION, Date.now()),
  ...extra
});

/** What the host says of `proof`, checked at `now` (by default, when it is asked). */
const refusal = async (
  proof: string,
  token?: string,
  now = Date.now()
): Promise<string> => {
  try {
    await verifyProof(proof, {
      method: "POST",
      url: URL,
      token,
      rotationKey: ROTATION,
      now
    });
  } catch (cause) {
    return `${(cause as DpopError).error}: ${(cause as DpopError).message}`;
  }

  return "taken";
};

describe("a DPoP proof", () => {
  it("is taken for this request, signed ES256 or ES256K, and names the key's thumbprint", async () => {
    const { sign, jwk } = await es256();
    const proof = await verifyProof(await sign({}, await claims()), {
      method: "POST",
      url: URL,
      rotationKey: ROTATION,
      now: Date.now()
    });

    // RFC 7638's thumbprint, so a token bound to it is bound to this key alone.
    expect(proof.jkt).toBe(
      await sha256(
        JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y })
      )
    );

    await expect(refusal(await es256k()({}, await claims()))).resolves.toBe(
      "taken"
    );
  });

  it("asks for the host's nonce until it carries one, and takes a step's either side", async () => {
    const { sign } = await es256();
    const none = await claims();

    delete none["nonce"];
    await expect(refusal(await sign({}, none))).resolves.toMatch(
      /^use_dpop_nonce/u
    );
    await expect(
      refusal(await sign({}, await claims({ nonce: "made-up" })))
    ).resolves.toMatch(/^use_dpop_nonce/u);
    await expect(
      refusal(
        await sign(
          {},
          await claims({
            nonce: await dpopNonce(ROTATION, Date.now() - 3 * 60_000)
          })
        )
      )
    ).resolves.toBe("taken");
    // A nonce from another host's key is not this host's.
    await expect(
      refusal(
        await sign(
          {},
          await claims({ nonce: await dpopNonce("22".repeat(32), Date.now()) })
        )
      )
    ).resolves.toMatch(/^use_dpop_nonce/u);
  });

  it("is refused for another request, another token, or none where one is sent", async () => {
    const { sign } = await es256();

    await expect(
      refusal(await sign({}, await claims({ htm: "GET" })))
    ).resolves.toBe(
      "invalid_dpop_proof: the DPoP proof's htm is not this request's"
    );
    await expect(
      refusal(
        await sign(
          {},
          await claims({ htu: "https://cumulus.test/xrpc/somethingElse" })
        )
      )
    ).resolves.toMatch(/htu/u);
    // The same URL, with a query, a default port, or a capital, is this one.
    await expect(
      refusal(
        await sign(
          {},
          await claims({
            htu: "HTTPS://Cumulus.test:443/xrpc/org.atgrp.internal.getGroupAuth?x=1"
          })
        )
      )
    ).resolves.toBe("taken");
    // To a resource, a proof hashes the token it is sent with, and only that one.
    await expect(
      refusal(await sign({}, await claims()), "token")
    ).resolves.toMatch(/ath/u);
    await expect(
      refusal(
        await sign({}, await claims({ ath: await sha256("other") })),
        "token"
      )
    ).resolves.toMatch(/ath/u);
    await expect(
      refusal(
        await sign({}, await claims({ ath: await sha256("token") })),
        "token"
      )
    ).resolves.toBe("taken");
    await expect(
      refusal(await sign({}, await claims({ ath: await sha256("x") })))
    ).resolves.toMatch(/ath/u);
  });

  it("is to be remembered as spent for as long as it is taken, to the last millisecond, so one captured is never taken twice", async () => {
    const { sign } = await es256();
    const iat = Math.floor(Date.now() / 1000);
    const proof = await sign({}, await claims({ iat }));
    // Whole seconds are compared, so it is taken all through the 70th second after it was signed.
    const refused = (iat + 71) * 1000;
    const { spentUntil } = await verifyProof(proof, {
      method: "POST",
      url: URL,
      rotationKey: ROTATION,
      now: refused - 1
    });

    await expect(refusal(proof, undefined, refused)).resolves.toMatch(
      /too old/u
    );
    // What is spent is forgotten once its time is reached (`Grants.spend`): not while the proof is still taken, and no later than it is refused.
    expect(spentUntil).toBe(refused);
  });

  it("is refused stale, from the future, unsigned by its key, or holding a private key", async () => {
    const { sign } = await es256();
    // Checked at the second the proofs are dated from, so a second ticking over between signing and checking moves neither edge.
    const at = Date.now();
    const now = Math.floor(at / 1000);

    await expect(
      refusal(await sign({}, await claims({ iat: now - 71 })), undefined, at)
    ).resolves.toMatch(/too old/u);
    await expect(
      refusal(await sign({}, await claims({ iat: now + 11 })), undefined, at)
    ).resolves.toMatch(/too old/u);

    const other = await es256();
    const proof = await sign({}, await claims());
    const [, body = "", sig = ""] = proof.split(".");
    const theirs = (await other.sign({}, await claims())).split(".")[0] ?? "";

    await expect(refusal(`${theirs}.${body}.${sig}`)).resolves.toMatch(
      /signature/u
    );
    await expect(
      refusal(await sign({ typ: "jwt" }, await claims()))
    ).resolves.toMatch(/typed/u);
    await expect(
      refusal(await sign({ alg: "ES256K" }, await claims()))
    ).resolves.toMatch(/ES256 was expected/u);
    await expect(
      refusal(
        await sign({ jwk: { ...other.jwk, d: "secret" } }, await claims())
      )
    ).resolves.toMatch(/private key/u);
  });
});
