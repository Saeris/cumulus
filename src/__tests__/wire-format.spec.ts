import { Secp256k1PrivateKey, verifySigWithDidKey } from "@atcute/crypto";
import {
  fromBase16,
  fromBase64,
  fromBase64Url,
  toBase16,
  toBase64,
  toBase64Url
} from "@atcute/multibase";
import { LtHash } from "@atcute/space/lthash";
import {
  COMMIT_MAC_PROFILE,
  createCommitMacHeaders,
  createRecordMacHeaders,
  parseMacRequest,
  RECORD_MAC_PROFILE
} from "@atcute/space/mac";
import {
  createDelegationToken,
  createSpaceCredential,
  spaceHostAud
} from "@atcute/space/token";
import { concat, decodeUtf8From, encodeUtf8 } from "@atcute/uint8array";
import { verifySignature } from "@atproto/crypto";
import { toBase64 as lexBase64 } from "@atproto/lex-data";
import {
  readRepoStar,
  readSpaceMetaStar,
  serializeRecord,
  writeRepoStar,
  writeSpaceMetaStar
} from "@atproto/space";
import {
  afterEach,
  beforeEach,
  describe,
  expect,
  it,
  vi
} from "vite-plus/test";
import { decapsulated, importKem } from "../kem";
import { encodeRecord } from "../repo/records";

/**
 * What the host puts on the wire for a space, byte for byte, from fixed inputs: a repo's set hash and its digest, a repo's archive and a space's meta archive, the commit as `getLatestCommit` answers it, the MACs over a record and a commit, and a credential and a delegation token. Readers on other hosts parse and check these bytes, so changing the libraries under the host must not move one of them: the values below were captured from the host as it was built on `@atproto/space`, `@getcirrus/spaces` and `@atproto/crypto`, and whatever it is built on since must give them again. Each library is called here as the host calls it. A token's signature may be made with a random nonce, so it is checked by two implementations instead of compared, and its `jti` is random, so its form is checked and the rest compared.
 */

const GROUP = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa";
const MEMBER = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb";
const READER = "did:plc:cccccccccccccccccccccccc";
const SPACE = `at:space/${GROUP}/com.atproto.memberspace/self`;
const REV = "3mfhc5l2yxk2c";
/** The group's `#atproto` key, and its `#atproto_kem` key. */
const SIGNING_KEY =
  "9bebade0ae696731bd43af71e3df1dc0e15a46180fc720c7e35ca1e8ec50b94a";
const KEM_KEY =
  "761b72e540f4b2da1d2477e947eda9d70c5f4fd16ba0cb8080748d9f7fd95ce3";
/** A reader's ephemeral P-256 key, as `Accept-Signature` names it. */
const KEY_SHARE = "did:key:zDnaeY7VFgAU5et4T69SezHo6EN5KqM9esDs3q19DQ1DZCet5";
/** The P-256 key a credential is bound to. */
const CREDENTIAL_KEY =
  "did:key:zDnaewBH3aHu9WvbzaLCzKirqpxmTvsnbS1B44Pi9ybZBzcqS";
/** The archives the host wrote of the records and the space below. */
const REPO_ARCHIVE =
  "KmwBAM0BpmNyZXZtM21maGM1bDJ5eGsyY2N2ZXIBZGRhdGFYILaI2sobom4o5tjeulbsgw3I5Df0WiUOOBPzNp662PmzZHJlcG94IGRpZDpwbGM6YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhZSR0eXBlcmF0cHJvdG8tc3BhY2UtcmVwb2VzcGFjZXhGYXQ6c3BhY2UvZGlkOnBsYzphYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWEvY29tLmF0cHJvdG8ubWVtYmVyc3BhY2Uvc2VsZgE/Y29tLmF0cHJvdG8ubWVtYmVyc3BhY2UubWVtYmVyL2RpZDpwbGM6YmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiNKNkcmVhZPVlJHR5cGV4HmNvbS5hdHByb3RvLm1lbWJlcnNwYWNlLm1lbWJlcmV3cml0ZfQBJGNvbS5leGFtcGxlLmZvcnVtLnBvc3QvM21maGM1bDJ5eGsyYbQBpWN0YWdDAQIDZHRleHRsSGVsbG8sIHNwYWNlZSR0eXBldmNvbS5leGFtcGxlLmZvcnVtLnBvc3RlaW1hZ2WkY3JlZtgqWCUAAVUSIJ3+/mHdduo9yuUCOICwg3nVet8gSC1v2+J1kon2R2d7ZHNpemUDZSR0eXBlZGJsb2JobWltZVR5cGVpaW1hZ2UvcG5naWNyZWF0ZWRBdHgYMjAyNi0xMi0wMVQwMDowMDowMC4wMDBaASRjb20uZXhhbXBsZS5mb3J1bS5wb3N0LzNtZmhjNWwyeXhrMmJbo2R0ZXh0c1fDtnJkcyBpbiBVVEYtOCDinJNlJHR5cGV2Y29tLmV4YW1wbGUuZm9ydW0ucG9zdGljcmVhdGVkQXR4GDIwMjYtMTItMDFUMDA6MDA6MDEuMDAwWgA";
const META_ARCHIVE =
  "KmwBAG2jY3ZlcgFlJHR5cGVyYXRwcm90by1zcGFjZS1tZXRhZXNwYWNleEZhdDpzcGFjZS9kaWQ6cGxjOmFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYS9jb20uYXRwcm90by5tZW1iZXJzcGFjZS9zZWxmAQZwb2xpY3knoWUkdHlwZXgeY29tLmF0cHJvdG8ubWVtYmVyc3BhY2UucG9saWN5AT9jb20uYXRwcm90by5tZW1iZXJzcGFjZS5tZW1iZXIvZGlkOnBsYzpiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmI0o2RyZWFk9WUkdHlwZXgeY29tLmF0cHJvdG8ubWVtYmVyc3BhY2UubWVtYmVyZXdyaXRl9QE/Y29tLmF0cHJvdG8ubWVtYmVyc3BhY2UubWVtYmVyL2RpZDpwbGM6Y2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjNKNkcmVhZPVlJHR5cGV4HmNvbS5hdHByb3RvLm1lbWJlcnNwYWNlLm1lbWJlcmV3cml0ZfQBJ3dyaXRlci9kaWQ6cGxjOmFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYVWjZGRhdGFYILaI2sobom4o5tjeulbsgw3I5Df0WiUOOBPzNp662PmzZ3JlcG9SZXZtM21maGM1bDJ5eGsyY2hzcGFjZVJldm0zbWZoYzVsMnl4azJmASd3cml0ZXIvZGlkOnBsYzpiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJVo2RkYXRhWCAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWdyZXBvUmV2bTNtZmhjNWwyeXhrMmRoc3BhY2VSZXZtM21maGM1bDJ5eGsyZQA";

/** The group's records in the space, as the host keeps them: in path order, with a blob, bytes and a link among them. */
const records = async (): Promise<
  {
    collection: string;
    rkey: string;
    cid: string;
    bytes: Uint8Array<ArrayBuffer>;
  }[]
> => {
  const values: [string, string, Record<string, unknown>][] = [
    [
      "com.atproto.memberspace.member",
      MEMBER,
      { $type: "com.atproto.memberspace.member", read: true, write: false }
    ],
    [
      "com.example.forum.post",
      "3mfhc5l2yxk2a",
      {
        $type: "com.example.forum.post",
        text: "Hello, space",
        createdAt: "2026-12-01T00:00:00.000Z",
        tag: { $bytes: "AQID" },
        image: {
          $type: "blob",
          ref: {
            $link: "bafkreie5737gdxlw5i64vzichcalba3z2v5n6icifvx5xytvske7mr3hpm"
          },
          mimeType: "image/png",
          size: 3
        }
      }
    ],
    [
      "com.example.forum.post",
      "3mfhc5l2yxk2b",
      {
        $type: "com.example.forum.post",
        text: "Wörds in UTF-8 ✓",
        createdAt: "2026-12-01T00:00:01.000Z"
      }
    ]
  ];

  return Promise.all(
    values.map(async ([collection, rkey, value]) => ({
      collection,
      rkey,
      ...(await encodeRecord(collection, value))
    }))
  );
};

/** The set hash of `kept`, as `Spaces.apply` moves it: each record added as `{collection}/{rkey}/{cid}`, one put and taken back out. */
const setHash = (kept: Awaited<ReturnType<typeof records>>): LtHash => {
  const hash = new LtHash();
  const [first] = kept;

  hash.add(
    `${first!.collection}/${first!.rkey}/bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`
  );

  for (const { collection, rkey, cid } of kept) {
    hash.add(`${collection}/${rkey}/${cid}`);
  }

  hash.remove(
    `${first!.collection}/${first!.rkey}/bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`
  );

  return hash;
};

const collect = async (
  chunks: AsyncIterable<Uint8Array>
): Promise<Uint8Array<ArrayBuffer>> => {
  const all: Uint8Array[] = [];

  for await (const chunk of chunks) {
    all.push(chunk);
  }

  return concat(all);
};

/** A `jti` as each library makes one, 16 random bytes as hex, given the bytes 0 to 15. */
const JTI = "000102030405060708090a0b0c0d0e0f";

/** `jwt`'s header and payload, which must be the same bytes, its `jti` aside, and its signature, checked by `@atcute/crypto` and `@atproto/crypto` both. A `jti` is 16 random bytes, and `@atcute/space` takes them from `node:crypto` under Node, where no test can fix them, so its form is checked and the bytes 0 to 15 put in its place. */
const signed = async (jwt: string): Promise<string> => {
  const [header = "", payload = "", signature = ""] = jwt.split(".");
  const input = encodeUtf8(`${header}.${payload}`);
  const sig = new Uint8Array(fromBase64Url(signature));
  const key = await (
    await Secp256k1PrivateKey.importRaw(fromBase16(SIGNING_KEY))
  ).exportPublicKey("did");

  await expect(verifySigWithDidKey(key, sig, input)).resolves.toBe(true);
  await expect(
    verifySignature(key, input, sig, { jwtAlg: "ES256K" })
  ).resolves.toBe(true);

  const claims: Record<string, unknown> = JSON.parse(
    decodeUtf8From(fromBase64Url(payload))
  );

  expect(claims["jti"]).toMatch(/^[\da-f]{32}$/u);

  // In its place among the claims, as each library writes them.
  return `${header}.${toBase64Url(encodeUtf8(JSON.stringify({ ...claims, jti: JTI })))}`;
};

describe("what the host puts on the wire for a space", () => {
  it("hashes a repo's records to the same set hash and digest", async () => {
    const hash = setHash(await records());

    // The digest is the SHA-256 of the state the host keeps, so the one holds the other to the same bytes.
    expect(toBase16(hash.digestSync())).toBe(
      "b688daca1ba26e28e6d8deba56ec830dc8e437f45a250e3813f3369ebad8f9b3"
    );
    // Kept, and read again from what was kept.
    expect(toBase16(new LtHash(hash.state()).digestSync())).toBe(
      toBase16(hash.digestSync())
    );
    expect(toBase16(new LtHash().digestSync())).toBe(
      "e5a00aa9991ac8a5ee3109844d84a55583bd20572ad3ffcd42792f3c36b183ad"
    );
  });

  it("writes a repo's archive to the same bytes, and reads them back to the same records", async () => {
    const kept = await records();
    const star = await collect(
      writeRepoStar(
        // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- a commit, as the host makes it
        {
          ver: 1,
          repo: GROUP,
          space: SPACE,
          rev: REV,
          data: setHash(kept).digestSync()
        } as never,
        // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- records, as the host keeps them
        kept as never
      )
    );

    expect(toBase64(star)).toBe(REPO_ARCHIVE);

    // As `GroupDO.importSpaceRepo` reads an archive: each record encoded again, to the CID it came with.
    const read = await readRepoStar([fromBase64(REPO_ARCHIVE)]);
    const found: string[] = [];

    for await (const record of read.records) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- as the host reads them, in turn
      const encoded = await serializeRecord(
        record.collection,
        record.rkey,
        record.record
      );

      expect(encoded.cid.toString()).toBe(record.cid.toString());
      found.push(
        `${record.collection}/${record.rkey} ${encoded.cid.toString()}`
      );
    }

    expect(read.commit).toMatchObject({ repo: GROUP, space: SPACE, rev: REV });
    expect(found).toEqual(
      kept.map(({ collection, rkey, cid }) => `${collection}/${rkey} ${cid}`)
    );
  });

  it("writes a space's meta archive to the same bytes, and reads them back", async () => {
    const meta = {
      space: SPACE,
      policy: { $type: "com.atproto.memberspace.policy" },
      policyState: [READER, MEMBER].map((did) => ({
        key: `com.atproto.memberspace.member/${did}`,
        value: {
          $type: "com.atproto.memberspace.member",
          read: true,
          write: did === MEMBER
        }
      })),
      writers: [
        {
          did: MEMBER,
          repoRev: "3mfhc5l2yxk2d",
          data: fromBase16(`${"00".repeat(31)}01`),
          spaceRev: "3mfhc5l2yxk2e"
        },
        {
          did: GROUP,
          repoRev: REV,
          data: setHash(await records()).digestSync(),
          spaceRev: "3mfhc5l2yxk2f"
        }
      ]
    };
    // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- a space's meta, as `GroupDO.exportSpaceMeta` hands it over
    const star = await collect(writeSpaceMetaStar(meta as never));

    expect(toBase64(star)).toBe(META_ARCHIVE);

    const read = await readSpaceMetaStar([fromBase64(META_ARCHIVE)]);

    expect(read).toMatchObject({
      space: SPACE,
      policy: meta.policy,
      policyState: meta.policyState.toReversed()
    });
    expect(read.writers.map(({ did }) => did)).toEqual([GROUP, MEMBER]);
  });

  it("answers a commit as the same JSON", async () => {
    const data = setHash(await records()).digestSync();

    expect({
      ver: 1,
      repo: GROUP,
      space: SPACE,
      rev: REV,
      data: { $bytes: lexBase64(data) }
    }).toEqual({
      ver: 1,
      repo: GROUP,
      space: SPACE,
      rev: REV,
      data: { $bytes: "tojayhuibijm2N66VuyDDcjkN/RaJQ44E/M2nrrY+bM" }
    });
  });

  it("makes the same MAC headers over a record and a commit, under the secret agreed with the group's KEM key", async () => {
    const kem = await importKem(fromBase16(KEM_KEY));

    expect(kem.did).toBe(
      "did:key:zDnaewBH3aHu9WvbzaLCzKirqpxmTvsnbS1B44Pi9ybZBzcqS"
    );

    const record = parseMacRequest(
      `mac=("atproto-space-record";sf);keyid="${KEY_SHARE}";tag="atproto-space-record"`,
      RECORD_MAC_PROFILE
    )!;
    const secret = await decapsulated(kem, KEY_SHARE);

    expect(toBase16(secret)).toBe(
      "3f35fc5537f61706695ee0e65ac641ae0faae53b5c3044ee849a213053103bac"
    );
    expect(
      (
        await createRecordMacHeaders(
          `${SPACE}/${GROUP}/com.example.forum.post/3mfhc5l2yxk2a`,
          "bafyreiebueitgz5kq5eahz6ibgqyvkc4jmsllupvvkinpy7cuqn7n3bcde",
          { ...record, secret }
        )
      ).headers
    ).toEqual({
      "atproto-space-record": `uri="${SPACE}/${GROUP}/com.example.forum.post/3mfhc5l2yxk2a", cid="bafyreiebueitgz5kq5eahz6ibgqyvkc4jmsllupvvkinpy7cuqn7n3bcde"`,
      "signature-input": `mac=("atproto-space-record";sf);keyid="${KEY_SHARE}";tag="atproto-space-record"`,
      signature: "mac=:VilQ3TlkI/VPlaN3pJZI0bXQ1hIMzY0UpnOnSxl2pAs=:"
    });

    const commit = parseMacRequest(
      `mac=("atproto-space-commit";sf);keyid="${KEY_SHARE}";tag="atproto-space-commit"`,
      COMMIT_MAC_PROFILE
    )!;

    expect(
      (
        await createCommitMacHeaders(
          {
            ver: 1,
            repo: GROUP,
            space: SPACE,
            rev: REV,
            data: setHash(await records()).digestSync()
          },
          { ...commit, secret }
        )
      ).headers
    ).toEqual({
      "atproto-space-commit": `ver=1, repo="${GROUP}", space="${SPACE}", rev="${REV}", data=:tojayhuibijm2N66VuyDDcjkN/RaJQ44E/M2nrrY+bM=:`,
      "signature-input": `mac=("atproto-space-commit";sf);keyid="${KEY_SHARE}";tag="atproto-space-commit"`,
      signature: "mac=:zfEelnzfixKkT0kliyG3LwB9ixKTTE/w1q48SLdvmN4=:"
    });
  });

  describe("signs a credential and a delegation token", () => {
    beforeEach(() => {
      vi.useFakeTimers({
        now: new Date("2026-12-01T00:00:00Z"),
        toFake: ["Date"]
      });
    });

    afterEach(() => {
      vi.useRealTimers();
    });

    it("issues a credential with the same header and claims", async () => {
      const credential = await createSpaceCredential({
        iss: GROUP,
        sub: SPACE,
        keyId: CREDENTIAL_KEY,
        keypair: await Secp256k1PrivateKey.importRaw(fromBase16(SIGNING_KEY))
      });

      await expect(signed(credential)).resolves.toBe(
        "eyJhbGciOiJFUzI1NksiLCJ0eXAiOiJhdHByb3RvLXNwYWNlLWNyZWRlbnRpYWwrand0Iiwia2lkIjoiI2F0cHJvdG8ifQ.eyJpc3MiOiJkaWQ6cGxjOmFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYSIsInN1YiI6ImF0OnNwYWNlL2RpZDpwbGM6YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhL2NvbS5hdHByb3RvLm1lbWJlcnNwYWNlL3NlbGYiLCJjbmYiOnsia2lkIjoiZGlkOmtleTp6RG5hZXdCSDNhSHU5V3ZiemFMQ3pLaXJxcHhtVHZzbmJTMUI0NFBpOXliWkJ6Y3FTIn0sImlhdCI6MTc5NjA4MzIwMCwiZXhwIjoxNzk2MDgzODAwLCJqdGkiOiIwMDAxMDIwMzA0MDUwNjA3MDgwOTBhMGIwYzBkMGUwZiJ9"
      );
    });

    it("signs a delegation token with the same header and claims", async () => {
      const token = await createDelegationToken({
        iss: GROUP,
        sub: SPACE,
        aud: spaceHostAud(READER),
        keypair: await Secp256k1PrivateKey.importRaw(fromBase16(SIGNING_KEY))
      });

      await expect(signed(token)).resolves.toBe(
        "eyJhbGciOiJFUzI1NksiLCJ0eXAiOiJhdHByb3RvLXNwYWNlLWRlbGVnYXRpb24rand0Iiwia2lkIjoiI2F0cHJvdG8ifQ.eyJpc3MiOiJkaWQ6cGxjOmFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYSIsInN1YiI6ImF0OnNwYWNlL2RpZDpwbGM6YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhL2NvbS5hdHByb3RvLm1lbWJlcnNwYWNlL3NlbGYiLCJhdWQiOiJkaWQ6cGxjOmNjY2NjY2NjY2NjY2NjY2NjY2NjY2NjYyNhdHByb3RvX3BkcyIsImlhdCI6MTc5NjA4MzIwMCwiZXhwIjoxNzk2MDgzMjYwLCJqdGkiOiIwMDAxMDIwMzA0MDUwNjA3MDgwOTBhMGIwYzBkMGUwZiJ9"
      );
    });
  });
});
