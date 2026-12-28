import { randomBytes } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import {
  Secp256k1PrivateKey,
  Secp256k1PrivateKeyExportable
} from "@atcute/crypto";
import { fromBase16 } from "@atcute/multibase";
import * as v from "valibot";

/**
 * The host's own secrets, as a file `cf deploy --secrets-file` takes: made (`cumulus keys new`), and read back before they are deployed (`cumulus deploy --secrets`).
 *
 * Nothing here says a private key, or any part of the file, in what it returns or throws: a parser's own message quotes what it was given, so none is passed on.
 */

/** Every secret a host is given (`src/config.ts`), and whether it runs without it. */
const secretsSchema = v.strictObject({
  PLC_ROTATION_KEY: v.string(),
  SIGNING_KEY: v.string(),
  KEY_ENCRYPTION_KEY: v.exactOptional(v.string()),
  PLC_ROTATION_KEY_PREVIOUS: v.exactOptional(v.string()),
  KEY_ENCRYPTION_KEY_PREVIOUS: v.exactOptional(v.string())
});

export type HostSecrets = v.InferOutput<typeof secretsSchema>;

/** Their names, none of which belongs in a deployment's settings. */
export const SECRET_NAMES: readonly string[] = Object.keys(
  secretsSchema.entries
);

/** The public half of a secp256k1 private key given as hex, as a `did:key`: refused, by its `name` alone, where it is no key. */
const publicHalf = async (name: string, hex: string): Promise<string> => {
  try {
    const key = await Secp256k1PrivateKey.importRaw(
      fromBase16(hex.toLowerCase())
    );

    return await key.exportPublicKey("did");
  } catch {
    throw new Error(`${name} is no secp256k1 private key as 64 hex digits`);
  }
};

/** The public halves of a host's two signing keys, as `did:key`s. */
export interface PublicKeys {
  readonly PLC_ROTATION_KEY: string;
  readonly SIGNING_KEY: string;
}

const publicKeys = async (secrets: HostSecrets): Promise<PublicKeys> => ({
  PLC_ROTATION_KEY: await publicHalf(
    "PLC_ROTATION_KEY",
    secrets.PLC_ROTATION_KEY
  ),
  SIGNING_KEY: await publicHalf("SIGNING_KEY", secrets.SIGNING_KEY)
});

/** What `keys new` made: where, and what a host given them can be known by. */
export interface NewKeys {
  readonly file: string;
  readonly publicKeys: PublicKeys;
  /** Nothing else has these keys, until whoever made them copies the file. */
  readonly onlyCopy: true;
  readonly done: true;
}

/** Makes a host's secrets and writes them to `out`, which must not be there yet, for its owner alone to read, where the platform has such a thing (Windows gives it what its directory gives). */
export const newKeys = async (out: string): Promise<NewKeys> => {
  const file = resolve(out);
  const [rotation, signing] = await Promise.all([
    Secp256k1PrivateKeyExportable.createKeypair(),
    Secp256k1PrivateKeyExportable.createKeypair()
  ]);
  const secrets: HostSecrets = {
    PLC_ROTATION_KEY: await rotation.exportPrivateKey("rawHex"),
    SIGNING_KEY: await signing.exportPrivateKey("rawHex"),
    KEY_ENCRYPTION_KEY: randomBytes(32).toString("hex")
  };
  // Read back from the hex that is written, as the host will.
  const made = await publicKeys(secrets);

  try {
    await writeFile(file, `${JSON.stringify(secrets, undefined, 2)}\n`, {
      flag: "wx",
      mode: 0o600
    });
  } catch (error) {
    if (error instanceof Error && "code" in error && error.code === "EEXIST") {
      // oxlint-disable-next-line eslint/preserve-caught-error -- it says no more than this does
      throw new Error(
        `${file} is there already, and may be the only copy of a host's keys: name another file with --out`
      );
    }

    throw error;
  }

  return { file, publicKeys: made, onlyCopy: true, done: true };
};

/** A host's secrets as a file has them, with the public halves of its keys. */
export interface SecretsFile {
  readonly file: string;
  readonly secrets: HostSecrets;
  readonly publicKeys: PublicKeys;
}

/** Reads the secrets in `path`, refusing a file with anything but a host's secrets in it, as `cf` would deploy whatever it holds. */
export const readSecrets = async (path: string): Promise<SecretsFile> => {
  const file = resolve(path);
  let read: unknown;

  try {
    read = JSON.parse(await readFile(file, "utf8"));
  } catch (error) {
    // oxlint-disable-next-line eslint/preserve-caught-error -- its message quotes the file, and a cause is printed
    throw new Error(
      error instanceof SyntaxError
        ? `${file} is not JSON`
        : `${file} can't be read`
    );
  }

  const parsed = v.safeParse(secretsSchema, read);

  if (!parsed.success) {
    const names = parsed.issues.map((issue) => v.getDotPath(issue) ?? "it");

    throw new Error(
      `${file} is not a host's secrets, each a string by its name: see ${names.join(", ")}`
    );
  }

  return {
    file,
    secrets: parsed.output,
    publicKeys: await publicKeys(parsed.output)
  };
};
