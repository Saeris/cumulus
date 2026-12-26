import type { StoredKeys } from "./engine";
import { blob, text } from "../sql";

/**
 * Where a change of an account's keys stands, kept beside the account (`key_change`). An account with no row has the keys it was made with, as old as it is.
 * - `made`: new keys made and stored, and no operation naming them with the PLC directory: none sent, or the one sent refused.
 * - `sent`: an operation naming them sent to the directory, kept so before it goes, and no answer heard: none yet, or none ever, the request having timed out or this object having stopped. The directory may have taken it.
 * - `done`: the directory names them and they are the account's: only their public halves are kept here, with when they were made.
 *
 * none or `done` → `made` as new keys are made; `made` → `sent` as their operation goes; `sent` → `made` once the directory has refused it and names other keys, or can take it no more; `made` or `sent` → `done` once the directory names them, in the transaction that makes them the account's; `made` or `sent` → `made` with other keys, where those made can't be opened any more. So the directory is never told of a key that is not stored, and nothing is signed with one it does not name.
 */
export type KeyChangeState = "made" | "sent" | "done";

const NEXT: Readonly<
  Record<KeyChangeState | "none", readonly KeyChangeState[]>
> = {
  none: ["made"],
  made: ["made", "sent", "done"],
  sent: ["made", "done"],
  done: ["made"]
};

/** The private keys, stored as the account's are (`src/sealed-keys.ts`), are there exactly until the change is done. */
const SCHEMA = `
  CREATE TABLE IF NOT EXISTS key_change (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    state TEXT NOT NULL CHECK (state IN ('made', 'sent', 'done')),
    signing_key BLOB,
    kem_key BLOB,
    signing_did TEXT NOT NULL,
    kem_did TEXT NOT NULL,
    made_at TEXT NOT NULL,
    CHECK ((signing_key IS NULL) = (state = 'done') AND (kem_key IS NULL) = (state = 'done'))
  );
`;

/** An account's keys as its DID document names them, each as a `did:key`. */
export interface PublicKeys {
  readonly signing: string;
  readonly kem: string;
}

export interface KeyChange extends PublicKeys {
  readonly state: KeyChangeState;
  readonly madeAt: string;
}

/** New keys, as they are stored, and their public halves. */
export interface MadeKeys {
  readonly stored: StoredKeys;
  readonly named: PublicKeys;
}

/** The last change of an account's keys, if they ever were changed. */
export class KeyChanges {
  readonly #sql: SqlStorage;

  constructor(sql: SqlStorage) {
    this.#sql = sql;
    sql.exec(SCHEMA);
  }

  last(): KeyChange | undefined {
    const [row] = this.#sql
      .exec("SELECT state, signing_did, kem_did, made_at FROM key_change")
      .toArray();

    return row === undefined
      ? undefined
      : {
          // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- the table holds no other
          state: text(row["state"]) as KeyChangeState,
          signing: text(row["signing_did"]),
          kem: text(row["kem_did"]),
          madeAt: text(row["made_at"])
        };
  }

  /** The new keys as they are stored, until they are the account's. */
  stored(): StoredKeys | undefined {
    const [row] = this.#sql
      .exec("SELECT signing_key, kem_key FROM key_change WHERE state != 'done'")
      .toArray();

    return row === undefined
      ? undefined
      : { signing: blob(row["signing_key"]), kem: blob(row["kem_key"]) };
  }

  /** Moves the change from where it stands, `from`, to `to`, with the keys made where new ones are: the one way it moves. From a state it is not in, or one `to` does not follow (`KeyChangeState`), it is refused loudly. */
  move(
    from: KeyChangeState | "none",
    to: KeyChangeState,
    made?: MadeKeys
  ): void {
    const is = this.last()?.state ?? "none";
    // Only a change sent is `made` again with the keys it has.
    const keyed = made !== undefined || from === "sent";

    if (is !== from || !NEXT[from].includes(to) || (to === "made" && !keyed)) {
      throw new Error(
        `a change of keys that is ${is} is not moved from ${from} to ${to}`
      );
    }

    if (to === "done") {
      this.#sql.exec(
        "UPDATE key_change SET state = 'done', signing_key = NULL, kem_key = NULL"
      );
    } else if (made === undefined) {
      this.#sql.exec("UPDATE key_change SET state = ?", to);
    } else {
      this.#sql.exec(
        "INSERT OR REPLACE INTO key_change (id, state, signing_key, kem_key, signing_did, kem_did, made_at) VALUES (1, ?, ?, ?, ?, ?, ?)",
        to,
        made.stored.signing,
        made.stored.kem,
        made.named.signing,
        made.named.kem,
        new Date().toISOString()
      );
    }
  }

  /** Forgets the change, new keys and all, with the account. */
  forget(): void {
    this.#sql.exec("DELETE FROM key_change");
  }
}
