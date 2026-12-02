/** A column's value read from a Durable Object's SQLite, as the type its table keeps it in. */

export const text = (value: SqlStorageValue | undefined): string => {
  if (typeof value !== "string") {
    throw new TypeError(`a text column held ${typeof value}`);
  }

  return value;
};

export const integer = (value: SqlStorageValue | undefined): number => {
  if (typeof value !== "number") {
    throw new TypeError(`an integer column held ${typeof value}`);
  }

  return value;
};

export const blob = (
  value: SqlStorageValue | undefined
): Uint8Array<ArrayBuffer> => {
  if (!(value instanceof ArrayBuffer)) {
    throw new TypeError(`a blob column held ${typeof value}`);
  }

  return new Uint8Array(value);
};
