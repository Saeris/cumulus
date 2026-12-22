/** A value as JSON holds it: what a record is as XRPC answers it. */
export type JsonValue =
  | null
  | boolean
  | number
  | string
  | JsonValue[]
  | { [key: string]: JsonValue };

const nested = (item: unknown): item is object =>
  typeof item === "object" && item !== null;

/** Whether the lists and objects of `value`, as JSON is parsed, nest at most `most` deep. Read a level at a time, not by a call within a call, so none is too deep to be told. */
export const nestsWithin = (value: unknown, most: number): boolean => {
  let level = [value].filter(nested);

  for (let depth = 0; level.length > 0; depth += 1) {
    if (depth === most) {
      return false;
    }

    level = level
      .flatMap((item): unknown[] => Object.values(item))
      .filter(nested);
  }

  return true;
};
