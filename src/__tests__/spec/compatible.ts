/**
 * Whether cumulus's working copy of a lexicon is a compatible extension of the spec's: everything the spec defines is still there and means the same, and what the copy adds is of a kind an app written to the spec can't tell from the spec.
 *
 * It is structural and conservative. A working copy breaks compatibility when it removes or retypes anything the spec defines, makes an optional property or parameter required (or a required one optional), changes what may be null, drops a known value, an error, a ref of a union, a collection of a space type or a permission of a set, or changes any constraint (a length, a size, a format, a key, an enum, a const, a default, an encoding, a `closed`), whichever way. Anything it doesn't know how to judge counts as a change. What it allows is `ALLOWED`, and each addition it finds is listed.
 */
import type { LexiconDoc } from "@saeris/valicon";

/** The additions a working copy may make. */
export const ALLOWED = [
  "a definition the spec doesn't have",
  "an optional property or parameter the spec doesn't have",
  "an error the spec doesn't name",
  "a known value the spec doesn't list",
  "a ref in a union that isn't closed",
  "a collection in a space type",
  "a permission in a permission set, or a value in one of a permission's lists (lxm, collection, action, …)",
  "other words: a description, title or detail, or their translations"
] as const;

/** Words for people, which change no value's validity. */
const WORDS = new Set([
  "description",
  "title",
  "title:lang",
  "detail",
  "detail:lang"
]);

export interface Finding {
  /** Where, as `nsid#def.path`. */
  readonly at: string;
  readonly says: string;
}

export interface Comparison {
  readonly breaks: readonly Finding[];
  readonly additions: readonly Finding[];
}

type Node = Readonly<Record<string, unknown>>;

const isNode = (value: unknown): value is Node =>
  typeof value === "object" && value !== null && !Array.isArray(value);

const show = (value: unknown): string => JSON.stringify(value);

const same = (a: unknown, b: unknown): boolean => show(a) === show(b);

/** Entries in the order of their keys. */
const byKey = ([a]: [string, unknown], [b]: [string, unknown]): number =>
  a.localeCompare(b);

const strings = (value: unknown): readonly string[] =>
  Array.isArray(value)
    ? value.filter((item): item is string => typeof item === "string")
    : [];

interface Out {
  readonly breaks: Finding[];
  readonly additions: Finding[];
}

/** A ref spelled out in full, `nsid#name`, however the document wrote it. */
const fullRef = (id: string, ref: string): string =>
  ref.startsWith("#") ? `${id}${ref}` : ref.includes("#") ? ref : `${ref}#main`;

/** That `work` holds every one of `spec` (a set the spec defines), and what it adds. */
const superset = (
  spec: readonly string[],
  work: readonly string[],
  at: string,
  what: string,
  out: Out
): void => {
  for (const item of spec) {
    if (!work.includes(item)) {
      out.breaks.push({ at, says: `drops the ${what} ${item}` });
    }
  }

  for (const item of work) {
    if (!spec.includes(item)) {
      out.additions.push({ at, says: `adds the ${what} ${item}` });
    }
  }
};

/** An object's properties, with which of them are required and which may be null. */
const compareProperties = (
  spec: Node,
  work: Node,
  at: string,
  id: string,
  out: Out
): void => {
  const specProps = isNode(spec["properties"]) ? spec["properties"] : {};
  const workProps = isNode(work["properties"]) ? work["properties"] : {};
  const specRequired = strings(spec["required"]);
  const workRequired = strings(work["required"]);
  const specNullable = strings(spec["nullable"]);
  const workNullable = strings(work["nullable"]);

  for (const [name, property] of Object.entries(specProps)) {
    const there = workProps[name];
    const path = `${at}.${name}`;

    if (there === undefined) {
      out.breaks.push({ at: path, says: "removes the property" });
      continue;
    }

    // oxlint-disable-next-line eslint/no-use-before-define -- a property is a node: the two call each other
    compareNode(property, there, path, id, out);

    if (specRequired.includes(name) !== workRequired.includes(name)) {
      out.breaks.push({
        at: path,
        says: specRequired.includes(name)
          ? "makes a required property optional"
          : "makes an optional property required"
      });
    }

    if (specNullable.includes(name) !== workNullable.includes(name)) {
      out.breaks.push({
        at: path,
        says: specNullable.includes(name)
          ? "no longer lets the property be null"
          : "lets the property be null"
      });
    }
  }

  for (const name of Object.keys(workProps)) {
    if (name in specProps) {
      continue;
    }

    if (workRequired.includes(name)) {
      out.breaks.push({
        at: `${at}.${name}`,
        says: "adds a required property"
      });
    } else {
      out.additions.push({
        at: `${at}.${name}`,
        says: "adds an optional property"
      });
    }
  }
};

/** A permission set's permissions: each of the spec's must be in the working copy, holding at least what it holds. */
const comparePermissions = (
  spec: unknown,
  work: unknown,
  at: string,
  out: Out
): void => {
  const specPermissions = Array.isArray(spec) ? spec.filter(isNode) : [];
  const workPermissions = Array.isArray(work) ? work.filter(isNode) : [];
  const scalars = (permission: Node): Node =>
    Object.fromEntries(
      Object.entries(permission).filter(
        ([key, value]) => !Array.isArray(value) && !WORDS.has(key)
      )
    );
  const matched = new Set<Node>();

  for (const permission of specPermissions) {
    const twin = workPermissions.find(
      (candidate) =>
        same(
          Object.entries(scalars(candidate)).toSorted(byKey),
          Object.entries(scalars(permission)).toSorted(byKey)
        ) &&
        Object.entries(permission).every(
          ([key, value]) =>
            !Array.isArray(value) ||
            strings(value).every((item) =>
              strings(candidate[key]).includes(item)
            )
        )
    );

    if (twin === undefined) {
      out.breaks.push({
        at,
        says: `drops or narrows the permission ${show(permission)}`
      });
      continue;
    }

    matched.add(twin);

    for (const [key, value] of Object.entries(twin)) {
      if (Array.isArray(value)) {
        superset(strings(permission[key]), strings(value), at, key, out);
      }
    }
  }

  for (const permission of workPermissions) {
    if (!matched.has(permission)) {
      out.additions.push({
        at,
        says: `adds the permission ${show(permission)}`
      });
    }
  }
};

/** A size or a bound, said as whether the copy holds a value to less or more than the spec. */
const constraint = (key: string, spec: unknown, work: unknown): string => {
  if (typeof spec === "number" && typeof work === "number") {
    const narrower = key.startsWith("max") ? work < spec : work > spec;

    return `${narrower ? "narrows" : "widens"} ${key} from ${String(spec)} to ${String(work)}`;
  }

  return `changes ${key} from ${show(spec)} to ${show(work)}`;
};

/** Any definition, or any part of one, wherever it is: the same `type`, then each of its keys by the rule for that key. */
const compareNode = (
  spec: unknown,
  work: unknown,
  at: string,
  id: string,
  out: Out
): void => {
  if (!isNode(spec) || !isNode(work)) {
    if (!same(spec, work)) {
      out.breaks.push({
        at,
        says: `changes ${show(spec)} to ${show(work)}`
      });
    }

    return;
  }

  if (spec["type"] !== work["type"]) {
    out.breaks.push({
      at,
      says: `retypes it from ${show(spec["type"])} to ${show(work["type"])}`
    });

    return;
  }

  const keys = new Set([...Object.keys(spec), ...Object.keys(work)]);

  for (const key of keys) {
    const specValue = spec[key];
    const workValue = work[key];
    const path = `${at}.${key}`;

    if (
      WORDS.has(key) ||
      key === "type" ||
      key === "required" ||
      key === "nullable"
    ) {
      // Words change nothing; `required` and `nullable` are read with `properties`.
      continue;
    }

    if (key === "properties") {
      compareProperties(spec, work, at, id, out);
    } else if (key === "errors") {
      superset(
        (Array.isArray(specValue) ? specValue : []).map((error: Node) =>
          String(error["name"])
        ),
        (Array.isArray(workValue) ? workValue : []).map((error: Node) =>
          String(error["name"])
        ),
        path,
        "error",
        out
      );
    } else if (key === "knownValues") {
      superset(
        strings(specValue),
        strings(workValue),
        path,
        "known value",
        out
      );
    } else if (key === "collections" && spec["type"] === "space") {
      superset(strings(specValue), strings(workValue), path, "collection", out);
    } else if (key === "permissions" && spec["type"] === "permission-set") {
      comparePermissions(specValue, workValue, path, out);
    } else if (
      key === "ref" &&
      typeof specValue === "string" &&
      typeof workValue === "string"
    ) {
      if (fullRef(id, specValue) !== fullRef(id, workValue)) {
        out.breaks.push({
          at: path,
          says: `changes the ref from ${specValue} to ${workValue}`
        });
      }
    } else if (key === "refs" && spec["closed"] !== true) {
      superset(
        strings(specValue).map((ref) => fullRef(id, ref)),
        strings(workValue).map((ref) => fullRef(id, ref)),
        path,
        "ref",
        out
      );
    } else if (specValue === undefined) {
      out.breaks.push({ at: path, says: `adds ${key}: ${show(workValue)}` });
    } else if (workValue === undefined) {
      out.breaks.push({ at: path, says: `drops ${key}: ${show(specValue)}` });
    } else if (isNode(specValue) && isNode(workValue)) {
      compareNode(specValue, workValue, path, id, out);
    } else if (!same(specValue, workValue)) {
      out.breaks.push({
        at: path,
        says: constraint(key, specValue, workValue)
      });
    }
  }
};

/**
 * How `work`, cumulus's copy of a lexicon, stands to `spec`, the standard's: what breaks compatibility, and what it adds that is allowed.
 */
export const compareLexicons = (
  spec: LexiconDoc,
  work: LexiconDoc
): Comparison => {
  const out: Out = { breaks: [], additions: [] };

  if (spec.id !== work.id || spec.lexicon !== work.lexicon) {
    out.breaks.push({
      at: spec.id,
      says: `is ${work.id} (lexicon ${String(work.lexicon)})`
    });

    return out;
  }

  for (const [name, def] of Object.entries(spec.defs)) {
    const there = work.defs[name];

    if (there === undefined) {
      out.breaks.push({
        at: `${spec.id}#${name}`,
        says: "removes the definition"
      });
    } else {
      compareNode(def, there, `${spec.id}#${name}`, spec.id, out);
    }
  }

  for (const name of Object.keys(work.defs)) {
    if (!(name in spec.defs)) {
      out.additions.push({
        at: `${spec.id}#${name}`,
        says: "adds the definition"
      });
    }
  }

  return out;
};
