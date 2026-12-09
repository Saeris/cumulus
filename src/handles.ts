import { isHandle } from "@atcute/lexicons/syntax";
import { XrpcError } from "./core/xrpc-error";

/**
 * Groups' handles: one label under the host's handle domain, kept in lower case, as the reference host gives them.
 */

/** The name a `Host` header asks for: without its port, in lower case. */
export const hostName = (header: string | null | undefined): string =>
  (header ?? "").split(":")[0]?.toLowerCase() ?? "";

/** Whether `name` is one label under `domain` (`.groups.example.com`) and a handle by atproto's syntax: the only names a group here may have. */
export const isGroupAddress = (name: string, domain: string): boolean => {
  const label = name.endsWith(domain) ? name.slice(0, -domain.length) : "";

  return label !== "" && !label.includes(".") && isHandle(name);
};

/**
 * The handle a new group asks for, as it is kept: in lower case, since a handle names one account whatever its case. Refused as `InvalidHandle` unless it is one label under `domain`.
 */
export const groupHandle = (asked: string, domain: string): string => {
  const handle = asked.toLowerCase();

  if (!isGroupAddress(handle, domain)) {
    throw new XrpcError(
      400,
      "InvalidHandle",
      `a group's handle is one label under ${domain}`
    );
  }

  return handle;
};
