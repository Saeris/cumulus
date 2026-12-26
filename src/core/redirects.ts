/**
 * Where an OAuth client may have a code sent, as the reference group host has it (`redirect_url` in `oauth_clients.rs`, from v0.16.0), after `@atproto/oauth-provider`: only to itself. A code sent anywhere another app could be listening, or to an address that reads as one place and goes to another, is a session as the group for whoever is there.
 */

/** The loopback addresses a native app listens on, as a URL's host has them. */
const LOOPBACK = ["127.0.0.1", "[::1]"];

/** The names nothing on the internet has (RFC 6761, and `.local`), by their last label. */
const LOCAL = ["test", "local", "localhost", "invalid", "example"];

/** Whether `host`, as a URL has it, is a name of this network or machine alone. */
export const isLocalName = (host: string): boolean => {
  const name = host.replace(/\.+$/u, "");

  return (
    !name.startsWith("[") &&
    (!name.includes(".") ||
      LOCAL.includes(name.slice(name.lastIndexOf(".") + 1)))
  );
};

/** The scheme a native app at the client id `id` has for its own: its host's name, reversed (`com.example.app` for `https://app.example.com/client.json`). */
const schemeOf = (id: string): string | undefined =>
  id.startsWith("https://")
    ? new URL(id).hostname.split(".").toReversed().join(".")
    : undefined;

/**
 * Whether the client `id`, `native` or a web page, may be sent back to `uri`:
 *
 * - a web page over https, at a host by its name, said as it is (no user, no default port), and not on this machine; at a name of a local network only with `local`, for a host that is itself at one;
 * - a native app at its client id's own origin, by the app links its system gives it; at 127.0.0.1 or [::1], over http, so written; or at a scheme that is its client id's host reversed, `com.example.app:/path`.
 *
 * None with a fragment, a space, a backslash or a control character, which a browser and this host may read apart.
 */
export const isRedirect = (
  id: string,
  native: boolean,
  uri: string,
  local: boolean
): boolean => {
  // oxlint-disable-next-line eslint/no-control-regex -- none of them is a URI's
  if (/[\u0000-\u0020\u007f\\#]/u.test(uri) || !URL.canParse(uri)) {
    return false;
  }

  const at = new URL(uri);
  const scheme = uri.slice(0, uri.indexOf(":"));
  const rest = uri.slice(scheme.length + 1);
  const authority = /^\/\/(?<authority>[^/?@]+)(?:[/?]|$)/u.exec(rest)
    ?.groups?.["authority"];

  switch (scheme) {
    case "https": {
      return (
        authority !== undefined &&
        !/:0*(?:443)?$/u.test(authority) &&
        !LOOPBACK.includes(at.hostname) &&
        (local || !isLocalName(at.hostname)) &&
        (!native || (URL.canParse(id) && new URL(id).origin === at.origin))
      );
    }
    case "http": {
      return (
        native &&
        LOOPBACK.includes(at.hostname) &&
        (authority === at.hostname ||
          authority?.startsWith(`${at.hostname}:`) === true)
      );
    }
    default: {
      return (
        native &&
        scheme.includes(".") &&
        scheme === schemeOf(id) &&
        /^\/[^/]/u.test(rest) &&
        !at.pathname.startsWith("//") &&
        at.pathname.length > 1
      );
    }
  }
};
