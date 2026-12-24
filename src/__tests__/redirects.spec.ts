import { describe, expect, it } from "vite-plus/test";
import { isRedirect } from "../core/redirects";

/** A name of a local network means whoever answers to it there: a host on the internet that sent a code to one would send it to a stranger's machine. A host that is itself at such a name, as every host in a sandbox is, has nowhere else to send its apps. */
describe("a redirect at a local name", () => {
  it.each([
    ["https://app.test/callback", false],
    ["https://app.local/callback", false],
    ["https://app.localhost/callback", false],
    ["https://app.example/callback", false],
    ["https://app.example./callback", false],
    ["https://intranet/callback", false],
    ["https://app.example.com/callback", true],
    ["https://[2001:db8::1]/callback", true]
  ])("%s, for a host on the internet: %s", (uri, taken) => {
    const id = "https://app.example.com/client-metadata.json";

    expect(isRedirect(id, false, uri, false)).toBe(taken);
    expect(isRedirect(id, false, uri, true)).toBe(true);
  });
});
