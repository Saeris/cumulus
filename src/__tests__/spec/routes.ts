/**
 * Which XRPC methods the app routes, asked of the app itself rather than kept in a second list. The app is called as the Worker calls it, with bindings that answer nothing and no network: a method no route answers is refused with `501 MethodNotImplemented` before anything is asked of them, and one a route answers gets as far as asking (and fails), or refuses its input or its HTTP method, which is never a 501.
 */
import { vi } from "vite-plus/test";
import { app } from "../../app";
import type { Env } from "../../config";

// oxlint-disable-next-line typescript/no-unsafe-type-assertion -- the variables configFrom needs, and no bindings
const env = {
  PUBLIC_URL: "https://cumulus.test",
  PLC_ROTATION_KEY: "11".repeat(32),
  SIGNING_KEY: "22".repeat(32)
} as unknown as Env;

/** Whether the app answers `nsid`, by GET or by POST, with anything but `MethodNotImplemented`. */
export const isRouted = async (nsid: string): Promise<boolean> => {
  // A route that runs fails inside the host, which it logs; and it reaches nothing.
  const logged = vi.spyOn(console, "error").mockReturnValue(undefined);

  vi.stubGlobal("fetch", async () => {
    throw new Error("no network while the routes are asked");
  });

  try {
    for (const method of ["GET", "POST"]) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- one method, then the other
      const answer = await app.request(
        `https://cumulus.test/xrpc/${nsid}`,
        { method },
        env
      );
      // oxlint-disable-next-line eslint/no-await-in-loop -- as above
      const body = await answer.json<{ error?: string }>();

      if (answer.status !== 501 || body.error !== "MethodNotImplemented") {
        return true;
      }
    }

    return false;
  } finally {
    logged.mockRestore();
    vi.unstubAllGlobals();
  }
};
