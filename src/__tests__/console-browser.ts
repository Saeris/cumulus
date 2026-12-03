/**
 * A person signing in to the console in a browser, as they would (`console-sign-in.ts`): the host's `/console/login` sends the page to their own PDS's sign-in page, Terrarium's `signIn` does what they would there, and the PDS sends the page back to the host's callback, which signs them in with its cookie. The browser is Playwright's Chromium, its requests to the sandbox's addresses answered by the sandbox, everything else refused.
 */
import type { Account } from "@saeris/terrarium";
import { route } from "@saeris/terrarium/playwright";
import type { Browser, BrowserContext } from "playwright-core";
import { signInToConsole } from "./console-sign-in";
import { CONSOLE_URL, type Sandbox } from "./sandbox";

/** A browser context of its own, its requests to the sandbox answered by the sandbox and the rest refused. */
export const sandboxed = async (
  browser: Browser,
  sandbox: Sandbox
): Promise<BrowserContext> => {
  const context = await browser.newContext();

  await route(context, sandbox.terrarium, { unowned: "refuse" });

  return context;
};

/** The cookies `context` holds for the console, as a `Cookie` header carries them. */
export const cookieHeader = async (context: BrowserContext): Promise<string> =>
  (await context.cookies(CONSOLE_URL))
    .map(({ name, value }) => `${name}=${value}`)
    .join("; ");

/** `account` signed in to the console in `context`, or one of its own: the context, and its cookies as a `Cookie` header carries them to the console. */
export const consoleSignIn = async (
  browser: Browser,
  sandbox: Sandbox,
  account: Account,
  {
    back = "/",
    context: given
  }: { back?: string; context?: BrowserContext } = {}
): Promise<{ context: BrowserContext; cookie: string }> => {
  const context = given ?? (await sandboxed(browser, sandbox));

  try {
    await signInToConsole(await context.newPage(), CONSOLE_URL, account, back);

    return { context, cookie: await cookieHeader(context) };
  } catch (error) {
    // A context it made is its own to close when it can't hand it back; one it was given is the caller's.
    if (given === undefined) {
      await context.close();
    }

    throw error;
  }
};
