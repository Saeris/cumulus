/**
 * A person signing in to a group host's console at `consoleUrl`, in a browser page, as they would: the host's `/console/login` sends the page to their own PDS, Terrarium's `signIn` does what they would there, and the PDS sends the page back to the host's `/console/callback`, which signs them in with its cookie and sends the page on to `back`.
 *
 * `signIn` is done once the page leaves the PDS, whatever the host then makes of the sign-in, and the host's refusal is a page at the console's address too. So this waits for what says the person is signed in: the host's answer at its callback, which must be a success (it fails with the host's own words otherwise), and the page arriving at `back`, a request the browser sends after that answer, with the cookie it set.
 */
import type { Account } from "@saeris/terrarium";
import { signIn } from "@saeris/terrarium/playwright";
import type { Page, Response } from "playwright-core";

export const signInToConsole = async (
  page: Page,
  consoleUrl: string,
  account: Account,
  back = "/"
): Promise<void> => {
  const callback = new URL("/console/callback", consoleUrl);
  let answer: Response | undefined;

  page.on("response", (response) => {
    const url = new URL(response.url());

    if (url.origin === callback.origin && url.pathname === callback.pathname) {
      answer = response;
    }
  });
  const started = await page.goto(
    `${consoleUrl}/console/login?${new URLSearchParams({ handle: account.handle, back }).toString()}`
  );

  // The host sends the page on to the PDS (a redirect, which the sandbox's routing makes a page that goes there itself), or says why it won't.
  if (started === null || !started.ok()) {
    throw new Error(
      `the host refused to start ${account.handle}'s sign-in to the console: ${String(started?.status())} ${String(await started?.text())}`
    );
  }

  try {
    // Terrarium's `signIn` (from 0.8.1) waits for the PDS's page, and for the reference PDS's to have drawn its form, before reading it.
    await signIn(page, account);
  } catch (cause) {
    // Where the sign-in stopped, and what the page there says, beside Terrarium's own words.
    throw new Error(
      `${account.handle}'s sign-in at their PDS stopped at ${page.url()} (${(
        await page
          .locator("body")
          .innerText()
          .catch(() => "")
      ).slice(0, 300)})`,
      { cause }
    );
  }

  // The page has left the PDS, so it has been sent back, and the host has answered.
  if (answer === undefined) {
    throw new Error(
      `${account.handle}'s PDS let the page go, to ${page.url()}, without the host answering its callback`
    );
  }

  if (!answer.ok()) {
    throw new Error(
      `the host refused ${account.handle}'s sign-in to the console: ${String(answer.status())} ${await answer.text()}`
    );
  }

  const to = new URL(back, consoleUrl).href;

  await page.waitForURL((url) => url.href === to);
};
