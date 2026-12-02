import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vite-plus/test";
import { ROOT } from "./lexicons";
import { standing } from "./standing";

/**
 * The README says where cumulus stands against the spec, and a number that was true when it was written goes stale the moment a claim is verified. So the section is written from the registers, and this fails, showing the paragraphs it should hold, until the README says what they say.
 */

describe("the README's Conformance section", () => {
  it("says where cumulus stands as the registers do", () => {
    const readme = readFileSync(join(ROOT, "README.md"), "utf8").replaceAll(
      "\r\n",
      "\n"
    );

    expect(readme).toContain(standing());
  });
});
