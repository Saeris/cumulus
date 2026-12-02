import { describe, expect, it } from "vite-plus/test";
import { flows } from "../../../spec/flows";
import { specLexicons } from "./lexicons";
import { isRouted } from "./routes";

/**
 * The official examples are the acceptance list for the OAuth and spaces slices. What the register says flock already answers must be so, and what the examples call of the standard must be the standard's: an example that ran against a host's own method would prove nothing about conformance.
 */

/** Each step of each flow that calls an XRPC method of the group host, with that method's NSID. */
const hostMethods = flows.flatMap(({ example, steps }) =>
  steps.flatMap((step) => {
    const nsid = /^(?:GET|POST) (?<nsid>[a-z][\w-]*(?:\.[\w-]+)+)$/u.exec(
      step.call
    )?.groups?.["nsid"];

    return step.to === "group host" && nsid !== undefined
      ? [{ example, nsid, ready: step.needs === null }]
      : [];
  })
);

describe("the examples' flows", () => {
  it("call only the spec's org.atgrp methods, never a host's own", () => {
    expect(
      hostMethods
        .filter(({ nsid }) => nsid.startsWith("org.atgrp."))
        .filter(({ nsid }) => !specLexicons.has(nsid))
    ).toEqual([]);
  });

  it.each(hostMethods.filter(({ ready }) => ready))(
    "$example: flock answers $nsid already, as the register says",
    async ({ nsid }) => {
      await expect(isRouted(nsid)).resolves.toBe(true);
    }
  );

  it.each(hostMethods.filter(({ ready }) => !ready))(
    "$example: flock doesn't answer $nsid yet, as the register says",
    async ({ nsid }) => {
      await expect(isRouted(nsid)).resolves.toBe(false);
    }
  );
});
