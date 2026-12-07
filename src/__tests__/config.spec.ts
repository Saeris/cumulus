import { describe, expect, it } from "vite-plus/test";
import { configFrom, type Env } from "../config";

/**
 * The host is configured by the variables the reference host reads, so a launcher that runs one runs the other: they must default as the reference defaults them, and a value the host can't run with must stop it rather than run it wrongly.
 */

const KEY = "11".repeat(32);
const env = (over: Partial<Record<keyof Env, string>> = {}): Env =>
  ({
    PUBLIC_URL: "https://host.test/",
    PLC_ROTATION_KEY: KEY,
    SIGNING_KEY: KEY,
    ...over
  }) as unknown as Env;

describe("the host's config", () => {
  it("defaults as the reference host defaults", () => {
    expect(configFrom(env())).toMatchObject({
      publicUrl: "https://host.test",
      // Its own DID is a did:web of its address, unless it is told otherwise.
      serviceDid: "did:web:host.test",
      plcUrl: "https://plc.directory",
      handleDomain: ".test",
      consoleUrl: "https://host.test",
      // Closed: groups are started for its founders alone, as the reference's are from v0.10.0, until an invite is asked of no one.
      inviteRequired: true,
      groupFounders: [],
      founderIssuers: [],
      crawlers: [],
      // Nobody runs it, so nobody takes a group down, unless it is told who does.
      hostAdmins: []
    });
  });

  it("asks an invite unless told not to, as the reference reads INVITE_REQUIRED, and refuses settings that contradict each other", () => {
    expect(configFrom(env({ INVITE_REQUIRED: "false" })).inviteRequired).toBe(
      false
    );
    expect(configFrom(env({ INVITE_REQUIRED: "off" })).inviteRequired).toBe(
      false
    );
    expect(configFrom(env({ INVITE_REQUIRED: "on" })).inviteRequired).toBe(
      true
    );
    expect(() => configFrom(env({ INVITE_REQUIRED: "maybe" }))).toThrow(
      "INVITE_REQUIRED is true or false, not maybe"
    );
    // Founders named, and a host open to anyone: which it is can't be guessed.
    expect(() =>
      configFrom(
        env({ INVITE_REQUIRED: "false", GROUP_FOUNDERS: "did:plc:alice" })
      )
    ).toThrow(/GROUP_FOUNDERS names founders, and INVITE_REQUIRED is off/u);
    expect(
      configFrom(env({ GROUP_FOUNDERS: "did:plc:alice" })).groupFounders
    ).toEqual(["did:plc:alice"]);
  });

  it("encodes a port in its did:web, as the method requires", () => {
    expect(
      configFrom(env({ PUBLIC_URL: "http://localhost:2600" })).serviceDid
    ).toBe("did:web:localhost%3A2600");
  });

  it("reads lists as the reference reads them", () => {
    const config = configFrom(
      env({
        GROUP_FOUNDERS: " did:plc:a , did:plc:b,",
        PDS_CRAWLERS: "https://relay.test/, https://other.test",
        HOST_ADMINS: "did:plc:c,, did:plc:d "
      })
    );

    expect(config.groupFounders).toEqual(["did:plc:a", "did:plc:b"]);
    expect(config.hostAdmins).toEqual(["did:plc:c", "did:plc:d"]);
    expect(config.crawlers).toEqual([
      "https://relay.test",
      "https://other.test"
    ]);
  });

  it.each([
    ["no public URL", { PUBLIC_URL: "" }, "PUBLIC_URL is no origin: "],
    [
      "a public URL with a path",
      { PUBLIC_URL: "https://host.test/x" },
      "PUBLIC_URL is no origin: https://host.test/x"
    ],
    [
      "a handle domain without its dot",
      { HANDLE_DOMAIN: "groups.test" },
      "HANDLE_DOMAIN starts with a dot: .groups.test"
    ],
    [
      "a rotation key that isn't one",
      { PLC_ROTATION_KEY: "abc" },
      "PLC_ROTATION_KEY is a 32-byte private key as hex"
    ],
    [
      "no signing key",
      { SIGNING_KEY: "" },
      "SIGNING_KEY is a 32-byte private key as hex"
    ]
  ])("refuses to run with %s", (_why, over, message) => {
    expect(() => configFrom(env(over))).toThrow(message);
  });
});
