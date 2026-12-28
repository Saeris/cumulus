import { describe, expect, it } from "vite-plus/test";
import { worker } from "../../scripts/worker-config";
import example from "../../cumulus.deployment.example";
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
      hostAdmins: [],
      // As many groups as come, as the reference holds: one at most only when it is told so.
      singleGroup: false
    });
  });

  it("refuses to start with a console anywhere but at an origin, where its sign-in's own paths would be answered by nothing", () => {
    expect(
      configFrom(env({ CONSOLE_URL: "https://groups.test/" })).consoleUrl
    ).toBe("https://groups.test");

    for (const at of [
      "https://groups.test/console",
      "https://groups.test?a",
      "ftp://groups.test",
      "groups.test"
    ]) {
      expect(() => configFrom(env({ CONSOLE_URL: at }))).toThrow(
        "CONSOLE_URL is an origin on http or https"
      );
    }
  });

  it("holds one group only when told to, and refuses to start where its group's name would be anything but the host's own", () => {
    expect(configFrom(env({ SINGLE_GROUP: "true" })).singleGroup).toBe(true);
    expect(configFrom(env({ SINGLE_GROUP: "on" })).singleGroup).toBe(true);
    expect(configFrom(env({ SINGLE_GROUP: "off" })).singleGroup).toBe(false);
    expect(() => configFrom(env({ SINGLE_GROUP: "one" }))).toThrow(
      "SINGLE_GROUP is true or false, not one"
    );
    // A domain for groups' handles, set, and a group named by the host's own name: which it is can't be guessed. Its default contradicts nothing.
    expect(() =>
      configFrom(
        env({ SINGLE_GROUP: "true", HANDLE_DOMAIN: ".groups.host.test" })
      )
    ).toThrow(/HANDLE_DOMAIN names a domain for groups' handles/u);
    // A host whose name is no handle has nothing to name its group by.
    expect(() =>
      configFrom(
        env({ SINGLE_GROUP: "true", PUBLIC_URL: "http://localhost:2600" })
      )
    ).toThrow(
      "SINGLE_GROUP names its group by the host's own name, and localhost is no handle"
    );
    expect(
      configFrom(env({ HANDLE_DOMAIN: ".groups.host.test" })).singleGroup
    ).toBe(false);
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
      "a previous rotation key that isn't one",
      { PLC_ROTATION_KEY_PREVIOUS: "" },
      "PLC_ROTATION_KEY_PREVIOUS is a 32-byte private key as hex"
    ],
    // The groups that list it would be taken for changed, and the secret deleted.
    [
      "one rotation key as both",
      { PLC_ROTATION_KEY_PREVIOUS: KEY.toUpperCase() },
      "PLC_ROTATION_KEY and PLC_ROTATION_KEY_PREVIOUS are the same key"
    ],
    [
      "no signing key",
      { SIGNING_KEY: "" },
      "SIGNING_KEY is a 32-byte private key as hex"
    ],
    // Not needed; but set to a mistake, it would store groups' keys in a way nobody asked for.
    [
      "a key-encryption key that isn't one",
      { KEY_ENCRYPTION_KEY: "" },
      "KEY_ENCRYPTION_KEY is a 32-byte key as hex"
    ],
    [
      "a previous key-encryption key and no word of what to store keys under now",
      { KEY_ENCRYPTION_KEY_PREVIOUS: KEY },
      "KEY_ENCRYPTION_KEY doesn't say what to store them under now"
    ],
    [
      "one key-encryption key as both",
      {
        KEY_ENCRYPTION_KEY: KEY,
        KEY_ENCRYPTION_KEY_PREVIOUS: KEY.toUpperCase()
      },
      "KEY_ENCRYPTION_KEY and KEY_ENCRYPTION_KEY_PREVIOUS are the same key"
    ]
  ])("refuses to run with %s", (_why, over, message) => {
    expect(() => configFrom(env(over))).toThrow(message);
  });
});

describe("the settings an operator copies to deploy a host for one group", () => {
  const deployed = worker(example);

  it("are ones the host starts with, at the address it is routed at, its founder theirs to fill in", () => {
    // As the Worker is given them, not as they are written down.
    const vars = Object.fromEntries(
      Object.entries(deployed.env ?? {}).flatMap(([name, binding]) =>
        binding && binding.type === "text" ? [[name, binding.value]] : []
      )
    );
    const config = configFrom(env(vars));

    expect(vars).toEqual(example.vars);
    expect(config).toMatchObject({ singleGroup: true, inviteRequired: true });
    expect(deployed.domains).toEqual([new URL(config.publicUrl).host]);
  });

  it("can't say which build the Worker is, nor of which commit: only the build does, as a deploy takes its word for it", () => {
    expect(
      worker(
        {
          ...example,
          vars: { ...example.vars, COMMIT: "theirs", BUILD: "theirs" }
        },
        { commit: "its own", build: "its own" }
      ).env
    ).toMatchObject({
      COMMIT: { value: "its own" },
      BUILD: { value: "its own" }
    });
  });

  it("name the Worker its own objects are in and its bucket, so that it is not left with another's", () => {
    expect(deployed.name).toBe(example.name);
    expect(deployed.env).toMatchObject({
      GROUP: { worker: example.name, exportName: "GroupDO" },
      HOST: { worker: example.name, exportName: "HostDO" },
      BLOBS: { name: example.bucket }
    });
  });
});

describe("the Worker, with an operator's settings or none", () => {
  it.each([
    ["none", worker()],
    ["the example's", worker(example)]
  ])(
    "logs no request, whose log would hold the caller's address, and answers at no second address, with %s",
    (_whose, deployed) => {
      expect(deployed.observability).toEqual({
        enabled: true,
        redactQueryString: true,
        logs: { invocationLogs: false }
      });
      expect(deployed).toMatchObject({ workersDev: false, previewUrls: false });
    }
  );
});
