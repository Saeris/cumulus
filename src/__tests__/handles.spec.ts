import { describe, expect, it } from "vite-plus/test";
import {
  groupHandle,
  hostHandle,
  hostName,
  isGroupAddress,
  ownHandle
} from "../handles";
import { XrpcError } from "../core/xrpc-error";

/**
 * A group's handle is one label under the host's handle domain: the host answers `/.well-known/atproto-did` for those names alone, so a handle anywhere else would be one it could never prove. And a handle names one account whatever its case, so it is kept in lower case, or two groups could hold the same name.
 */

const DOMAIN = ".groups.test";

describe("a group's handle", () => {
  it("is kept in lower case, so one name is one group", () => {
    expect(groupHandle("Riders.Groups.Test", DOMAIN)).toBe(
      "riders.groups.test"
    );
  });

  it.each([
    ["a name under another domain", "riders.example.com"],
    [
      "two labels under the domain, which its address can't answer",
      "a.riders.groups.test"
    ],
    ["no label at all", ".groups.test"],
    ["a label no handle may have", "-riders.groups.test"],
    ["the domain itself", "groups.test"]
  ])("is refused as InvalidHandle when it is %s", (_why, asked) => {
    const refused = (): string => groupHandle(asked, DOMAIN);

    expect(refused).toThrow(XrpcError);
    expect(refused).toThrow(
      expect.objectContaining({
        status: 400,
        error: "InvalidHandle",
        message: "a group's handle is one label under .groups.test"
      })
    );
  });

  it("is an address of the host's only when it is one label under the domain", () => {
    expect(isGroupAddress("riders.groups.test", DOMAIN)).toBe(true);
    // The host's own name is no group's: its routes are the host's.
    expect(isGroupAddress("groups.test", DOMAIN)).toBe(false);
    expect(isGroupAddress("www.riders.groups.test", DOMAIN)).toBe(false);
  });
});

describe("the handle of a host's one group (SINGLE_GROUP)", () => {
  it("is the host's own name, without its port, in any case", () => {
    // The name the host answers /.well-known/atproto-did at, which a port can't be part of.
    expect(hostHandle("https://club.example:8443")).toBe("club.example");
    expect(ownHandle("Club.Example", "club.example")).toBe("club.example");
  });

  it.each([
    [
      "a name under the host's, as a host for many groups gives",
      "riders.club.example"
    ],
    ["a name elsewhere", "riders.example.com"]
  ])("is refused as InvalidHandle when it is %s", (_why, asked) => {
    expect(() => ownHandle(asked, "club.example")).toThrow(
      expect.objectContaining({
        status: 400,
        error: "InvalidHandle",
        message:
          "a group's handle on this host is the host's own name, club.example"
      })
    );
  });
});

describe("a request's Host", () => {
  it("names the group without its port, in any case", () => {
    // A proxy in front may pass the port on, and a client may write the name in capitals.
    expect(hostName("Riders.groups.test:443")).toBe("riders.groups.test");
    expect(hostName(undefined)).toBe("");
  });
});
