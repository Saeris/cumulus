import { describe, expect, it, vi } from "vite-plus/test";
import { servedAs } from "../blobs";
import { checkInput } from "../lexicons";
import { failure, page, param } from "../xrpc";
import { XrpcError } from "../core/xrpc-error";

/**
 * A client tells one refusal from another by its name, never its message, so the names must be the reference host's: a console or an app written against it reads them. And a failure inside the host must say no more than that it failed: what broke (a database, a server it asked) is for the log, not for whoever asked.
 */

describe("a refusal", () => {
  it("answers its status, name and message", async () => {
    const answer = failure(new XrpcError(400, "HandleTaken", "x is taken"));

    expect(answer.status).toBe(400);
    await expect(answer.json()).resolves.toEqual({
      error: "HandleTaken",
      message: "x is taken"
    });
  });

  it("is named for its status where it names none, as the reference names it", async () => {
    const answer = failure(new XrpcError(501));

    expect(answer.status).toBe(501);
    await expect(answer.json()).resolves.toEqual({
      error: "MethodNotImplemented",
      message: "Method Not Implemented"
    });
  });
});

describe("a failure inside the host", () => {
  it("tells the caller only that something failed, and the log what", async () => {
    const logged = vi.spyOn(console, "error").mockReturnValue(undefined);
    const cause = new Error("SQLITE_CORRUPT: database disk image is malformed");
    const answer = failure(cause);

    expect(answer.status).toBe(500);
    await expect(answer.json()).resolves.toEqual({
      error: "InternalServerError",
      message: "Internal Server Error"
    });
    expect(logged).toHaveBeenCalledWith(cause);
    logged.mockRestore();
  });
});

const limit = (asked?: string): number =>
  page(
    new URLSearchParams(asked === undefined ? {} : { limit: asked }),
    50,
    100
  );

describe("a method's parameters", () => {
  it("refuse one that is missing, by its name", () => {
    expect(() => param(new URLSearchParams(), "repo")).toThrow(
      expect.objectContaining({
        error: "InvalidRequest",
        message: "repo is required"
      })
    );
  });

  it("hold a page to the method's bounds", () => {
    expect(limit()).toBe(50);
    expect(limit("100")).toBe(100);

    for (const asked of ["0", "101", "ten", "1.5"]) {
      expect(() => limit(asked)).toThrow(
        expect.objectContaining({
          error: "InvalidRequest",
          message: "limit is 1 to 100"
        })
      );
    }
  });
});

describe("a file's type, as it is served", () => {
  it.each([
    ["image/png", "image/png"],
    ["text/plain; charset=utf-8", "text/plain; charset=utf-8"],
    // Kept as another server named it, or not named: no type a browser reads, and none it should guess.
    ["png", "application/octet-stream"],
    ["", "application/octet-stream"]
  ])("%s is %s", (kept, served) => {
    expect(servedAs(kept)).toBe(served);
  });
});

describe("an org.atgrp method's input", () => {
  it("is checked against its lexicon, saying where it is wrong", () => {
    // A steward's DID that isn't one would make a group run by nobody.
    expect(() => {
      checkInput("org.atgrp.internal.createGroup", {
        handle: "riders.groups.test",
        displayName: "Riders",
        stewards: [{ did: "alice" }]
      });
    }).toThrow(
      expect.objectContaining({
        error: "InvalidRequest",
        message: expect.stringMatching(/^Input\/stewards\/0\/did /u)
      })
    );
    expect(() => {
      checkInput("org.atgrp.internal.createGroup", {
        handle: "riders.groups.test"
      });
    }).toThrow(
      expect.objectContaining({
        error: "InvalidRequest",
        message: expect.stringMatching(/^Input\/displayName /u)
      })
    );
  });

  it("passes when it is what the lexicon describes", () => {
    expect(() => {
      checkInput("org.atgrp.internal.createGroup", {
        handle: "riders.groups.test",
        displayName: "Riders",
        joinPolicy: "open",
        metaPublicRead: false
      });
    }).not.toThrow();
  });
});
