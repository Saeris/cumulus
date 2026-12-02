import { describe, expect, it } from "vite-plus/test";
import { expectSpecOutput, expectSpecRecord } from "./conforms";

/**
 * The checks later slices hold their answers to. They must judge by the spec's own lexicons, and only those: a check that passed anything, or that took cumulus's own methods for the standard's, would let a slice claim conformance it hasn't.
 */

describe("a method's answer, checked against the spec", () => {
  it("passes what the spec's lexicon describes", () => {
    expect(() => {
      expectSpecOutput("org.atgrp.listJoinRequests", {
        requests: [
          {
            member: "did:plc:zyxwvutsrqponmlkjihgfedcb",
            createdAt: "2026-12-02T00:00:00.000Z"
          }
        ]
      });
    }).not.toThrow();
  });

  it("fails what it doesn't, saying where", () => {
    expect(() => {
      expectSpecOutput("org.atgrp.listJoinRequests", {
        requests: [{ member: "zyxwvutsrqponmlkjihgfedcb" }]
      });
    }).toThrow(/requests\.0\.member/u);
  });

  it("refuses a method that isn't the spec's, or answers nothing as JSON", () => {
    expect(() => {
      expectSpecOutput("org.atgrp.internal.createGroup", {});
    }).toThrow("not one of the spec's lexicons");
    expect(() => {
      expectSpecOutput("org.atgrp.leaveGroup", {});
    }).toThrow("no method with a JSON output");
  });
});

describe("a record, checked against the spec", () => {
  it("passes one the spec's lexicon describes", () => {
    expect(() => {
      expectSpecRecord("org.atgrp.config", {
        $type: "org.atgrp.config",
        joinPolicy: "approval"
      });
    }).not.toThrow();
  });

  it("fails one the spec's lexicon refuses, or that names another type", () => {
    expect(() => {
      expectSpecRecord("org.atgrp.config", { $type: "org.atgrp.config" });
    }).toThrow(/joinPolicy/u);
    expect(() => {
      expectSpecRecord("org.atgrp.declaration", { $type: "org.atgrp.about" });
    }).toThrow(/\$type/u);
  });

  it("refuses what is no record of the spec's", () => {
    expect(() => {
      expectSpecRecord("org.atgrp.policy", { grants: [] });
    }).toThrow("is no record");
  });
});
