import { describe, expect, it } from "vite-plus/test";
import {
  expectPublishedPolicy,
  expectSpecOutput,
  expectSpecPolicy,
  expectSpecRecord
} from "./conforms";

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

describe("a space's policy, checked against the spec", () => {
  const policy = {
    $type: "org.atgrp.policy",
    grants: [{ role: "member", read: true, write: true }]
  };

  it("passes one the spec's org.atgrp.policy describes, published as atproto publishes a policy", () => {
    expect(() => {
      expectSpecPolicy(policy);
      expectPublishedPolicy({ $type: "com.atproto.space.policy", policy });
    }).not.toThrow();
  });

  it("fails a policy the spec refuses, one that isn't the group's kind, and a published copy that isn't atproto's record", () => {
    expect(() => {
      expectSpecPolicy({ $type: "org.atgrp.policy", grants: [{ read: true }] });
    }).toThrow(/grants\.0\.role/u);
    expect(() => {
      expectSpecPolicy({ ...policy, $type: "com.atproto.memberspace.policy" });
    }).toThrow(/\$type/u);
    expect(() => {
      expectPublishedPolicy({ $type: "com.atproto.space.policy" });
    }).toThrow(/policy/u);
    expect(() => {
      expectPublishedPolicy({
        $type: "com.atproto.space.policy",
        policy: { ...policy, grants: "all" }
      });
    }).toThrow(/grants/u);
  });
});
