import { readFileSync } from "node:fs";
import { resolve } from "node:path";

import { describe, expect, it } from "vitest";

import { evaluateRequestAgainstPolicy } from "../src/evaluator.js";
import { PolicySchema, RequestSchema } from "../src/schemas.js";

function loadFixture(relativePath: string): unknown {
  const filePath = resolve(process.cwd(), relativePath);
  return JSON.parse(readFileSync(filePath, "utf8")) as unknown;
}

const policy = PolicySchema.parse(loadFixture("fixtures/policies/default.json"));

describe("evaluateRequestAgainstPolicy", () => {
  it("allows a request that matches the allowlist and has no blocked content", () => {
    const request = RequestSchema.parse(loadFixture("fixtures/requests/allow.json"));
    const decision = evaluateRequestAgainstPolicy(request, policy);

    expect(decision.decision).toBe("allow");
    expect(decision.matchedRule.field).toBe("allowedHostnames");
    expect(decision.requestSummary.hostname).toBe("hooks.partner.example.com");
  });

  it("denies a request with a blocked header name", () => {
    const request = RequestSchema.parse(
      loadFixture("fixtures/requests/deny-blocked-header.json"),
    );
    const decision = evaluateRequestAgainstPolicy(request, policy);

    expect(decision.decision).toBe("deny");
    expect(decision.matchedRule.field).toBe("blockedHeaderNames");
    expect(decision.matchedRule.path).toBe("headers.Authorization");
  });

  it("denies a request when a configured secret detector matches body content", () => {
    const request = RequestSchema.parse(
      loadFixture("fixtures/requests/deny-detected-secret.json"),
    );
    const decision = evaluateRequestAgainstPolicy(request, policy);

    expect(decision.decision).toBe("deny");
    expect(decision.matchedRule.field).toBe("secretDetectors");
    expect(decision.matchedRule.value).toBe("github_pat");
    expect(decision.matchedRule.path).toBe("body.token");
  });

  it("defaults to deny when the hostname is not allowlisted", () => {
    const request = RequestSchema.parse(
      loadFixture("fixtures/requests/deny-unlisted-host.json"),
    );
    const decision = evaluateRequestAgainstPolicy(request, policy);

    expect(decision.decision).toBe("deny");
    expect(decision.matchedRule.field).toBe("defaultDecision");
    expect(decision.matchedRule.detail).toContain("allowedHostnames");
  });
});
