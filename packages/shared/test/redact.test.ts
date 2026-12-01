import { describe, expect, it } from "vitest";
import {
  detectSecretFormats,
  isVariableReference,
  looksLikeCredential,
  redactArgs,
  redactText,
  REDACTED,
} from "../src";

describe("redactText", () => {
  const samples: [string, string][] = [
    ["Anthropic", "key sk-ant-test-FAKE00000000000000000000"],
    ["GitHub", "token ghp_EXAMPLEexampleEXAMPLEexample00000000"],
    ["Stripe", "sk_test_" + "a".repeat(10) + "B".repeat(14)],
    ["AWS", "AKIAIOSFODNN7EXAMPLE"],
    ["Slack", "xoxb-1234567890-abcdefghij"],
    ["JWT", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlc2lnbmF0dXJl"],
  ];
  it.each(samples)("removes %s credentials", (_name, text) => {
    const out = redactText(text);
    expect(out).toContain(REDACTED);
    expect(out).not.toMatch(
      /sk-ant-test-FAKE|ghp_EXAMPLE|aaaaaaaaaaBBBB|AKIAIOSFODNN7EXAMPLE|xoxb-1234|eyJhbGci/,
    );
  });

  it("keeps connection-string structure but removes the password", () => {
    const out = redactText("postgresql://admin:SyntheticPass123@db.example.internal:5432/crm");
    expect(out).toBe(`postgresql://admin:${REDACTED}@db.example.internal:5432/crm`);
  });

  it("redacts inline flag assignments", () => {
    expect(redactText("--api-key=abc123def456")).toBe(`--api-key=${REDACTED}`);
    expect(redactText("TOKEN=${TOKEN}")).toBe("TOKEN=${TOKEN}");
  });

  it("redacts bearer tokens", () => {
    expect(redactText("Authorization: Bearer abcdefghijklmnop")).toBe(
      `Authorization: Bearer ${REDACTED}`,
    );
  });

  it("leaves ordinary text untouched", () => {
    expect(redactText("npx -y @modelcontextprotocol/server-github@2025.4.8")).toBe(
      "npx -y @modelcontextprotocol/server-github@2025.4.8",
    );
  });
});

describe("redactArgs", () => {
  it("masks values following secret-like flags", () => {
    expect(redactArgs(["--api-key", "synthk_9a8s7d6f5g4h3j2k1l0", "--verbose"])).toEqual([
      "--api-key",
      REDACTED,
      "--verbose",
    ]);
  });
});

describe("helpers", () => {
  it("recognises variable references", () => {
    for (const v of [
      "${GITHUB_TOKEN}",
      "$TOKEN",
      "${env:API_KEY}",
      "${input:token}",
      "%APPDATA%",
      "op://vault/item/field",
    ]) {
      expect(isVariableReference(v), v).toBe(true);
    }
    expect(isVariableReference("abc123")).toBe(false);
  });
  it("detects formats without returning values", () => {
    expect(detectSecretFormats("AKIAIOSFODNN7EXAMPLE")).toEqual(["AWS access key ID"]);
  });
  it("estimates credential-like literals", () => {
    expect(looksLikeCredential("9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c")).toBe(true);
    expect(looksLikeCredential("hello-world")).toBe(false);
    expect(looksLikeCredential("/usr/local/bin/something-long-1")).toBe(false);
  });
});
