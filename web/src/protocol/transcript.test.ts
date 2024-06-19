import { describe, expect, it } from "vitest";

import {
  CHALLENGE_FORMULA,
  VERIFICATION_EQUATION,
  abbreviateHex,
  decodeTokenClaims,
  isTokenExpired,
  transcriptRows,
} from "./transcript";

const INPUT = {
  publicKeyHex: "ab".repeat(256),
  commitmentHex: "cd".repeat(256),
  challengeHex: "ef".repeat(256),
  responseHex: "12".repeat(256),
  nonceHex: "34".repeat(32),
  context: "zkp-schnorr-auth/v1:test:alice",
};

function base64url(value: string): string {
  return btoa(value).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

describe("transcript presentation", () => {
  it("abbreviates long hex values without losing the ends", () => {
    const abbreviated = abbreviateHex("a".repeat(600), 8, 6);
    expect(abbreviated.startsWith("a".repeat(8))).toBe(true);
    expect(abbreviated.endsWith("a".repeat(6))).toBe(true);
    expect(abbreviated).toContain("…");
    expect(abbreviated.length).toBeLessThan(600);
    expect(abbreviateHex("deadbeef")).toBe("deadbeef");
  });

  it("renders every transcript symbol with its meaning", () => {
    const rows = transcriptRows(INPUT);
    expect(rows.map((row) => row.symbol)).toEqual(["p", "g", "Y", "R", "n", "ctx", "c", "s"]);
    const response = rows.find((row) => row.symbol === "s");
    expect(response?.detail).toContain("(r + c·x) mod q");
    expect(rows.find((row) => row.symbol === "c")?.detail).toBe(CHALLENGE_FORMULA);
    expect(VERIFICATION_EQUATION).toContain("g^s");
    expect(rows.every((row) => row.value.length > 0 && row.detail.length > 0)).toBe(true);
  });

  it("decodes JWT claims without verifying them", () => {
    const payload = base64url(JSON.stringify({ sub: "alice", exp: 2000000000, scope: "authenticate" }));
    const token = `header.${payload}.signature`;
    const claims = decodeTokenClaims(token);
    expect(claims?.sub).toBe("alice");
    expect(claims?.scope).toBe("authenticate");
    expect(decodeTokenClaims("not-a-token")).toBeNull();
    expect(decodeTokenClaims("a.b.c")).toBeNull();
  });

  it("detects expired tokens relative to a supplied clock", () => {
    expect(isTokenExpired({ exp: 100 }, 50)).toBe(false);
    expect(isTokenExpired({ exp: 100 }, 100)).toBe(true);
    expect(isTokenExpired(null)).toBe(true);
    expect(isTokenExpired({ sub: "alice" })).toBe(true);
  });
});
