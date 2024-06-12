/** Presentation helpers for the live protocol inspector. */

import { MODP14_HEX } from "../crypto/group";

export interface TranscriptRow {
  symbol: string;
  label: string;
  value: string;
  detail: string;
}

export interface TranscriptInput {
  publicKeyHex: string;
  commitmentHex: string;
  challengeHex: string;
  responseHex: string;
  nonceHex: string;
  context: string;
}

export function abbreviateHex(value: string, head = 12, tail = 8): string {
  if (typeof value !== "string") {
    return "";
  }
  if (value.length <= head + tail + 3) {
    return value;
  }
  return `${value.slice(0, head)}…${value.slice(-tail)}`;
}

export const CHALLENGE_FORMULA =
  "c = int(SHA-256(be256(g) ‖ be256(Y) ‖ be256(R) ‖ nonce32 ‖ utf8(context))) mod q";

export const VERIFICATION_EQUATION = "g^s ≡ R · Y^c (mod p)";

export function transcriptRows(input: TranscriptInput): TranscriptRow[] {
  return [
    {
      symbol: "p",
      label: "Group prime",
      value: abbreviateHex(MODP14_HEX, 16, 12),
      detail: "RFC 3526 group 14, 2048-bit safe prime. q = (p − 1) / 2.",
    },
    {
      symbol: "g",
      label: "Generator",
      value: "0x02",
      detail: "2 is a quadratic residue modulo p, so it generates the order-q subgroup.",
    },
    {
      symbol: "Y",
      label: "Public key",
      value: abbreviateHex(input.publicKeyHex),
      detail: "Y = g^x mod p. The server stores only Y; the private key x never leaves the browser.",
    },
    {
      symbol: "R",
      label: "Commitment",
      value: abbreviateHex(input.commitmentHex),
      detail: "R = g^r mod p for a fresh ephemeral r sampled for this single attempt.",
    },
    {
      symbol: "n",
      label: "Server nonce",
      value: abbreviateHex(input.nonceHex),
      detail: "32 random bytes issued by the server, single use, 30 second TTL.",
    },
    {
      symbol: "ctx",
      label: "Context",
      value: input.context,
      detail: "Server-chosen transcript binding; a client-supplied context is rejected.",
    },
    {
      symbol: "c",
      label: "Challenge",
      value: abbreviateHex(input.challengeHex),
      detail: CHALLENGE_FORMULA,
    },
    {
      symbol: "s",
      label: "Response",
      value: abbreviateHex(input.responseHex),
      detail: "s = (r + c·x) mod q. Together with c it proves knowledge of x without revealing it.",
    },
  ];
}

export function decodeTokenClaims(token: string): Record<string, unknown> | null {
  const segment = token.split(".")[1];
  if (!segment) {
    return null;
  }
  try {
    const padded = segment.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(segment.length / 4) * 4, "=");
    const json = decodeURIComponent(
      Array.from(atob(padded))
        .map((character) => `%${character.charCodeAt(0).toString(16).padStart(2, "0")}`)
        .join(""),
    );
    const parsed: unknown = JSON.parse(json);
    return parsed !== null && typeof parsed === "object"
      ? (parsed as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

export function isTokenExpired(claims: Record<string, unknown> | null, nowSeconds = Date.now() / 1000): boolean {
  if (!claims || typeof claims.exp !== "number") {
    return true;
  }
  return nowSeconds >= claims.exp;
}
