import { describe, expect, it } from "vitest";

import {
  FIELD_BITS,
  FIELD_BYTES,
  G,
  MODP14_HEX,
  P,
  Q,
  decodeElementHex,
  isGroupElement,
  localGroupParameters,
} from "../src/crypto/group";
import { bigIntToHex } from "../src/crypto/hex";
import { modPow } from "../src/crypto/hex";

describe("RFC 3526 group 14 constants", () => {
  it("matches the Python group definition", () => {
    expect(P.toString(2)).toHaveLength(2048);
    expect(P).toBe(BigInt("0x" + MODP14_HEX));
    expect(Q).toBe((P - 1n) / 2n);
    expect(G).toBe(2n);
    expect(MODP14_HEX).toHaveLength(FIELD_BYTES * 2);
    expect(FIELD_BITS).toBe(2048);
    expect(modPow(G, Q, P)).toBe(1n);
  });

  it("accepts subgroup members and rejects degenerate values", () => {
    expect(isGroupElement(G)).toBe(true);
    expect(isGroupElement(modPow(G, 999n, P))).toBe(true);
    expect(isGroupElement(1n)).toBe(false);
    expect(isGroupElement(0n)).toBe(false);
    expect(isGroupElement(P - 1n)).toBe(false);
    expect(isGroupElement(P)).toBe(false);
  });

  it("exposes self-describing parameters", () => {
    const parameters = localGroupParameters();
    expect(parameters.id).toBe("rfc3526-group14-2048");
    expect(parameters.hash).toBe("SHA-256");
    expect(parameters.nonce_bytes).toBe(32);
    expect(parameters.field_bytes).toBe(256);
    expect(parameters.p).toBe(MODP14_HEX);
    expect(parameters.q).toHaveLength(512);
    expect(parameters.g.endsWith("02")).toBe(true);
    expect(bigIntToHex(Q)).toBe(parameters.q);
  });

  it("round-trips fixed-width element encodings", () => {
    const encoded = bigIntToHex(G);
    expect(encoded).toHaveLength(512);
    expect(decodeElementHex(encoded)).toBe(G);
    expect(decodeElementHex(bigIntToHex(modPow(G, 77n, P)))).toBe(modPow(G, 77n, P));
    expect(() => decodeElementHex("00")).toThrowError();
  });
});
