import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

import { G, P } from "../src/crypto/group";
import { bigIntToHex, hexToBytes } from "../src/crypto/hex";
import {
  computeChallenge,
  createProof,
  derivePrivateKey,
  publicKey,
  verifyProof,
} from "../src/crypto/schnorr";

interface ParityVector {
  id: string;
  seed: string;
  commitment_scalar: string;
  nonce: string;
  context: string;
  private_key: string;
  public_key: string;
  commitment: string;
  challenge: string;
  challenge_digest: string;
  response: string;
  proof_digest: string;
}

interface ParityDocument {
  protocol: string;
  group: string;
  generator_hex: string;
  prime_hex: string;
  field_bytes: number;
  nonce_bytes: number;
  vectors: ParityVector[];
}

const document = JSON.parse(
  readFileSync(new URL("../../fixtures/parity_vectors.json", import.meta.url), "utf8"),
) as ParityDocument;

describe("cross-language parity fixtures", () => {
  it("pins the same group and protocol metadata as Python", () => {
    expect(document.protocol).toBe("zkp-schnorr-auth/v1");
    expect(document.group).toBe("rfc3526-group14-2048");
    expect(BigInt("0x" + document.prime_hex)).toBe(P);
    expect(BigInt("0x" + document.generator_hex)).toBe(G);
    expect(document.field_bytes).toBe(256);
    expect(document.nonce_bytes).toBe(32);
    expect(document.vectors.length).toBeGreaterThanOrEqual(5);
  });

  for (const vector of document.vectors) {
    it(`reproduces the committed transcript for ${vector.id}`, async () => {
      const privateKey = await derivePrivateKey(vector.seed);
      expect(bigIntToHex(privateKey)).toBe(vector.private_key);

      const publicKeyValue = publicKey(privateKey);
      expect(bigIntToHex(publicKeyValue)).toBe(vector.public_key);

      const nonce = hexToBytes(vector.nonce);
      const proof = await createProof(
        privateKey,
        nonce,
        vector.context,
        BigInt("0x" + vector.commitment_scalar),
      );
      expect(bigIntToHex(proof.commitment)).toBe(vector.commitment);
      expect(bigIntToHex(proof.challenge)).toBe(vector.challenge);
      expect(bigIntToHex(proof.response)).toBe(vector.response);
      expect(await computeChallenge(publicKeyValue, proof.commitment, nonce, vector.context)).toBe(
        proof.challenge,
      );
      await expect(
        verifyProof(publicKeyValue, proof.commitment, proof.response, nonce, vector.context),
      ).resolves.toBe(true);
    });

    it(`rejects a tampered response for ${vector.id}`, async () => {
      const publicKeyValue = BigInt("0x" + vector.public_key);
      const response = BigInt("0x" + vector.response);
      await expect(
        verifyProof(
          publicKeyValue,
          BigInt("0x" + vector.commitment),
          response + 1n,
          hexToBytes(vector.nonce),
          vector.context,
        ),
      ).resolves.toBe(false);
    });
  }
});
