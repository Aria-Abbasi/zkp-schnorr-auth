import { describe, expect, it } from "vitest";

import { G, P, Q, isGroupElement } from "./group";
import { bigIntToHex, bytesToHex } from "./hex";
import {
  SchnorrError,
  computeCommitment,
  createProof,
  derivePrivateKey,
  generateKeyPair,
  keyPairFromSeed,
  publicKey,
  verifyProof,
} from "./schnorr";

const NONCE = Uint8Array.from({ length: 32 }, (_, index) => index);
const CONTEXT = "zkp-schnorr-auth/v1:test:alice";

describe("schnorr identification", () => {
  it("accepts a valid proof", async () => {
    const pair = await keyPairFromSeed("alice-seed");
    const proof = await createProof(pair.privateKey, NONCE, CONTEXT, 12345n);
    await expect(
      verifyProof(pair.publicKey, proof.commitment, proof.response, NONCE, CONTEXT),
    ).resolves.toBe(true);
  });

  it("rejects a proof made with another private key", async () => {
    const pair = await keyPairFromSeed("alice-seed");
    const attacker = await keyPairFromSeed("mallory-seed");
    const proof = await createProof(attacker.privateKey, NONCE, CONTEXT, 42n);
    await expect(
      verifyProof(pair.publicKey, proof.commitment, proof.response, NONCE, CONTEXT),
    ).resolves.toBe(false);
  });

  it("rejects a tampered response", async () => {
    const pair = await keyPairFromSeed("alice-seed");
    const proof = await createProof(pair.privateKey, NONCE, CONTEXT, 7n);
    await expect(
      verifyProof(pair.publicKey, proof.commitment, (proof.response + 1n) % Q, NONCE, CONTEXT),
    ).resolves.toBe(false);
  });

  it("rejects a tampered nonce", async () => {
    const pair = await keyPairFromSeed("alice-seed");
    const proof = await createProof(pair.privateKey, NONCE, CONTEXT, 9n);
    const otherNonce = Uint8Array.from(NONCE);
    otherNonce[0] ^= 0xff;
    await expect(
      verifyProof(pair.publicKey, proof.commitment, proof.response, otherNonce, CONTEXT),
    ).resolves.toBe(false);
  });

  it("rejects a substituted commitment", async () => {
    const pair = await keyPairFromSeed("alice-seed");
    const proof = await createProof(pair.privateKey, NONCE, CONTEXT, 11n);
    await expect(
      verifyProof(pair.publicKey, (proof.commitment * G) % P, proof.response, NONCE, CONTEXT),
    ).resolves.toBe(false);
  });

  it("rejects malformed group elements and nonces", async () => {
    const pair = await keyPairFromSeed("alice-seed");
    await expect(
      verifyProof(1n, computeCommitment(3n), 1n, NONCE, CONTEXT),
    ).resolves.toBe(false);
    await expect(
      verifyProof(pair.publicKey, 1n, 1n, NONCE, CONTEXT),
    ).resolves.toBe(false);
    await expect(
      verifyProof(pair.publicKey, computeCommitment(3n), Q, NONCE, CONTEXT),
    ).resolves.toBe(false);
    await expect(
      verifyProof(pair.publicKey, computeCommitment(3n), 1n, new Uint8Array(31), CONTEXT),
    ).resolves.toBe(false);
  });

  it("validates proof inputs before signing", async () => {
    const pair = await keyPairFromSeed("alice-seed");
    await expect(createProof(pair.privateKey, new Uint8Array(31), CONTEXT)).rejects.toBeInstanceOf(
      SchnorrError,
    );
    await expect(createProof(pair.privateKey, NONCE, "")).rejects.toBeInstanceOf(SchnorrError);
    await expect(createProof(0n, NONCE, CONTEXT)).rejects.toBeInstanceOf(SchnorrError);
    await expect(createProof(pair.privateKey, NONCE, CONTEXT, 0n)).rejects.toBeInstanceOf(
      SchnorrError,
    );
    await expect(createProof(pair.privateKey, NONCE, CONTEXT, Q)).rejects.toBeInstanceOf(
      SchnorrError,
    );
  });

  it("derives deterministic, bounded private keys", async () => {
    const first = await derivePrivateKey("seed-a");
    const second = await derivePrivateKey("seed-a");
    const other = await derivePrivateKey("seed-b");
    expect(first).toBe(second);
    expect(first).not.toBe(other);
    expect(first).toBeGreaterThan(0n);
    expect(first).toBeLessThan(Q);
  });

  it("generates a fresh key pair in the subgroup", async () => {
    const first = await generateKeyPair();
    const second = await generateKeyPair();
    expect(first.privateKey).toBeGreaterThan(0n);
    expect(first.privateKey).toBeLessThan(Q);
    expect(first.publicKey).toBe(publicKey(first.privateKey));
    expect(isGroupElement(first.publicKey)).toBe(true);
    expect(first.privateKey).not.toBe(second.privateKey);
    expect(bigIntToHex(first.publicKey)).toHaveLength(512);
    expect(bytesToHex(NONCE)).toHaveLength(64);
  });

  it("binds the challenge to every transcript component", async () => {
    const pair = await keyPairFromSeed("alice-seed");
    const proof = await createProof(pair.privateKey, NONCE, CONTEXT, 21n);
    await expect(
      verifyProof(pair.publicKey, proof.commitment, proof.response, NONCE, CONTEXT + "x"),
    ).resolves.toBe(false);
  });
});
