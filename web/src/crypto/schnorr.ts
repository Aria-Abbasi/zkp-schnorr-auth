/** Schnorr identification over RFC 3526 group 14, byte-compatible with the Python core. */

import {
  FIELD_BYTES,
  G,
  MAX_CONTEXT_BYTES,
  NONCE_BYTES,
  P,
  Q,
  isGroupElement,
} from "./group";
import {
  bigIntToBytes,
  bigIntToHex,
  bytesToBigInt,
  bytesToHex,
  hexToBytes,
  modPow,
  randomBytes,
} from "./hex";

export type { GroupParameters } from "./group";

export class SchnorrError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "SchnorrError";
    this.code = code;
  }
}

export interface KeyPair {
  privateKey: bigint;
  publicKey: bigint;
}

export interface Proof {
  commitment: bigint;
  response: bigint;
  challenge: bigint;
  nonce: Uint8Array;
  context: string;
  publicKey: bigint;
}

const encoder = new TextEncoder();

function requireScalar(value: bigint, name: string): bigint {
  if (typeof value !== "bigint" || value < 1n || value >= Q) {
    throw new SchnorrError(`invalid_${name}`, `${name} must be in [1, q-1]`);
  }
  return value;
}

function requireNonce(nonce: Uint8Array): Uint8Array {
  if (!(nonce instanceof Uint8Array) || nonce.length !== NONCE_BYTES) {
    throw new SchnorrError("invalid_nonce", `nonce must be exactly ${NONCE_BYTES} bytes`);
  }
  return nonce;
}

function requireContext(context: string): Uint8Array {
  if (typeof context !== "string" || context.length === 0) {
    throw new SchnorrError("invalid_context", "context must be a non-empty string");
  }
  const encoded = encoder.encode(context);
  if (encoded.length > MAX_CONTEXT_BYTES) {
    throw new SchnorrError(
      "invalid_context",
      `context must be at most ${MAX_CONTEXT_BYTES} UTF-8 bytes`,
    );
  }
  return encoded;
}

export async function sha256(data: Uint8Array): Promise<Uint8Array> {
  const cryptoApi = globalThis.crypto;
  if (!cryptoApi || !cryptoApi.subtle) {
    throw new SchnorrError("crypto_unavailable", "WebCrypto subtle.digest is unavailable");
  }
  const buffer = new Uint8Array(data.byteLength);
  buffer.set(data);
  const digest = await cryptoApi.subtle.digest("SHA-256", buffer);
  return new Uint8Array(digest);
}

/** Deterministic private-key derivation used by fixtures and demo identities. */
export async function derivePrivateKey(seed: Uint8Array | string): Promise<bigint> {
  const bytes = typeof seed === "string" ? encoder.encode(seed) : seed;
  if (!(bytes instanceof Uint8Array) || bytes.length === 0) {
    throw new SchnorrError("invalid_seed", "seed must be non-empty bytes");
  }
  const digest = bytesToBigInt(await sha256(bytes));
  return (digest % (Q - 1n)) + 1n;
}

/** Rejection sampling keeps private keys uniform over [1, q-1]. */
export function randomScalar(): bigint {
  for (let attempt = 0; attempt < 128; attempt += 1) {
    const candidate = bytesToBigInt(randomBytes(FIELD_BYTES));
    if (candidate > 0n && candidate < Q - 1n) {
      return candidate;
    }
  }
  throw new SchnorrError("random_exhausted", "could not sample a valid scalar");
}

export function publicKey(privateKey: bigint): bigint {
  requireScalar(privateKey, "private_key");
  return modPow(G, privateKey, P);
}

export async function keyPairFromSeed(seed: Uint8Array | string): Promise<KeyPair> {
  const privateKey = await derivePrivateKey(seed);
  return { privateKey, publicKey: publicKey(privateKey) };
}

export async function generateKeyPair(): Promise<KeyPair> {
  const privateKey = randomScalar();
  return { privateKey, publicKey: publicKey(privateKey) };
}

export function computeCommitment(commitmentScalar: bigint): bigint {
  requireScalar(commitmentScalar, "commitment_scalar");
  return modPow(G, commitmentScalar, P);
}

export function challengeMessage(
  publicKeyValue: bigint,
  commitment: bigint,
  nonce: Uint8Array,
  context: string,
): Uint8Array {
  if (!isGroupElement(publicKeyValue)) {
    throw new SchnorrError("invalid_public_key", "public key is not a subgroup element");
  }
  if (!isGroupElement(commitment)) {
    throw new SchnorrError("invalid_commitment", "commitment is not a subgroup element");
  }
  requireNonce(nonce);
  requireContext(context);
  const message = new Uint8Array(FIELD_BYTES * 3 + NONCE_BYTES + encoder.encode(context).length);
  message.set(bigIntToBytes(G, FIELD_BYTES), 0);
  message.set(bigIntToBytes(publicKeyValue, FIELD_BYTES), FIELD_BYTES);
  message.set(bigIntToBytes(commitment, FIELD_BYTES), FIELD_BYTES * 2);
  message.set(nonce, FIELD_BYTES * 3);
  message.set(encoder.encode(context), FIELD_BYTES * 3 + NONCE_BYTES);
  return message;
}

export async function computeChallenge(
  publicKeyValue: bigint,
  commitment: bigint,
  nonce: Uint8Array,
  context: string,
): Promise<bigint> {
  const digest = await sha256(challengeMessage(publicKeyValue, commitment, nonce, context));
  return bytesToBigInt(digest) % Q;
}

export function computeResponse(
  commitmentScalar: bigint,
  challenge: bigint,
  privateKey: bigint,
): bigint {
  requireScalar(commitmentScalar, "commitment_scalar");
  requireScalar(privateKey, "private_key");
  if (typeof challenge !== "bigint" || challenge < 0n || challenge >= Q) {
    throw new SchnorrError("invalid_challenge", "challenge must be in [0, q-1]");
  }
  return (commitmentScalar + challenge * privateKey) % Q;
}

export async function createProof(
  privateKey: bigint,
  nonce: Uint8Array,
  context: string,
  commitmentScalar?: bigint,
): Promise<Proof> {
  requireScalar(privateKey, "private_key");
  requireNonce(nonce);
  requireContext(context);
  const scalar = commitmentScalar === undefined ? randomScalar() : requireScalar(commitmentScalar, "commitment_scalar");
  const publicValue = modPow(G, privateKey, P);
  const commitment = modPow(G, scalar, P);
  const challenge = await computeChallenge(publicValue, commitment, nonce, context);
  const response = computeResponse(scalar, challenge, privateKey);
  return { commitment, response, challenge, nonce, context, publicKey: publicValue };
}

/** Verify g^s == R * Y^c (mod p); malformed inputs yield false, never throw. */
export async function verifyProof(
  publicKeyValue: bigint,
  commitment: bigint,
  response: bigint,
  nonce: Uint8Array,
  context: string,
): Promise<boolean> {
  if (!isGroupElement(publicKeyValue) || !isGroupElement(commitment)) {
    return false;
  }
  if (typeof response !== "bigint" || response < 0n || response >= Q) {
    return false;
  }
  if (!(nonce instanceof Uint8Array) || nonce.length !== NONCE_BYTES) {
    return false;
  }
  try {
    const challenge = await computeChallenge(publicKeyValue, commitment, nonce, context);
    const left = modPow(G, response, P);
    const right = (commitment * modPow(publicKeyValue, challenge, P)) % P;
    return left === right;
  } catch {
    return false;
  }
}

export function proofToWire(proof: Proof): {
  commitment: string;
  response: string;
  nonce: string;
} {
  return {
    commitment: bigIntToHex(proof.commitment),
    response: bigIntToHex(proof.response),
    nonce: bytesToHex(proof.nonce),
  };
}

export function parseProofScalar(value: string): bigint {
  const bytes = hexToBytes(value);
  if (bytes.length !== FIELD_BYTES) {
    throw new SchnorrError("invalid_encoding", `expected ${FIELD_BYTES} bytes`);
  }
  return bytesToBigInt(bytes);
}
