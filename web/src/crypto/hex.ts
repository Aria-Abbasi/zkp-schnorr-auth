/** Hex, byte and bigint helpers shared by the Schnorr implementation and the UI. */

export class EncodingError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "EncodingError";
  }
}

const HEX_PATTERN = /^[0-9a-fA-F]*$/;

export function bytesToHex(bytes: Uint8Array): string {
  let output = "";
  for (const byte of bytes) {
    output += byte.toString(16).padStart(2, "0");
  }
  return output;
}

export function hexToBytes(hex: string): Uint8Array {
  if (typeof hex !== "string") {
    throw new EncodingError("hex value must be a string");
  }
  if (hex.length % 2 !== 0) {
    throw new EncodingError("hex value must have an even number of characters");
  }
  if (!HEX_PATTERN.test(hex)) {
    throw new EncodingError("hex value contains non-hexadecimal characters");
  }
  const output = new Uint8Array(hex.length / 2);
  for (let index = 0; index < output.length; index += 1) {
    output[index] = Number.parseInt(hex.slice(index * 2, index * 2 + 2), 16);
  }
  return output;
}

export function bytesToBigInt(bytes: Uint8Array): bigint {
  let value = 0n;
  for (const byte of bytes) {
    value = (value << 8n) | BigInt(byte);
  }
  return value;
}

export function bigIntToBytes(value: bigint, length: number): Uint8Array {
  if (!Number.isInteger(length) || length < 1) {
    throw new EncodingError("byte length must be a positive integer");
  }
  if (typeof value !== "bigint" || value < 0n) {
    throw new EncodingError("value must be a non-negative bigint");
  }
  if (value >= 1n << BigInt(length * 8)) {
    throw new EncodingError(`value does not fit in ${length} bytes`);
  }
  const output = new Uint8Array(length);
  let remaining = value;
  for (let index = length - 1; index >= 0; index -= 1) {
    output[index] = Number(remaining & 0xffn);
    remaining >>= 8n;
  }
  return output;
}

export function bigIntToHex(value: bigint, length = 256): string {
  return bytesToHex(bigIntToBytes(value, length));
}

export function hexToBigInt(hex: string): bigint {
  return bytesToBigInt(hexToBytes(hex));
}

export function randomBytes(length: number): Uint8Array {
  if (!Number.isInteger(length) || length < 1) {
    throw new EncodingError("random length must be a positive integer");
  }
  const cryptoApi = globalThis.crypto;
  if (!cryptoApi || typeof cryptoApi.getRandomValues !== "function") {
    throw new EncodingError("WebCrypto getRandomValues is unavailable in this environment");
  }
  const buffer = new Uint8Array(length);
  cryptoApi.getRandomValues(buffer);
  return buffer;
}

export function modPow(base: bigint, exponent: bigint, modulus: bigint): bigint {
  if (typeof base !== "bigint" || typeof exponent !== "bigint" || typeof modulus !== "bigint") {
    throw new EncodingError("modPow arguments must be bigints");
  }
  if (modulus <= 0n) {
    throw new EncodingError("modulus must be positive");
  }
  if (exponent < 0n) {
    throw new EncodingError("exponent must be non-negative");
  }
  let result = 1n % modulus;
  let square = base % modulus;
  if (square < 0n) {
    square += modulus;
  }
  let remaining = exponent;
  while (remaining > 0n) {
    if ((remaining & 1n) === 1n) {
      result = (result * square) % modulus;
    }
    square = (square * square) % modulus;
    remaining >>= 1n;
  }
  return result;
}
