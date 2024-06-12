/** The exact RFC 3526 group 14 parameters used by the Python service. */

import { bigIntToHex, bytesToBigInt, hexToBytes, modPow } from "./hex";

export const GROUP_ID = "rfc3526-group14-2048";
export const FIELD_BITS = 2048;
export const FIELD_BYTES = 256;
export const NONCE_BYTES = 32;
export const MAX_CONTEXT_BYTES = 256;

export const MODP14_HEX =
  "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1" +
  "29024E088A67CC74020BBEA63B139B22514A08798E3404DD" +
  "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245" +
  "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
  "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D" +
  "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F" +
  "83655D23DCA3AD961C62F356208552BB9ED529077096966D" +
  "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B" +
  "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9" +
  "DE2BCBF6955817183995497CEA956AE515D2261898FA0510" +
  "15728E5A8AACAA68FFFFFFFFFFFFFFFF";

export const P = BigInt("0x" + MODP14_HEX);
export const Q = (P - 1n) / 2n;
export const G = 2n;

export function isGroupElement(value: bigint): boolean {
  if (typeof value !== "bigint" || value <= 1n || value >= P) {
    return false;
  }
  return modPow(value, Q, P) === 1n;
}

export interface GroupParameters {
  id: string;
  name: string;
  bits: number;
  field_bytes: number;
  p: string;
  q: string;
  g: string;
  encoding: string;
  hash: string;
  nonce_bytes: number;
}

export function localGroupParameters(): GroupParameters {
  return {
    id: GROUP_ID,
    name: "RFC 3526 group 14 (2048-bit MODP)",
    bits: FIELD_BITS,
    field_bytes: FIELD_BYTES,
    p: MODP14_HEX,
    q: bigIntToHex(Q),
    g: bigIntToHex(G),
    encoding: "fixed-width big-endian, 256 bytes per element",
    hash: "SHA-256",
    nonce_bytes: NONCE_BYTES,
  };
}

/** Decode a fixed-width 256-byte group element; throws on malformed input. */
export function decodeElementHex(hex: string): bigint {
  const bytes = hexToBytes(hex);
  if (bytes.length !== FIELD_BYTES) {
    throw new Error(`expected ${FIELD_BYTES * 2} hexadecimal characters`);
  }
  return bytesToBigInt(bytes);
}
