/** Local demo identity: key generation, fingerprinting and opt-in browser storage. */

import { bigIntToBytes, bigIntToHex, bytesToHex, hexToBigInt } from "./crypto/hex";
import { generateKeyPair, publicKey, sha256 } from "./crypto/schnorr";

export const IDENTITY_STORAGE_KEY = "zkp-schnorr-auth/identity/v1";
export const USERNAME_PATTERN = /^[a-z0-9][a-z0-9_.-]{2,31}$/;

export interface Identity {
  username: string;
  privateKey: bigint;
  publicKey: bigint;
  fingerprint: string;
}

export interface StoredIdentity {
  username: string;
  privateKeyHex: string;
}

export async function fingerprintOf(publicKeyValue: bigint): Promise<string> {
  const digest = await sha256(bigIntToBytes(publicKeyValue, 256));
  return bytesToHex(digest).slice(0, 32);
}

export function normalizeUsername(value: string): string {
  return value.trim().toLowerCase();
}

export function isValidUsername(value: string): boolean {
  return USERNAME_PATTERN.test(normalizeUsername(value));
}

export async function createIdentity(username: string, privateKeyValue?: bigint): Promise<Identity> {
  const normalized = normalizeUsername(username);
  const pair = privateKeyValue === undefined
    ? await generateKeyPair()
    : { privateKey: privateKeyValue, publicKey: publicKey(privateKeyValue) };
  const fingerprint = await fingerprintOf(pair.publicKey);
  return {
    username: normalized,
    privateKey: pair.privateKey,
    publicKey: pair.publicKey,
    fingerprint,
  };
}

function storage(): Storage | null {
  try {
    return globalThis.localStorage ?? null;
  } catch {
    return null;
  }
}

export function saveIdentity(identity: Identity): void {
  const store = storage();
  if (!store) {
    return;
  }
  try {
    const payload: StoredIdentity = {
      username: identity.username,
      privateKeyHex: bigIntToHex(identity.privateKey),
    };
    store.setItem(IDENTITY_STORAGE_KEY, JSON.stringify(payload));
  } catch {
    return;
  }
}

export function loadStoredIdentity(): StoredIdentity | null {
  const store = storage();
  if (!store) {
    return null;
  }
  try {
    const raw = store.getItem(IDENTITY_STORAGE_KEY);
    if (!raw) {
      return null;
    }
    const parsed: unknown = JSON.parse(raw);
    if (parsed === null || typeof parsed !== "object") {
      return null;
    }
    const candidate = parsed as { username?: unknown; privateKeyHex?: unknown };
    if (typeof candidate.username !== "string" || typeof candidate.privateKeyHex !== "string") {
      return null;
    }
    if (!/^[0-9a-f]{512}$/i.test(candidate.privateKeyHex)) {
      return null;
    }
    return { username: candidate.username, privateKeyHex: candidate.privateKeyHex };
  } catch {
    return null;
  }
}

export function clearStoredIdentity(): void {
  const store = storage();
  if (!store) {
    return;
  }
  try {
    store.removeItem(IDENTITY_STORAGE_KEY);
  } catch {
    return;
  }
}

export function restoreIdentity(stored: StoredIdentity): Identity | null {
  try {
    if (!isValidUsername(stored.username)) {
      return null;
    }
    const privateKeyValue = hexToBigInt(stored.privateKeyHex);
    if (privateKeyValue < 1n) {
      return null;
    }
    return {
      username: normalizeUsername(stored.username),
      privateKey: privateKeyValue,
      publicKey: publicKey(privateKeyValue),
      fingerprint: "",
    };
  } catch {
    return null;
  }
}
