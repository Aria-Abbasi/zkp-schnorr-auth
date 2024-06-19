import { describe, expect, it } from "vitest";

import type { ChallengeResponse } from "../api/types";
import { authReducer, initialState } from "./authMachine";

const CHALLENGE: ChallengeResponse = {
  username: "alice",
  fingerprint: "f".repeat(32),
  nonce: "ab".repeat(32),
  context: "zkp-schnorr-auth/v1:test:alice",
  issued_at: "2024-06-01T10:00:00+00:00",
  expires_at: "2024-06-01T10:00:30+00:00",
  expires_in: 30,
  group: {
    id: "rfc3526-group14-2048",
    name: "RFC 3526 group 14 (2048-bit MODP)",
    bits: 2048,
    field_bytes: 256,
    p: "ff",
    q: "ee",
    g: "02",
    encoding: "fixed-width big-endian",
    hash: "SHA-256",
    nonce_bytes: 32,
  },
};

const PROOF = {
  publicKey: "11".repeat(256),
  commitment: "22".repeat(256),
  challenge: "33".repeat(256),
  response: "44".repeat(256),
  nonce: "ab".repeat(32),
  context: CHALLENGE.context,
};

describe("auth state machine", () => {
  it("starts idle", () => {
    expect(initialState()).toMatchObject({
      phase: "idle",
      username: null,
      busy: false,
      attempts: 0,
    });
  });

  it("moves through the challenge and proof phases", () => {
    let state = authReducer(initialState(), { type: "identity_ready", username: "alice" });
    expect(state.phase).toBe("identity_ready");
    expect(state.username).toBe("alice");
    state = authReducer(state, { type: "challenge_requested" });
    expect(state.busy).toBe(true);
    state = authReducer(state, { type: "challenge_received", challenge: CHALLENGE });
    expect(state.phase).toBe("challenge_ready");
    expect(state.challenge?.nonce).toBe(CHALLENGE.nonce);
    expect(state.busy).toBe(false);
    state = authReducer(state, { type: "proof_signed", proof: PROOF });
    expect(state.phase).toBe("proof_ready");
    expect(state.proof?.response).toBe(PROOF.response);
  });

  it("records a successful verification and counts attempts", () => {
    let state = authReducer(initialState(), { type: "identity_ready", username: "alice" });
    state = authReducer(state, { type: "challenge_received", challenge: CHALLENGE });
    state = authReducer(state, { type: "proof_signed", proof: PROOF });
    state = authReducer(state, { type: "verification_requested" });
    expect(state.busy).toBe(true);
    state = authReducer(state, {
      type: "verification_succeeded",
      session: {
        access_token: "token",
        token_type: "Bearer",
        expires_in: 300,
        expires_at: "2024-06-01T10:05:00+00:00",
        session_id: "session-1",
        user: {
          username: "alice",
          fingerprint: "f".repeat(32),
          created_at: "2024-06-01T09:00:00+00:00",
          last_login_at: "2024-06-01T10:00:00+00:00",
          login_count: 1,
        },
      },
    });
    expect(state.phase).toBe("verified");
    expect(state.session?.session_id).toBe("session-1");
    expect(state.attempts).toBe(1);
    expect(state.error).toBeNull();
  });

  it("captures failures without losing the identity", () => {
    let state = authReducer(initialState(), { type: "identity_ready", username: "alice" });
    state = authReducer(state, { type: "challenge_requested" });
    state = authReducer(state, { type: "failed", message: "nonce_replayed" });
    expect(state.phase).toBe("failed");
    expect(state.error).toBe("nonce_replayed");
    expect(state.busy).toBe(false);
    expect(state.username).toBe("alice");
  });

  it("resets to a fresh attempt for the same identity", () => {
    let state = authReducer(initialState(), { type: "identity_ready", username: "alice" });
    state = authReducer(state, { type: "challenge_received", challenge: CHALLENGE });
    state = authReducer(state, { type: "proof_signed", proof: PROOF });
    state = authReducer(state, { type: "reset" });
    expect(state.phase).toBe("identity_ready");
    expect(state.username).toBe("alice");
    expect(state.challenge).toBeNull();
    expect(state.proof).toBeNull();
    expect(state.error).toBeNull();
  });

  it("clears everything when the identity is removed", () => {
    let state = authReducer(initialState(), { type: "identity_ready", username: "alice" });
    state = authReducer(state, { type: "identity_cleared" });
    expect(state).toEqual(initialState());
  });
});
