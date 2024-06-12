/** Pure state machine for the registration → challenge → proof → verify flow. */

import type { ChallengeResponse, VerifyResponse } from "../api/types";

export type AuthPhase =
  | "idle"
  | "identity_ready"
  | "challenge_ready"
  | "proof_ready"
  | "verified"
  | "failed";

export interface ProofSnapshot {
  publicKey: string;
  commitment: string;
  challenge: string;
  response: string;
  nonce: string;
  context: string;
}

export interface AuthState {
  phase: AuthPhase;
  username: string | null;
  challenge: ChallengeResponse | null;
  proof: ProofSnapshot | null;
  session: VerifyResponse | null;
  busy: boolean;
  error: string | null;
  attempts: number;
}

export type AuthAction =
  | { type: "identity_ready"; username: string }
  | { type: "identity_cleared" }
  | { type: "challenge_requested" }
  | { type: "challenge_received"; challenge: ChallengeResponse }
  | { type: "proof_signed"; proof: ProofSnapshot }
  | { type: "verification_requested" }
  | { type: "verification_succeeded"; session: VerifyResponse }
  | { type: "failed"; message: string }
  | { type: "reset" };

export function initialState(): AuthState {
  return {
    phase: "idle",
    username: null,
    challenge: null,
    proof: null,
    session: null,
    busy: false,
    error: null,
    attempts: 0,
  };
}

export function authReducer(state: AuthState, action: AuthAction): AuthState {
  switch (action.type) {
    case "identity_ready":
      return {
        ...initialState(),
        phase: "identity_ready",
        username: action.username,
        attempts: state.attempts,
      };
    case "identity_cleared":
      return initialState();
    case "challenge_requested":
      return {
        ...state,
        busy: true,
        error: null,
        challenge: null,
        proof: null,
        session: null,
      };
    case "challenge_received":
      return {
        ...state,
        phase: "challenge_ready",
        challenge: action.challenge,
        proof: null,
        busy: false,
        error: null,
      };
    case "proof_signed":
      return {
        ...state,
        phase: "proof_ready",
        proof: action.proof,
        busy: false,
        error: null,
      };
    case "verification_requested":
      return { ...state, busy: true, error: null };
    case "verification_succeeded":
      return {
        ...state,
        phase: "verified",
        session: action.session,
        busy: false,
        error: null,
        attempts: state.attempts + 1,
      };
    case "failed":
      return {
        ...state,
        phase: "failed",
        busy: false,
        error: action.message,
        session: null,
      };
    case "reset":
      return {
        ...initialState(),
        phase: state.username ? "identity_ready" : "idle",
        username: state.username,
        attempts: state.attempts,
      };
    default:
      return state;
  }
}
