import { useEffect, useMemo, useReducer, useState } from "react";

import { ApiClient, ApiError } from "./api/client";
import type { SessionItem, VerifyRequest } from "./api/types";
import type { AttackResult } from "./appTypes";
import { AuthFlow } from "./components/AuthFlow";
import { IdentityPanel } from "./components/IdentityPanel";
import { InspectorPanel } from "./components/InspectorPanel";
import { SessionPanel } from "./components/SessionPanel";
import { StatusBanner } from "./components/StatusBanner";
import { bigIntToHex, bytesToHex, hexToBigInt, hexToBytes } from "./crypto/hex";
import { G, P, Q } from "./crypto/group";
import { createProof, generateKeyPair } from "./crypto/schnorr";
import { describeError } from "./format";
import {
  clearStoredIdentity,
  createIdentity,
  fingerprintOf,
  loadStoredIdentity,
  restoreIdentity,
  saveIdentity,
  type Identity,
} from "./identity";
import { authReducer, initialState } from "./state/authMachine";

function attackId(): string {
  return `${Date.now().toString(36)}-${Math.random().toString(16).slice(2, 8)}`;
}

export function App(): JSX.Element {
  const client = useMemo(() => new ApiClient({ timeoutMs: 20000 }), []);
  const [identity, setIdentity] = useState<Identity | null>(null);
  const [registered, setRegistered] = useState(false);
  const [identityBusy, setIdentityBusy] = useState(false);
  const [registrationError, setRegistrationError] = useState<string | null>(null);
  const [registeredFingerprint, setRegisteredFingerprint] = useState<string | null>(null);
  const [auth, dispatch] = useReducer(authReducer, undefined, initialState);
  const [sessions, setSessions] = useState<SessionItem[]>([]);
  const [sessionsBusy, setSessionsBusy] = useState(false);
  const [sessionsError, setSessionsError] = useState<string | null>(null);
  const [attackResults, setAttackResults] = useState<AttackResult[]>([]);
  const [attackBusy, setAttackBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    const stored = loadStoredIdentity();
    if (!stored) {
      return undefined;
    }
    const restored = restoreIdentity(stored);
    if (!restored) {
      clearStoredIdentity();
      return undefined;
    }
    void (async () => {
      const fingerprint = await fingerprintOf(restored.publicKey);
      if (cancelled) {
        return;
      }
      const next: Identity = { ...restored, fingerprint };
      setIdentity(next);
      dispatch({ type: "identity_ready", username: next.username });
      try {
        const existing = await client.challenge(next.username);
        if (cancelled) {
          return;
        }
        if (existing.fingerprint === fingerprint) {
          setRegistered(true);
          setRegisteredFingerprint(fingerprint);
          dispatch({ type: "challenge_received", challenge: existing });
          setNotice("Restored your local key and requested a fresh challenge nonce.");
        } else {
          setRegistrationError(
            "This username is registered to a different public key on the server. Generate a new identity.",
          );
        }
      } catch {
        if (!cancelled) {
          setRegistered(false);
        }
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [client]);

  async function handleGenerate(username: string): Promise<void> {
    setRegistrationError(null);
    setIdentityBusy(true);
    try {
      const next = await createIdentity(username);
      setIdentity(next);
      saveIdentity(next);
      setRegistered(false);
      setRegisteredFingerprint(null);
      setSessions([]);
      setAttackResults([]);
      dispatch({ type: "identity_ready", username: next.username });
      setNotice("Key pair generated locally. Register the public key with the service next.");
    } catch (error) {
      setRegistrationError(describeError(error));
    } finally {
      setIdentityBusy(false);
    }
  }

  async function handleRegister(): Promise<void> {
    if (!identity) {
      return;
    }
    setIdentityBusy(true);
    setRegistrationError(null);
    try {
      const profile = await client.register(identity.username, bigIntToHex(identity.publicKey));
      setRegistered(true);
      setRegisteredFingerprint(profile.fingerprint);
      setIdentity({ ...identity, fingerprint: profile.fingerprint });
      setNotice(`Registered "${profile.username}" with fingerprint ${profile.fingerprint}.`);
    } catch (error) {
      if (error instanceof ApiError && error.code === "username_taken") {
        try {
          const existing = await client.challenge(identity.username);
          if (existing.fingerprint === identity.fingerprint) {
            setRegistered(true);
            setRegisteredFingerprint(existing.fingerprint);
            dispatch({ type: "challenge_received", challenge: existing });
            setNotice("This public key is already registered; a fresh challenge is ready.");
          } else {
            setRegistrationError(
              "That username is already registered with a different public key. Pick another username or clear this identity.",
            );
          }
        } catch (probeError) {
          setRegistrationError(describeError(probeError));
        }
      } else {
        setRegistrationError(describeError(error));
      }
    } finally {
      setIdentityBusy(false);
    }
  }

  function handleClearIdentity(): void {
    clearStoredIdentity();
    setIdentity(null);
    setRegistered(false);
    setRegisteredFingerprint(null);
    setRegistrationError(null);
    setSessions([]);
    setSessionsError(null);
    setAttackResults([]);
    setNotice(null);
    dispatch({ type: "identity_cleared" });
  }

  async function handleChallenge(): Promise<void> {
    if (!identity) {
      return;
    }
    dispatch({ type: "challenge_requested" });
    try {
      const challenge = await client.challenge(identity.username);
      dispatch({ type: "challenge_received", challenge });
      setNotice(null);
    } catch (error) {
      dispatch({ type: "failed", message: describeError(error) });
    }
  }

  async function handleSign(): Promise<void> {
    if (!identity || !auth.challenge) {
      return;
    }
    try {
      const nonce = hexToBytes(auth.challenge.nonce);
      const proof = await createProof(identity.privateKey, nonce, auth.challenge.context);
      dispatch({
        type: "proof_signed",
        proof: {
          publicKey: bigIntToHex(identity.publicKey),
          commitment: bigIntToHex(proof.commitment),
          challenge: bigIntToHex(proof.challenge),
          response: bigIntToHex(proof.response),
          nonce: bytesToHex(proof.nonce),
          context: proof.context,
        },
      });
      setNotice("Proof generated in this tab. Only R and s will be sent.");
    } catch (error) {
      dispatch({ type: "failed", message: describeError(error) });
    }
  }

  async function handleVerify(): Promise<void> {
    if (!identity || !auth.proof) {
      return;
    }
    dispatch({ type: "verification_requested" });
    try {
      const session = await client.verify({
        username: identity.username,
        commitment: auth.proof.commitment,
        response: auth.proof.response,
        nonce: auth.proof.nonce,
      });
      dispatch({ type: "verification_succeeded", session });
      setNotice(
        `Authenticated as ${session.user.username}. The access token expires in ${Math.round(session.expires_in / 60)} minutes.`,
      );
      setSessionsError(null);
      try {
        const listing = await client.sessions(session.access_token);
        setSessions(listing.sessions);
      } catch (listError) {
        setSessionsError(describeError(listError));
      }
    } catch (error) {
      dispatch({ type: "failed", message: describeError(error) });
    }
  }

  function handleReset(): void {
    dispatch({ type: "reset" });
    setNotice(null);
  }

  async function handleRefreshSessions(): Promise<void> {
    if (!auth.session) {
      return;
    }
    setSessionsBusy(true);
    setSessionsError(null);
    try {
      const listing = await client.sessions(auth.session.access_token);
      setSessions(listing.sessions);
    } catch (error) {
      setSessionsError(describeError(error));
    } finally {
      setSessionsBusy(false);
    }
  }

  async function handleLogout(): Promise<void> {
    if (!auth.session) {
      return;
    }
    setSessionsBusy(true);
    try {
      await client.logout(auth.session.access_token);
      setSessions([]);
      dispatch({ type: "reset" });
      setNotice("Session revoked. The token is now rejected by the service.");
    } catch (error) {
      setSessionsError(describeError(error));
    } finally {
      setSessionsBusy(false);
    }
  }

  function recordAttack(label: string, status: number, code: string, message: string): void {
    const entry: AttackResult = {
      id: attackId(),
      label,
      status,
      code,
      message,
      at: new Date().toISOString(),
    };
    setAttackResults((previous) => [entry, ...previous].slice(0, 8));
  }

  function attackPayload(): VerifyRequest | null {
    if (!identity || !auth.proof) {
      return null;
    }
    return {
      username: identity.username,
      commitment: auth.proof.commitment,
      response: auth.proof.response,
      nonce: auth.proof.nonce,
    };
  }

  async function runAttack(label: string, payload: VerifyRequest): Promise<void> {
    setAttackBusy(true);
    try {
      await client.verify(payload);
      recordAttack(
        label,
        200,
        "unexpected_success",
        "The service accepted a forged proof. Treat this as a security defect.",
      );
    } catch (error) {
      if (error instanceof ApiError) {
        recordAttack(label, error.status, error.code, error.message);
      } else {
        recordAttack(label, 0, "client_error", describeError(error));
      }
    } finally {
      setAttackBusy(false);
    }
  }

  async function handleReplay(): Promise<void> {
    const payload = attackPayload();
    if (payload) {
      await runAttack("Replay the last proof", payload);
    }
  }

  async function handleTamperResponse(): Promise<void> {
    const payload = attackPayload();
    if (!payload) {
      return;
    }
    const tampered = (hexToBigInt(payload.response) + 1n) % Q;
    await runAttack("Flip one bit of s", { ...payload, response: bigIntToHex(tampered) });
  }

  async function handleTamperCommitment(): Promise<void> {
    const payload = attackPayload();
    if (!payload) {
      return;
    }
    const tampered = (hexToBigInt(payload.commitment) * G) % P;
    await runAttack("Substitute a commitment", {
      ...payload,
      commitment: bigIntToHex(tampered),
    });
  }

  async function handleWrongKey(): Promise<void> {
    const payload = attackPayload();
    if (!payload || !auth.challenge) {
      return;
    }
    try {
      const attacker = await generateKeyPair();
      const proof = await createProof(
        attacker.privateKey,
        hexToBytes(payload.nonce),
        auth.challenge.context,
      );
      await runAttack("Sign with a different key", {
        ...payload,
        commitment: bigIntToHex(proof.commitment),
        response: bigIntToHex(proof.response),
      });
    } catch (error) {
      recordAttack("Sign with a different key", 0, "client_error", describeError(error));
    }
  }

  const serverFingerprint = registeredFingerprint ?? identity?.fingerprint ?? null;

  return (
    <div className="app">
      <a className="skip-link" href="#main">
        Skip to the console
      </a>

      <header className="app__header">
        <div className="brand">
          <span className="brand__mark" aria-hidden="true">
            ZK
          </span>
          <div>
            <h1>zkp-schnorr-auth</h1>
            <p className="muted">
              Passwordless authentication where the secret never leaves the browser.
            </p>
          </div>
        </div>
        <div className="app__meta">
          <span className="pill">RFC 3526 · 2048-bit</span>
          <span className="pill">HS256 · 5 min</span>
          <span className="pill pill--ok">nonce TTL 30 s</span>
        </div>
      </header>

      {notice ? (
        <StatusBanner tone="success" title="Update">
          {notice}
        </StatusBanner>
      ) : null}

      <main className="layout" id="main">
        <div className="column">
          <IdentityPanel
            identity={identity}
            registered={registered}
            busy={identityBusy}
            error={registrationError}
            onGenerate={(username) => {
              void handleGenerate(username);
            }}
            onRegister={() => {
              void handleRegister();
            }}
            onClear={handleClearIdentity}
          />
          <AuthFlow
            phase={auth.phase}
            busy={auth.busy}
            error={auth.error}
            challenge={auth.challenge}
            proof={auth.proof}
            disabled={!identity || !registered}
            registered={registered}
            onChallenge={() => {
              void handleChallenge();
            }}
            onSign={() => {
              void handleSign();
            }}
            onVerify={() => {
              void handleVerify();
            }}
            onReset={handleReset}
          />
          <SessionPanel
            session={auth.session}
            sessions={sessions}
            error={sessionsError}
            busy={sessionsBusy}
            onRefresh={() => {
              void handleRefreshSessions();
            }}
            onLogout={() => {
              void handleLogout();
            }}
          />
        </div>

        <div className="column">
          <InspectorPanel
            identity={identity}
            challenge={auth.challenge}
            proof={auth.proof}
            results={attackResults}
            attackBusy={attackBusy}
            onReplay={() => {
              void handleReplay();
            }}
            onTamperResponse={() => {
              void handleTamperResponse();
            }}
            onTamperCommitment={() => {
              void handleTamperCommitment();
            }}
            onWrongKey={() => {
              void handleWrongKey();
            }}
            onClearResults={() => setAttackResults([])}
          />

          <section className="panel panel--notes" aria-labelledby="notes-heading">
            <header className="panel__header">
              <div>
                <p className="eyebrow">Protocol notes</p>
                <h2 id="notes-heading">Why this is safe</h2>
              </div>
              <span className="pill">zero-knowledge</span>
            </header>
            <ul className="notes">
              <li>
                <strong>No password, no verifier.</strong> The service stores only Y = g^x mod p. A
                database leak cannot be replayed against the service.
              </li>
              <li>
                <strong>One proof per nonce.</strong> Redis GETDEL removes the challenge before the
                response is checked, so an intercepted proof is useless.
              </li>
              <li>
                <strong>Soundness.</strong> A forger must produce s with g^s = R·Y^c without knowing
                x or r — reducing to the discrete logarithm problem over the 2048-bit group.
              </li>
              {serverFingerprint ? (
                <li>
                  <strong>Bound identity.</strong> This browser is bound to fingerprint{" "}
                  <span className="mono">{serverFingerprint}</span>.
                </li>
              ) : null}
            </ul>
          </section>
        </div>
      </main>

      <footer className="app__footer">
        <span>Schnorr identification · Fiat–Shamir · RFC 3526 group 14</span>
        <span className="muted">Demo identity storage is opt-in and local to this browser.</span>
      </footer>
    </div>
  );
}
