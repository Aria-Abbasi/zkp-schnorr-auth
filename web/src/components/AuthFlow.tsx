import type { ChallengeResponse } from "../api/types";
import { formatDuration } from "../format";
import { abbreviateHex } from "../protocol/transcript";
import type { AuthPhase, ProofSnapshot } from "../state/authMachine";
import { StatusBanner } from "./StatusBanner";

export interface AuthFlowProps {
  phase: AuthPhase;
  busy: boolean;
  error: string | null;
  challenge: ChallengeResponse | null;
  proof: ProofSnapshot | null;
  disabled: boolean;
  registered: boolean;
  onChallenge: () => void;
  onSign: () => void;
  onVerify: () => void;
  onReset: () => void;
}

export function AuthFlow({
  phase,
  busy,
  error,
  challenge,
  proof,
  disabled,
  registered,
  onChallenge,
  onSign,
  onVerify,
  onReset,
}: AuthFlowProps): JSX.Element {
  const verified = phase === "verified";
  const hasChallenge = challenge !== null;
  const hasProof = proof !== null;
  const steps = [
    { key: "challenge", done: hasChallenge, active: !hasChallenge },
    { key: "sign", done: hasProof, active: hasChallenge && !hasProof },
    { key: "verify", done: verified, active: hasProof && !verified },
  ];

  return (
    <section className="panel" aria-labelledby="flow-heading">
      <header className="panel__header">
        <div>
          <p className="eyebrow">Step 02</p>
          <h2 id="flow-heading">Authenticate</h2>
        </div>
        <span className={`pill ${verified ? "pill--ok" : ""}`}>
          {verified ? "Session issued" : phase.replace(/_/g, " ")}
        </span>
      </header>

      <ol className="steps">
        <li className={`step ${steps[0].done ? "step--done" : steps[0].active ? "step--active" : ""}`}>
          <div className="step__head">
            <span className="step__index">1</span>
            <h3>Request a single-use nonce</h3>
          </div>
          <p className="muted">
            The server samples 32 random bytes, binds them to your username and context, and stores
            them with a 30 second TTL. The raw nonce is returned exactly once.
          </p>
          <button
            type="button"
            className="button"
            onClick={onChallenge}
            disabled={disabled || !registered || busy}
          >
            {busy && !hasChallenge ? "Requesting…" : hasChallenge ? "Request another nonce" : "Request challenge"}
          </button>
          {challenge ? (
            <dl className="kv kv--compact">
              <div>
                <dt>nonce</dt>
                <dd className="mono">{abbreviateHex(challenge.nonce, 16, 10)}</dd>
              </div>
              <div>
                <dt>context</dt>
                <dd className="mono">{challenge.context}</dd>
              </div>
              <div>
                <dt>ttl</dt>
                <dd>{formatDuration(challenge.expires_in)}</dd>
              </div>
            </dl>
          ) : null}
        </li>

        <li className={`step ${steps[1].done ? "step--done" : steps[1].active ? "step--active" : ""}`}>
          <div className="step__head">
            <span className="step__index">2</span>
            <h3>Sign the challenge locally</h3>
          </div>
          <p className="muted">
            Your browser samples r, computes R = g^r mod p, derives c and returns s = (r + c·x) mod q.
            Only R, c and s cross the wire.
          </p>
          <button
            type="button"
            className="button"
            onClick={onSign}
            disabled={disabled || !hasChallenge || hasProof || busy || verified}
          >
            {hasProof ? "Proof generated" : "Generate proof"}
          </button>
          {proof ? (
            <dl className="kv kv--compact">
              <div>
                <dt>c</dt>
                <dd className="mono">{abbreviateHex(proof.challenge, 16, 10)}</dd>
              </div>
              <div>
                <dt>s</dt>
                <dd className="mono">{abbreviateHex(proof.response, 16, 10)}</dd>
              </div>
            </dl>
          ) : null}
        </li>

        <li className={`step ${steps[2].done ? "step--done" : steps[2].active ? "step--active" : ""}`}>
          <div className="step__head">
            <span className="step__index">3</span>
            <h3>Submit the proof</h3>
          </div>
          <p className="muted">
            The server consumes the nonce atomically, recomputes c from its own context and checks
            g^s ≡ R·Y^c (mod p). A valid proof yields a five-minute HS256 token.
          </p>
          <button
            type="button"
            className="button"
            onClick={onVerify}
            disabled={disabled || !hasProof || busy || verified}
          >
            {busy && hasProof ? "Verifying…" : verified ? "Verified" : "Verify proof"}
          </button>
          {verified ? (
            <div className="button-row">
              <button type="button" className="button button--ghost" onClick={onReset}>
                Start a new attempt
              </button>
            </div>
          ) : null}
        </li>
      </ol>

      {error ? (
        <StatusBanner tone="error" title="Proof rejected">
          {error}
        </StatusBanner>
      ) : null}
    </section>
  );
}
