import type { AttackResult } from "../appTypes";
import { formatTimestamp } from "../format";

export interface AttackLabProps {
  results: AttackResult[];
  busy: boolean;
  disabled: boolean;
  onReplay: () => void;
  onTamperResponse: () => void;
  onTamperCommitment: () => void;
  onWrongKey: () => void;
  onClear: () => void;
}

export function AttackLab({
  results,
  busy,
  disabled,
  onReplay,
  onTamperResponse,
  onTamperCommitment,
  onWrongKey,
  onClear,
}: AttackLabProps): JSX.Element {
  const blocked = disabled || busy;
  return (
    <div className="attacks">
      <p className="muted">
        Every button below sends a real request to the running service. The server is expected to
        answer with a structured 401 and an error code — a success here would be a vulnerability.
      </p>
      <div className="button-row">
        <button type="button" className="button button--danger" onClick={onReplay} disabled={blocked}>
          {busy ? "Running…" : "Replay the last proof"}
        </button>
        <button type="button" className="button button--ghost" onClick={onTamperResponse} disabled={blocked}>
          Flip one bit of s
        </button>
        <button type="button" className="button button--ghost" onClick={onTamperCommitment} disabled={blocked}>
          Substitute a commitment
        </button>
        <button type="button" className="button button--ghost" onClick={onWrongKey} disabled={blocked}>
          Sign with a different key
        </button>
      </div>
      <p className="note">
        Attacks consume the current nonce, exactly as an attacker would. Request a fresh challenge
        before authenticating again.
      </p>

      {results.length === 0 ? (
        <div className="empty empty--small">
          <p className="empty__title">No attacks run yet</p>
          <p>Results appear here with the HTTP status and the service error code.</p>
        </div>
      ) : (
        <div className="attack-results">
          <div className="attack-results__head">
            <h3>Attack log</h3>
            <button type="button" className="link" onClick={onClear}>
              Clear
            </button>
          </div>
          <ul>
            {results.map((result) => (
              <li key={result.id}>
                <span className="status-chip status-chip--blocked">HTTP {result.status}</span>
                <div>
                  <strong>{result.label}</strong>
                  <p className="mono">{result.code}</p>
                  <p className="muted">{result.message}</p>
                </div>
                <time className="muted" dateTime={result.at}>
                  {formatTimestamp(result.at)}
                </time>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}
