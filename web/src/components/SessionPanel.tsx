import type { SessionItem, VerifyResponse } from "../api/types";
import { formatTimestamp } from "../format";
import { abbreviateHex, decodeTokenClaims, isTokenExpired } from "../protocol/transcript";

export interface SessionPanelProps {
  session: VerifyResponse | null;
  sessions: SessionItem[];
  error: string | null;
  busy: boolean;
  onRefresh: () => void;
  onLogout: () => void;
}

export function SessionPanel({
  session,
  sessions,
  error,
  busy,
  onRefresh,
  onLogout,
}: SessionPanelProps): JSX.Element {
  const claims = session ? decodeTokenClaims(session.access_token) : null;
  const expired = session ? isTokenExpired(claims) : false;

  return (
    <section className="panel" aria-labelledby="session-heading">
      <header className="panel__header">
        <div>
          <p className="eyebrow">Step 03</p>
          <h2 id="session-heading">Session</h2>
        </div>
        <span className={`pill ${session ? (expired ? "pill--warn" : "pill--ok") : ""}`}>
          {session ? (expired ? "Expired" : "Active") : "No session"}
        </span>
      </header>

      {session ? (
        <div className="session">
          <dl className="kv">
            <div>
              <dt>Subject</dt>
              <dd>{String(claims?.sub ?? session.user.username)}</dd>
            </div>
            <div>
              <dt>Session id</dt>
              <dd className="mono" title={session.session_id}>
                {abbreviateHex(session.session_id, 12, 8)}
              </dd>
            </div>
            <div>
              <dt>Expires</dt>
              <dd>{formatTimestamp(session.expires_at)}</dd>
            </div>
            <div>
              <dt>Login count</dt>
              <dd>{session.user.login_count}</dd>
            </div>
          </dl>
          <details className="token">
            <summary>Inspect access token</summary>
            <p className="mono token__value">{session.access_token}</p>
            <pre className="mono token__claims">{JSON.stringify(claims, null, 2)}</pre>
          </details>

          <div className="session__sessions">
            <div className="session__sessions-head">
              <h3>Recent sessions</h3>
              <div className="button-row">
                <button type="button" className="link" onClick={onRefresh} disabled={busy}>
                  Refresh
                </button>
                <button type="button" className="button button--ghost" onClick={onLogout} disabled={busy}>
                  {busy ? "Revoking…" : "Revoke session"}
                </button>
              </div>
            </div>
            {error ? <p className="error-text">{error}</p> : null}
            {sessions.length === 0 ? (
              <p className="muted">No sessions returned yet. Refresh to query the service.</p>
            ) : (
              <table className="sessions">
                <thead>
                  <tr>
                    <th scope="col">Session</th>
                    <th scope="col">Issued</th>
                    <th scope="col">Expires</th>
                    <th scope="col">State</th>
                  </tr>
                </thead>
                <tbody>
                  {sessions.map((item) => (
                    <tr key={item.id}>
                      <td className="mono" title={item.id}>
                        {abbreviateHex(item.id, 8, 6)}
                      </td>
                      <td>{formatTimestamp(item.issued_at)}</td>
                      <td>{formatTimestamp(item.expires_at)}</td>
                      <td>
                        {item.revoked_at ? (
                          <span className="status-chip status-chip--blocked">revoked</span>
                        ) : item.current ? (
                          <span className="pill pill--ok">current</span>
                        ) : (
                          <span className="pill">historical</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
      ) : (
        <div className="empty">
          <p className="empty__title">No active session</p>
          <p>
            A successful proof issues a short-lived HS256 token. It is held in React state only —
            refreshing the page logs you out, while the demo key survives.
          </p>
        </div>
      )}
    </section>
  );
}
