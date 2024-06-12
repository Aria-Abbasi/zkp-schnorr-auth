import { useState, type FormEvent } from "react";

import type { Identity } from "../identity";
import { USERNAME_PATTERN } from "../identity";
import { abbreviateHex } from "../protocol/transcript";
import { StatusBanner } from "./StatusBanner";

export interface IdentityPanelProps {
  identity: Identity | null;
  registered: boolean;
  busy: boolean;
  error: string | null;
  onGenerate: (username: string) => void;
  onRegister: () => void;
  onClear: () => void;
}

export function IdentityPanel({
  identity,
  registered,
  busy,
  error,
  onGenerate,
  onRegister,
  onClear,
}: IdentityPanelProps): JSX.Element {
  const [username, setUsername] = useState("");
  const candidate = username.trim().toLowerCase();
  const canGenerate = USERNAME_PATTERN.test(candidate) && !busy;
  const badge = identity ? (registered ? "Registered" : "Local only") : "No identity";

  function handleSubmit(event: FormEvent<HTMLFormElement>): void {
    event.preventDefault();
    if (canGenerate) {
      onGenerate(candidate);
    }
  }

  return (
    <section className="panel" aria-labelledby="identity-heading">
      <header className="panel__header">
        <div>
          <p className="eyebrow">Step 01</p>
          <h2 id="identity-heading">Local identity</h2>
        </div>
        <span className={`pill ${identity ? (registered ? "pill--ok" : "pill--warn") : ""}`}>
          {badge}
        </span>
      </header>

      {identity ? (
        <div className="identity">
          <dl className="kv">
            <div>
              <dt>Username</dt>
              <dd>{identity.username}</dd>
            </div>
            <div>
              <dt>Fingerprint</dt>
              <dd className="mono">{identity.fingerprint || "computing…"}</dd>
            </div>
            <div>
              <dt>Public key Y</dt>
              <dd className="mono" title={identity.publicKey.toString(16)}>
                {abbreviateHex(identity.publicKey.toString(16).padStart(512, "0"), 22, 10)}
              </dd>
            </div>
            <div>
              <dt>Private exponent x</dt>
              <dd className="muted">held in this tab only</dd>
            </div>
          </dl>
          <div className="button-row">
            <button
              type="button"
              className="button"
              onClick={onRegister}
              disabled={busy || registered}
            >
              {busy ? "Registering…" : registered ? "Public key registered" : "Register public key"}
            </button>
            <button
              type="button"
              className="button button--ghost"
              onClick={onClear}
              disabled={busy}
            >
              Forget identity
            </button>
          </div>
          <p className="note">
            The console keeps x in localStorage so a reload does not destroy the demo key. A
            production deployment would hold it in a hardware authenticator or a non-exportable
            WebCrypto key.
          </p>
        </div>
      ) : (
        <form className="stack" onSubmit={handleSubmit}>
          <label className="field">
            <span>Username</span>
            <input
              value={username}
              onChange={(event) => setUsername(event.target.value)}
              placeholder="aria-demo"
              autoComplete="username"
              maxLength={32}
              pattern="[A-Za-z0-9][A-Za-z0-9_.-]{2,31}"
              aria-describedby="username-help"
            />
          </label>
          <button type="submit" className="button" disabled={!canGenerate}>
            {busy ? "Generating…" : "Generate key pair"}
          </button>
          <p className="note" id="username-help">
            3–32 characters: letters, digits, dot, dash or underscore. The key pair is created
            locally with WebCrypto randomness; x never goes over the wire.
          </p>
        </form>
      )}

      {error ? (
        <StatusBanner tone="error" title="Registration problem">
          {error}
        </StatusBanner>
      ) : null}
    </section>
  );
}
