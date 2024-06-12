import type { ChallengeResponse } from "../api/types";
import { abbreviateHex } from "../protocol/transcript";
import type { ProofSnapshot } from "../state/authMachine";

export interface EavesdropperViewProps {
  challenge: ChallengeResponse | null;
  proof: ProofSnapshot | null;
}

interface Observed {
  label: string;
  value: string;
  meaning: string;
}

export function EavesdropperView({ challenge, proof }: EavesdropperViewProps): JSX.Element {
  if (!proof || !challenge) {
    return (
      <div className="empty">
        <p className="empty__title">Nothing on the wire yet</p>
        <p>
          Complete a challenge-response exchange. This view then replays exactly what a passive
          network observer would have captured.
        </p>
      </div>
    );
  }

  const observed: Observed[] = [
    {
      label: "Y (public key)",
      value: abbreviateHex(proof.publicKey),
      meaning: "Public by definition; it identifies the account but reveals nothing about x.",
    },
    {
      label: "R (commitment)",
      value: abbreviateHex(proof.commitment),
      meaning: "A fresh random group element for this attempt only. r stays in the browser.",
    },
    {
      label: "nonce",
      value: abbreviateHex(proof.nonce),
      meaning: "Server-chosen, single use. Redis GETDEL guarantees one winner.",
    },
    {
      label: "c (challenge)",
      value: abbreviateHex(proof.challenge),
      meaning: "Deterministically derived from the transcript, so the observer can recompute it.",
    },
    {
      label: "s (response)",
      value: abbreviateHex(proof.response),
      meaning: "One scalar. Without r or x it is indistinguishable from a random group element.",
    },
  ];

  const hidden = [
    {
      label: "x (private exponent)",
      detail: "Recovering x from Y is the discrete logarithm problem over a 2048-bit safe prime.",
    },
    {
      label: "r (commitment nonce)",
      detail: "Never transmitted. Even if it leaked, it would only expose this single attempt.",
    },
  ];

  return (
    <div className="eavesdropper">
      <div className="split">
        <div>
          <h3>Observed by the eavesdropper</h3>
          <ul className="observed">
            {observed.map((item) => (
              <li key={item.label}>
                <div className="observed__head">
                  <strong>{item.label}</strong>
                  <code>{item.value}</code>
                </div>
                <p className="muted">{item.meaning}</p>
              </li>
            ))}
          </ul>
        </div>
        <div>
          <h3>Still secret</h3>
          <ul className="observed">
            {hidden.map((item) => (
              <li key={item.label}>
                <div className="observed__head">
                  <strong>{item.label}</strong>
                  <span className="pill pill--ok">hidden</span>
                </div>
                <p className="muted">{item.detail}</p>
              </li>
            ))}
          </ul>
          <div className="callout">
            <strong>Replay attempt</strong>
            <p>
              Re-sending this exact tuple is rejected: the nonce was deleted on first use, and the
              stored challenge for that nonce no longer exists. The attack lab runs the real request
              so you can see the structured 401 response.
            </p>
          </div>
        </div>
      </div>
    </div>
  );
}
