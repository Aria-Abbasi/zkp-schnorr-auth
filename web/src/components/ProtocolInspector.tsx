import type { ChallengeResponse } from "../api/types";
import type { Identity } from "../identity";
import { bigIntToHex } from "../crypto/hex";
import { CHALLENGE_FORMULA, VERIFICATION_EQUATION, transcriptRows } from "../protocol/transcript";
import type { ProofSnapshot } from "../state/authMachine";

export interface ProtocolInspectorProps {
  identity: Identity | null;
  challenge: ChallengeResponse | null;
  proof: ProofSnapshot | null;
}

export function ProtocolInspector({
  identity,
  challenge,
  proof,
}: ProtocolInspectorProps): JSX.Element {
  if (!identity || (!challenge && !proof)) {
    return (
      <div className="empty">
        <p className="empty__title">No transcript yet</p>
        <p>
          Generate an identity and request a challenge. Every value the two sides exchange will
          appear here, including the ones that never leave the browser.
        </p>
      </div>
    );
  }

  const rows = transcriptRows({
    publicKeyHex: bigIntToHex(identity.publicKey),
    commitmentHex: proof?.commitment ?? "—",
    challengeHex: proof?.challenge ?? "—",
    responseHex: proof?.response ?? "—",
    nonceHex: challenge?.nonce ?? proof?.nonce ?? "—",
    context: challenge?.context ?? proof?.context ?? "—",
  });

  return (
    <div className="inspector">
      <div className="equation">
        <code>{VERIFICATION_EQUATION}</code>
        <span className="equation__formula">{CHALLENGE_FORMULA}</span>
      </div>
      <table className="transcript">
        <caption className="visually-hidden">
          Live Schnorr transcript values and their meaning
        </caption>
        <thead>
          <tr>
            <th scope="col">Symbol</th>
            <th scope="col">Value</th>
            <th scope="col">Why it matters</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => (
            <tr key={row.symbol}>
              <th scope="row">
                <span className="symbol">{row.symbol}</span>
                <span className="symbol__label">{row.label}</span>
              </th>
              <td className="mono">{row.value}</td>
              <td className="muted">{row.detail}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <p className="note">
        The verifier never sees x, r, or the private exponent behind Y. It only checks one group
        equation using values that are safe to publish.
      </p>
    </div>
  );
}
