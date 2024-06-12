import { useState } from "react";

import type { AttackResult, InspectorTab } from "../appTypes";
import type { ChallengeResponse } from "../api/types";
import type { Identity } from "../identity";
import type { ProofSnapshot } from "../state/authMachine";
import { AttackLab } from "./AttackLab";
import { EavesdropperView } from "./EavesdropperView";
import { ProtocolInspector } from "./ProtocolInspector";

export interface InspectorPanelProps {
  identity: Identity | null;
  challenge: ChallengeResponse | null;
  proof: ProofSnapshot | null;
  results: AttackResult[];
  attackBusy: boolean;
  onReplay: () => void;
  onTamperResponse: () => void;
  onTamperCommitment: () => void;
  onWrongKey: () => void;
  onClearResults: () => void;
}

const TABS: Array<{ id: InspectorTab; label: string }> = [
  { id: "transcript", label: "Transcript" },
  { id: "eavesdropper", label: "Eavesdropper" },
  { id: "attacks", label: "Attack lab" },
];

export function InspectorPanel({
  identity,
  challenge,
  proof,
  results,
  attackBusy,
  onReplay,
  onTamperResponse,
  onTamperCommitment,
  onWrongKey,
  onClearResults,
}: InspectorPanelProps): JSX.Element {
  const [tab, setTab] = useState<InspectorTab>("transcript");

  return (
    <section className="panel panel--inspector" aria-labelledby="inspector-heading">
      <header className="panel__header">
        <div>
          <p className="eyebrow">Live view</p>
          <h2 id="inspector-heading">Protocol inspector</h2>
        </div>
        <span className="pill pill--ok">Schnorr / Fiat-Shamir</span>
      </header>

      <div className="tabs" role="tablist" aria-label="Inspector views">
        {TABS.map((item) => (
          <button
            key={item.id}
            type="button"
            role="tab"
            id={`tab-${item.id}`}
            aria-selected={tab === item.id}
            aria-controls={`panel-${item.id}`}
            className={`tab ${tab === item.id ? "tab--active" : ""}`}
            onClick={() => setTab(item.id)}
          >
            {item.label}
          </button>
        ))}
      </div>

      <div
        id={`panel-${tab}`}
        role="tabpanel"
        aria-labelledby={`tab-${tab}`}
        className="tab-panel"
      >
        {tab === "transcript" ? (
          <ProtocolInspector identity={identity} challenge={challenge} proof={proof} />
        ) : null}
        {tab === "eavesdropper" ? (
          <EavesdropperView challenge={challenge} proof={proof} />
        ) : null}
        {tab === "attacks" ? (
          <AttackLab
            results={results}
            busy={attackBusy}
            disabled={!proof}
            onReplay={onReplay}
            onTamperResponse={onTamperResponse}
            onTamperCommitment={onTamperCommitment}
            onWrongKey={onWrongKey}
            onClear={onClearResults}
          />
        ) : null}
      </div>
    </section>
  );
}
