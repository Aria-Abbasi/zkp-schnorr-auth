/** UI-only view models. */

export interface AttackResult {
  id: string;
  label: string;
  status: number;
  code: string;
  message: string;
  at: string;
}

export type InspectorTab = "transcript" | "eavesdropper" | "attacks";
