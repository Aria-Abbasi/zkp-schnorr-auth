/** Human-readable error and timestamp formatting. */

import { ApiError } from "./api/client";

export function describeError(error: unknown): string {
  if (error instanceof ApiError) {
    const parts = [error.message];
    if (error.code) {
      parts.push(`Code: ${error.code}.`);
    }
    if (error.requestId) {
      parts.push(`Request: ${error.requestId}.`);
    }
    return parts.join(" ");
  }
  if (error instanceof Error) {
    return error.message;
  }
  return "An unexpected error occurred.";
}

export function formatTimestamp(value: string | null | undefined): string {
  if (!value) {
    return "—";
  }
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) {
    return value;
  }
  return parsed.toISOString().replace("T", " ").replace(".000Z", " UTC");
}

export function formatDuration(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds < 0) {
    return "—";
  }
  if (seconds < 60) {
    return `${Math.round(seconds)} s`;
  }
  const minutes = Math.floor(seconds / 60);
  const remainder = Math.round(seconds % 60);
  return `${minutes} m ${remainder} s`;
}
