/** Typed fetch client with structured error mapping, timeouts and bearer auth. */

import type {
  ChallengeResponse,
  GroupParameters,
  LogoutResponse,
  MeResponse,
  SessionListResponse,
  UserProfile,
  VerifyRequest,
  VerifyResponse,
} from "./types";

export interface ApiErrorInit {
  status: number;
  code: string;
  message: string;
  details?: Record<string, unknown>;
  requestId?: string;
}

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly details: Record<string, unknown> | undefined;
  readonly requestId: string | undefined;

  constructor(init: ApiErrorInit) {
    super(init.message);
    this.name = "ApiError";
    this.status = init.status;
    this.code = init.code;
    this.details = init.details;
    this.requestId = init.requestId;
  }
}

export interface ApiClientOptions {
  baseUrl?: string;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
}

interface RequestOptions {
  method?: "GET" | "POST";
  body?: unknown;
  token?: string;
}

interface ErrorEnvelope {
  error?: {
    code?: unknown;
    message?: unknown;
    details?: unknown;
    request_id?: unknown;
  };
}

function defaultBaseUrl(): string {
  const configured = import.meta.env.VITE_API_BASE_URL;
  return typeof configured === "string" ? configured.trim() : "";
}

export class ApiClient {
  readonly baseUrl: string;
  private readonly timeoutMs: number;
  private readonly fetchImpl: typeof fetch;

  constructor(options: ApiClientOptions = {}) {
    const baseUrl = options.baseUrl ?? defaultBaseUrl();
    this.baseUrl = baseUrl.replace(/\/+$/, "");
    this.timeoutMs = options.timeoutMs ?? 15000;
    const implementation = options.fetchImpl ?? globalThis.fetch;
    if (typeof implementation !== "function") {
      throw new ApiError({
        status: 0,
        code: "fetch_unavailable",
        message: "This environment does not provide fetch().",
      });
    }
    this.fetchImpl = implementation.bind(globalThis);
  }

  register(username: string, publicKeyHex: string): Promise<UserProfile> {
    return this.request<UserProfile>("/api/v1/auth/register", {
      method: "POST",
      body: { username, public_key: publicKeyHex },
    });
  }

  challenge(username: string): Promise<ChallengeResponse> {
    return this.request<ChallengeResponse>("/api/v1/auth/challenge", {
      method: "POST",
      body: { username },
    });
  }

  verify(payload: VerifyRequest): Promise<VerifyResponse> {
    return this.request<VerifyResponse>("/api/v1/auth/verify", {
      method: "POST",
      body: payload,
    });
  }

  me(token: string): Promise<MeResponse> {
    return this.request<MeResponse>("/api/v1/auth/me", { token });
  }

  sessions(token: string): Promise<SessionListResponse> {
    return this.request<SessionListResponse>("/api/v1/auth/sessions", { token });
  }

  logout(token: string): Promise<LogoutResponse> {
    return this.request<LogoutResponse>("/api/v1/auth/logout", {
      method: "POST",
      token,
    });
  }

  group(): Promise<GroupParameters> {
    return this.request<GroupParameters>("/api/v1/protocol/group");
  }

  private async request<T>(path: string, options: RequestOptions = {}): Promise<T> {
    const controller = typeof AbortController === "function" ? new AbortController() : undefined;
    const timer =
      controller === undefined
        ? undefined
        : setTimeout(() => controller.abort(), this.timeoutMs);
    const headers: Record<string, string> = { Accept: "application/json" };
    if (options.body !== undefined) {
      headers["Content-Type"] = "application/json";
    }
    if (options.token) {
      headers.Authorization = `Bearer ${options.token}`;
    }
    let response: Response;
    try {
      response = await this.fetchImpl(`${this.baseUrl}${path}`, {
        method: options.method ?? "GET",
        headers,
        body: options.body === undefined ? undefined : JSON.stringify(options.body),
        signal: controller?.signal,
      });
    } catch {
      const timedOut = controller?.signal.aborted === true;
      throw new ApiError({
        status: 0,
        code: timedOut ? "timeout" : "network_error",
        message: timedOut
          ? `The request timed out after ${this.timeoutMs} ms.`
          : "Could not reach the authentication service.",
      });
    } finally {
      if (timer !== undefined) {
        clearTimeout(timer);
      }
    }

    const text = await response.text();
    let payload: unknown;
    if (text.length > 0) {
      try {
        payload = JSON.parse(text);
      } catch {
        payload = undefined;
      }
    }

    if (!response.ok) {
      const envelope = payload as ErrorEnvelope | undefined;
      const detail = envelope?.error;
      throw new ApiError({
        status: response.status,
        code: typeof detail?.code === "string" ? detail.code : "http_error",
        message:
          typeof detail?.message === "string"
            ? detail.message
            : `Request failed with status ${response.status}.`,
        details:
          detail?.details !== null && typeof detail?.details === "object"
            ? (detail.details as Record<string, unknown>)
            : undefined,
        requestId: typeof detail?.request_id === "string" ? detail.request_id : undefined,
      });
    }

    if (text.length === 0) {
      return undefined as T;
    }
    if (payload === undefined) {
      throw new ApiError({
        status: response.status,
        code: "invalid_response",
        message: "The server returned a response that is not valid JSON.",
      });
    }
    return payload as T;
  }
}
