import { describe, expect, it } from "vitest";

import type { SessionListResponse, UserProfile } from "./types";
import { ApiClient, ApiError } from "./client";

const PROFILE: UserProfile = {
  username: "alice",
  fingerprint: "f".repeat(32),
  created_at: "2024-06-01T10:00:00+00:00",
  last_login_at: null,
  login_count: 0,
};

const SESSIONS: SessionListResponse = { sessions: [], count: 0 };

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

describe("ApiClient", () => {
  it("posts registrations to the versioned endpoint", async () => {
    const calls: Array<{ url: string; init: RequestInit }> = [];
    const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
      calls.push({ url: String(input), init: init ?? {} });
      return jsonResponse(PROFILE, 201);
    }) as typeof fetch;
    const client = new ApiClient({ baseUrl: "http://api.test/", fetchImpl });

    await expect(client.register("alice", "ab".repeat(256))).resolves.toMatchObject({
      username: "alice",
    });
    expect(calls).toHaveLength(1);
    expect(calls[0].url).toBe("http://api.test/api/v1/auth/register");
    expect(calls[0].init.method).toBe("POST");
    expect(JSON.parse(String(calls[0].init.body))).toEqual({
      username: "alice",
      public_key: "ab".repeat(256),
    });
    expect((calls[0].init.headers as Record<string, string>)["Content-Type"]).toBe(
      "application/json",
    );
  });

  it("maps structured error envelopes onto ApiError", async () => {
    const fetchImpl = (async () =>
      jsonResponse(
        {
          error: {
            code: "nonce_replayed",
            message: "This challenge nonce has already been consumed.",
            details: { reason: "nonce_replayed" },
            request_id: "req-1",
          },
        },
        401,
      )) as typeof fetch;
    const client = new ApiClient({ baseUrl: "http://api.test", fetchImpl });

    const error = await client
      .verify({ username: "alice", commitment: "aa", response: "bb", nonce: "cc" })
      .catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(ApiError);
    const apiError = error as ApiError;
    expect(apiError.status).toBe(401);
    expect(apiError.code).toBe("nonce_replayed");
    expect(apiError.details).toEqual({ reason: "nonce_replayed" });
    expect(apiError.requestId).toBe("req-1");
    expect(apiError.message).toContain("already been consumed");
  });

  it("reports network failures without leaking internals", async () => {
    const fetchImpl = (async () => {
      throw new TypeError("connection refused");
    }) as typeof fetch;
    const client = new ApiClient({ baseUrl: "", fetchImpl });
    await expect(client.group()).rejects.toMatchObject({
      status: 0,
      code: "network_error",
    });
  });

  it("aborts slow requests and reports a timeout", async () => {
    const fetchImpl = ((_input: RequestInfo | URL, init?: RequestInit) =>
      new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () => {
          reject(new Error("aborted"));
        });
      })) as typeof fetch;
    const client = new ApiClient({ baseUrl: "", fetchImpl, timeoutMs: 10 });
    await expect(client.group()).rejects.toMatchObject({ status: 0, code: "timeout" });
  });

  it("attaches bearer tokens to authenticated calls", async () => {
    let captured: RequestInit | undefined;
    const fetchImpl = (async (_input: RequestInfo | URL, init?: RequestInit) => {
      captured = init;
      return jsonResponse(SESSIONS);
    }) as typeof fetch;
    const client = new ApiClient({ baseUrl: "", fetchImpl });
    await expect(client.sessions("token-123")).resolves.toEqual(SESSIONS);
    expect((captured?.headers as Record<string, string>).Authorization).toBe("Bearer token-123");
  });

  it("rejects non-JSON success and error bodies predictably", async () => {
    const htmlFetch = (async () =>
      new Response("<html>oops</html>", { status: 502 })) as typeof fetch;
    const client = new ApiClient({ baseUrl: "", fetchImpl: htmlFetch });
    const error = await client.group().catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(ApiError);
    expect((error as ApiError).status).toBe(502);
    expect((error as ApiError).code).toBe("http_error");

    const invalidJsonFetch = (async () =>
      new Response("not json", { status: 200 })) as typeof fetch;
    const invalidClient = new ApiClient({ baseUrl: "", fetchImpl: invalidJsonFetch });
    await expect(invalidClient.group()).rejects.toMatchObject({ code: "invalid_response" });
  });

  it("uses same-origin paths when no base URL is configured", async () => {
    let url = "";
    const fetchImpl = (async (input: RequestInfo | URL) => {
      url = String(input);
      return jsonResponse({ ...PROFILE, session_id: "s", token_expires_at: "x" });
    }) as typeof fetch;
    const client = new ApiClient({ baseUrl: "", fetchImpl });
    await client.me("token");
    expect(url).toBe("/api/v1/auth/me");
  });
});
