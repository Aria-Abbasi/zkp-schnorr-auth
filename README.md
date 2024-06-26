# zkp-schnorr-auth

**Zero-knowledge, passwordless authentication with replay-proof nonces and a live protocol
inspector.** The server never stores a password, a salt, or a verifier. It stores a public group
element — and even a full dump of the database cannot be used to authenticate as anybody.

The repository ships a production-shaped FastAPI service (SQLite + Redis), a browser client that
implements the exact same Schnorr identification scheme in TypeScript, a split-screen console that
shows every value on the wire, and a cross-language test suite pinned by committed JSON vectors.

---

## The problem

Password authentication forces a server to hold reusable secrets. Any breach of that store — SQL
injection, a leaked backup, an insider — immediately becomes account takeover, and users reuse the
same password across sites. WebAuthn solves this but requires authenticator hardware and a
ceremony most teams integrate slowly.

This project demonstrates a smaller, auditable primitive: **Schnorr identification over a 2048-bit
prime-order subgroup**, wrapped in a real service with single-use server nonces, short-lived
sessions, rate limiting, structured errors, and a UI that makes the maths visible. The goal is not
to replace WebAuthn in production but to show what passwordless proof-of-knowledge looks like when
it is engineered end to end instead of sketched in a notebook.

## Features

- Schnorr identification over **RFC 3526 group 14** (2048-bit MODP safe prime), q = (p − 1) / 2.
- Byte-identical **Python and TypeScript** implementations, enforced by committed parity fixtures.
- **Single-use 32-byte nonces** in Redis with atomic `GETDEL`, a 30-second TTL and replay markers.
- **Short-lived HS256 access tokens** with issuer, audience, jti and session persistence.
- Registration, challenge, verification, introspection, session listing and revocation endpoints.
- **Split-screen console**: authentication steps on the left, live transcript / eavesdropper view /
  attack lab on the right.
- Real attack buttons: replay, tampered response, substituted commitment, wrong key — each sends a
  real request and displays the structured rejection.
- SQLite schema with a versioned migration runner, user/session/audit tables, WAL mode.
- Rate limiting, strict Pydantic validation, security headers, request correlation IDs, JSON logs.
- 141 Python tests and 42 Vitest tests, including every mandatory rejection scenario.

---

## Architecture

```mermaid
flowchart LR
    subgraph Browser["Browser (React 18 + WebCrypto)"]
        UI["Auth console<br/>protocol inspector"]
        SC["Schnorr client<br/>BigInt modexp"]
        LS[("localStorage<br/>demo private key")]
    end

    subgraph Service["FastAPI service"]
        API["REST API /api/v1"]
        AUTH["AuthService"]
        RL["Rate limiter"]
        JW["HS256 signer"]
    end

    subgraph Storage["State"]
        DB[("SQLite<br/>users · sessions · audit")]
        RD[("Redis<br/>nonce GETDEL · counters")]
    end

    UI -->|"register Y"| API
    UI -->|"request nonce"| API
    UI -->|"R, s, nonce"| API
    API --> AUTH
    AUTH --> RL
    AUTH --> DB
    AUTH --> RD
    AUTH --> JW
    JW -->|"access token"| UI
    LS --> SC
    SC --> UI
```

The browser is the only place the private exponent exists. The server sees Y once (registration),
then only commitments and responses, each bound to a nonce the server itself generated.

---

## Protocol design

### Group parameters

| Symbol | Value |
| --- | --- |
| p | RFC 3526 group 14, a 2048-bit safe prime (p ≡ 7 mod 8) |
| q | (p − 1) / 2, a 2047-bit prime |
| g | 2 — a quadratic residue, hence a generator of the order-q subgroup |

Because p ≡ 7 (mod 8), 2 is a quadratic residue and `2^q ≡ 1 (mod p)`, so the scheme lives in the
prime-order subgroup. Every group element is serialized as **256 bytes big-endian**; scalars use
the same width so transcripts are unambiguous.

### Key generation

```text
x  ←$ [1, q − 1]          private exponent, never transmitted
Y  =  g^x mod p           public identity stored by the server
```

### Authentication

1. **Challenge.** The client asks for a nonce. The server samples 32 random bytes, binds them to the
   username and a server-chosen context, and stores the binding in Redis with a 30-second TTL.
2. **Commitment.** The browser samples r ←$ [1, q − 1] and computes R = g^r mod p.
3. **Challenge scalar.** Both sides derive

   ```text
   c = int(SHA-256(be256(g) ‖ be256(Y) ‖ be256(R) ‖ nonce32 ‖ utf8(context))) mod q
   ```

4. **Response.** The browser computes
   ```text
   s = (r + c · x) mod q
   ```
   and sends only (R, s, nonce) — plus the username.
5. **Verification.** The server consumes the nonce atomically, rebuilds c from its own stored
   context and checks
   ```text
   g^s ≡ R · Y^c (mod p)
   ```

### Why the equation holds

```text
g^s = g^(r + c·x) = g^r · (g^x)^c = R · Y^c   (mod p)
```

A verifier who does not know x or r cannot produce an s that satisfies this equation for a challenge
it did not choose; the Fiat–Shamir hash fixes c after R is committed, and the server nonce prevents a
forger from simulating a transcript in advance. Extracting x from Y or r from R is the discrete
logarithm problem in a 2048-bit group.

### Nonce lifecycle and replay defence

- 32 bytes from `secrets.token_bytes` / `crypto.getRandomValues`, 30-second TTL.
- Stored as `zkp:nonce:<hex>` with the username, context and issue time.
- Consumed with a single **atomic `GETDEL`**; exactly one request can ever receive the payload.
- A successful consumption writes a five-minute `zkp:nonce-used:<hex>` marker, so a second
  submission is reported as `nonce_replayed` rather than a generic failure.
- The nonce is consumed **before** the proof is checked: a failed attempt burns the challenge, which
  prevents online grinding against one nonce.
- In production the context comes from the stored payload, never from the request body, so a client
  cannot choose the string that is hashed.

### Tokens and sessions

A valid proof issues an HS256 JWT with `iss`, `aud`, `sub`, `iat`, `exp` (default 300 s),
`jti`, a key fingerprint and a scope. The `jti` is also the primary key of a row in `sessions`,
which stores the proof digest, client IP, user agent and revocation timestamp. Every authenticated
request re-checks the signature, the claims, the database row and the revocation state; logout flips
the row and immediately invalidates the token.

---

## Quickstart

### Prerequisites

- Python 3.11+ (tested on 3.12)
- Node.js 20+ and npm 10+
- Optional: Redis 7 (the service falls back to an in-process store when `REDIS_URL` is empty)
- Optional: Docker + Docker Compose

### Local development

```bash
# 1. API
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
uvicorn zkp_auth.api.main:app --app-dir src --reload --port 8000
```

In a second terminal:

```bash
# 2. Browser console
cd web
npm install --no-audit --no-fund
npm run dev
```

Open <http://localhost:5173>, generate a key pair, register the public key, request a challenge and
run the three-step authentication flow. Open <http://localhost:8000/docs> for the OpenAPI explorer.

### Docker Compose

```bash
export JWT_SECRET="$(openssl rand -hex 32)"
docker compose up --build
```

The console is served on <http://localhost:5173>; nginx proxies `/api` to the API container.
Redis and both application services declare health checks. The API refuses to boot in production
mode without a `JWT_SECRET` of at least 32 characters.

### A complete exchange from Python

```bash
python - <<'PY'
import httpx
from zkp_auth.crypto import schnorr
from zkp_auth.crypto.group import encode_hex

base = "http://127.0.0.1:8000"
x = schnorr.derive_private_key(b"readme-demo")
y = schnorr.public_key(x)

with httpx.Client(base_url=base) as client:
    print(client.post(
        "/api/v1/auth/register",
        json={"username": "readme-demo", "public_key": encode_hex(y)},
    ).status_code)
    challenge = client.post(
        "/api/v1/auth/challenge", json={"username": "readme-demo"}
    ).json()
    proof = schnorr.create_proof(
        x, bytes.fromhex(challenge["nonce"]), challenge["context"]
    )
    result = client.post(
        "/api/v1/auth/verify",
        json={
            "username": "readme-demo",
            "commitment": encode_hex(proof.commitment),
            "response": encode_hex(proof.response),
            "nonce": challenge["nonce"],
        },
    )
    print(result.status_code, result.json()["token_type"])
PY
```

---

## API reference

| Method | Path | Auth | Purpose |
| --- | --- | --- | --- |
| POST | `/api/v1/auth/register` | — | Store the username and public key Y (idempotent by conflict) |
| POST | `/api/v1/auth/challenge` | — | Issue a 32-byte single-use nonce and server context |
| POST | `/api/v1/auth/verify` | — | Consume the nonce, verify the Schnorr proof, issue a token |
| GET | `/api/v1/auth/me` | Bearer | Return the authenticated profile and session |
| GET | `/api/v1/auth/sessions` | Bearer | List the caller's recent sessions |
| POST | `/api/v1/auth/logout` | Bearer | Revoke the current session |
| GET | `/api/v1/protocol/group` | — | Expose p, q, g and encoding parameters |
| GET | `/healthz` | — | Liveness probe |
| GET | `/readyz` | — | Readiness probe (SQLite + nonce/rate-limit backends) |

Errors are always structured:

```json
{
  "error": {
    "code": "nonce_replayed",
    "message": "This challenge nonce has already been consumed.",
    "details": {"reason": "nonce_replayed"},
    "request_id": "0f8c2e7d9a4b4c1e8f0a2b6d5c3e1a7f"
  }
}
```

---

## Configuration

Every variable is read from the environment and documented in `.env.example`.

| Variable | Default | Description |
| --- | --- | --- |
| `APP_ENV` | `development` | `development`, `test` or `production`; production requires a secret |
| `HOST` | `127.0.0.1` | Bind address used by the documented uvicorn command |
| `PORT` | `8000` | Bind port used by the documented uvicorn command |
| `DATABASE_PATH` | `var/zkp_auth.db` | SQLite file; the parent directory is created automatically |
| `REDIS_URL` | empty | Redis URL for nonces and rate limits; empty selects in-process stores |
| `JWT_SECRET` | empty | HS256 key, minimum 32 characters; generated ephemerally in development |
| `JWT_TTL_SECONDS` | `300` | Access-token lifetime, 30–3600 seconds |
| `JWT_ISSUER` | `zkp-schnorr-auth` | `iss` claim and part of the nonce context |
| `JWT_AUDIENCE` | `zkp-schnorr-auth-web` | `aud` claim, validated on every request |
| `NONCE_TTL_SECONDS` | `30` | Single-use challenge lifetime, 1–300 seconds |
| `RATE_LIMIT_WINDOW_SECONDS` | `60` | Fixed-window size for all limiters |
| `RATE_LIMIT_REGISTER` | `10` | Registrations per IP per window |
| `RATE_LIMIT_CHALLENGE` | `30` | Challenges per IP per window |
| `RATE_LIMIT_VERIFY` | `30` | Proof submissions per IP per window |
| `CORS_ORIGINS` | `http://localhost:5173,http://127.0.0.1:5173` | Comma-separated allowed browser origins |
| `LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARNING`, `ERROR` or `CRITICAL` |
| `LOG_FORMAT` | `json` | `json` for production, `console` for local readability |
| `VITE_API_BASE_URL` | empty (same origin) | Browser-only override for the API origin |

Security note: with `APP_ENV=production`, startup fails if `JWT_SECRET` is missing or shorter than
32 characters. In development an ephemeral secret is generated, which means tokens do not survive a
restart — intentional.

---

## Security model and trade-offs

**What the design gets right**

- No password or verifier at rest: only Y, sessions and audit events. A database leak does not yield
  an authentication oracle.
- Single-use nonces with atomic `GETDEL`; replay is rejected even if a full transcript is captured.
- Server-chosen context and fixed-width encoding remove transcript-ambiguity attacks.
- Subgroup membership is checked for Y and R, the response range is checked against q, and the final
  group equation is compared in constant time.
- Tokens are short-lived, audience/issuer-checked, stored server-side and revocable.
- Strict Pydantic models with `extra="forbid"`, username validation and 512-hex field validation.
- Rate-limit keys are SHA-256 digests of the client identifier (no raw IPs in Redis).
- Structured logs and errors never include private material, nonces or tokens; request IDs correlate
  a response with a log line.

**Deliberate trade-offs**

| Decision | Trade-off | Mitigation |
| --- | --- | --- |
| 2048-bit MODP group | ~112-bit classical security, larger messages than Ristretto/Ed25519 | Configurable group module, documented upgrade path |
| HS256 shared secret | Symmetric key must be distributed to every replica | Inject via secret manager, rotate with overlapping validity |
| SQLite | Single writer, not multi-node | WAL mode, short transactions; swap the repository layer for Postgres |
| In-process fallback stores | Nonces are not shared between replicas | Set `REDIS_URL` in any multi-instance deployment |
| Demo key in `localStorage` | XSS could exfiltrate x | Demo-only; production should use WebAuthn or non-exportable keys |
| Fixed-window rate limiting | Boundary bursts allowed | Per-IP and per-endpoint limits, low TTLs; sliding window if needed |
| Unknown usernames return 404 | Account enumeration is possible | Rate limiting, generic message, monitoring; return a decoy challenge if required |
| Registration stores Y without proof of possession | Whoever registers a username first binds that public key | Registration is rate limited; a production flow should require a signed registration challenge |
| Bearer tokens are replayable until expiry | A stolen token is usable for up to five minutes | Short TTL, server-side revocation, TLS everywhere, no token persistence in the browser |
| No account recovery | Losing x loses the account | Out of scope for this demo; production needs a recovery credential |
| No reverse-proxy trust | Client IP is the socket peer | Run uvicorn with `--proxy-headers` behind a trusted proxy |

This is an educational reference implementation, not an audited cryptographic product. Before using
the pattern in production, commission a review of the group choice, key custody and token lifecycle.

---

## Performance notes

- A 2048-bit modexp costs roughly 1–2 ms in CPython and ~5–15 ms in a browser; the demo flow performs
  two on the client and two on the server per login.
- The TS implementation uses `BigInt` square-and-multiply with fixed-width encodings; it has no
  native dependencies and works in any modern browser (WebCrypto provides SHA-256 and randomness).
- SQLite runs in WAL mode with one short-lived connection per operation and indexed session lookups.
- Nonce and rate-limit state live in Redis with millisecond TTLs, so expiry needs no sweeper.
- JSON logs are single-line and structured for ingestion; access logs record latency without payloads.

---

## Testing

The Python suite runs offline against temporary SQLite files, fakeredis and a deterministic clock.
The TypeScript suite runs in Node with WebCrypto and the same committed fixtures.

```bash
# Python: 141 tests
python -m pytest -q

# TypeScript: 42 Vitest tests, strict typecheck, production build
cd web
npm run test
npm run typecheck
npm run build
```

Covered scenarios include:

- valid proof accepted; wrong key, tampered challenge, tampered response and substituted commitment
  rejected;
- replay after `GETDEL` consumption and expired nonce both rejected with distinct error codes;
- Python ↔ TypeScript parity for five deterministic vectors (including a unicode context and a
  maximum scalar), regenerated with `python scripts/generate_parity_vectors.py`;
- API registration → challenge → verify → JWT → introspection, duplicate username, malformed hex,
  out-of-subgroup keys, burned nonces, session revocation, token expiry and rate limiting;
- storage migrations, concurrent nonce consumption, Redis TTL expiry, JWT algorithm confusion and
  malformed token rejection.

`make test` runs both suites. `make lint` runs Ruff plus `tsc --noEmit`.

---

## Repository layout

```text
zkp-schnorr-auth/
├── Dockerfile                  # API image (python:3.12-slim, non-root)
├── Makefile                    # install / test / lint / run / docker targets
├── docker-compose.yml          # redis + api + web with health checks
├── pyproject.toml              # dependencies, pytest and ruff configuration
├── .env.example                # every server-side environment variable
├── fixtures/
│   └── parity_vectors.json     # committed cross-language vectors
├── scripts/
│   └── generate_parity_vectors.py
├── src/zkp_auth/
│   ├── api/
│   │   ├── app.py              # app factory, middleware, error handlers, health probes
│   │   ├── deps.py             # service access and bearer-token dependencies
│   │   ├── main.py             # uvicorn entrypoint
│   │   ├── routes.py           # /api/v1 endpoints
│   │   └── schemas.py          # strict Pydantic models
│   ├── crypto/
│   │   ├── group.py            # RFC 3526 group 14, encoding, subgroup checks
│   │   ├── jwt.py              # strict HS256 sign/verify, no third-party JWT library
│   │   └── schnorr.py          # keygen, commitment, challenge, response, verify
│   ├── storage/
│   │   ├── database.py         # connection policy and migration runner
│   │   ├── repositories.py     # users, sessions, audit repositories
│   │   └── schema.sql          # schema version 1
│   ├── clock.py                # injectable clock and ISO helpers
│   ├── config.py               # environment parsing and production checks
│   ├── errors.py               # structured domain errors
│   ├── logging_conf.py         # JSON/console logging with request IDs
│   ├── nonce_store.py          # Redis GETDEL store + in-memory fallback
│   ├── rate_limit.py           # fixed-window limiters
│   └── service.py              # registration, challenges, verification, sessions
├── tests/                      # 141 pytest tests
└── web/
    ├── index.html
    ├── package.json
    ├── vite.config.ts
    ├── nginx.conf              # SPA + /api reverse proxy for Docker
    └── src/
        ├── api/                # typed client and wire types
        ├── components/         # identity, flow, inspector, attack lab, sessions
        ├── crypto/             # group.ts, schnorr.ts, hex.ts
        ├── protocol/           # transcript presentation helpers
        ├── state/              # pure auth reducer
        ├── App.tsx
        ├── identity.ts
        └── styles.css
```

---

## Make targets

| Target | Effect |
| --- | --- |
| `make install` | Create `.venv`, install Python extras and npm dependencies |
| `make test` | Run pytest and Vitest |
| `make lint` | Ruff plus `tsc --noEmit` |
| `make run` | Start uvicorn with the app factory |
| `make web-dev` | Start the Vite dev server |
| `make docker-up` | Build and run the three-service stack |

## License

MIT — Copyright (c) 2024 Aria Abbasi. See [LICENSE](LICENSE).
