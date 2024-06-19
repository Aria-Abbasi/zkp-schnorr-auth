#!/usr/bin/env python3
"""Regenerate fixtures/parity_vectors.json used by the Python and TypeScript suites.

Every vector pins a private key (derived from a seed), a commitment scalar, a
server nonce and a context string, then records the resulting public key,
commitment, challenge and response. The TypeScript implementation must
reproduce the exact same values byte for byte.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from zkp_auth.crypto import group, schnorr  # noqa: E402

FIXTURE_PATH = ROOT / "fixtures" / "parity_vectors.json"

VECTOR_SPECS = [
    {
        "id": "alice-rfc3526",
        "seed": "alice-demo-seed",
        "r_hex": "6f1d2c3b4a5968778695a4b3c2d1e0f0112233445566778899aabbccddeeff00",
        "nonce_hex": "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        "context": "zkp-schnorr-auth/v1:zkp-schnorr-auth:alice",
    },
    {
        "id": "bob-unicode-context",
        "seed": "bob-demo-seed",
        "r_hex": "1f2e3d4c5b6a79880f1e2d3c4b5a69788796a5b4c3d2e1f00a1b2c3d4e5f6071",
        "nonce_hex": "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100",
        "context": "zkp-schnorr-auth/v1:zkp-schnorr-auth:测试用户-bob",
    },
    {
        "id": "carol-max-scalar",
        "seed": "carol-demo-seed",
        "r_hex": format(group.Q - 2, "x").zfill(64),
        "nonce_hex": "a0b1c2d3e4f5061728394a5b6c7d8e9fa0b1c2d3e4f5061728394a5b6c7d8e9f",
        "context": "zkp-schnorr-auth/v1:zkp-schnorr-auth:carol",
    },
    {
        "id": "dave-minimal-context",
        "seed": "dave-demo-seed",
        "r_hex": format(1, "x").zfill(64),
        "nonce_hex": "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a",
        "context": "d",
    },
    {
        "id": "erin-long-context",
        "seed": "erin-demo-seed",
        "r_hex": "0f0e0d0c0b0a09080706050403020100f0e0d0c0b0a090807060504030201000",
        "nonce_hex": "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff",
        "context": "zkp-schnorr-auth/v1:zkp-schnorr-auth:erin:" + "x" * 96,
    },
]


def build_vector(spec: dict[str, str]) -> dict[str, str]:
    seed = spec["seed"].encode("utf-8")
    private_key = schnorr.derive_private_key(seed)
    scalar = int(spec["r_hex"], 16)
    nonce = bytes.fromhex(spec["nonce_hex"])
    context = spec["context"]
    public_value = schnorr.public_key(private_key)
    proof = schnorr.create_proof(private_key, nonce, context, commitment_scalar=scalar)
    challenge_digest = schnorr.compute_challenge_digest(
        public_value, proof.commitment, nonce, context
    )
    outcome = schnorr.verify_proof(
        public_value, proof.commitment, proof.response, nonce, context
    )
    if not outcome.valid:
        raise SystemExit(f"generated vector {spec['id']} does not verify: {outcome.reason}")
    return {
        "id": spec["id"],
        "seed": spec["seed"],
        "commitment_scalar": group.encode_hex(scalar),
        "nonce": nonce.hex(),
        "context": context,
        "private_key": group.encode_hex(private_key),
        "public_key": group.encode_hex(public_value),
        "commitment": group.encode_hex(proof.commitment),
        "challenge": group.encode_hex(proof.challenge),
        "challenge_digest": challenge_digest.hex(),
        "response": group.encode_hex(proof.response),
        "proof_digest": schnorr.transcript_digest(
            public_value, proof.commitment, proof.response, nonce, context
        ),
    }


def main() -> int:
    document = {
        "protocol": "zkp-schnorr-auth/v1",
        "group": group.GROUP_ID,
        "generator_hex": group.encode_hex(group.G),
        "prime_hex": group.MODP14_HEX,
        "challenge_formula": (
            "int(SHA-256(be256(g) || be256(Y) || be256(R) || nonce32 || utf8(context))) mod q"
        ),
        "field_bytes": group.FIELD_BYTES,
        "nonce_bytes": schnorr.NONCE_BYTES,
        "vectors": [build_vector(spec) for spec in VECTOR_SPECS],
    }
    FIXTURE_PATH.parent.mkdir(parents=True, exist_ok=True)
    FIXTURE_PATH.write_text(
        json.dumps(document, indent=2, ensure_ascii=False, sort_keys=False) + "\n",
        encoding="utf-8",
    )
    print(f"wrote {len(document['vectors'])} vectors to {FIXTURE_PATH}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
