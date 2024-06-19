"""Group parameters and canonical element encoding."""

from __future__ import annotations

import pytest

from zkp_auth.crypto import group


def test_group_constants_are_consistent() -> None:
    assert group.validate_group() is True
    assert group.P.bit_length() == 2048
    assert group.Q == (group.P - 1) // 2
    assert group.P % 8 == 7
    assert pow(group.G, group.Q, group.P) == 1
    assert pow(group.G, 2, group.P) != 1


def test_generator_belongs_to_prime_order_subgroup() -> None:
    assert group.is_group_element(group.G)
    assert group.is_group_element(pow(group.G, 12345, group.P))
    assert not group.is_group_element(1)
    assert not group.is_group_element(group.P - 1)
    assert not group.is_group_element(0)
    assert not group.is_group_element(group.P)


def test_non_residue_is_rejected() -> None:
    candidate = next(
        value for value in range(3, 100) if pow(value, group.Q, group.P) != 1
    )
    assert not group.is_group_element(candidate)


def test_fixed_width_encoding_roundtrip() -> None:
    encoded = group.encode_int(1)
    assert len(encoded) == 256
    assert encoded == b"\x00" * 255 + b"\x01"
    assert group.decode_int(encoded) == 1
    sample = pow(group.G, 42, group.P)
    assert group.decode_int(group.encode_int(sample)) == sample


def test_encode_int_rejects_out_of_range_values() -> None:
    with pytest.raises(group.GroupEncodingError):
        group.encode_int(-1)
    with pytest.raises(group.GroupEncodingError):
        group.encode_int(1 << 2048)
    with pytest.raises(group.GroupEncodingError):
        group.encode_int(True)  # type: ignore[arg-type]
    with pytest.raises(group.GroupEncodingError):
        group.decode_int(b"\x00" * 31)


def test_hex_decoding_is_strict() -> None:
    valid = group.encode_hex(group.G)
    assert len(valid) == 512
    assert group.decode_hex(valid) == group.G
    with pytest.raises(group.GroupEncodingError):
        group.decode_hex(valid[:-1])
    with pytest.raises(group.GroupEncodingError):
        group.decode_hex(valid[:-1] + "g")
    with pytest.raises(group.GroupEncodingError):
        group.decode_hex(" " + valid[1:])
    with pytest.raises(group.GroupEncodingError):
        group.decode_hex("0x" + valid[2:])


def test_group_parameters_are_self_describing() -> None:
    params = group.group_parameters()
    assert params["id"] == "rfc3526-group14-2048"
    assert params["bits"] == 2048
    assert params["field_bytes"] == 256
    assert int(params["p"], 16) == group.P  # type: ignore[arg-type]
    assert int(params["q"], 16) == group.Q  # type: ignore[arg-type]
    assert int(params["g"], 16) == group.G  # type: ignore[arg-type]
    assert params["hash"] == "SHA-256"
    assert len(str(params["p"])) == 512
