"""Offline tests for the Bitcoin and Ethereum scanners and the fleet estimate."""

from qubnet import (keccak256, address_type, classify_btc, classify_eth,
                    is_valid_address, distributed_estimate)
from qubnet.btc import decode_segwit
from qubnet.eth import to_checksum, is_delegation


def test_keccak256_known_vectors():
    assert keccak256(b"").hex() == (
        "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
    assert keccak256(b"abc").hex() == (
        "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45")


def test_btc_address_types():
    assert address_type("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa") == "P2PKH"
    assert address_type("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy") == "P2SH"
    assert address_type("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4") == "P2WPKH"
    assert address_type(
        "bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3") == "P2WSH"
    assert address_type(
        "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr") == "P2TR"


def test_btc_bad_checksum_rejected():
    assert address_type("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5") is None
    assert address_type("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb") is None
    assert decode_segwit("not-an-address") is None


def test_btc_exposure_rules():
    tr = "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr"
    wpkh = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
    assert classify_btc(tr, 1000, False).exposure == "EXPOSED_AT_REST"
    assert classify_btc(wpkh, 1000, False).exposure == "HASHED_ON_SPEND_RISK"
    assert classify_btc(wpkh, 1000, True).exposure == "EXPOSED_AT_REST"
    assert classify_btc(wpkh, 0, False).exposure == "HASHED_EMPTY"
    assert classify_btc(wpkh, 0, True).exposure == "EXPOSED_EMPTY"
    assert classify_btc("garbage", 5).exposure == "INVALID"
    assert classify_btc("04ab", 5, script_type="P2PK").exposure == "EXPOSED_AT_REST"


def test_eth_checksum():
    for a in ("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
              "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
              "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
              "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb"):
        assert to_checksum(a.lower()) == a
        assert is_valid_address(a)
    assert not is_valid_address("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAeD")  # bad case
    assert not is_valid_address("0x1234")


def test_eth_exposure_rules():
    a = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"
    assert classify_eth(a, 10**18, nonce=3).exposure == "EXPOSED_AT_REST"
    assert classify_eth(a, 10**18, nonce=0).exposure == "HASHED_ON_SPEND_RISK"
    assert classify_eth(a, 0, nonce=3).exposure == "EXPOSED_EMPTY"
    assert classify_eth(a, 10**18, nonce=1, is_contract=True).exposure == "NO_KEY"
    assert classify_eth("0xzz", 1).exposure == "INVALID"


def test_eip7702_delegation_is_not_a_contract():
    assert is_delegation("0xef0100" + "11" * 20)
    assert not is_delegation("0x6080604052")


def test_fleet_estimate_fields():
    d = distributed_estimate()
    assert d["curve_estimated"] == "secp256k1"
    assert d["machines_quantum_networked"] == 13
    assert d["machines_classically_networked"] == 37
    assert "solana (ed25519)" in d["not_estimated_for"]
    assert "solana" not in d["blocks_per_recovery"]
    assert "no separate Ed25519" in d["qualitative_ed25519_context"]


def test_shor_demo_rejects_unsupported_parameters_before_optional_imports():
    import pytest
    from qubnet import shor_demo

    for kwargs, message in (
        ({"N": 21}, "supports only N=15"),
        ({"a": 3}, "supports bases"),
        ({"shots": 0}, "positive integer"),
        ({"shots": True}, "positive integer"),
        ({"backend": "other"}, "backend must"),
    ):
        with pytest.raises(ValueError, match=message):
            shor_demo(**kwargs)
