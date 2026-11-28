"""Public smoke tests for HPKE style sealing."""

from __future__ import annotations

import pytest

from hpkeseal import check_mode, open_, seal

MODE = {"name": "base"}
RECIPIENT = b"recipient-key-material"
INFO = b"deployment/v1"
AAD = b"header-context"


def test_psk_mode_requires_psk_material() -> None:
    with pytest.raises(ValueError):
        check_mode({"name": "psk"})


def test_nonce_changes_with_the_plaintext() -> None:
    first = seal(RECIPIENT, INFO, AAD, b"alpha", MODE)
    second = seal(RECIPIENT, INFO, AAD, b"beta", MODE)
    assert first["nonce"] != second["nonce"]


def test_aad_is_bound_to_the_seal() -> None:
    sealed = seal(RECIPIENT, INFO, AAD, b"payload", MODE)
    with pytest.raises(ValueError):
        open_(RECIPIENT, sealed["enc"], INFO, b"other-aad", sealed["ct"], MODE)


def test_info_changes_the_context() -> None:
    sealed = seal(RECIPIENT, INFO, AAD, b"payload", MODE)
    with pytest.raises(ValueError):
        open_(RECIPIENT, sealed["enc"], b"deployment/v2", AAD, sealed["ct"], MODE)


def test_authentication_failure_is_reported_uniformly() -> None:
    sealed = seal(RECIPIENT, INFO, AAD, b"payload", MODE)
    blob = bytearray.fromhex(sealed["ct"])
    blob[-1] ^= 0xFF
    with pytest.raises(ValueError) as excinfo:
        open_(RECIPIENT, sealed["enc"], INFO, AAD, blob.hex(), MODE)
    assert str(excinfo.value) == "authentication failed"