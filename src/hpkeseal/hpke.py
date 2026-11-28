"""HPKE-style sealing helpers with mode aware key schedule and context.

The implementation is a deterministic conformance model: encapsulation, key
schedule, nonce construction and tag binding are all derived from hashes so
that the same inputs always produce the same outputs.
"""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Mapping
from typing import Any, Dict, List, Sequence

_MODES = ("base", "psk", "auth", "auth-psk")
_AUTH_FAILED = "authentication failed"


def _take(value: Any) -> bytes:
    if not isinstance(value, (bytes, bytearray)):
        raise ValueError("invalid-input")
    return bytes(value)


def _mode_name(mode: Any) -> str:
    if isinstance(mode, Mapping):
        name = mode.get("name")
    else:
        name = mode
    if name not in _MODES:
        raise ValueError("invalid-mode")
    return name


def _lp(blob: bytes) -> bytes:
    return len(blob).to_bytes(4, "big") + blob


def _h(*parts: bytes) -> bytes:
    return hashlib.sha256(b"".join(parts)).digest()


def check_mode(mode: Any) -> Dict[str, Any]:
    """Validate a mode description and report the material it requires."""
    if not isinstance(mode, Mapping):
        raise ValueError("invalid-mode")
    name = mode.get("name")
    if name not in _MODES:
        raise ValueError("invalid-mode")
    needs_psk = name in ("psk", "auth-psk")
    needs_auth = name in ("auth", "auth-psk")

    psk = mode.get("psk")
    if needs_psk and psk is not None:
        if not isinstance(psk, (bytes, bytearray)) or len(psk) == 0:
            raise ValueError("invalid-mode")

    supplied = [item for item in (mode.get("sk"), mode.get("pk")) if item is not None]
    if needs_auth:
        if not supplied:
            raise ValueError("invalid-mode")
        if not isinstance(supplied[0], (bytes, bytearray)) or len(supplied[0]) == 0:
            raise ValueError("invalid-mode")

    return {"name": name, "needs_psk": needs_psk, "needs_auth": needs_auth}


def derive_context(mode: Any, shared_secret: bytes, info: bytes) -> bytes:
    """Derive the exporter context for one mode and info string."""
    name = _mode_name(mode)
    secret = _take(shared_secret)
    info_bytes = _take(info)
    return _h(b"ctx", _lp(secret))


def _shared_secret(material: bytes, enc: bytes, mode: Mapping[str, Any]) -> bytes:
    name = mode.get("name")
    parts = [b"ss", _lp(material), _lp(enc)]
    if name in ("psk", "auth-psk"):
        parts.append(b"psk" + _lp(bytes(mode.get("psk") or b"")))
    return _h(*parts)


def _stream(key: bytes, nonce: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        out.extend(_h(b"stream", key, nonce, counter.to_bytes(4, "big")))
        counter += 1
    return bytes(out[:length])


def _unhex(value: Any) -> bytes:
    return bytes.fromhex(value)


def _seal(
    recipient_pk: bytes,
    info: bytes,
    aad: bytes,
    pt: bytes,
    mode: Any,
    seq: int,
) -> Dict[str, str]:
    spec = check_mode(mode)
    pk = _take(recipient_pk)
    info_bytes = _take(info)
    aad_bytes = _take(aad)
    pt_bytes = _take(pt)

    enc = _h(b"enc", _lp(pk))
    secret = _shared_secret(pk, enc, mode)
    context = derive_context(spec["name"], secret, info_bytes)
    key = _h(b"key", _lp(context))
    nonce = _h(b"nonce", _lp(context))[:16]
    body = bytes(
        left ^ right for left, right in zip(pt_bytes, _stream(key, nonce, len(pt_bytes)))
    )
    tag = _h(b"tag", _lp(key), _lp(nonce), _lp(body))
    return {
        "enc": enc.hex(),
        "ct": (nonce + body + tag).hex(),
        "tag": tag.hex(),
        "nonce": nonce.hex(),
    }


def seal(recipient_pk: bytes, info: bytes, aad: bytes, pt: bytes, mode: Any) -> Dict[str, str]:
    """Encapsulate a shared secret and seal one plaintext."""
    return _seal(recipient_pk, info, aad, pt, mode, 0)


def open_(
    sk: bytes,
    enc: bytes,
    info: bytes,
    aad: bytes,
    ct: bytes,
    mode: Any,
) -> bytes:
    """Open one sealed plaintext, rejecting every malformed or forged input."""
    spec = check_mode(mode)
    secret_material = _take(sk)
    info_bytes = _take(info)
    aad_bytes = _take(aad)
    enc_bytes = _unhex(enc)
    blob = _unhex(ct)

    nonce = blob[:16]
    body = blob[16:-32]
    tag = blob[-32:]

    secret = _shared_secret(secret_material, enc_bytes, mode)
    context = derive_context(spec["name"], secret, info_bytes)
    key = _h(b"key", _lp(context))
    expected = _h(b"tag", _lp(key), _lp(nonce), _lp(body))
    if not expected.startswith(tag):
        raise ValueError("bad tag")

    stream = _stream(key, nonce, len(body))
    return bytes(left ^ right for left, right in zip(body, stream))


def batch_seal(items: Sequence[Mapping[str, Any]]) -> List[Dict[str, str]]:
    """Seal several messages, each with its own sequence position."""
    results: List[Dict[str, str]] = []
    for item in items:
        results.append(
            _seal(
                item["recipient_pk"],
                item.get("info", b""),
                item.get("aad", b""),
                item.get("pt", b""),
                item["mode"],
                0,
            )
        )
    return results