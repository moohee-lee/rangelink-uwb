"""Executable, fail-closed reference oracle for the RangeLink v2 protocols.

The package reads :mod:`protocol.contract.json` at runtime.  It is deliberately
small and is intended for conformance tests, not as an optimized product
implementation.
"""

from .errors import (
    ConflictError,
    CryptoError,
    DecodeError,
    ExpiredError,
    OutOfOrderError,
    ProtocolError,
    ReplayError,
    ValidationError,
)

__all__ = [
    "ConflictError",
    "CryptoError",
    "DecodeError",
    "ExpiredError",
    "OutOfOrderError",
    "ProtocolError",
    "ReplayError",
    "ValidationError",
]
