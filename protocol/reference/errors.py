"""Typed failures shared by the reference codecs."""


class ProtocolError(ValueError):
    """Base class for malformed or policy-invalid protocol input."""


class DecodeError(ProtocolError):
    """The wire representation is malformed or non-canonical."""


class ValidationError(ProtocolError):
    """A decoded value violates the authoritative schema."""


class CryptoError(ProtocolError):
    """Authentication, signature, key, or transcript validation failed."""


class ReplayError(ProtocolError):
    """A record replays an already-consumed sequence or identifier."""


class OutOfOrderError(ProtocolError):
    """A record is not the exact next unseen sequence."""


class ConflictError(ProtocolError):
    """An idempotency key or nonce was reused with different content."""


class ExpiredError(ProtocolError):
    """A message, offer, channel, or reassembly deadline has elapsed."""
