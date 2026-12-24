"""Deterministic RFC 8949 CBOR subset and v2 body-schema enforcement."""

from __future__ import annotations

import unicodedata
from dataclasses import dataclass
from typing import Any, Iterable

from .contract import v2
from .errors import DecodeError, ValidationError


MAX_CBOR_BYTES = 65_536
MAX_DEPTH = 24
MAX_CONTAINER_ITEMS = 4_096


def _head(major: int, value: int) -> bytes:
    if type(value) is not int or value < 0 or value > 0xFFFFFFFFFFFFFFFF:
        raise ValidationError("CBOR integer/length is outside u64")
    prefix = major << 5
    if value < 24:
        return bytes((prefix | value,))
    if value <= 0xFF:
        return bytes((prefix | 24, value))
    if value <= 0xFFFF:
        return bytes((prefix | 25,)) + value.to_bytes(2, "big")
    if value <= 0xFFFFFFFF:
        return bytes((prefix | 26,)) + value.to_bytes(4, "big")
    return bytes((prefix | 27,)) + value.to_bytes(8, "big")


def encode(value: Any, *, _depth: int = 0) -> bytes:
    """Encode the supported subset using RFC 8949 deterministic ordering."""
    if _depth > MAX_DEPTH:
        raise ValidationError("CBOR nesting exceeds reference limit")
    if value is None:
        return b"\xf6"
    if value is False:
        return b"\xf4"
    if value is True:
        return b"\xf5"
    if type(value) is int:
        if value >= 0:
            return _head(0, value)
        encoded = -1 - value
        return _head(1, encoded)
    if isinstance(value, bytes):
        return _head(2, len(value)) + value
    if isinstance(value, str):
        if unicodedata.normalize("NFC", value) != value:
            raise ValidationError("CBOR text must already be NFC")
        try:
            encoded = value.encode("utf-8", "strict")
        except UnicodeEncodeError as error:
            raise ValidationError("CBOR text is not valid Unicode") from error
        return _head(3, len(encoded)) + encoded
    if isinstance(value, (list, tuple)):
        if len(value) > MAX_CONTAINER_ITEMS:
            raise ValidationError("CBOR array exceeds item limit")
        return _head(4, len(value)) + b"".join(encode(item, _depth=_depth + 1) for item in value)
    if isinstance(value, dict):
        if len(value) > MAX_CONTAINER_ITEMS:
            raise ValidationError("CBOR map exceeds item limit")
        encoded_items: list[tuple[bytes, bytes]] = []
        for key, item in value.items():
            encoded_key = encode(key, _depth=_depth + 1)
            encoded_items.append((encoded_key, encode(item, _depth=_depth + 1)))
        encoded_items.sort(key=lambda pair: (len(pair[0]), pair[0]))
        if any(encoded_items[index - 1][0] == encoded_items[index][0]
               for index in range(1, len(encoded_items))):
            raise ValidationError("CBOR map contains duplicate canonical keys")
        return _head(5, len(encoded_items)) + b"".join(
            key + item for key, item in encoded_items
        )
    raise ValidationError(f"unsupported CBOR value type: {type(value).__name__}")


@dataclass
class _Reader:
    data: bytes
    offset: int = 0
    decoded_items: int = 0

    def take(self, size: int) -> bytes:
        if size < 0 or self.offset + size > len(self.data):
            raise DecodeError("truncated CBOR value")
        result = self.data[self.offset:self.offset + size]
        self.offset += size
        return result

    def argument(self, additional: int) -> int:
        if additional < 24:
            return additional
        sizes = {24: 1, 25: 2, 26: 4, 27: 8}
        if additional not in sizes:
            raise DecodeError("indefinite/reserved CBOR additional information is forbidden")
        value = int.from_bytes(self.take(sizes[additional]), "big")
        lower_bounds = {24: 24, 25: 0x100, 26: 0x10000, 27: 0x100000000}
        if value < lower_bounds[additional]:
            raise DecodeError("CBOR integer/length is not shortest-form")
        return value

    def value(self, depth: int = 0) -> Any:
        if depth > MAX_DEPTH:
            raise DecodeError("CBOR nesting exceeds reference limit")
        self.decoded_items += 1
        if self.decoded_items > MAX_CONTAINER_ITEMS:
            raise DecodeError("CBOR decoded-item limit exceeded")
        initial = self.take(1)[0]
        major, additional = initial >> 5, initial & 0x1F
        if major in (0, 1):
            argument = self.argument(additional)
            return argument if major == 0 else -1 - argument
        if major in (2, 3):
            size = self.argument(additional)
            raw = self.take(size)
            if major == 2:
                return raw
            try:
                text = raw.decode("utf-8", "strict")
            except UnicodeDecodeError as error:
                raise DecodeError("CBOR text is not valid UTF-8") from error
            if unicodedata.normalize("NFC", text) != text:
                raise DecodeError("CBOR text is not NFC")
            return text
        if major == 4:
            size = self.argument(additional)
            if size > MAX_CONTAINER_ITEMS:
                raise DecodeError("CBOR array exceeds item limit")
            return [self.value(depth + 1) for _ in range(size)]
        if major == 5:
            size = self.argument(additional)
            if size > MAX_CONTAINER_ITEMS:
                raise DecodeError("CBOR map exceeds item limit")
            result: dict[Any, Any] = {}
            prior_sort_key: tuple[int, bytes] | None = None
            for _ in range(size):
                key_start = self.offset
                key = self.value(depth + 1)
                key_bytes = self.data[key_start:self.offset]
                sort_key = (len(key_bytes), key_bytes)
                if prior_sort_key is not None and sort_key <= prior_sort_key:
                    raise DecodeError("CBOR map keys are duplicate or non-deterministically ordered")
                prior_sort_key = sort_key
                try:
                    if key in result:
                        raise DecodeError("CBOR map contains a duplicate key")
                    result[key] = self.value(depth + 1)
                except TypeError as error:
                    raise DecodeError("CBOR map key is not hashable") from error
            return result
        if major == 7:
            if additional == 20:
                return False
            if additional == 21:
                return True
            if additional == 22:
                return None
            raise DecodeError("CBOR floats/simple values are outside the protocol subset")
        raise DecodeError("CBOR tags are outside the protocol subset")


def decode(data: bytes) -> Any:
    if not isinstance(data, bytes):
        raise TypeError("CBOR input must be bytes")
    if len(data) > MAX_CBOR_BYTES:
        raise DecodeError("CBOR input exceeds reference limit")
    reader = _Reader(data)
    result = reader.value()
    if reader.offset != len(data):
        raise DecodeError("trailing bytes after CBOR value")
    return result


def _forbidden_alias_scalar(value: int) -> bool:
    return (
        0x0000 <= value <= 0x001F
        or 0x007F <= value <= 0x009F
        or value == 0x061C
        or 0x200E <= value <= 0x200F
        or 0x2028 <= value <= 0x202E
        or 0x2066 <= value <= 0x2069
        or 0xFDD0 <= value <= 0xFDEF
        or value & 0xFFFF in (0xFFFE, 0xFFFF)
    )


def validate_alias(value: Any) -> str:
    limits = v2()["limits"]["alias"]
    if not isinstance(value, str):
        raise ValidationError("alias must be text")
    if unicodedata.normalize("NFC", value) != value:
        raise ValidationError("alias must already be NFC")
    if not limits["min_unicode_scalars"] <= len(value) <= limits["max_unicode_scalars"]:
        raise ValidationError("alias scalar count is outside bounds")
    try:
        utf8 = value.encode("utf-8", "strict")
    except UnicodeEncodeError as error:
        raise ValidationError("alias contains an invalid surrogate") from error
    if len(utf8) > limits["max_utf8_bytes"]:
        raise ValidationError("alias UTF-8 length exceeds bound")
    if value[0].isspace() or value[-1].isspace():
        raise ValidationError("alias has leading/trailing Unicode whitespace")
    if any(_forbidden_alias_scalar(ord(character)) for character in value):
        raise ValidationError("alias contains a forbidden scalar")
    return value


def normalize_alias(value: str) -> str:
    normalized = unicodedata.normalize("NFC", value)
    return validate_alias(normalized)


class SchemaCodec:
    """Translate named Python fields to/from canonical integer-key CBOR maps."""

    def __init__(self) -> None:
        protocol = v2()
        self.schemas = protocol["ble"]["body_schemas"]
        self.capability_schema = protocol["ble"]["capability_map_schema"]
        self.registration_states = protocol["registration"]["states"]
        self.errors = protocol["errors"]

    def _enum_values(self, reference: str) -> set[int]:
        if reference == "v2.registration.states":
            return set(self.registration_states.values())
        if reference == "v2.errors":
            return set(self.errors.values())
        raise ValidationError(f"unknown enum reference {reference}")

    @staticmethod
    def _bounded_integer(value: Any, *, signed: bool, bits: int, name: str) -> int:
        if type(value) is not int:
            raise ValidationError(f"{name} must be an integer")
        if signed:
            minimum, maximum = -(1 << (bits - 1)), (1 << (bits - 1)) - 1
        else:
            minimum, maximum = 0, (1 << bits) - 1
        if not minimum <= value <= maximum:
            raise ValidationError(f"{name} is outside {bits}-bit bounds")
        return value

    def _validate_field(self, field: dict[str, Any], value: Any) -> Any:
        name = field["name"]
        kind = field["type"]
        if kind.startswith("nullable_") and value is None:
            return None
        base_kind = kind.removeprefix("nullable_")
        if base_kind == "bytes":
            if not isinstance(value, bytes):
                raise ValidationError(f"{name} must be bytes")
            if "size_bytes" in field and len(value) != field["size_bytes"]:
                raise ValidationError(f"{name} must be exactly {field['size_bytes']} bytes")
            if "max_bytes" in field and len(value) > field["max_bytes"]:
                raise ValidationError(f"{name} exceeds {field['max_bytes']} bytes")
            result = value
        elif base_kind == "opaque_uwb_address":
            if not isinstance(value, bytes) or len(value) not in field["allowed_sizes_bytes"]:
                raise ValidationError(f"{name} must be an opaque 2- or 8-byte address")
            result = value
        elif base_kind == "boolean":
            if type(value) is not bool:
                raise ValidationError(f"{name} must be boolean")
            result = value
        elif base_kind == "uint":
            result = self._bounded_integer(value, signed=False, bits=field.get("bits", 64), name=name)
        elif base_kind == "int":
            result = self._bounded_integer(value, signed=True, bits=field.get("bits", 64), name=name)
        elif base_kind == "enum":
            result = self._bounded_integer(value, signed=False, bits=16, name=name)
            if result not in self._enum_values(field["enum_ref"]):
                raise ValidationError(f"{name} is outside its enum")
        elif base_kind in ("text", "semantic_fira_profile", "semantic_fira_configuration"):
            if not isinstance(value, str) or unicodedata.normalize("NFC", value) != value:
                raise ValidationError(f"{name} must be NFC text")
            try:
                utf8 = value.encode("utf-8", "strict")
            except UnicodeEncodeError as error:
                raise ValidationError(f"{name} contains invalid Unicode") from error
            if len(utf8) > field.get("max_utf8_bytes", MAX_CBOR_BYTES):
                raise ValidationError(f"{name} exceeds its UTF-8 bound")
            if field.get("constraint_ref") == "v2.limits.alias":
                validate_alias(value)
            result = value
        elif base_kind == "version_pair":
            if not isinstance(value, (list, tuple)) or len(value) != 2:
                raise ValidationError(f"{name} must be [major, minor]")
            result = [
                self._bounded_integer(item, signed=False, bits=8, name=name)
                for item in value
            ]
        elif base_kind == "array_version_pair":
            if not isinstance(value, (list, tuple)):
                raise ValidationError(f"{name} must be an array")
            result = [self._validate_field({"name": name, "type": "version_pair"}, item)
                      for item in value]
            self._validate_array_size(field, result)
        elif base_kind == "array_uint":
            if not isinstance(value, (list, tuple)):
                raise ValidationError(f"{name} must be an array")
            bits = field.get("item_bits", 64)
            result = [self._bounded_integer(item, signed=False, bits=bits, name=name) for item in value]
            self._validate_array_size(field, result)
            if "allowed_values" in field and any(item not in field["allowed_values"] for item in result):
                raise ValidationError(f"{name} contains an unsupported value")
            if "minimum_item" in field and any(item < field["minimum_item"] for item in result):
                raise ValidationError(f"{name} contains a value below its minimum")
            if field.get("unique_items") and len(set(result)) != len(result):
                raise ValidationError(f"{name} contains duplicate values")
        elif base_kind == "array_bytes":
            if not isinstance(value, (list, tuple)) or not all(isinstance(item, bytes) for item in value):
                raise ValidationError(f"{name} must be an array of byte strings")
            result = list(value)
            self._validate_array_size(field, result)
            if any(len(item) > field.get("max_item_bytes", MAX_CBOR_BYTES) for item in result):
                raise ValidationError(f"{name} contains an oversized item")
        elif base_kind == "capability_map":
            result = self._named_to_wire(self.capability_schema["fields"], value, set())
        else:
            raise ValidationError(f"unsupported schema type {kind}")
        if "const" in field and result != field["const"]:
            raise ValidationError(f"{name} must equal its protocol constant")
        return result

    @staticmethod
    def _validate_array_size(field: dict[str, Any], value: list[Any]) -> None:
        if len(value) < field.get("min_items", 0) or len(value) > field.get("max_items", MAX_CONTAINER_ITEMS):
            raise ValidationError(f"{field['name']} array length is outside bounds")

    def _named_to_wire(
        self,
        fields: list[dict[str, Any]],
        values: Any,
        allow_omitted: set[str],
    ) -> dict[int, Any]:
        if not isinstance(values, dict) or not all(isinstance(key, str) for key in values):
            raise ValidationError("schema value must be a string-keyed mapping")
        definitions = {field["name"]: field for field in fields}
        unknown = set(values) - set(definitions)
        if unknown:
            raise ValidationError(f"unknown schema fields: {sorted(unknown)}")
        missing = {
            field["name"] for field in fields
            if field["required"] and field["name"] not in values and field["name"] not in allow_omitted
        }
        if missing:
            raise ValidationError(f"missing required schema fields: {sorted(missing)}")
        result: dict[int, Any] = {}
        for field in fields:
            if field["name"] in values:
                result[field["key"]] = self._validate_field(field, values[field["name"]])
        if fields is self.capability_schema["fields"]:
            self._validate_capability_semantics(result)
        return result

    @staticmethod
    def _validate_capability_semantics(values: dict[int, Any]) -> None:
        uwb = values[0]
        provisioned_sts = values[1]
        if not uwb:
            if provisioned_sts or values[7] or any(values[key] for key in range(2, 7)):
                raise ValidationError("unsupported UWB capabilities must be empty")
            return
        if provisioned_sts and (
            not values[2] or 4 not in values[3] or
            not ({5, 9} & set(values[4])) or 2 not in values[6]
        ):
            raise ValidationError("Provisioned STS capabilities cannot use the production profile")

    def _wire_to_named(self, fields: list[dict[str, Any]], values: Any) -> dict[str, Any]:
        if not isinstance(values, dict) or not all(type(key) is int and key >= 0 for key in values):
            raise ValidationError("wire body must be a map with unsigned integer keys")
        definitions = {field["key"]: field for field in fields}
        unknown = set(values) - set(definitions)
        if unknown:
            raise ValidationError(f"unknown CBOR schema keys: {sorted(unknown)}")
        missing = {field["key"] for field in fields if field["required"] and field["key"] not in values}
        if missing:
            raise ValidationError(f"missing required CBOR schema keys: {sorted(missing)}")
        result: dict[str, Any] = {}
        for key, value in values.items():
            field = definitions[key]
            if field["type"] == "capability_map":
                validated = self._wire_to_named(self.capability_schema["fields"], value)
            else:
                validated = self._validate_field(field, value)
            result[field["name"]] = validated
        if fields is self.capability_schema["fields"]:
            self._validate_capability_semantics(values)
        return result

    def encode_body(
        self,
        message_name: str,
        values: dict[str, Any],
        *,
        omit_required: Iterable[str] = (),
    ) -> bytes:
        if message_name not in self.schemas:
            raise ValidationError(f"unknown BLE message schema {message_name}")
        omitted = set(omit_required)
        body = self._named_to_wire(self.schemas[message_name]["fields"], values, omitted)
        return encode(body)

    def decode_body(self, message_name: str, data: bytes) -> dict[str, Any]:
        if message_name not in self.schemas:
            raise ValidationError(f"unknown BLE message schema {message_name}")
        return self._wire_to_named(self.schemas[message_name]["fields"], decode(data))

    def encode_capabilities(self, values: dict[str, Any]) -> bytes:
        return encode(self._named_to_wire(self.capability_schema["fields"], values, set()))


SCHEMA = SchemaCodec()
