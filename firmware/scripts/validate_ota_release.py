#!/usr/bin/env python3
"""Validate every byte and binding in a RangeLink OTA release bundle."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from ota_release_common import (
    FactoryDryRunError,
    OtaReleaseError,
    locate_tool,
    validate_release_directory,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Offline validation only; this command never contacts or mutates hardware."
    )
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--secure-boot-public-key", type=Path, required=True)
    parser.add_argument("--ota-public-key", type=Path, required=True)
    parser.add_argument(
        "--trusted-builder-authority-public-key", type=Path, required=True
    )
    parser.add_argument("--espsecure", type=Path)
    args = parser.parse_args(argv)
    try:
        espsecure = locate_tool("espsecure", args.espsecure)
        record = validate_release_directory(
            args.bundle,
            args.secure_boot_public_key,
            args.ota_public_key,
            espsecure,
            trusted_builder_authority_public_key_path=(
                args.trusted_builder_authority_public_key
            ),
        )
        image = record["image"]
        target = record["targetPartition"]
        print(
            "OTA release validation: PASS "
            f"(class={record['releaseClass']}, slot={target['name']}, "
            f"bytes={image['size']}, sha256={image['sha256']}; "
            "no hardware mutation)"
        )
        return 0
    except (OtaReleaseError, FactoryDryRunError, OSError) as error:
        print(f"OTA release validation failed: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
