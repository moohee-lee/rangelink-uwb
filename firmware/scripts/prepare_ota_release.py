#!/usr/bin/env python3
"""Create or stage-sign a RangeLink OTA manifest v2 release artifact."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from ota_release_common import (
    FactoryDryRunError,
    OtaReleaseError,
    create_manifest_tbs_request,
    create_release_bundle,
    locate_tool,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Build a slot-specific RangeLink OTA v2 package. The command never "
            "writes a board, changes eFuses, or creates production keys."
        )
    )
    parser.add_argument("--espsecure", type=Path)
    subparsers = parser.add_subparsers(dest="command", required=True)

    request = subparsers.add_parser(
        "manifest-request",
        help="validate an externally Secure-Boot-signed image and emit exact 128-byte TBS",
    )
    request.add_argument("--release-spec", type=Path, required=True)
    request.add_argument(
        "--build-evidence",
        type=Path,
        required=True,
        help="canonical production-build-contract.json for the exact unsigned build",
    )
    request.add_argument(
        "--trusted-builder-attestation", type=Path, required=True
    )
    request.add_argument(
        "--trusted-builder-authority-public-key", type=Path, required=True
    )
    request.add_argument(
        "--trusted-builder-authority-policy", type=Path, required=True
    )
    request.add_argument("--signed-image", type=Path, required=True)
    request.add_argument("--secure-boot-public-key", type=Path, required=True)
    request.add_argument("--ota-public-key", type=Path, required=True)
    request.add_argument("--output", type=Path, required=True)

    package = subparsers.add_parser(
        "package", help="create and self-validate an atomic release bundle"
    )
    package.add_argument("--release-spec", type=Path, required=True)
    package.add_argument(
        "--build-evidence",
        type=Path,
        required=True,
        help="canonical production-build-contract.json for the exact unsigned build",
    )
    package.add_argument(
        "--trusted-builder-attestation", type=Path, required=True
    )
    package.add_argument(
        "--trusted-builder-authority-public-key", type=Path, required=True
    )
    package.add_argument(
        "--trusted-builder-authority-policy", type=Path, required=True
    )
    package.add_argument("--secure-boot-public-key", type=Path, required=True)
    package.add_argument("--ota-public-key", type=Path, required=True)
    package.add_argument("--output", type=Path, required=True)
    package.add_argument("--signed-image", type=Path, required=True)
    package.add_argument("--manifest-signature", type=Path, required=True)
    package.add_argument(
        "--release-attestation-signature", type=Path, required=True
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        espsecure = locate_tool("espsecure", args.espsecure)
        if args.command == "manifest-request":
            output = create_manifest_tbs_request(
                release_spec_path=args.release_spec,
                build_evidence_path=args.build_evidence,
                trusted_builder_attestation_path=args.trusted_builder_attestation,
                trusted_builder_authority_public_key_path=(
                    args.trusted_builder_authority_public_key
                ),
                trusted_builder_authority_policy_path=(
                    args.trusted_builder_authority_policy
                ),
                signed_image_path=args.signed_image,
                secure_boot_public_path=args.secure_boot_public_key,
                ota_public_path=args.ota_public_key,
                output_path=args.output,
                espsecure=espsecure,
            )
            print(
                f"OTA signing request bundle: PASS ({output}; manifest TBS + evidence-bound attestation TBS; no hardware mutation)"
            )
            return 0
        output = create_release_bundle(
            release_spec_path=args.release_spec,
            build_evidence_path=args.build_evidence,
            trusted_builder_attestation_path=args.trusted_builder_attestation,
            trusted_builder_authority_public_key_path=(
                args.trusted_builder_authority_public_key
            ),
            trusted_builder_authority_policy_path=(
                args.trusted_builder_authority_policy
            ),
            output_path=args.output,
            secure_boot_public_path=args.secure_boot_public_key,
            ota_public_path=args.ota_public_key,
            espsecure=espsecure,
            signed_image_path=args.signed_image,
            manifest_signature_path=args.manifest_signature,
            release_attestation_signature_path=args.release_attestation_signature,
        )
        print(f"OTA release package: PASS ({output}; no hardware mutation)")
        return 0
    except (OtaReleaseError, FactoryDryRunError, OSError) as error:
        print(f"OTA release preparation failed: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
