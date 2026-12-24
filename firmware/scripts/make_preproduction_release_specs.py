#!/usr/bin/env python3
"""Emit isolated PREPRODUCTION role-1/2/3 OTA release specifications.

The production build and flash-layout gates consume a canonical
`ota-release-spec-v2` document per role. A real release spec carries both the
production product CA trust anchor and a distinct factory-identity authority,
so it can only be produced inside the approved signing environment.

This helper exists for the local verification path only. It mints an ephemeral
self-signed product CA in memory, writes the three role specs, and discards the
private key, which is never serialized. The resulting evidence is therefore
`preproduction` and must not be presented as production signing evidence:

  * it does not prove the production CA/HSM chain,
  * it does not sign an image, change eFuses, or touch a board, and
  * it cannot raise a secure-version or anti-rollback floor.

Usage:
    make_preproduction_release_specs.py --output-dir DIR --acknowledge-preproduction
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from product_trust_anchor import (
    factory_identity_authority_from_public_key,
    product_trust_anchor_from_der,
)

PRODUCT_ID_HEX = "524c320045535033325752564457334b"

# Frozen per-role constants. These mirror the `oneOf` branches of
# contracts/ota-release-spec-v2.schema.json; they are not tunable here, so this
# helper cannot mint a spec for a role/ABI combination the contract rejects.
ROLES: dict[int, dict[str, object]] = {
    1: {
        "environment": "rangelink_production",
        "imageRole": 1,
        "writerSchema": 4,
        "readableSchemaMask": 0x18,
        "targetPartition": "ota_0",
        "softwareVersion": 7,
        "filename": "preproduction-role1-release-spec.json",
    },
    2: {
        "environment": "rangelink_production_rescue",
        "imageRole": 2,
        "writerSchema": 4,
        "readableSchemaMask": 0x38,
        "targetPartition": "ota_1",
        "softwareVersion": 9,
        "filename": "preproduction-role2-release-spec.json",
    },
    3: {
        "environment": "rangelink_production_v5",
        "imageRole": 3,
        "writerSchema": 5,
        "readableSchemaMask": 0x30,
        "targetPartition": "ota_0",
        "softwareVersion": 10,
        "filename": "preproduction-role3-release-spec.json",
    },
}


def _ephemeral_product_trust_anchor() -> dict[str, object]:
    """Build a throwaway product CA and return its canonical anchor record."""
    private_key = ec.generate_private_key(ec.SECP256R1())
    public_key = private_key.public_key()
    name = x509.Name(
        [
            x509.NameAttribute(
                NameOID.COMMON_NAME, "RangeLink preproduction product root"
            )
        ]
    )
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(public_key)
        .serial_number(1)
        .not_valid_before(datetime(2025, 1, 1, tzinfo=UTC))
        .not_valid_after(datetime(2035, 1, 1, tzinfo=UTC))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=None,
                decipher_only=None,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(public_key),
            critical=False,
        )
        .sign(private_key, hashes.SHA256())
    )
    anchor = product_trust_anchor_from_der(
        certificate.public_bytes(serialization.Encoding.DER)
    )
    # The signing key stays in this process only; nothing writes it out.
    del private_key
    return anchor.record()


def _ephemeral_factory_identity_authority() -> dict[str, object]:
    """Mint a separate throwaway FIB authority and discard its private key."""
    private_key = ec.generate_private_key(ec.SECP256R1())
    authority = factory_identity_authority_from_public_key(
        private_key.public_key()
    )
    del private_key
    return authority.record()


def _spec(
    role: int,
    anchor: dict[str, object],
    factory_identity_authority: dict[str, object],
    secure_version: int,
) -> dict[str, object]:
    values = ROLES[role]
    return {
        "schema": 2,
        "environment": values["environment"],
        "productIdHex": PRODUCT_ID_HEX,
        "imageRole": values["imageRole"],
        "readerAbi": 5,
        "writerSchema": values["writerSchema"],
        "readableSchemaMask": values["readableSchemaMask"],
        "journalAbi": 1,
        "authorityAbi": 1,
        "featureMask": 0,
        "softwareVersion": values["softwareVersion"],
        "factoryIdentityAuthority": factory_identity_authority,
        "productTrustAnchor": anchor,
        # The canonical parser requires these to be equal: a preproduction spec
        # must never request an anti-rollback floor increase.
        "sourceSecureVersion": secure_version,
        "secureVersion": secure_version,
        "targetPartition": values["targetPartition"],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument(
        "--secure-version",
        type=int,
        default=1,
        help="sourceSecureVersion == secureVersion for all three roles (1..32)",
    )
    parser.add_argument(
        "--acknowledge-preproduction",
        action="store_true",
        help="required; confirms the output is not production signing evidence",
    )
    args = parser.parse_args(argv)

    if not args.acknowledge_preproduction:
        print(
            "refusing to emit release specs without --acknowledge-preproduction",
            file=sys.stderr,
        )
        return 2
    if not 1 <= args.secure_version <= 32:
        print("--secure-version must be within 1..32", file=sys.stderr)
        return 2

    args.output_dir.mkdir(parents=True, exist_ok=True)
    anchor = _ephemeral_product_trust_anchor()
    factory_identity_authority = _ephemeral_factory_identity_authority()
    written: list[Path] = []
    for role in sorted(ROLES):
        document = _spec(
            role, anchor, factory_identity_authority, args.secure_version
        )
        path = args.output_dir / str(ROLES[role]["filename"])
        # Canonical JSON bytes: sorted keys, no insignificant whitespace, and a
        # trailing newline so the file is a well-formed text artifact.
        path.write_text(
            json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n",
            encoding="utf-8",
        )
        path.chmod(0o600)
        written.append(path)

    print(
        "preproduction release specs: PASS "
        f"({', '.join(path.name for path in written)}; "
        "evidenceClass=preproduction; ephemeral CA/FIB keys discarded; "
        "no board mutation)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
