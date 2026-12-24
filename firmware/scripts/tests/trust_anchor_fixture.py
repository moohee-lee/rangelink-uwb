from __future__ import annotations

from datetime import UTC, datetime

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from product_trust_anchor import (
    FactoryIdentityAuthority,
    ProductTrustAnchor,
    factory_identity_authority_from_public_key,
    product_trust_anchor_from_der,
)


def make_test_product_trust_anchor() -> ProductTrustAnchor:
    private_key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "RangeLink test product root")]
    )
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(private_key.public_key())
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
            x509.SubjectKeyIdentifier.from_public_key(private_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(
                private_key.public_key()
            ),
            critical=False,
        )
        .sign(private_key, hashes.SHA256())
    )
    return product_trust_anchor_from_der(
        certificate.public_bytes(serialization.Encoding.DER)
    )


TEST_PRODUCT_TRUST_ANCHOR = make_test_product_trust_anchor()


def make_test_factory_identity_authority() -> FactoryIdentityAuthority:
    return factory_identity_authority_from_public_key(
        ec.generate_private_key(ec.SECP256R1()).public_key()
    )


TEST_FACTORY_IDENTITY_AUTHORITY = make_test_factory_identity_authority()
