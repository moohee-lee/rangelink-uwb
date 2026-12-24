#include "rangelink_production/product_trust_anchor.h"

#include <string.h>

#include "rangelink_production/byte_order.h"
#include "rangelink_production/crypto_provider.h"

#if defined(ARDUINO_ARCH_ESP32)
#include <mbedtls/asn1.h>
#include <mbedtls/pk.h>
#include <mbedtls/oid.h>
#include <mbedtls/x509_crt.h>

#if defined(RANGELINK_PRODUCTION)
#if __has_include("generated_product_trust_anchor.h")
#include "generated_product_trust_anchor.h"
#else
#error "production build requires generated_product_trust_anchor.h"
#endif
#endif
#endif

namespace rangelink {
namespace production {
namespace {

// sizeof includes the required trailing NUL byte used by the release tool.
constexpr uint8_t kEvidenceDomain[] =
    "RangeLink-v2/product-trust-anchor-v1";
#if defined(ARDUINO_ARCH_ESP32)
constexpr uint8_t kFactoryIdentityAuthorityEvidenceDomain[] =
    "RangeLink-v2/factory-identity-authority-v1";
constexpr uint8_t kP256SpkiPrefix[] = {
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86,
    0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03,
    0x42, 0x00,
};
#endif

bool bytesEqual(const uint8_t *left, const uint8_t *right, size_t length) {
    return left != nullptr && right != nullptr &&
        CryptoProvider::constantTimeEqual(left, right, length);
}

CryptoStatus hashParts(
    const ByteSpan *parts,
    size_t part_count,
    uint8_t output[32]
) {
    return CryptoProvider::sha256(parts, part_count, output);
}

#if defined(ARDUINO_ARCH_ESP32)
ProductTrustAnchorStatus validateCaProfileAndSpki(
    const ProductTrustAnchorView &anchor
) {
    mbedtls_x509_crt certificate;
    mbedtls_x509_crt_init(&certificate);
    int parsed = mbedtls_x509_crt_parse_der(
        &certificate, anchor.certificate_der,
        anchor.certificate_der_length);
    if (parsed != 0 || certificate.raw.len != anchor.certificate_der_length ||
        !bytesEqual(certificate.raw.p, anchor.certificate_der,
                    anchor.certificate_der_length)) {
        mbedtls_x509_crt_free(&certificate);
        return ProductTrustAnchorStatus::CertificateInvalid;
    }
    const bool profile =
        mbedtls_x509_crt_has_ext_type(
            &certificate, MBEDTLS_X509_EXT_BASIC_CONSTRAINTS) != 0 &&
        mbedtls_x509_crt_get_ca_istrue(&certificate) == 1 &&
        mbedtls_x509_crt_has_ext_type(
            &certificate, MBEDTLS_X509_EXT_KEY_USAGE) != 0 &&
        mbedtls_x509_crt_check_key_usage(
            &certificate, MBEDTLS_X509_KU_KEY_CERT_SIGN) == 0;
    if (!profile) {
        mbedtls_x509_crt_free(&certificate);
        return ProductTrustAnchorStatus::CertificateProfileRejected;
    }

    // pk_raw is the exact DER SubjectPublicKeyInfo slice from the canonical
    // certificate.  Hashing it avoids a second encoder, a fixed scratch cap,
    // and any dependency on MBEDTLS_PK_WRITE_C.
    if (certificate.pk_raw.p == nullptr || certificate.pk_raw.len == 0U) {
        mbedtls_x509_crt_free(&certificate);
        return ProductTrustAnchorStatus::CertificateInvalid;
    }
    const ByteSpan span = {certificate.pk_raw.p, certificate.pk_raw.len};
    uint8_t digest[32] = {};
    const CryptoStatus hashed = hashParts(&span, 1, digest);
    const bool exact = hashed == CryptoStatus::Ok &&
        bytesEqual(digest, anchor.spki_sha256, sizeof(digest));
    CryptoProvider::secureZero(digest, sizeof(digest));
    mbedtls_x509_crt_free(&certificate);
    if (hashed == CryptoStatus::ResourceLimit) {
        return ProductTrustAnchorStatus::ResourceLimit;
    }
    return exact ? ProductTrustAnchorStatus::Ok
                 : ProductTrustAnchorStatus::SpkiMismatch;
}

struct CertificateExtensionView {
    const uint8_t *value;
    size_t value_length;
    bool critical;
};

// `mbedtls_x509_crt_check_key_usage()` deliberately answers a subset query;
// it cannot reject extra key-usage bits.  Factory leaf identity is a narrower
// contract, so inspect the already-validated DER extension container using
// public ASN.1 APIs and require one exact extension value.
bool findUniqueExtension(
    const mbedtls_x509_crt &certificate,
    const char *expected_oid,
    size_t expected_oid_length,
    CertificateExtensionView &output
) {
    memset(&output, 0, sizeof(output));
    if (certificate.v3_ext.p == nullptr || certificate.v3_ext.len == 0U ||
        expected_oid == nullptr || expected_oid_length == 0U) {
        return false;
    }

    unsigned char *cursor = certificate.v3_ext.p;
    const unsigned char *const outer_end =
        certificate.v3_ext.p + certificate.v3_ext.len;
    size_t extensions_length = 0;
    if (mbedtls_asn1_get_tag(
            &cursor, outer_end, &extensions_length,
            MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE) != 0 ||
        extensions_length != static_cast<size_t>(outer_end - cursor)) {
        return false;
    }
    const unsigned char *const extensions_end = cursor + extensions_length;
    size_t matches = 0;
    while (cursor < extensions_end) {
        size_t extension_length = 0;
        if (mbedtls_asn1_get_tag(
                &cursor, extensions_end, &extension_length,
                MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE) != 0 ||
            extension_length > static_cast<size_t>(extensions_end - cursor)) {
            return false;
        }
        const unsigned char *const extension_end = cursor + extension_length;
        size_t oid_length = 0;
        if (mbedtls_asn1_get_tag(
                &cursor, extension_end, &oid_length, MBEDTLS_ASN1_OID) != 0 ||
            oid_length > static_cast<size_t>(extension_end - cursor)) {
            return false;
        }
        const unsigned char *const oid = cursor;
        cursor += oid_length;

        int critical = 0;
        if (cursor < extension_end && *cursor == MBEDTLS_ASN1_BOOLEAN) {
            if (mbedtls_asn1_get_bool(
                    &cursor, extension_end, &critical) != 0) {
                return false;
            }
        }
        size_t value_length = 0;
        if (mbedtls_asn1_get_tag(
                &cursor, extension_end, &value_length,
                MBEDTLS_ASN1_OCTET_STRING) != 0 ||
            value_length != static_cast<size_t>(extension_end - cursor)) {
            return false;
        }
        const bool requested = oid_length == expected_oid_length &&
            memcmp(oid, expected_oid, expected_oid_length) == 0;
        if (requested) {
            ++matches;
            output.value = cursor;
            output.value_length = value_length;
            output.critical = critical != 0;
        }
        cursor += value_length;
    }
    return cursor == extensions_end && matches == 1U;
}

bool exactLeafCertificateProfile(const mbedtls_x509_crt &leaf) {
    static constexpr uint8_t kDigitalSignatureOnlyKeyUsage[] = {
        MBEDTLS_ASN1_BIT_STRING, 0x02, 0x07, 0x80,
    };
    CertificateExtensionView basic_constraints = {};
    CertificateExtensionView key_usage = {};
    CertificateExtensionView extended_key_usage = {};
    const bool extensions_exact =
        findUniqueExtension(
            leaf, MBEDTLS_OID_BASIC_CONSTRAINTS,
            MBEDTLS_OID_SIZE(MBEDTLS_OID_BASIC_CONSTRAINTS),
            basic_constraints) &&
        findUniqueExtension(
            leaf, MBEDTLS_OID_KEY_USAGE,
            MBEDTLS_OID_SIZE(MBEDTLS_OID_KEY_USAGE), key_usage) &&
        findUniqueExtension(
            leaf, MBEDTLS_OID_EXTENDED_KEY_USAGE,
            MBEDTLS_OID_SIZE(MBEDTLS_OID_EXTENDED_KEY_USAGE),
            extended_key_usage);
    if (!extensions_exact || !basic_constraints.critical ||
        !key_usage.critical || extended_key_usage.critical ||
        mbedtls_x509_crt_get_ca_istrue(&leaf) != 0 ||
        key_usage.value_length != sizeof(kDigitalSignatureOnlyKeyUsage) ||
        memcmp(key_usage.value, kDigitalSignatureOnlyKeyUsage,
               sizeof(kDigitalSignatureOnlyKeyUsage)) != 0) {
        return false;
    }

    // Public parsed EKU sequence lets us distinguish exact serverAuth from
    // serverAuth plus clientAuth/anyExtendedKeyUsage/another purpose.
    return leaf.ext_key_usage.buf.p != nullptr &&
        leaf.ext_key_usage.buf.len == MBEDTLS_OID_SIZE(MBEDTLS_OID_SERVER_AUTH) &&
        memcmp(leaf.ext_key_usage.buf.p, MBEDTLS_OID_SERVER_AUTH,
               MBEDTLS_OID_SIZE(MBEDTLS_OID_SERVER_AUTH)) == 0 &&
        leaf.ext_key_usage.next == nullptr;
}

bool encodeBoardIdBase64Url(
    const uint8_t board_id[16],
    uint8_t output[22]
) {
    static constexpr uint8_t alphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    if (board_id == nullptr || output == nullptr) return false;
    size_t source = 0;
    size_t target = 0;
    while (source + 3U <= 16U) {
        const uint32_t value =
            (static_cast<uint32_t>(board_id[source]) << 16U) |
            (static_cast<uint32_t>(board_id[source + 1U]) << 8U) |
            static_cast<uint32_t>(board_id[source + 2U]);
        output[target++] = alphabet[(value >> 18U) & 0x3FU];
        output[target++] = alphabet[(value >> 12U) & 0x3FU];
        output[target++] = alphabet[(value >> 6U) & 0x3FU];
        output[target++] = alphabet[value & 0x3FU];
        source += 3U;
    }
    const uint32_t tail =
        (static_cast<uint32_t>(board_id[source]) << 16U);
    output[target++] = alphabet[(tail >> 18U) & 0x3FU];
    output[target++] = alphabet[(tail >> 12U) & 0x3FU];
    return source == 15U && target == 22U;
}

bool exactBoardUriSan(
    const mbedtls_x509_crt &leaf,
    const uint8_t board_id[16],
    uint8_t digest[32]
) {
    static constexpr uint8_t prefix[] = "urn:uwb-board:";
    uint8_t expected[sizeof(prefix) - 1U + 22U] = {};
    memcpy(expected, prefix, sizeof(prefix) - 1U);
    if (!encodeBoardIdBase64Url(
            board_id, expected + sizeof(prefix) - 1U)) {
        CryptoProvider::secureZero(expected, sizeof(expected));
        return false;
    }
    size_t count = 0;
    bool exact = true;
    for (const mbedtls_x509_sequence *node = &leaf.subject_alt_names;
         node != nullptr && node->buf.p != nullptr; node = node->next) {
        ++count;
        mbedtls_x509_subject_alternative_name parsed = {};
        const int status = mbedtls_x509_parse_subject_alt_name(
            &node->buf, &parsed);
        const bool item_exact = status == 0 &&
            parsed.type == MBEDTLS_X509_SAN_UNIFORM_RESOURCE_IDENTIFIER &&
            parsed.san.unstructured_name.len == sizeof(expected) &&
            bytesEqual(parsed.san.unstructured_name.p, expected,
                       sizeof(expected));
        mbedtls_x509_free_subject_alt_name(&parsed);
        exact = exact && item_exact;
    }
    const ByteSpan uri_span = {expected, sizeof(expected)};
    const bool hashed = CryptoProvider::sha256(&uri_span, 1, digest) ==
        CryptoStatus::Ok;
    CryptoProvider::secureZero(expected, sizeof(expected));
    return count == 1U && exact && hashed;
}
#endif

} // namespace

ProductTrustAnchorStatus parseProductTrustAnchorDescriptor(
    const uint8_t *descriptor,
    size_t descriptor_length,
    ProductTrustAnchorView &output
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    if (descriptor == nullptr) {
        return ProductTrustAnchorStatus::InvalidArgument;
    }
    if (descriptor_length < kProductTrustAnchorHeaderBytes) {
        return ProductTrustAnchorStatus::TooShort;
    }
    // Compare bytewise so the signed image contains exactly one RLTA magic:
    // the descriptor itself.  A second constant magic in parser rodata would
    // make the release validator unable to prove descriptor uniqueness.
    if (descriptor[0] != static_cast<uint8_t>('R') ||
        descriptor[1] != static_cast<uint8_t>('L') ||
        descriptor[2] != static_cast<uint8_t>('T') ||
        descriptor[3] != static_cast<uint8_t>('A')) {
        return ProductTrustAnchorStatus::BadMagic;
    }
    if (readBe16(descriptor + 4) != kProductTrustAnchorSchemaVersion) {
        return ProductTrustAnchorStatus::UnsupportedSchema;
    }
    if (readBe16(descriptor + 6) != kProductTrustAnchorHeaderBytes) {
        return ProductTrustAnchorStatus::LengthMismatch;
    }
    const uint32_t total_length = readBe32(descriptor + 8);
    const uint32_t certificate_length = readBe32(descriptor + 12);
    if (certificate_length == 0U ||
        certificate_length > kProductTrustAnchorMaximumCertificateBytes ||
        total_length != kProductTrustAnchorHeaderBytes + certificate_length ||
        total_length != descriptor_length) {
        return ProductTrustAnchorStatus::LengthMismatch;
    }

    const uint8_t *const certificate =
        descriptor + kProductTrustAnchorHeaderBytes;
    uint8_t certificate_digest[32] = {};
    uint8_t evidence_digest[32] = {};
    const ByteSpan certificate_span = {certificate, certificate_length};
    const ByteSpan evidence_spans[] = {
        {kEvidenceDomain, sizeof(kEvidenceDomain)},
        certificate_span,
    };
    const CryptoStatus certificate_hashed =
        hashParts(&certificate_span, 1, certificate_digest);
    const CryptoStatus evidence_hashed =
        hashParts(evidence_spans, 2, evidence_digest);
    const bool exact = certificate_hashed == CryptoStatus::Ok &&
        evidence_hashed == CryptoStatus::Ok &&
        bytesEqual(certificate_digest, descriptor + 16,
                   sizeof(certificate_digest)) &&
        bytesEqual(evidence_digest, descriptor + 80,
                   sizeof(evidence_digest));
    CryptoProvider::secureZero(certificate_digest,
                               sizeof(certificate_digest));
    CryptoProvider::secureZero(evidence_digest, sizeof(evidence_digest));
    if (!exact) {
        if (certificate_hashed == CryptoStatus::ResourceLimit ||
            evidence_hashed == CryptoStatus::ResourceLimit) {
            return ProductTrustAnchorStatus::ResourceLimit;
        }
        return ProductTrustAnchorStatus::DigestMismatch;
    }

    output.certificate_der = certificate;
    output.certificate_der_length = certificate_length;
    memcpy(output.certificate_sha256, descriptor + 16,
           sizeof(output.certificate_sha256));
    memcpy(output.spki_sha256, descriptor + 48,
           sizeof(output.spki_sha256));
    memcpy(output.evidence_sha256, descriptor + 80,
           sizeof(output.evidence_sha256));
    return ProductTrustAnchorStatus::Ok;
}

#if defined(ARDUINO_ARCH_ESP32)
ProductTrustAnchorStatus loadCompiledProductTrustAnchor(
    ProductTrustAnchorView &output
) {
#if defined(RANGELINK_PRODUCTION)
    ProductTrustAnchorStatus status = parseProductTrustAnchorDescriptor(
        kCompiledProductTrustAnchorDescriptor,
        kCompiledProductTrustAnchorDescriptorSize, output);
    if (status != ProductTrustAnchorStatus::Ok) return status;
    status = validateCaProfileAndSpki(output);
    if (status != ProductTrustAnchorStatus::Ok) {
        CryptoProvider::secureZero(&output, sizeof(output));
    }
    return status;
#else
    CryptoProvider::secureZero(&output, sizeof(output));
    return ProductTrustAnchorStatus::InvalidArgument;
#endif
}

ProductTrustAnchorStatus loadCompiledFactoryIdentityAuthorityPublicKey(
    uint8_t output[65]
) {
    if (output == nullptr) return ProductTrustAnchorStatus::InvalidArgument;
    CryptoProvider::secureZero(output, 65);
#if defined(RANGELINK_PRODUCTION)
    if (sizeof(kCompiledFactoryIdentityAuthorityPublicKey) != 65U ||
        sizeof(kCompiledFactoryIdentityAuthoritySpkiSha256) != 32U ||
        sizeof(kCompiledFactoryIdentityAuthorityEvidenceSha256) != 32U ||
        kCompiledFactoryIdentityAuthorityPublicKey[0] != 0x04U) {
        return ProductTrustAnchorStatus::CertificateInvalid;
    }
    mbedtls_ecp_group group;
    mbedtls_ecp_point point;
    mbedtls_ecp_group_init(&group);
    mbedtls_ecp_point_init(&point);
    const bool point_valid =
        mbedtls_ecp_group_load(&group, MBEDTLS_ECP_DP_SECP256R1) == 0 &&
        mbedtls_ecp_point_read_binary(
            &group, &point, kCompiledFactoryIdentityAuthorityPublicKey,
            sizeof(kCompiledFactoryIdentityAuthorityPublicKey)) == 0 &&
        mbedtls_ecp_check_pubkey(&group, &point) == 0;
    mbedtls_ecp_point_free(&point);
    mbedtls_ecp_group_free(&group);
    if (!point_valid) return ProductTrustAnchorStatus::CertificateInvalid;

    uint8_t spki_sha256[32] = {};
    uint8_t evidence_sha256[32] = {};
    const ByteSpan spki_parts[] = {
        {kP256SpkiPrefix, sizeof(kP256SpkiPrefix)},
        {kCompiledFactoryIdentityAuthorityPublicKey,
         sizeof(kCompiledFactoryIdentityAuthorityPublicKey)},
    };
    const ByteSpan evidence_parts[] = {
        {kFactoryIdentityAuthorityEvidenceDomain,
         sizeof(kFactoryIdentityAuthorityEvidenceDomain)},
        {kCompiledFactoryIdentityAuthorityPublicKey,
         sizeof(kCompiledFactoryIdentityAuthorityPublicKey)},
    };
    const CryptoStatus spki_status = hashParts(
        spki_parts, sizeof(spki_parts) / sizeof(spki_parts[0]), spki_sha256);
    const CryptoStatus evidence_status = hashParts(
        evidence_parts, sizeof(evidence_parts) / sizeof(evidence_parts[0]),
        evidence_sha256);
    const bool exact = spki_status == CryptoStatus::Ok &&
        evidence_status == CryptoStatus::Ok &&
        bytesEqual(spki_sha256,
                   kCompiledFactoryIdentityAuthoritySpkiSha256, 32) &&
        bytesEqual(evidence_sha256,
                   kCompiledFactoryIdentityAuthorityEvidenceSha256, 32);
    CryptoProvider::secureZero(spki_sha256, sizeof(spki_sha256));
    CryptoProvider::secureZero(evidence_sha256, sizeof(evidence_sha256));
    if (!exact) {
        return spki_status == CryptoStatus::ResourceLimit ||
                evidence_status == CryptoStatus::ResourceLimit
            ? ProductTrustAnchorStatus::ResourceLimit
            : ProductTrustAnchorStatus::DigestMismatch;
    }
    memcpy(output, kCompiledFactoryIdentityAuthorityPublicKey, 65);
    return ProductTrustAnchorStatus::Ok;
#else
    return ProductTrustAnchorStatus::InvalidArgument;
#endif
}

ProductTrustAnchorStatus validateBoardTlsCertificate(
    const ProductTrustAnchorView &anchor,
    const uint8_t *leaf_certificate_der,
    size_t leaf_certificate_length,
    const uint8_t expected_board_id[16],
    bool trusted_time_available,
    BoardTlsCertificateValidation &output
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    output.trusted_time_available = trusted_time_available;
    if (anchor.certificate_der == nullptr ||
        anchor.certificate_der_length == 0U ||
        leaf_certificate_der == nullptr || leaf_certificate_length == 0U ||
        expected_board_id == nullptr) {
        return ProductTrustAnchorStatus::InvalidArgument;
    }
    ProductTrustAnchorStatus status = validateCaProfileAndSpki(anchor);
    if (status != ProductTrustAnchorStatus::Ok) return status;
    output.product_ca_profile_valid = true;
    memcpy(output.product_ca_certificate_sha256,
           anchor.certificate_sha256,
           sizeof(output.product_ca_certificate_sha256));
    memcpy(output.product_ca_spki_sha256, anchor.spki_sha256,
           sizeof(output.product_ca_spki_sha256));

    mbedtls_x509_crt ca;
    mbedtls_x509_crt leaf;
    mbedtls_x509_crt_init(&ca);
    mbedtls_x509_crt_init(&leaf);
    const int ca_parsed = mbedtls_x509_crt_parse_der(
        &ca, anchor.certificate_der, anchor.certificate_der_length);
    const int leaf_parsed = mbedtls_x509_crt_parse_der(
        &leaf, leaf_certificate_der, leaf_certificate_length);
    if (ca_parsed != 0 || leaf_parsed != 0 || leaf.next != nullptr ||
        leaf.raw.len != leaf_certificate_length ||
        !bytesEqual(leaf.raw.p, leaf_certificate_der,
                    leaf_certificate_length)) {
        mbedtls_x509_crt_free(&leaf);
        mbedtls_x509_crt_free(&ca);
        return ProductTrustAnchorStatus::CertificateInvalid;
    }

    const bool leaf_profile = exactLeafCertificateProfile(leaf);
    output.leaf_profile_valid = leaf_profile;
    output.exact_single_board_uri_san = exactBoardUriSan(
        leaf, expected_board_id, output.board_uri_san_sha256);

    uint32_t flags = 0;
    const int verified = mbedtls_x509_crt_verify_with_profile(
        &leaf, &ca, nullptr, &mbedtls_x509_crt_profile_default,
        nullptr, &flags, nullptr, nullptr);
    constexpr uint32_t kTimeFlags =
        MBEDTLS_X509_BADCERT_EXPIRED | MBEDTLS_X509_BADCERT_FUTURE;
    output.leaf_path_and_signature_valid =
        (flags & ~kTimeFlags) == 0U &&
        (verified == 0 ||
         verified == MBEDTLS_ERR_X509_CERT_VERIFY_FAILED);
    output.certificate_time_validated = trusted_time_available &&
        verified == 0 && flags == 0U;

    const bool local_valid = output.localIdentityValid();
    mbedtls_x509_crt_free(&leaf);
    mbedtls_x509_crt_free(&ca);
    if (!local_valid) {
        return ProductTrustAnchorStatus::CertificateProfileRejected;
    }
    if (!trusted_time_available) {
        return ProductTrustAnchorStatus::LocalIdentityOnly;
    }
    return output.certificate_time_validated
        ? ProductTrustAnchorStatus::Ok
        : ProductTrustAnchorStatus::CertificateTimeRejected;
}
#endif

} // namespace production
} // namespace rangelink
