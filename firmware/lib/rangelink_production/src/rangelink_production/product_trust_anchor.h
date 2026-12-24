#pragma once

#include <stddef.h>
#include <stdint.h>

namespace rangelink {
namespace production {

constexpr uint16_t kProductTrustAnchorSchemaVersion = 1;
constexpr size_t kProductTrustAnchorHeaderBytes = 112;
constexpr size_t kProductTrustAnchorMaximumCertificateBytes = 4096;

enum class ProductTrustAnchorStatus : uint8_t {
    Ok = 0,
    // The CA path, signature, certificate profile, and exact board URI SAN
    // are valid, but no rollback-resistant trusted time was supplied.  This
    // is sufficient only for the explicitly offline/local boot probe; it is
    // never equivalent to a fully time-validated TLS identity.
    LocalIdentityOnly,
    InvalidArgument,
    TooShort,
    BadMagic,
    UnsupportedSchema,
    LengthMismatch,
    DigestMismatch,
    CertificateInvalid,
    CertificateProfileRejected,
    CertificateTimeRejected,
    SpkiMismatch,
    ResourceLimit,
};

struct ProductTrustAnchorView {
    const uint8_t *certificate_der;
    size_t certificate_der_length;
    uint8_t certificate_sha256[32];
    uint8_t spki_sha256[32];
    uint8_t evidence_sha256[32];
};

struct BoardTlsCertificateValidation {
    bool product_ca_profile_valid;
    bool leaf_path_and_signature_valid;
    bool leaf_profile_valid;
    bool exact_single_board_uri_san;
    bool trusted_time_available;
    bool certificate_time_validated;
    uint8_t product_ca_certificate_sha256[32];
    uint8_t product_ca_spki_sha256[32];
    uint8_t board_uri_san_sha256[32];

    bool localIdentityValid() const {
        return product_ca_profile_valid && leaf_path_and_signature_valid &&
            leaf_profile_valid && exact_single_board_uri_san;
    }
};

ProductTrustAnchorStatus parseProductTrustAnchorDescriptor(
    const uint8_t *descriptor,
    size_t descriptor_length,
    ProductTrustAnchorView &output
);

#if defined(ARDUINO_ARCH_ESP32)
// Parses the one release-generated descriptor linked into the signed app and
// validates its exact CA DER/profile/SPKI. Production compilation fails if
// the private generated header is absent. No dynamic or NVS trust anchor is
// accepted as a substitute.
ProductTrustAnchorStatus loadCompiledProductTrustAnchor(
    ProductTrustAnchorView &output
);
// Returns the exact release-compiled, purpose-limited factory identity
// authority. Its offline/HSM-held private key is distinct from the TLS product
// CA, and no NVS-supplied trust key can replace this release-bound authority.
ProductTrustAnchorStatus loadCompiledFactoryIdentityAuthorityPublicKey(
    uint8_t output[65]
);
ProductTrustAnchorStatus validateBoardTlsCertificate(
    const ProductTrustAnchorView &anchor,
    const uint8_t *leaf_certificate_der,
    size_t leaf_certificate_length,
    const uint8_t expected_board_id[16],
    bool trusted_time_available,
    BoardTlsCertificateValidation &output
);
#endif

} // namespace production
} // namespace rangelink
