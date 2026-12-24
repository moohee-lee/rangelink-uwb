#pragma once

#include <stddef.h>
#include <stdint.h>

#include "rangelink_production/factory_runtime_receipt.h"

namespace rangelink {
namespace production {

constexpr size_t kFactoryRuntimeReceiptSignatureBytes = 64;
constexpr size_t kFactoryRuntimeReceiptFrameMaximumBytes =
    8 + kFactoryRuntimeReceiptTbsMaximumBytes +
    kFactoryRuntimeReceiptSignatureBytes;
constexpr uint32_t kFactoryOta0Address = UINT32_C(0x00030000);
constexpr uint32_t kFactoryOtaPartitionBytes = UINT32_C(0x00400000);

enum class FactoryRunningPartition : uint8_t {
    Invalid = 0,
    Ota0 = 1,
};

// Produced only by an authenticated, replay-protected board-side challenge
// adapter.  The implementation must verify the factory authority signature,
// plan binding, expiration, and one-shot nonce consumption before returning Ok.
struct AuthenticatedFactoryReceiptChallenge {
    uint8_t ceremony_id[32];
    uint8_t challenge_nonce[32];
    uint8_t ceremony_plan_sha256[32];
    uint8_t challenge_authority_spki_sha256[32];
    uint8_t expected_board_id[16];
    uint8_t expected_efuse_mac[6];
    uint8_t release_json_sha256[32];
    uint8_t build_evidence_sha256[32];
    uint8_t expected_running_image_sha256[32];
    uint64_t expected_installed_software_version;
    uint32_t expected_secure_version;
    uint64_t authority_serial;
};

// These values must be measured from board-local runtime/platform APIs after
// UART lockdown.  A fixture-supplied observation is not a conforming source.
struct FactoryBoardRuntimeObservation {
    uint8_t board_id[16];
    uint8_t efuse_mac[6];
    uint8_t running_image_sha256[32];
    uint8_t boot_session_nonce[32];
    uint8_t authority_readback_sha256[32];
    uint8_t lifecycle_readback_sha256[32];
    uint8_t commit_readback_sha256[32];
    uint8_t runtime_transcript_sha256[32];
    char observed_at_utc[21];
    uint64_t installed_software_version;
    uint64_t boot_counter;
    uint32_t running_secure_version;
    uint32_t persistent_minimum_secure_version;
    uint32_t observed_efuse_floor;
    uint32_t running_partition_address;
    uint32_t running_partition_size;
    uint32_t hardware_lock_flags;
    FactoryRuntimeOtaState running_ota_state;
    FactoryRunningPartition running_partition;
    bool running_image_full_readback_verified;
    bool offline_health_passed;
};

enum class FactoryReceiptProducerStatus : uint8_t {
    Ok = 0,
    AlreadyConsumed,
    ChallengeUnavailable,
    ObservationUnavailable,
    InvalidChallenge,
    InvalidObservation,
    CrossBindingMismatch,
    EncodingFailure,
    SigningFailure,
    ResourceLimit,
};

class AuthenticatedFactoryReceiptChallengeSource {
public:
    virtual ~AuthenticatedFactoryReceiptChallengeSource() = default;
    virtual FactoryReceiptProducerStatus consumeAuthenticatedOneShotChallenge(
        AuthenticatedFactoryReceiptChallenge &output
    ) = 0;
};

class FactoryBoardRuntimeObservationSource {
public:
    virtual ~FactoryBoardRuntimeObservationSource() = default;
    virtual FactoryReceiptProducerStatus observeBoardRuntimeDirectly(
        FactoryBoardRuntimeObservation &output
    ) = 0;
};

class FactoryBoardIdentitySigner {
public:
    virtual ~FactoryBoardIdentitySigner() = default;
    // The implementation must use the non-exportable board identity private
    // key.  Neither the challenge source nor a fixture may supply a key.
    virtual FactoryReceiptProducerStatus signWithBoardIdentity(
        const uint8_t *domain,
        size_t domain_length,
        const uint8_t *canonical_tbs,
        size_t canonical_tbs_length,
        uint8_t signature[kFactoryRuntimeReceiptSignatureBytes]
    ) = 0;
};

FactoryReceiptProducerStatus encodeCanonicalFactoryRuntimeReceiptTbs(
    const AuthenticatedFactoryReceiptChallenge &challenge,
    const FactoryBoardRuntimeObservation &observation,
    uint8_t *output,
    size_t output_capacity,
    size_t &output_length
);

class FactoryRuntimeReceiptProducer {
public:
    FactoryRuntimeReceiptProducer();
    FactoryRuntimeReceiptProducer(const FactoryRuntimeReceiptProducer &) = delete;
    FactoryRuntimeReceiptProducer &operator=(
        const FactoryRuntimeReceiptProducer &
    ) = delete;

    // Output frame: "RFR1" || schema_be16 || tbs_length_be16 || canonical TBS
    // || raw-low-S-P256-signature.  It is secret/credential/PII-free.
    FactoryReceiptProducerStatus produce(
        AuthenticatedFactoryReceiptChallengeSource &challenge_source,
        FactoryBoardRuntimeObservationSource &observation_source,
        FactoryBoardIdentitySigner &signer,
        uint8_t *output_frame,
        size_t output_capacity,
        size_t &output_length
    );

private:
    bool consumed_;
};

} // namespace production
} // namespace rangelink
