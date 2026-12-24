#include "rangelink_production/factory_runtime_receipt_producer.h"

#include <string.h>

namespace rangelink {
namespace production {
namespace {

bool allZero(const uint8_t *value, size_t length) {
    uint8_t aggregate = 0;
    for (size_t index = 0; index < length; ++index) {
        aggregate = static_cast<uint8_t>(aggregate | value[index]);
    }
    return aggregate == 0;
}

bool same(const uint8_t *left, const uint8_t *right, size_t length) {
    uint8_t difference = 0;
    for (size_t index = 0; index < length; ++index) {
        difference = static_cast<uint8_t>(
            difference | static_cast<uint8_t>(left[index] ^ right[index])
        );
    }
    return difference == 0;
}

bool digit(char value) { return value >= '0' && value <= '9'; }

bool canonicalUtcSeconds(const char value[21]) {
    if (value[20] != '\0' || value[4] != '-' || value[7] != '-' ||
        value[10] != 'T' || value[13] != ':' || value[16] != ':' ||
        value[19] != 'Z') {
        return false;
    }
    for (size_t index = 0; index < 20; ++index) {
        if (index == 4 || index == 7 || index == 10 || index == 13 ||
            index == 16 || index == 19) {
            continue;
        }
        if (!digit(value[index])) {
            return false;
        }
    }
    const unsigned year = static_cast<unsigned>(value[0] - '0') * 1000U +
                          static_cast<unsigned>(value[1] - '0') * 100U +
                          static_cast<unsigned>(value[2] - '0') * 10U +
                          static_cast<unsigned>(value[3] - '0');
    const unsigned month = static_cast<unsigned>(value[5] - '0') * 10U +
                           static_cast<unsigned>(value[6] - '0');
    const unsigned day = static_cast<unsigned>(value[8] - '0') * 10U +
                         static_cast<unsigned>(value[9] - '0');
    const unsigned hour = static_cast<unsigned>(value[11] - '0') * 10U +
                          static_cast<unsigned>(value[12] - '0');
    const unsigned minute = static_cast<unsigned>(value[14] - '0') * 10U +
                            static_cast<unsigned>(value[15] - '0');
    const unsigned second = static_cast<unsigned>(value[17] - '0') * 10U +
                            static_cast<unsigned>(value[18] - '0');
    static const unsigned days_per_month[] = {
        31U, 28U, 31U, 30U, 31U, 30U, 31U, 31U, 30U, 31U, 30U, 31U};
    if (year == 0U || month < 1U || month > 12U || day < 1U ||
        hour > 23U || minute > 59U || second > 59U) {
        return false;
    }
    unsigned maximum_day = days_per_month[month - 1U];
    const bool leap = (year % 4U == 0U && year % 100U != 0U) ||
                      year % 400U == 0U;
    if (month == 2U && leap) {
        maximum_day = 29U;
    }
    return day <= maximum_day;
}

bool challengeValid(const AuthenticatedFactoryReceiptChallenge &value) {
    return !allZero(value.ceremony_id, sizeof(value.ceremony_id)) &&
           !allZero(value.challenge_nonce, sizeof(value.challenge_nonce)) &&
           !allZero(value.ceremony_plan_sha256,
                    sizeof(value.ceremony_plan_sha256)) &&
           !allZero(value.challenge_authority_spki_sha256,
                    sizeof(value.challenge_authority_spki_sha256)) &&
           !allZero(value.expected_board_id, sizeof(value.expected_board_id)) &&
           !allZero(value.expected_efuse_mac,
                    sizeof(value.expected_efuse_mac)) &&
           !allZero(value.release_json_sha256,
                    sizeof(value.release_json_sha256)) &&
           !allZero(value.build_evidence_sha256,
                    sizeof(value.build_evidence_sha256)) &&
           !allZero(value.expected_running_image_sha256,
                    sizeof(value.expected_running_image_sha256)) &&
           value.expected_installed_software_version != 0U &&
           value.expected_secure_version >= 1U &&
           value.expected_secure_version <= 32U &&
           value.authority_serial != 0U;
}

bool observationValid(const FactoryBoardRuntimeObservation &value) {
    return !allZero(value.board_id, sizeof(value.board_id)) &&
           !allZero(value.efuse_mac, sizeof(value.efuse_mac)) &&
           !allZero(value.running_image_sha256,
                    sizeof(value.running_image_sha256)) &&
           !allZero(value.boot_session_nonce,
                    sizeof(value.boot_session_nonce)) &&
           !allZero(value.authority_readback_sha256,
                    sizeof(value.authority_readback_sha256)) &&
           !allZero(value.lifecycle_readback_sha256,
                    sizeof(value.lifecycle_readback_sha256)) &&
           !allZero(value.commit_readback_sha256,
                    sizeof(value.commit_readback_sha256)) &&
           !allZero(value.runtime_transcript_sha256,
                    sizeof(value.runtime_transcript_sha256)) &&
           canonicalUtcSeconds(value.observed_at_utc) &&
           value.installed_software_version != 0U &&
           value.boot_counter != 0U &&
           value.running_secure_version >= 1U &&
           value.running_secure_version <= 32U &&
           value.running_secure_version == value.persistent_minimum_secure_version &&
           value.running_secure_version == value.observed_efuse_floor &&
           value.running_partition == FactoryRunningPartition::Ota0 &&
           value.running_partition_address == kFactoryOta0Address &&
           value.running_partition_size == kFactoryOtaPartitionBytes &&
           value.running_ota_state == FactoryRuntimeOtaState::Valid &&
           value.running_image_full_readback_verified &&
           value.hardware_lock_flags == kFactoryRuntimeAllSecurityFlags &&
           value.offline_health_passed;
}

} // namespace

FactoryReceiptProducerStatus encodeCanonicalFactoryRuntimeReceiptTbs(
    const AuthenticatedFactoryReceiptChallenge &challenge,
    const FactoryBoardRuntimeObservation &observation,
    uint8_t *output,
    size_t output_capacity,
    size_t &output_length
) {
    output_length = 0;
    if (!challengeValid(challenge)) {
        return FactoryReceiptProducerStatus::InvalidChallenge;
    }
    if (!observationValid(observation)) {
        return FactoryReceiptProducerStatus::InvalidObservation;
    }
    if (!same(challenge.expected_board_id, observation.board_id, 16) ||
        !same(challenge.expected_efuse_mac, observation.efuse_mac, 6) ||
        !same(challenge.expected_running_image_sha256,
              observation.running_image_sha256, 32) ||
        challenge.expected_installed_software_version !=
            observation.installed_software_version ||
        challenge.expected_secure_version != observation.running_secure_version) {
        return FactoryReceiptProducerStatus::CrossBindingMismatch;
    }
    FactoryRuntimeReceiptInput canonical = {};
    memcpy(canonical.board_id, observation.board_id, sizeof(canonical.board_id));
    memcpy(canonical.boot_nonce, observation.boot_session_nonce,
           sizeof(canonical.boot_nonce));
    memcpy(canonical.ceremony_id, challenge.ceremony_id,
           sizeof(canonical.ceremony_id));
    memcpy(canonical.challenge_nonce, challenge.challenge_nonce,
           sizeof(canonical.challenge_nonce));
    memcpy(canonical.release_json_sha256, challenge.release_json_sha256,
           sizeof(canonical.release_json_sha256));
    memcpy(canonical.running_image_sha256, observation.running_image_sha256,
           sizeof(canonical.running_image_sha256));
    memcpy(canonical.runtime_transcript_sha256,
           observation.runtime_transcript_sha256,
           sizeof(canonical.runtime_transcript_sha256));
    memcpy(canonical.observed_at_utc, observation.observed_at_utc,
           sizeof(canonical.observed_at_utc));
    canonical.boot_counter = observation.boot_counter;
    canonical.persistent_installed_software_version =
        observation.installed_software_version;
    canonical.running_secure_version = observation.running_secure_version;
    canonical.hardware_secure_floor = observation.observed_efuse_floor;
    canonical.persistent_minimum_secure_version =
        observation.persistent_minimum_secure_version;
    canonical.hardware_security_flags = observation.hardware_lock_flags;
    canonical.running_ota_state = observation.running_ota_state;
    canonical.offline_health_passed = observation.offline_health_passed;
    const FactoryRuntimeReceiptStatus status = encodeFactoryRuntimeReceiptTbs(
        canonical, output, output_capacity, output_length);
    if (status == FactoryRuntimeReceiptStatus::ResourceLimit) {
        return FactoryReceiptProducerStatus::ResourceLimit;
    }
    return status == FactoryRuntimeReceiptStatus::Ok
               ? FactoryReceiptProducerStatus::Ok
               : FactoryReceiptProducerStatus::InvalidObservation;
}

FactoryRuntimeReceiptProducer::FactoryRuntimeReceiptProducer()
    : consumed_(false) {}

FactoryReceiptProducerStatus FactoryRuntimeReceiptProducer::produce(
    AuthenticatedFactoryReceiptChallengeSource &challenge_source,
    FactoryBoardRuntimeObservationSource &observation_source,
    FactoryBoardIdentitySigner &signer,
    uint8_t *output_frame,
    size_t output_capacity,
    size_t &output_length
) {
    output_length = 0;
    if (consumed_) {
        return FactoryReceiptProducerStatus::AlreadyConsumed;
    }
    AuthenticatedFactoryReceiptChallenge challenge = {};
    FactoryReceiptProducerStatus status =
        challenge_source.consumeAuthenticatedOneShotChallenge(challenge);
    if (status != FactoryReceiptProducerStatus::Ok) {
        return FactoryReceiptProducerStatus::ChallengeUnavailable;
    }
    // From this point the authenticated nonce is irrevocably consumed, even if
    // a later local observation or signing step fails.
    consumed_ = true;
    if (!challengeValid(challenge)) {
        return FactoryReceiptProducerStatus::InvalidChallenge;
    }
    FactoryBoardRuntimeObservation observation = {};
    status = observation_source.observeBoardRuntimeDirectly(observation);
    if (status != FactoryReceiptProducerStatus::Ok) {
        return FactoryReceiptProducerStatus::ObservationUnavailable;
    }
    if (output_frame == nullptr ||
        output_capacity < 8 + kFactoryRuntimeReceiptSignatureBytes) {
        return FactoryReceiptProducerStatus::ResourceLimit;
    }
    size_t tbs_length = 0;
    status = encodeCanonicalFactoryRuntimeReceiptTbs(
        challenge,
        observation,
        output_frame + 8,
        output_capacity - 8 - kFactoryRuntimeReceiptSignatureBytes,
        tbs_length
    );
    if (status != FactoryReceiptProducerStatus::Ok) {
        return status;
    }
    if (tbs_length > UINT16_MAX) {
        return FactoryReceiptProducerStatus::ResourceLimit;
    }
    uint8_t signature[kFactoryRuntimeReceiptSignatureBytes] = {};
    status = signer.signWithBoardIdentity(
        reinterpret_cast<const uint8_t *>(
            kFactoryRuntimeReceiptSignatureDomain),
        sizeof(kFactoryRuntimeReceiptSignatureDomain) - 1U,
        output_frame + 8,
        tbs_length,
        signature
    );
    if (status != FactoryReceiptProducerStatus::Ok) {
        memset(signature, 0, sizeof(signature));
        return FactoryReceiptProducerStatus::SigningFailure;
    }
    output_frame[0] = 'R';
    output_frame[1] = 'F';
    output_frame[2] = 'R';
    output_frame[3] = '1';
    output_frame[4] = 0;
    output_frame[5] = static_cast<uint8_t>(kFactoryRuntimeReceiptSchemaVersion);
    output_frame[6] = static_cast<uint8_t>(tbs_length >> 8U);
    output_frame[7] = static_cast<uint8_t>(tbs_length);
    memcpy(output_frame + 8 + tbs_length, signature, sizeof(signature));
    memset(signature, 0, sizeof(signature));
    output_length = 8 + tbs_length + kFactoryRuntimeReceiptSignatureBytes;
    return FactoryReceiptProducerStatus::Ok;
}

} // namespace production
} // namespace rangelink
