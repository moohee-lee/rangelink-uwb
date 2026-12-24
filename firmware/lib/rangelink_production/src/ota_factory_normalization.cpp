#include "rangelink_production/ota_factory_normalization.h"

#include <string.h>

namespace rangelink {
namespace production {
namespace {

bool bytesNonzero(const uint8_t *bytes, size_t length) {
    if (bytes == nullptr) return false;
    uint8_t aggregate = 0;
    for (size_t index = 0; index < length; ++index) {
        aggregate = static_cast<uint8_t>(aggregate | bytes[index]);
    }
    return aggregate != 0;
}

bool partitionEqual(
    const OtaPartitionIdentity &left,
    const OtaPartitionIdentity &right
) {
    return left.slot == right.slot && left.address == right.address &&
        left.size == right.size;
}

} // namespace

FactoryOtaNormalizationDecision decideFactoryOtaNormalization(
    const HardwareSecurityStatus &hardware,
    const OtaJournalRecord &journal,
    const OtaBootObservation &observation
) {
    const bool running_undefined =
        observation.running_state == OtaPlatformImageState::Undefined;
    const bool image_undefined = observation.running_image.state ==
        OtaPlatformImageState::Undefined;
    if (!running_undefined && !image_undefined) {
        return FactoryOtaNormalizationDecision::NotRequired;
    }
    if (!running_undefined || !image_undefined ||
        !hardware.productionAuthorizationAllowed() ||
        validateOtaJournalRecord(journal) != OtaJournalStatus::Ok ||
        journal.phase != OtaJournalPhase::None ||
        observation.status != OtaObservationStatus::Complete ||
        observation.journal_quality != OtaJournalQuality::Clean ||
        observation.local_health != OtaLocalHealth::Passed ||
        observation.hardware_secure_floor_status !=
            OtaHardwareSecureFloorStatus::Complete ||
        observation.hardware_secure_floor == 0 ||
        observation.protected_state.status !=
            OtaProtectedStateStatus::Loaded ||
        !observation.protected_state.board_identity_provisioned ||
        observation.protected_state.active_generation == 0 ||
        !bytesNonzero(observation.protected_state.board_id,
                      sizeof(observation.protected_state.board_id)) ||
        !bytesNonzero(observation.protected_state.active_digest,
                      sizeof(observation.protected_state.active_digest)) ||
        observation.protected_state.ota_pending_confirmation ||
        !partitionEqual(observation.running_partition,
                        observation.boot_partition) ||
        !partitionEqual(observation.running_partition,
                        observation.running_image.partition) ||
        !isCanonicalOtaPartition(observation.running_partition) ||
        observation.running_image.evidence_status !=
            OtaImageEvidenceStatus::Verified ||
        observation.running_image.capability.role !=
            OtaImageRole::CompatibilityOperational ||
        memcmp(observation.running_image.capability.product_id,
               kRangeLinkOtaProductId,
               sizeof(observation.running_image.capability.product_id)) != 0 ||
        !otaImageRoleContractValid(
            observation.running_image.capability.role,
            observation.running_image.capability.reader_abi,
            observation.running_image.capability.writer_schema,
            observation.running_image.capability.readable_schema_mask,
            observation.running_image.capability.journal_abi,
            observation.running_image.capability.authority_abi,
            observation.running_image.capability.feature_mask) ||
        observation.running_image.software_version == 0 ||
        observation.running_image.software_version !=
            observation.protected_state.installed_software_version ||
        observation.running_image.secure_version == 0 ||
        observation.running_image.secure_version !=
            observation.hardware_secure_floor ||
        observation.running_image.secure_version !=
            observation.protected_state.minimum_secure_version ||
        !bytesNonzero(observation.running_image.image_digest,
                      sizeof(observation.running_image.image_digest))) {
        return FactoryOtaNormalizationDecision::Reject;
    }
    return FactoryOtaNormalizationDecision::AuthorizeMarkValid;
}

} // namespace production
} // namespace rangelink
