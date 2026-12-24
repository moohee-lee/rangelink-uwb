#include "rangelink_production/platform_rescue_ota.h"

#include <new>
#include <string.h>

#include "rangelink_production/byte_order.h"
#include "rangelink_production/crypto_provider.h"

namespace rangelink {
namespace production {
namespace {

constexpr uint8_t kChallengeProofContextDomain[] =
    "RangeLink-v2/rescue-proof-context-v3\0";
constexpr uint8_t kChallengeProofDomain[] =
    "RangeLink-v2/rescue-authentication-proof-v3\0";

void scrubInlineInstallerWorkingSet(
    void *, void *memory, size_t bytes
) {
    if (memory != nullptr && bytes != 0U) {
        CryptoProvider::secureZero(memory, bytes);
    }
}

bool bytesZero(const uint8_t *bytes, size_t length) {
    if (bytes == nullptr) return true;
    uint8_t aggregate = 0;
    for (size_t index = 0; index < length; ++index) {
        aggregate = static_cast<uint8_t>(aggregate | bytes[index]);
    }
    return aggregate == 0;
}

bool bytesEqual(const uint8_t *left, const uint8_t *right, size_t length) {
    return left != nullptr && right != nullptr &&
        CryptoProvider::constantTimeEqual(left, right, length);
}

bool addDeadline(uint64_t now, uint64_t lifetime, uint64_t &deadline) {
    if (lifetime == 0 || now > UINT64_MAX - lifetime) return false;
    deadline = now + lifetime;
    return deadline > now;
}

bool stateEndsAuthenticationLifetime(RescueOtaSessionState state) {
    return state == RescueOtaSessionState::Disabled ||
        state == RescueOtaSessionState::Listening ||
        state == RescueOtaSessionState::Faulted ||
        state == RescueOtaSessionState::Expired ||
        state == RescueOtaSessionState::Completed;
}

bool partitionFromMigration(
    const MigrationRescueIdentity &identity,
    OtaPartitionIdentity &partition
) {
    if (identity.partition_type != kMigrationAppPartitionType ||
        identity.partition_size != kMigrationOperationalPartitionBytes) {
        return false;
    }
    if (identity.partition_subtype == kMigrationOta0PartitionSubtype) {
        partition.slot = OtaImageSlot::Ota0;
    } else if (identity.partition_subtype ==
                   kMigrationOta1PartitionSubtype) {
        partition.slot = OtaImageSlot::Ota1;
    } else {
        return false;
    }
    partition.address = identity.partition_address;
    partition.size = identity.partition_size;
    return isCanonicalOtaPartition(partition);
}

bool partitionFromTarget(
    const MigrationOperationalTargetIdentity &target,
    OtaPartitionIdentity &partition
) {
    if (target.partition_type != kMigrationAppPartitionType ||
        target.partition_size != kMigrationOperationalPartitionBytes) {
        return false;
    }
    if (target.partition_subtype == kMigrationOta0PartitionSubtype) {
        partition.slot = OtaImageSlot::Ota0;
    } else if (target.partition_subtype ==
                   kMigrationOta1PartitionSubtype) {
        partition.slot = OtaImageSlot::Ota1;
    } else {
        return false;
    }
    partition.address = target.partition_address;
    partition.size = target.partition_size;
    return isCanonicalOtaPartition(partition);
}

bool rescueIdentityEqual(
    const MigrationRescueIdentity &left,
    const MigrationRescueIdentity &right
) {
    return left.partition_type == right.partition_type &&
        left.partition_subtype == right.partition_subtype &&
        left.reader_abi == right.reader_abi &&
        left.partition_address == right.partition_address &&
        left.partition_size == right.partition_size &&
        left.image_length == right.image_length &&
        left.secure_version == right.secure_version &&
        left.software_version == right.software_version &&
        bytesEqual(left.image_sha256, right.image_sha256,
                   sizeof(left.image_sha256));
}

bool capabilityEqual(
    const OtaImageCapabilityBinding &left,
    const OtaImageCapabilityBinding &right
) {
    return bytesEqual(left.product_id, right.product_id,
                      sizeof(left.product_id)) &&
        left.role == right.role && left.reader_abi == right.reader_abi &&
        left.writer_schema == right.writer_schema &&
        left.readable_schema_mask == right.readable_schema_mask &&
        left.journal_abi == right.journal_abi &&
        left.authority_abi == right.authority_abi &&
        left.feature_mask == right.feature_mask &&
        left.verified_image_length == right.verified_image_length;
}

bool bindingSessionEqual(
    const RescueOtaSessionBinding &left,
    const RescueOtaSessionBinding &right
) {
    return left.authority_serial == right.authority_serial &&
        left.board_epoch == right.board_epoch &&
        left.boot_session_nonce == right.boot_session_nonce &&
        left.credential_epoch == right.credential_epoch &&
        left.credential_generation == right.credential_generation &&
        left.credential_key_id == right.credential_key_id &&
        left.maintenance_intent_generation ==
            right.maintenance_intent_generation &&
        bytesEqual(left.board_id, right.board_id, sizeof(left.board_id)) &&
        bytesEqual(left.product_id, right.product_id,
                   sizeof(left.product_id)) &&
        bytesEqual(left.frozen_state_root, right.frozen_state_root,
                   sizeof(left.frozen_state_root)) &&
        bytesEqual(left.discovery_scope_hash, right.discovery_scope_hash,
                   sizeof(left.discovery_scope_hash)) &&
        bytesEqual(left.product_ca_spki_digest,
                   right.product_ca_spki_digest,
                   sizeof(left.product_ca_spki_digest)) &&
        bytesEqual(left.tls_uri_san_digest, right.tls_uri_san_digest,
                   sizeof(left.tls_uri_san_digest)) &&
        bytesEqual(left.controller_credential_id,
                   right.controller_credential_id,
                   sizeof(left.controller_credential_id)) &&
        bytesEqual(left.controller_token_verifier,
                   right.controller_token_verifier,
                   sizeof(left.controller_token_verifier));
}

bool targetMatchesManifest(
    const MigrationOperationalTargetIdentity &target,
    const OtaManifestV2 &manifest
) {
    OtaPartitionIdentity partition = {};
    if (!partitionFromTarget(target, partition)) return false;
    return bytesEqual(target.product_id, manifest.product_id.bytes,
                      sizeof(target.product_id)) &&
        target.role == manifest.image_role &&
        target.reader_abi == manifest.reader_abi &&
        target.writer_schema == manifest.writer_schema &&
        target.readable_schema_mask == manifest.readable_schema_mask &&
        target.journal_abi == manifest.journal_abi &&
        target.authority_abi == manifest.authority_abi &&
        target.feature_mask == manifest.feature_mask &&
        target.partition_address == manifest.target_partition_address &&
        target.partition_size == manifest.target_partition_size &&
        target.image_length == manifest.image_size &&
        target.verified_image_length == manifest.verified_image_length &&
        target.secure_version == manifest.secure_version &&
        target.software_version == manifest.software_version &&
        bytesEqual(target.image_sha256, manifest.image_digest,
                   sizeof(target.image_sha256)) &&
        static_cast<uint8_t>(partition.slot) ==
            static_cast<uint8_t>(manifest.target_partition);
}

OtaImageCapabilityBinding capabilityFromOperationalTarget(
    const MigrationOperationalTargetIdentity &target
) {
    OtaImageCapabilityBinding capability = {};
    memcpy(capability.product_id, target.product_id,
           sizeof(capability.product_id));
    capability.role = target.role;
    capability.reader_abi = target.reader_abi;
    capability.writer_schema = target.writer_schema;
    capability.readable_schema_mask = target.readable_schema_mask;
    capability.journal_abi = target.journal_abi;
    capability.authority_abi = target.authority_abi;
    capability.feature_mask = target.feature_mask;
    capability.verified_image_length = target.verified_image_length;
    return capability;
}

bool verificationContextMatchesInstallBinding(
    const OtaV2VerificationContext &context,
    const RescueOtaSessionBinding &binding
) {
    return context.base.ota_key_provisioned &&
        bytesEqual(context.base.board_id.bytes, binding.board_id,
                   sizeof(binding.board_id)) &&
        bytesEqual(context.base.product_id.bytes, binding.product_id,
                   sizeof(binding.product_id)) &&
        context.base.installed_software_version ==
            binding.rescue_software_version &&
        context.base.minimum_secure_version == binding.exact_secure_version &&
        context.base.inactive_partition == binding.target_partition &&
        context.inactive_partition_address ==
            binding.target_partition_address &&
        context.inactive_partition_size == binding.target_partition_size &&
        context.allowed_image_role_mask ==
            otaImageRoleMask(OtaImageRole::V5Operational) &&
        context.minimum_reader_abi == kRangeLinkOtaReaderAbi &&
        context.required_journal_abi == kRangeLinkOtaJournalAbi &&
        context.required_authority_abi == kRangeLinkMigrationAuthorityAbi &&
        context.allowed_feature_mask == 0;
}

CryptoStatus hashVerificationContextOtaKey(
    const OtaV2VerificationContext &context,
    uint8_t output[32]
) {
    if (output == nullptr) return CryptoStatus::InvalidArgument;
    CryptoProvider::secureZero(output, 32);
    const ByteSpan key_span = {
        context.base.ota_public_key,
        sizeof(context.base.ota_public_key)};
    return CryptoProvider::sha256(&key_span, 1, output);
}

bool operationalTargetEqual(
    const MigrationOperationalTargetIdentity &left,
    const MigrationOperationalTargetIdentity &right
) {
    return bytesEqual(left.product_id, right.product_id,
                      sizeof(left.product_id)) &&
        left.role == right.role && left.reader_abi == right.reader_abi &&
        left.writer_schema == right.writer_schema &&
        left.readable_schema_mask == right.readable_schema_mask &&
        left.journal_abi == right.journal_abi &&
        left.authority_abi == right.authority_abi &&
        left.feature_mask == right.feature_mask &&
        left.partition_type == right.partition_type &&
        left.partition_subtype == right.partition_subtype &&
        left.partition_address == right.partition_address &&
        left.partition_size == right.partition_size &&
        left.image_length == right.image_length &&
        left.verified_image_length == right.verified_image_length &&
        left.secure_version == right.secure_version &&
        left.software_version == right.software_version &&
        bytesEqual(left.image_sha256, right.image_sha256,
                   sizeof(left.image_sha256)) &&
        bytesEqual(left.verified_manifest_sha256,
                   right.verified_manifest_sha256,
                   sizeof(left.verified_manifest_sha256)) &&
        bytesEqual(left.manifest_tbs_sha256, right.manifest_tbs_sha256,
                   sizeof(left.manifest_tbs_sha256)) &&
        bytesEqual(left.ota_transaction_digest,
                   right.ota_transaction_digest,
                   sizeof(left.ota_transaction_digest));
}

bool bindingMatchesClaims(
    const RescueOtaSessionBinding &binding,
    const MigrationRescueOtaSessionClaims &claims
) {
    OtaPartitionIdentity rescue = {};
    OtaPartitionIdentity target = {};
    if (!partitionFromMigration(claims.running_rescue, rescue) ||
        !partitionFromTarget(claims.authorized_target, target)) {
        return false;
    }
    return binding.authority_serial ==
            claims.freshness.pre_tls_admission_serial &&
        binding.board_epoch == claims.board_epoch &&
        binding.boot_session_nonce == claims.freshness.boot_session_nonce &&
        binding.credential_epoch == claims.freshness.credential_epoch &&
        binding.credential_generation ==
            claims.freshness.credential_generation &&
        binding.credential_key_id == claims.freshness.credential_key_id &&
        binding.maintenance_intent_generation ==
            claims.maintenance_intent.generation &&
        binding.rescue_software_version ==
            claims.running_rescue.software_version &&
        binding.intended_target_software_version ==
            claims.authorized_target.software_version &&
        binding.frozen_state_generation ==
            claims.frozen_legacy_source.storage_generation &&
        binding.exact_secure_version ==
            claims.secure_floor.observed_hardware_secure_floor &&
        static_cast<uint8_t>(binding.running_rescue_partition) ==
            static_cast<uint8_t>(rescue.slot) &&
        binding.running_rescue_partition_address == rescue.address &&
        binding.running_rescue_partition_size == rescue.size &&
        static_cast<uint8_t>(binding.target_partition) ==
            static_cast<uint8_t>(target.slot) &&
        binding.target_partition_address == target.address &&
        binding.target_partition_size == target.size &&
        binding.intended_target_image_size ==
            claims.authorized_target.image_length &&
        binding.intended_target_role == claims.authorized_target.role &&
        binding.intended_reader_abi == claims.authorized_target.reader_abi &&
        binding.intended_writer_schema ==
            claims.authorized_target.writer_schema &&
        binding.intended_readable_schema_mask ==
            claims.authorized_target.readable_schema_mask &&
        binding.intended_journal_abi ==
            claims.authorized_target.journal_abi &&
        binding.intended_authority_abi ==
            claims.authorized_target.authority_abi &&
        binding.intended_feature_mask ==
            claims.authorized_target.feature_mask &&
        bytesEqual(binding.board_id, claims.board_id,
                   sizeof(binding.board_id)) &&
        bytesEqual(binding.product_id, claims.product_id,
                   sizeof(binding.product_id)) &&
        bytesEqual(binding.rescue_image_digest,
                   claims.running_rescue.image_sha256,
                   sizeof(binding.rescue_image_digest)) &&
        bytesEqual(binding.frozen_state_root,
                   claims.frozen_legacy_source.image_sha256,
                   sizeof(binding.frozen_state_root)) &&
        bytesEqual(binding.controller_credential_id,
                   claims.freshness.controller_credential_id,
                   sizeof(binding.controller_credential_id)) &&
        bytesEqual(binding.controller_token_verifier,
                   claims.freshness.controller_token_verifier,
                   sizeof(binding.controller_token_verifier)) &&
        bytesEqual(binding.intended_target_image_digest,
                   claims.authorized_target.image_sha256,
                   sizeof(binding.intended_target_image_digest)) &&
        bytesEqual(binding.intended_verified_manifest_digest,
                   claims.authorized_target.verified_manifest_sha256,
                   sizeof(binding.intended_verified_manifest_digest)) &&
        binding.production_hardware_lockdown_complete;
}

bool authenticatedClaimsMatch(
    const RescueOtaAuthenticatedSessionClaims &authenticated,
    const RescueOtaSessionBinding &binding,
    const MigrationRescueOtaSessionClaims &claims
) {
    uint8_t challenge_digest[32] = {};
    const ByteSpan challenge_span = {
        authenticated.challenge_nonce,
        sizeof(authenticated.challenge_nonce)};
    const bool challenge_hashed = CryptoProvider::sha256(
        &challenge_span, 1, challenge_digest) == CryptoStatus::Ok;
    const bool match = challenge_hashed &&
        authenticated.authority_serial == binding.authority_serial &&
        authenticated.board_epoch == binding.board_epoch &&
        authenticated.board_epoch == claims.board_epoch &&
        authenticated.credential_epoch == binding.credential_epoch &&
        authenticated.credential_generation ==
            binding.credential_generation &&
        authenticated.credential_key_id == binding.credential_key_id &&
        authenticated.maintenance_intent_generation ==
            binding.maintenance_intent_generation &&
        authenticated.boot_session_nonce == binding.boot_session_nonce &&
        authenticated.client_id != 0 &&
        authenticated.expires_at_ms > authenticated.issued_at_ms &&
        bytesEqual(authenticated.tls_board_id, binding.board_id,
                   sizeof(authenticated.tls_board_id)) &&
        bytesEqual(authenticated.discovery_scope_hash,
                   binding.discovery_scope_hash,
                   sizeof(authenticated.discovery_scope_hash)) &&
        bytesEqual(authenticated.product_ca_spki_digest,
                   binding.product_ca_spki_digest,
                   sizeof(authenticated.product_ca_spki_digest)) &&
        bytesEqual(authenticated.tls_uri_san_digest,
                   binding.tls_uri_san_digest,
                   sizeof(authenticated.tls_uri_san_digest)) &&
        bytesEqual(authenticated.controller_credential_id,
                   binding.controller_credential_id,
                   sizeof(authenticated.controller_credential_id)) &&
        bytesEqual(authenticated.controller_token_verifier,
                   binding.controller_token_verifier,
                   sizeof(authenticated.controller_token_verifier)) &&
        bytesEqual(authenticated.controller_credential_id,
                   claims.freshness.controller_credential_id,
                   sizeof(authenticated.controller_credential_id)) &&
        bytesEqual(authenticated.controller_token_verifier,
                   claims.freshness.controller_token_verifier,
                   sizeof(authenticated.controller_token_verifier)) &&
        authenticated.credential_generation ==
            claims.freshness.credential_generation &&
        authenticated.credential_key_id ==
            claims.freshness.credential_key_id &&
        authenticated.credential_epoch ==
            claims.freshness.credential_epoch &&
        bytesEqual(authenticated.frozen_state_root,
                   binding.frozen_state_root,
                   sizeof(authenticated.frozen_state_root)) &&
        bytesEqual(authenticated.tls_session_nonce,
                   claims.freshness.session_nonce,
                   sizeof(authenticated.tls_session_nonce)) &&
        bytesEqual(authenticated.tls_transcript_digest,
                   claims.freshness.tls_transcript_sha256,
                   sizeof(authenticated.tls_transcript_digest)) &&
        bytesEqual(challenge_digest, claims.freshness.challenge_sha256,
                   sizeof(challenge_digest));
    CryptoProvider::secureZero(challenge_digest, sizeof(challenge_digest));
    return match;
}

bool receiptLinkForClaims(
    const MigrationRescueOtaSessionClaims &claims,
    OtaReceiptLink &link
) {
    memset(&link, 0, sizeof(link));
    link.journal_generation = claims.predecessor_receipt.generation;
    memcpy(link.transaction_digest,
           claims.predecessor_receipt.transaction_digest,
           sizeof(link.transaction_digest));
    if (claims.predecessor_receipt.phase ==
            MigrationBoundOtaPhase::RescueMaintenanceConfirmed &&
        claims.predecessor_kind == MigrationReceiptKind::Maintenance) {
        link.phase = OtaJournalPhase::RescueMaintenance;
        link.transaction_kind =
            OtaTransactionKind::EnterParkedRescueForMaintenance;
    } else if (claims.predecessor_receipt.phase ==
                   MigrationBoundOtaPhase::
                       RescueRecoveryMaintenanceConfirmed &&
               claims.predecessor_kind == MigrationReceiptKind::Recovery) {
        link.phase = OtaJournalPhase::RescueRecoveryMaintenance;
        link.transaction_kind = OtaTransactionKind::RescueToOperational;
    } else if (claims.predecessor_receipt.phase ==
                   MigrationBoundOtaPhase::
                       RescueReturnRecoveryMaintenanceConfirmed &&
               claims.predecessor_kind == MigrationReceiptKind::Recovery) {
        link.phase = OtaJournalPhase::RescueReturnRecoveryMaintenance;
        link.transaction_kind = OtaTransactionKind::RescueValidation;
    } else {
        CryptoProvider::secureZero(&link, sizeof(link));
        return false;
    }
    return link.journal_generation != 0 &&
        !bytesZero(link.transaction_digest, sizeof(link.transaction_digest));
}

bool receiptMatchesClaims(
    const OtaTerminalReceipt &receipt,
    const MigrationRescueOtaSessionClaims &claims
) {
    OtaReceiptLink link = {};
    const bool built = receiptLinkForClaims(claims, link);
    const bool match = built &&
        receipt.journal_generation == link.journal_generation &&
        receipt.phase == link.phase &&
        receipt.transaction_kind == link.transaction_kind &&
        bytesEqual(receipt.transaction_digest, link.transaction_digest,
                   sizeof(receipt.transaction_digest)) &&
        bytesEqual(receipt.board_id, claims.board_id,
                   sizeof(receipt.board_id));
    CryptoProvider::secureZero(&link, sizeof(link));
    return match;
}

OtaImageContract sourceContract(
    const MigrationRescueOtaSessionClaims &claims
) {
    OtaImageContract source = {};
    memcpy(source.product_id, claims.product_id, sizeof(source.product_id));
    source.role = claims.freshness.running_rescue_capability.role;
    source.reader_abi =
        claims.freshness.running_rescue_capability.reader_abi;
    source.writer_schema =
        claims.freshness.running_rescue_capability.writer_schema;
    source.readable_schema_mask =
        claims.freshness.running_rescue_capability.readable_schema_mask;
    source.journal_abi =
        claims.freshness.running_rescue_capability.journal_abi;
    source.authority_abi =
        claims.freshness.running_rescue_capability.authority_abi;
    source.feature_mask =
        claims.freshness.running_rescue_capability.feature_mask;
    (void)partitionFromMigration(claims.running_rescue, source.partition);
    source.image_size = claims.running_rescue.image_length;
    source.verified_image_length =
        claims.freshness.running_rescue_capability.verified_image_length;
    source.software_version = claims.running_rescue.software_version;
    source.secure_version = claims.running_rescue.secure_version;
    memcpy(source.image_digest, claims.running_rescue.image_sha256,
           sizeof(source.image_digest));
    return source;
}

[[maybe_unused]] bool invalidateOutcomeAccepted(
    int32_t result,
    int32_t success_result,
    int32_t already_invalid_result,
    bool source_still_exact,
    bool target_not_selectable
) {
    return source_still_exact && target_not_selectable &&
        (result == success_result || result == already_invalid_result);
}

[[maybe_unused]] bool inactiveTargetStateAccepted(
    int32_t query_result,
    int32_t success_result,
    int32_t absent_result,
    int32_t target_state,
    int32_t valid_state,
    int32_t undefined_state,
    int32_t invalid_state,
    int32_t aborted_state
) {
    // ESP_ERR_NOT_FOUND is evidence that this partition has no OTA-data
    // entry, not an additional image state.  An absent entry is therefore
    // admissible alongside the four explicitly disposable/non-selected
    // states.  Every other query failure remains fail-closed.
    if (query_result == absent_result) return true;
    if (query_result != success_result) return false;
    return target_state == valid_state || target_state == undefined_state ||
        target_state == invalid_state || target_state == aborted_state;
}

} // namespace

#if defined(RANGELINK_NATIVE_TESTING) || \
    defined(RANGELINK_PHASE2_C3_STANDALONE) || \
    defined(RANGELINK_RESCUE_OTA_PLATFORM_STANDALONE)
bool rescueOtaInvalidateOutcomeAcceptedForTesting(
    int32_t result,
    int32_t success_result,
    int32_t already_invalid_result,
    bool source_still_exact,
    bool target_not_selectable
) {
    return invalidateOutcomeAccepted(
        result, success_result, already_invalid_result,
        source_still_exact, target_not_selectable);
}

bool rescueOtaInactiveTargetStateAcceptedForTesting(
    int32_t query_result,
    int32_t success_result,
    int32_t absent_result,
    int32_t target_state,
    int32_t valid_state,
    int32_t undefined_state,
    int32_t invalid_state,
    int32_t aborted_state
) {
    return inactiveTargetStateAccepted(
        query_result, success_result, absent_result, target_state,
        valid_state, undefined_state, invalid_state, aborted_state);
}
#endif

RescueOtaRole2ServicePolicy RescueOtaRole2ServicePolicy::secureDefaults(
    bool profile_present
) {
    RescueOtaRole2ServicePolicy policy = {};
    policy.stored_sta_profile_present = profile_present;
    policy.stored_sta_association_only = true;
    policy.rescue_tls_listener_enabled = profile_present;
    policy.rescue_discovery_enabled = profile_present;
    policy.enabled_normal_services = 0;
    return policy;
}

bool RescueOtaRole2ServicePolicy::valid() const {
    return stored_sta_profile_present && stored_sta_association_only &&
        rescue_tls_listener_enabled && enabled_normal_services == 0;
}

bool RescueOtaRole2ServicePolicy::permitsStoredStaAssociation() const {
    return valid();
}

bool RescueOtaRole2ServicePolicy::permitsRescueDiscovery() const {
    return valid() && rescue_discovery_enabled;
}

bool RescueOtaRole2ServicePolicy::permitsNormalService(
    RescueOtaNormalService service
) const {
    return valid() &&
        (enabled_normal_services & static_cast<uint32_t>(service)) != 0;
}

bool makeRescueOtaChallengeProofContext(
    const RescueOtaSessionBinding &binding,
    const RescueOtaTlsChannelObservation &channel,
    const RescueOtaChallenge &challenge,
    RescueOtaChallengeProofContext &output
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    if (channel.client_id == 0 || channel.resolved_peer_ipv4 == 0 ||
        challenge.client_id != channel.client_id ||
        challenge.issued_at_ms >= challenge.expires_at_ms ||
        binding.authority_serial == 0 || binding.board_epoch == 0 ||
        binding.boot_session_nonce == 0 ||
        binding.credential_epoch == 0 ||
        binding.credential_generation == 0 ||
        binding.credential_key_id == 0 ||
        binding.maintenance_intent_generation == 0 ||
        !binding.production_hardware_lockdown_complete ||
        channel.chain_status !=
            RescueOtaTlsChainStatus::ValidatedToConfiguredProductCa ||
        channel.uri_san_count != 1 ||
        !bytesEqual(channel.tls_board_id, binding.board_id,
                    sizeof(channel.tls_board_id)) ||
        !bytesEqual(channel.product_ca_spki_digest,
                    binding.product_ca_spki_digest,
                    sizeof(channel.product_ca_spki_digest)) ||
        !bytesEqual(channel.tls_uri_san_digest,
                    binding.tls_uri_san_digest,
                    sizeof(channel.tls_uri_san_digest)) ||
        bytesZero(binding.board_id, sizeof(binding.board_id)) ||
        bytesZero(binding.controller_credential_id,
                  sizeof(binding.controller_credential_id)) ||
        bytesZero(binding.discovery_scope_hash,
                  sizeof(binding.discovery_scope_hash)) ||
        bytesZero(binding.product_ca_spki_digest,
                  sizeof(binding.product_ca_spki_digest)) ||
        bytesZero(binding.tls_uri_san_digest,
                  sizeof(binding.tls_uri_san_digest)) ||
        bytesZero(binding.controller_token_verifier,
                  sizeof(binding.controller_token_verifier)) ||
        bytesZero(binding.frozen_state_root,
                  sizeof(binding.frozen_state_root)) ||
        bytesZero(channel.tls_transcript_digest,
                  sizeof(channel.tls_transcript_digest)) ||
        bytesZero(channel.tls_session_nonce,
                  sizeof(channel.tls_session_nonce)) ||
        bytesEqual(channel.tls_transcript_digest,
                   channel.tls_session_nonce,
                   sizeof(channel.tls_transcript_digest)) ||
        bytesZero(challenge.nonce, sizeof(challenge.nonce))) {
        return false;
    }

    uint8_t scalars[64] = {};
    writeBe64(scalars, binding.authority_serial);
    writeBe64(scalars + 8, binding.board_epoch);
    writeBe64(scalars + 16, binding.boot_session_nonce);
    writeBe64(scalars + 24, binding.credential_epoch);
    writeBe64(scalars + 32, binding.credential_generation);
    writeBe64(scalars + 40, binding.maintenance_intent_generation);
    writeBe64(scalars + 48, channel.client_id);
    writeBe32(scalars + 56, binding.credential_key_id);
    writeBe32(scalars + 60, channel.resolved_peer_ipv4);
    uint8_t identity[192] = {};
    size_t identity_offset = 0;
    const auto append_identity = [&](const uint8_t *bytes, size_t length) {
        memcpy(identity + identity_offset, bytes, length);
        identity_offset += length;
    };
    append_identity(binding.board_id, sizeof(binding.board_id));
    append_identity(binding.controller_credential_id,
                    sizeof(binding.controller_credential_id));
    append_identity(binding.discovery_scope_hash,
                    sizeof(binding.discovery_scope_hash));
    append_identity(binding.product_ca_spki_digest,
                    sizeof(binding.product_ca_spki_digest));
    append_identity(binding.tls_uri_san_digest,
                    sizeof(binding.tls_uri_san_digest));
    append_identity(binding.controller_token_verifier,
                    sizeof(binding.controller_token_verifier));
    append_identity(binding.frozen_state_root,
                    sizeof(binding.frozen_state_root));
    const ByteSpan parts[] = {
        {kChallengeProofContextDomain,
         sizeof(kChallengeProofContextDomain) - 1U},
        {scalars, sizeof(scalars)},
        {identity, identity_offset},
        {channel.tls_transcript_digest,
         sizeof(channel.tls_transcript_digest)},
        {channel.tls_session_nonce, sizeof(channel.tls_session_nonce)},
    };
    const CryptoStatus status = CryptoProvider::sha256(
        parts, sizeof(parts) / sizeof(parts[0]),
        output.proof_context_sha256);
    CryptoProvider::secureZero(scalars, sizeof(scalars));
    CryptoProvider::secureZero(identity, sizeof(identity));
    if (status != CryptoStatus::Ok ||
        bytesZero(output.proof_context_sha256,
                  sizeof(output.proof_context_sha256))) {
        CryptoProvider::secureZero(&output, sizeof(output));
        return false;
    }

    output.client_id = channel.client_id;
    output.issued_at_ms = challenge.issued_at_ms;
    output.expires_at_ms = challenge.expires_at_ms;
    output.authority_serial = binding.authority_serial;
    output.board_epoch = binding.board_epoch;
    output.boot_session_nonce = binding.boot_session_nonce;
    output.credential_epoch = binding.credential_epoch;
    output.credential_generation = binding.credential_generation;
    output.maintenance_intent_generation =
        binding.maintenance_intent_generation;
    output.credential_key_id = binding.credential_key_id;
    output.resolved_peer_ipv4 = channel.resolved_peer_ipv4;
    memcpy(output.board_id, binding.board_id, sizeof(output.board_id));
    memcpy(output.controller_credential_id,
           binding.controller_credential_id,
           sizeof(output.controller_credential_id));
    memcpy(output.discovery_scope_hash, binding.discovery_scope_hash,
           sizeof(output.discovery_scope_hash));
    memcpy(output.challenge_nonce, challenge.nonce,
           sizeof(output.challenge_nonce));
    return true;
}

bool encodeRescueOtaChallengeProofContext(
    const RescueOtaChallengeProofContext &context,
    uint8_t output[kRescueOtaChallengeProofContextBytes]
) {
    if (output == nullptr) return false;
    CryptoProvider::secureZero(
        output, kRescueOtaChallengeProofContextBytes);
    if (context.client_id == 0 ||
        context.issued_at_ms >= context.expires_at_ms ||
        context.authority_serial == 0 || context.board_epoch == 0 ||
        context.boot_session_nonce == 0 || context.credential_epoch == 0 ||
        context.credential_generation == 0 ||
        context.maintenance_intent_generation == 0 ||
        context.credential_key_id == 0 ||
        context.resolved_peer_ipv4 == 0 ||
        bytesZero(context.board_id, sizeof(context.board_id)) ||
        bytesZero(context.controller_credential_id,
                  sizeof(context.controller_credential_id)) ||
        bytesZero(context.discovery_scope_hash,
                  sizeof(context.discovery_scope_hash)) ||
        bytesZero(context.proof_context_sha256,
                  sizeof(context.proof_context_sha256)) ||
        bytesZero(context.challenge_nonce,
                  sizeof(context.challenge_nonce))) {
        return false;
    }
    writeBe64(output, context.client_id);
    writeBe64(output + 8, context.issued_at_ms);
    writeBe64(output + 16, context.expires_at_ms);
    writeBe64(output + 24, context.authority_serial);
    writeBe64(output + 32, context.board_epoch);
    writeBe64(output + 40, context.boot_session_nonce);
    writeBe64(output + 48, context.credential_epoch);
    writeBe64(output + 56, context.credential_generation);
    writeBe64(output + 64, context.maintenance_intent_generation);
    writeBe32(output + 72, context.credential_key_id);
    writeBe32(output + 76, context.resolved_peer_ipv4);
    memcpy(output + 80, context.board_id, sizeof(context.board_id));
    memcpy(output + 96, context.controller_credential_id,
           sizeof(context.controller_credential_id));
    memcpy(output + 112, context.discovery_scope_hash,
           sizeof(context.discovery_scope_hash));
    memcpy(output + 144, context.proof_context_sha256,
           sizeof(context.proof_context_sha256));
    memcpy(output + 176, context.challenge_nonce,
           sizeof(context.challenge_nonce));
    return true;
}

bool decodeRescueOtaChallengeProofContext(
    const uint8_t *bytes,
    size_t length,
    RescueOtaChallengeProofContext &output
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    if (bytes == nullptr || length != kRescueOtaChallengeProofContextBytes) {
        return false;
    }
    output.client_id = readBe64(bytes);
    output.issued_at_ms = readBe64(bytes + 8);
    output.expires_at_ms = readBe64(bytes + 16);
    output.authority_serial = readBe64(bytes + 24);
    output.board_epoch = readBe64(bytes + 32);
    output.boot_session_nonce = readBe64(bytes + 40);
    output.credential_epoch = readBe64(bytes + 48);
    output.credential_generation = readBe64(bytes + 56);
    output.maintenance_intent_generation = readBe64(bytes + 64);
    output.credential_key_id = readBe32(bytes + 72);
    output.resolved_peer_ipv4 = readBe32(bytes + 76);
    memcpy(output.board_id, bytes + 80, sizeof(output.board_id));
    memcpy(output.controller_credential_id, bytes + 96,
           sizeof(output.controller_credential_id));
    memcpy(output.discovery_scope_hash, bytes + 112,
           sizeof(output.discovery_scope_hash));
    memcpy(output.proof_context_sha256, bytes + 144,
           sizeof(output.proof_context_sha256));
    memcpy(output.challenge_nonce, bytes + 176,
           sizeof(output.challenge_nonce));
    uint8_t canonical[kRescueOtaChallengeProofContextBytes] = {};
    const bool valid = encodeRescueOtaChallengeProofContext(
            output, canonical) &&
        bytesEqual(canonical, bytes, sizeof(canonical));
    CryptoProvider::secureZero(canonical, sizeof(canonical));
    if (!valid) CryptoProvider::secureZero(&output, sizeof(output));
    return valid;
}

bool calculateRescueOtaChallengeProof(
    const RescueOtaChallengeProofContext &context,
    const uint8_t controller_proof_key[32],
    uint8_t output[32]
) {
    if (output == nullptr) return false;
    CryptoProvider::secureZero(output, 32);
    if (controller_proof_key == nullptr ||
        bytesZero(controller_proof_key, 32)) {
        return false;
    }
    uint8_t canonical[kRescueOtaChallengeProofContextBytes] = {};
    if (!encodeRescueOtaChallengeProofContext(context, canonical)) {
        CryptoProvider::secureZero(canonical, sizeof(canonical));
        return false;
    }
    const ByteSpan parts[] = {
        {kChallengeProofDomain, sizeof(kChallengeProofDomain) - 1U},
        {canonical, sizeof(canonical)},
    };
    const CryptoStatus status = CryptoProvider::hmacSha256(
        controller_proof_key, 32, parts,
        sizeof(parts) / sizeof(parts[0]), output);
    CryptoProvider::secureZero(canonical, sizeof(canonical));
    if (status != CryptoStatus::Ok || bytesZero(output, 32)) {
        CryptoProvider::secureZero(output, 32);
        return false;
    }
    return true;
}

bool calculateRescueOtaChallengeProof(
    const RescueOtaSessionBinding &binding,
    const RescueOtaTlsChannelObservation &channel,
    const RescueOtaChallenge &challenge,
    const uint8_t controller_proof_key[32],
    uint8_t output[32]
) {
    if (output == nullptr) return false;
    CryptoProvider::secureZero(output, 32);
    RescueOtaChallengeProofContext context = {};
    const bool valid = makeRescueOtaChallengeProofContext(
            binding, channel, challenge, context) &&
        calculateRescueOtaChallengeProof(
            context, controller_proof_key, output);
    CryptoProvider::secureZero(&context, sizeof(context));
    if (!valid) CryptoProvider::secureZero(output, 32);
    return valid;
}

ProductionRescueOtaAuthenticator::ProductionRescueOtaAuthenticator()
    : binding_{}, channel_{}, challenge_{}, authenticated_claims_{},
      channel_ready_(false), authenticated_ready_(false) {}

ProductionRescueOtaAuthenticator::~ProductionRescueOtaAuthenticator() {
    clear();
}

PlatformRescueOtaStatus ProductionRescueOtaAuthenticator::beginTlsChannel(
    const RescueOtaSessionBinding &binding,
    const RescueOtaTlsChannelObservation &channel,
    uint64_t now_ms,
    uint64_t challenge_lifetime_ms,
    RescueOtaTlsChannelEvidence &evidence,
    RescueOtaChallenge &challenge,
    RescueOtaChallengeProofContext &proof_context
) {
    clear();
    CryptoProvider::secureZero(&challenge, sizeof(challenge));
    CryptoProvider::secureZero(&proof_context, sizeof(proof_context));
    uint64_t deadline = 0;
    if (binding.authority_serial == 0 || binding.board_epoch == 0 ||
        binding.boot_session_nonce == 0 || channel.client_id == 0 ||
        channel.resolved_peer_ipv4 == 0 ||
        channel.chain_status !=
            RescueOtaTlsChainStatus::ValidatedToConfiguredProductCa ||
        channel.uri_san_count != 1 ||
        !binding.production_hardware_lockdown_complete ||
        !addDeadline(now_ms, challenge_lifetime_ms, deadline) ||
        !bytesEqual(channel.tls_board_id, binding.board_id,
                    sizeof(channel.tls_board_id)) ||
        !bytesEqual(channel.product_ca_spki_digest,
                    binding.product_ca_spki_digest,
                    sizeof(channel.product_ca_spki_digest)) ||
        !bytesEqual(channel.tls_uri_san_digest,
                    binding.tls_uri_san_digest,
                    sizeof(channel.tls_uri_san_digest)) ||
        bytesZero(channel.tls_transcript_digest,
                  sizeof(channel.tls_transcript_digest)) ||
        bytesZero(channel.tls_session_nonce,
                  sizeof(channel.tls_session_nonce))) {
        return PlatformRescueOtaStatus::TlsIdentityRejected;
    }
    binding_ = binding;
    channel_ = channel;
    challenge_.client_id = channel.client_id;
    challenge_.issued_at_ms = now_ms;
    challenge_.expires_at_ms = deadline;
    if (CryptoProvider::randomBytes(
            challenge_.nonce, sizeof(challenge_.nonce)) != CryptoStatus::Ok ||
        bytesZero(challenge_.nonce, sizeof(challenge_.nonce))) {
        clear();
        return PlatformRescueOtaStatus::ResourceLimit;
    }
    RescueOtaChallengeProofContext generated_context = {};
    if (!makeRescueOtaChallengeProofContext(
            binding_, channel_, challenge_, generated_context)) {
        CryptoProvider::secureZero(&generated_context,
                                   sizeof(generated_context));
        clear();
        return PlatformRescueOtaStatus::InvalidState;
    }
    RescueOtaTlsChannelClaims claims = {};
    claims.client_id = channel.client_id;
    claims.resolved_peer_ipv4 = channel.resolved_peer_ipv4;
    memcpy(claims.tls_board_id, channel.tls_board_id,
           sizeof(claims.tls_board_id));
    memcpy(claims.product_ca_spki_digest, channel.product_ca_spki_digest,
           sizeof(claims.product_ca_spki_digest));
    memcpy(claims.tls_uri_san_digest, channel.tls_uri_san_digest,
           sizeof(claims.tls_uri_san_digest));
    memcpy(claims.tls_transcript_digest, channel.tls_transcript_digest,
           sizeof(claims.tls_transcript_digest));
    memcpy(claims.tls_session_nonce, channel.tls_session_nonce,
           sizeof(claims.tls_session_nonce));
    const bool sealed = evidence.seal(claims);
    CryptoProvider::secureZero(&claims, sizeof(claims));
    if (!sealed) {
        CryptoProvider::secureZero(&generated_context,
                                   sizeof(generated_context));
        clear();
        return PlatformRescueOtaStatus::InvalidState;
    }
    challenge = challenge_;
    proof_context = generated_context;
    CryptoProvider::secureZero(&generated_context,
                               sizeof(generated_context));
    channel_ready_ = true;
    return PlatformRescueOtaStatus::Ok;
}

PlatformRescueOtaStatus ProductionRescueOtaAuthenticator::authenticate(
    const RescueOtaSessionBinding &binding,
    const RescueOtaChallengeResponse &response,
    uint64_t now_ms,
    RescueOtaAuthenticatedSession &authenticated
) {
    if (!channel_ready_ ||
        authenticated_ready_ || !bindingSessionEqual(binding, binding_) ||
        response.client_id != channel_.client_id ||
        response.client_id != challenge_.client_id ||
        now_ms < challenge_.issued_at_ms || now_ms >= challenge_.expires_at_ms) {
        clear();
        return PlatformRescueOtaStatus::AuthenticationRejected;
    }
    uint8_t expected_proof[32] = {};
    const bool valid = calculateRescueOtaChallengeProof(
            binding_, channel_, challenge_,
            binding_.controller_token_verifier, expected_proof) &&
        bytesEqual(expected_proof, response.proof, sizeof(expected_proof));
    CryptoProvider::secureZero(expected_proof, sizeof(expected_proof));
    if (!valid) {
        clear();
        return PlatformRescueOtaStatus::AuthenticationRejected;
    }
    RescueOtaAuthenticatedSessionClaims claims = {};
    claims.authority_serial = binding_.authority_serial;
    claims.board_epoch = binding_.board_epoch;
    claims.credential_epoch = binding_.credential_epoch;
    claims.credential_generation = binding_.credential_generation;
    claims.credential_key_id = binding_.credential_key_id;
    claims.maintenance_intent_generation =
        binding_.maintenance_intent_generation;
    claims.boot_session_nonce = binding_.boot_session_nonce;
    claims.client_id = channel_.client_id;
    claims.issued_at_ms = challenge_.issued_at_ms;
    claims.expires_at_ms = challenge_.expires_at_ms;
    claims.resolved_peer_ipv4 = channel_.resolved_peer_ipv4;
    memcpy(claims.tls_board_id, channel_.tls_board_id,
           sizeof(claims.tls_board_id));
    memcpy(claims.discovery_scope_hash, binding_.discovery_scope_hash,
           sizeof(claims.discovery_scope_hash));
    memcpy(claims.product_ca_spki_digest,
           binding_.product_ca_spki_digest,
           sizeof(claims.product_ca_spki_digest));
    memcpy(claims.tls_uri_san_digest, binding_.tls_uri_san_digest,
           sizeof(claims.tls_uri_san_digest));
    memcpy(claims.controller_credential_id,
           binding_.controller_credential_id,
           sizeof(claims.controller_credential_id));
    memcpy(claims.controller_token_verifier,
           binding_.controller_token_verifier,
           sizeof(claims.controller_token_verifier));
    memcpy(claims.challenge_nonce, challenge_.nonce,
           sizeof(claims.challenge_nonce));
    memcpy(claims.tls_transcript_digest, channel_.tls_transcript_digest,
           sizeof(claims.tls_transcript_digest));
    memcpy(claims.tls_session_nonce, channel_.tls_session_nonce,
           sizeof(claims.tls_session_nonce));
    memcpy(claims.frozen_state_root, binding_.frozen_state_root,
           sizeof(claims.frozen_state_root));
    if (!authenticated.seal(claims)) {
        CryptoProvider::secureZero(&claims, sizeof(claims));
        clear();
        return PlatformRescueOtaStatus::InvalidState;
    }
    authenticated_claims_ = claims;
    CryptoProvider::secureZero(&claims, sizeof(claims));
    authenticated_ready_ = true;
    return PlatformRescueOtaStatus::Ok;
}

bool ProductionRescueOtaAuthenticator::consumeInstallClaims(
    RescueOtaAuthenticatedSessionClaims &claims
) {
    CryptoProvider::secureZero(&claims, sizeof(claims));
    if (!authenticated_ready_) return false;
    claims = authenticated_claims_;
    clear();
    return true;
}

void ProductionRescueOtaAuthenticator::clear() {
    CryptoProvider::secureZero(&binding_, sizeof(binding_));
    CryptoProvider::secureZero(&channel_, sizeof(channel_));
    CryptoProvider::secureZero(&challenge_, sizeof(challenge_));
    CryptoProvider::secureZero(&authenticated_claims_,
                               sizeof(authenticated_claims_));
    channel_ready_ = false;
    authenticated_ready_ = false;
}

ProductionRescueOtaInstaller::ProductionRescueOtaInstaller(
    RescueOtaPlatformOps &platform
) : platform_(platform), begin_install_working_set_{},
    finish_install_working_set_{}, admission_(nullptr),
    authority_(nullptr),
    journal_store_(nullptr), journal_blobs_(nullptr), journal_(nullptr),
    maintenance_receipt_(nullptr), acceptance_(nullptr), workspace_(nullptr),
    workspace_capacity_(0), intent_journal_{}, target_write_permit_{},
    verification_context_{}, authenticated_claims_{},
    claims_{}, manifest_{}, binding_{}, terminal_claims_{},
    streamed_length_(0), status_(PlatformRescueOtaStatus::Idle),
    staged_(false), flash_active_(false), journal_published_(false),
    target_write_intent_pending_(false), terminal_ready_(false),
    terminal_issued_(false),
    staged_journal_admission_(StagedJournalAdmission::None)
#if defined(RANGELINK_NATIVE_TESTING) || \
    defined(RANGELINK_PHASE2_C3_STANDALONE) || \
    defined(RANGELINK_RESCUE_OTA_PLATFORM_STANDALONE)
    , test_gate_(nullptr), force_ota_key_hash_resource_limit_for_testing_(false)
#endif
{
    const BeginInstallWorkingSetOwner::Operations operations = {
        nullptr,
        &scrubInlineInstallerWorkingSet,
    };
    const FinishInstallWorkingSetOwner::Operations finish_operations = {
        nullptr,
        &scrubInlineInstallerWorkingSet,
    };
    (void)begin_install_working_set_.initialize(operations);
    (void)finish_install_working_set_.initialize(finish_operations);
}

ProductionRescueOtaInstaller::~ProductionRescueOtaInstaller() {
    reset(true);
}

bool ProductionRescueOtaInstaller::resourcesReady() const {
    return begin_install_working_set_.ready() &&
        !begin_install_working_set_.busy() &&
        finish_install_working_set_.ready() &&
        !finish_install_working_set_.busy();
}

PlatformRescueOtaStatus ProductionRescueOtaInstaller::stage(
    MigrationRescueOtaSessionAdmission &admission,
    const RescueOtaAuthenticatedSessionClaims &authenticated_claims,
    AtomicMigrationAuthorityStore &authority,
    AtomicOtaJournalStore &journal_store,
    OtaJournalBlobStore &journal_blobs,
    OtaJournalRecord &journal,
    const OtaTerminalReceipt &maintenance_receipt,
    OtaDurableAuthorityAcceptance &acceptance,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    reset(true);
    if (!admission.valid_ || admission.issuer_ != &authority ||
        workspace == nullptr ||
        workspace_capacity < kMigrationAuthorityCommitRecordBytes ||
        authenticated_claims.client_id == 0 ||
        journal.phase == OtaJournalPhase::TargetWriteIntent) {
        status_ = PlatformRescueOtaStatus::InvalidArgument;
        return status_;
    }
    admission_ = &admission;
    authority_ = &authority;
    journal_store_ = &journal_store;
    journal_blobs_ = &journal_blobs;
    intent_journal_ = journal;
    journal_ = &intent_journal_;
    maintenance_receipt_ = &maintenance_receipt;
    acceptance_ = &acceptance;
    workspace_ = workspace;
    workspace_capacity_ = workspace_capacity;
    authenticated_claims_ = authenticated_claims;
    claims_ = admission.claims_;
    staged_journal_admission_ = StagedJournalAdmission::InitialTerminal;
    staged_ = true;
    status_ = PlatformRescueOtaStatus::Ok;
    return status_;
}

PlatformRescueOtaStatus ProductionRescueOtaInstaller::
stageTargetWriteRetry(
    MigrationRescueOtaSessionAdmission &admission,
    const RescueOtaAuthenticatedSessionClaims &authenticated_claims,
    AtomicMigrationAuthorityStore &authority,
    AtomicOtaJournalStore &journal_store,
    OtaJournalBlobStore &journal_blobs,
    OtaJournalRecord &target_write_intent,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    reset(true);
    if (!admission.valid_ || admission.issuer_ != &authority ||
        workspace == nullptr ||
        workspace_capacity < kMigrationAuthorityCommitRecordBytes ||
        authenticated_claims.client_id == 0 ||
        target_write_intent.phase != OtaJournalPhase::TargetWriteIntent) {
        status_ = PlatformRescueOtaStatus::InvalidArgument;
        return status_;
    }
    admission_ = &admission;
    authority_ = &authority;
    journal_store_ = &journal_store;
    journal_blobs_ = &journal_blobs;
    intent_journal_ = target_write_intent;
    journal_ = &intent_journal_;
    // A TargetWriteIntent is deliberately not assigned a terminal receipt or
    // durable-acceptance alias. Only resumeRescueToOperationalJournal may
    // consume this typed retry stage.
    maintenance_receipt_ = nullptr;
    acceptance_ = nullptr;
    workspace_ = workspace;
    workspace_capacity_ = workspace_capacity;
    authenticated_claims_ = authenticated_claims;
    claims_ = admission.claims_;
    staged_journal_admission_ =
        StagedJournalAdmission::TargetWriteIntentRetry;
    staged_ = true;
    status_ = PlatformRescueOtaStatus::Ok;
    return status_;
}

#if defined(RANGELINK_NATIVE_TESTING) || \
    defined(RANGELINK_PHASE2_C3_STANDALONE) || \
    defined(RANGELINK_RESCUE_OTA_PLATFORM_STANDALONE)
PlatformRescueOtaStatus ProductionRescueOtaInstaller::stageForTesting(
    MigrationRescueOtaSessionAdmission &admission,
    const MigrationRescueOtaSessionClaims &claims,
    const RescueOtaAuthenticatedSessionClaims &authenticated_claims,
    RescueOtaTestAdmissionJournalGate &gate
) {
    reset(true);
    admission.clear();
    admission.valid_ = true;
    admission.issuer_ = nullptr;
    admission.issuer_serial_ = authenticated_claims.authority_serial;
    admission.claims_ = claims;
    admission_ = &admission;
    authenticated_claims_ = authenticated_claims;
    claims_ = claims;
    test_gate_ = &gate;
    staged_journal_admission_ = StagedJournalAdmission::StandaloneTest;
    staged_ = true;
    status_ = PlatformRescueOtaStatus::Ok;
    return status_;
}

RescueOtaInstallerStatus ProductionRescueOtaInstaller::beginInstallForTesting(
    const OtaManifestV2 &manifest,
    const RescueOtaSessionBinding &binding,
    const OtaV2VerificationContext &verification_context,
    const uint8_t verified_ota_public_key_digest[32]
) {
    return beginInstall(
        manifest, binding, verification_context,
        verified_ota_public_key_digest);
}

RescueOtaInstallerStatus ProductionRescueOtaInstaller::writeImageForTesting(
    uint32_t offset, const uint8_t *bytes, size_t length
) { return writeImage(offset, bytes, length); }

RescueOtaInstallerStatus
ProductionRescueOtaInstaller::endImageStreamForTesting() {
    return endImageStream();
}

RescueOtaInstallerStatus
ProductionRescueOtaInstaller::commitVerifiedInstallForTesting() {
    return commitVerifiedInstall();
}

void ProductionRescueOtaInstaller::
forceOtaKeyHashResourceLimitForTesting(bool enabled) {
    force_ota_key_hash_resource_limit_for_testing_ = enabled;
}

bool ProductionRescueOtaInstaller::oneShotAliasesDetachedForTesting() const {
    return admission_ == nullptr && authority_ == nullptr &&
        journal_ == nullptr && maintenance_receipt_ == nullptr &&
        acceptance_ == nullptr && workspace_ == nullptr &&
        workspace_capacity_ == 0;
}
#endif

bool ProductionRescueOtaInstaller::claimsAndLiveStateMatch(
    const RescueOtaSessionBinding &binding,
    const RescueOtaRuntimeObservation &observation
) const {
    if (admission_ == nullptr ||
        !bindingMatchesClaims(binding, claims_) ||
        !authenticatedClaimsMatch(authenticated_claims_, binding, claims_) ||
        claims_.lifecycle_state != MigrationLifecycleState::LegacyForbidden ||
        claims_.board_epoch == 0 ||
        claims_.freshness.observation_sequence == 0 ||
        claims_.freshness.hardware_observation_sequence == 0 ||
        observation.board_epoch != claims_.board_epoch ||
        observation.boot_session_nonce != binding.boot_session_nonce ||
        observation.session_observation_sequence !=
            claims_.freshness.observation_sequence ||
        observation.hardware_observation_sequence !=
            claims_.freshness.hardware_observation_sequence ||
        observation.hardware_hardening_flags !=
            kMigrationRequiredHardwareHardeningFlags ||
        claims_.freshness.hardware_hardening_flags !=
            kMigrationRequiredHardwareHardeningFlags ||
        !observation.running_from_rescue ||
        !observation.stored_sta_profile_present ||
        !observation.stored_sta_associated ||
        observation.active_normal_services != 0 ||
        !bytesEqual(observation.board_id, claims_.board_id,
                    sizeof(observation.board_id)) ||
        !bytesEqual(observation.hardware_identity_sha256,
                    claims_.freshness.hardware_identity_sha256,
                    sizeof(observation.hardware_identity_sha256)) ||
        !rescueIdentityEqual(observation.running_rescue,
                             claims_.running_rescue) ||
        !rescueIdentityEqual(observation.primary_partition,
                             claims_.primary_partition) ||
        !capabilityEqual(observation.running_rescue_capability,
                         claims_.freshness.running_rescue_capability) ||
        !operationalTargetEqual(claims_.authorized_target,
                                claims_.freshness.authorized_target) ||
        !bytesEqual(claims_.freshness.running_rescue_sha256,
                    claims_.running_rescue.image_sha256,
                    sizeof(claims_.freshness.running_rescue_sha256)) ||
        claims_.running_rescue.secure_version !=
            claims_.secure_floor.observed_hardware_secure_floor ||
        claims_.secure_floor.source_image_secure_version !=
            claims_.secure_floor.observed_hardware_secure_floor) {
        return false;
    }
    return true;
}

bool ProductionRescueOtaInstaller::buildTransaction(
    const OtaManifestV2 &manifest,
    VerifiedOtaTransaction &transaction,
    VerifiedOtaManifestEvidence &evidence,
    OtaImageContract &target,
    OtaTransactionContractInput &contract
) {
    if (makeVerifiedOtaManifestV2Evidence(
            manifest, verification_context_, evidence) != OtaStatus::Ok ||
        !evidence.valid() ||
        !bytesEqual(evidence.digest(),
                    claims_.authorized_target.verified_manifest_sha256,
                    32)) {
        return false;
    }
    if (makeOtaImageContract(manifest, target) !=
            OtaTransactionContractStatus::Ok) {
        return false;
    }
    contract.kind = OtaTransactionKind::RescueToOperational;
    memcpy(contract.board_id, claims_.board_id, sizeof(contract.board_id));
    contract.verified_manifest = evidence;
    contract.source = sourceContract(claims_);
    contract.target = target;
    contract.source_minimum_secure_version =
        claims_.secure_floor.source_image_secure_version;
    contract.persistent_state_generation =
        claims_.frozen_legacy_source.storage_generation;
    contract.persistent_state_installed_software_version =
        claims_.primary_partition.software_version;
    memcpy(contract.persistent_state_digest,
           claims_.frozen_legacy_source.image_sha256,
           sizeof(contract.persistent_state_digest));
    memcpy(contract.target_persistent_state_digest,
           claims_.frozen_legacy_source.image_sha256,
           sizeof(contract.target_persistent_state_digest));
    const bool predecessor = receiptLinkForClaims(
        claims_, contract.predecessor_receipt);
    const OtaTransactionContractStatus made = predecessor
        ? makeVerifiedSignedV2OtaTransaction(manifest, contract, transaction)
        : OtaTransactionContractStatus::InvalidArgument;
    CryptoProvider::secureZero(&contract, sizeof(contract));
    CryptoProvider::secureZero(&target, sizeof(target));
    return made == OtaTransactionContractStatus::Ok;
}

void ProductionRescueOtaInstaller::detachAuthenticatedInputs(
    bool retain_journal_continuation
) {
    admission_ = nullptr;
    authority_ = nullptr;
    journal_ = nullptr;
    maintenance_receipt_ = nullptr;
    acceptance_ = nullptr;
    workspace_ = nullptr;
    workspace_capacity_ = 0;
    staged_journal_admission_ = StagedJournalAdmission::None;
    if (!retain_journal_continuation) {
        journal_store_ = nullptr;
        journal_blobs_ = nullptr;
#if defined(RANGELINK_NATIVE_TESTING) || \
    defined(RANGELINK_PHASE2_C3_STANDALONE) || \
    defined(RANGELINK_RESCUE_OTA_PLATFORM_STANDALONE)
        test_gate_ = nullptr;
#endif
    }
}

void ProductionRescueOtaInstaller::resetTargetWriteIntentCapability() {
    target_write_permit_.~OtaTargetWriteIntentPermit();
    new (&target_write_permit_) OtaTargetWriteIntentPermit();
    CryptoProvider::secureZero(&intent_journal_, sizeof(intent_journal_));
    target_write_intent_pending_ = false;
}

RescueOtaInstallerStatus ProductionRescueOtaInstaller::beginInstall(
    const OtaManifestV2 &manifest,
    const RescueOtaSessionBinding &binding,
    const OtaV2VerificationContext &verification_context,
    const uint8_t verified_ota_public_key_digest[32]
) {
    if (begin_install_working_set_.busy()) {
        return RescueOtaInstallerStatus::ResourceLimit;
    }
    BeginInstallWorkingSetOwner::Lease working =
        begin_install_working_set_.tryAcquire();
    if (!working.valid()) {
        return fail(PlatformRescueOtaStatus::ResourceLimit, false);
    }
    if (!staged_ || admission_ == nullptr || flash_active_ ||
        journal_published_ || terminal_ready_ ||
        staged_journal_admission_ == StagedJournalAdmission::None) {
        return fail(PlatformRescueOtaStatus::InvalidState, false);
    }
    // The verified context came from the one-shot manifest authorization, not
    // from this caller. Re-hash its exact fixed 65-byte key immediately before
    // any authority, journal or flash mutation and bind it independently to
    // both the authorization token and the durable pre-TLS intent binding.
    OtaV2VerificationContext &context_snapshot =
        working->context_snapshot;
    context_snapshot = verification_context;
    uint8_t *const staged_key_digest = working->staged_key_digest;
    struct ScopedInstallContextWipe {
        OtaV2VerificationContext *context;
        uint8_t *digest;
        ~ScopedInstallContextWipe() {
            CryptoProvider::secureZero(context, sizeof(*context));
            CryptoProvider::secureZero(digest, 32);
        }
    } context_wipe{&context_snapshot, staged_key_digest};
    CryptoStatus key_status = CryptoStatus::InvalidArgument;
#if defined(RANGELINK_NATIVE_TESTING) || \
    defined(RANGELINK_PHASE2_C3_STANDALONE) || \
    defined(RANGELINK_RESCUE_OTA_PLATFORM_STANDALONE)
    if (force_ota_key_hash_resource_limit_for_testing_) {
        key_status = CryptoStatus::ResourceLimit;
    } else
#endif
    {
        key_status = hashVerificationContextOtaKey(
            context_snapshot, staged_key_digest);
    }
    if (key_status != CryptoStatus::Ok) {
        return fail(
            key_status == CryptoStatus::ResourceLimit
                ? PlatformRescueOtaStatus::ResourceLimit
                : PlatformRescueOtaStatus::ManifestRejected,
            false);
    }
    if (!verificationContextMatchesInstallBinding(
            context_snapshot, binding) ||
        !bindingMatchesClaims(binding, claims_) ||
        !bytesEqual(staged_key_digest, verified_ota_public_key_digest,
                    sizeof(working->staged_key_digest)) ||
        !bytesEqual(staged_key_digest, binding.ota_public_key_digest,
                    sizeof(working->staged_key_digest))) {
        return fail(PlatformRescueOtaStatus::ManifestRejected, false);
    }
    verification_context_ = context_snapshot;
    RescueOtaRuntimeObservation &observation = working->observation;
    if (!platform_.observeRuntime(observation)) {
        CryptoProvider::secureZero(&observation, sizeof(observation));
        return fail(PlatformRescueOtaStatus::ObservationRejected, false);
    }
    const bool live = claimsAndLiveStateMatch(binding, observation);
    CryptoProvider::secureZero(&observation, sizeof(observation));
    if (!live) {
        return fail(PlatformRescueOtaStatus::HardwareRejected, false);
    }
    uint8_t *const encoded = working->encoded_manifest;
    uint8_t *const tbs = working->encoded_tbs;
    uint8_t *const full_digest = working->full_digest;
    uint8_t *const tbs_digest = working->tbs_digest;
    bool manifest_exact = targetMatchesManifest(
            claims_.authorized_target, manifest) &&
        encodeOtaManifestV2(manifest, encoded) == OtaStatus::Ok &&
        encodeOtaManifestV2Tbs(manifest, tbs) == OtaStatus::Ok;
    if (manifest_exact) {
        const ByteSpan full_span = {
            encoded, sizeof(working->encoded_manifest)};
        const ByteSpan tbs_span = {
            tbs, sizeof(working->encoded_tbs)};
        manifest_exact = CryptoProvider::sha256(
                &full_span, 1, full_digest) == CryptoStatus::Ok &&
            CryptoProvider::sha256(
                &tbs_span, 1, tbs_digest) == CryptoStatus::Ok &&
            bytesEqual(full_digest,
                       claims_.authorized_target.verified_manifest_sha256,
                       sizeof(working->full_digest)) &&
            bytesEqual(tbs_digest,
                       claims_.authorized_target.manifest_tbs_sha256,
                       sizeof(working->tbs_digest)) &&
            bytesEqual(full_digest,
                       binding.intended_verified_manifest_digest,
                       sizeof(working->full_digest));
    }
    CryptoProvider::secureZero(
        encoded, sizeof(working->encoded_manifest));
    CryptoProvider::secureZero(tbs, sizeof(working->encoded_tbs));
    CryptoProvider::secureZero(
        full_digest, sizeof(working->full_digest));
    CryptoProvider::secureZero(
        tbs_digest, sizeof(working->tbs_digest));
    if (!manifest_exact) {
        return fail(PlatformRescueOtaStatus::ManifestRejected, false);
    }
    const bool initial_terminal = staged_journal_admission_ ==
        StagedJournalAdmission::InitialTerminal;
    const bool target_write_retry = staged_journal_admission_ ==
        StagedJournalAdmission::TargetWriteIntentRetry;
    const bool standalone_test = staged_journal_admission_ ==
        StagedJournalAdmission::StandaloneTest;
    const bool journal_domain_exact = standalone_test ||
        (initial_terminal && maintenance_receipt_ != nullptr &&
         acceptance_ != nullptr && journal_ != nullptr &&
         journal_->phase != OtaJournalPhase::TargetWriteIntent &&
         receiptMatchesClaims(*maintenance_receipt_, claims_)) ||
        (target_write_retry && maintenance_receipt_ == nullptr &&
         acceptance_ == nullptr && journal_ != nullptr &&
         journal_->phase == OtaJournalPhase::TargetWriteIntent);
    if (!journal_domain_exact) {
        return fail(PlatformRescueOtaStatus::AdmissionRejected, false);
    }
    VerifiedOtaTransaction &transaction = working->transaction;
    if (!buildTransaction(
            manifest, transaction, working->manifest_evidence,
            working->transaction_target,
            working->transaction_contract)) {
        return fail(PlatformRescueOtaStatus::TransactionRejected, false);
    }
    OtaPartitionIdentity &target = working->flash_target;
    if (!partitionFromTarget(claims_.authorized_target, target)) {
        return fail(PlatformRescueOtaStatus::FlashFailure, false);
    }
    // Reserve the SDK OTA entry before the durable authority/journal boundary.
    // The ESP adapter uses offset-zero sequential resume, so this acquires the
    // SDK allocation/handle without erasing app flash or mutating OTA data.
    flash_active_ = true;
    if (!platform_.beginFlash(target, manifest.image_size)) {
        return fail(PlatformRescueOtaStatus::FlashFailure, true);
    }
    bool journaled = false;
#if defined(RANGELINK_NATIVE_TESTING) || \
    defined(RANGELINK_PHASE2_C3_STANDALONE) || \
    defined(RANGELINK_RESCUE_OTA_PLATFORM_STANDALONE)
    if (standalone_test && test_gate_ != nullptr) {
        journaled = test_gate_->consumeAdmissionAndPublishJournal(
            *admission_, claims_, transaction);
    } else
#endif
    {
        const bool ready = authority_ != nullptr &&
            journal_store_ != nullptr && journal_blobs_ != nullptr &&
            journal_ != nullptr && workspace_ != nullptr &&
            workspace_capacity_ >= kMigrationAuthorityCommitRecordBytes;
        if (ready && initial_terminal) {
            journaled = authority_->beginRescueToOperationalJournal(
                    *admission_, claims_, transaction, *acceptance_,
                    *maintenance_receipt_, *journal_store_, *journal_blobs_,
                    *journal_, workspace_, workspace_capacity_,
                    target_write_permit_) == OtaJournalStatus::Ok;
        } else if (ready && target_write_retry) {
            journaled = authority_->resumeRescueToOperationalJournal(
                    *admission_, claims_, transaction, *journal_store_,
                    *journal_blobs_, *journal_, workspace_,
                    workspace_capacity_, target_write_permit_) ==
                OtaJournalStatus::Ok;
        }
    }
    target_write_intent_pending_ = journaled;
    // The caller's admission, authority acceptance, receipt, workspace and
    // temporary journal record all live in the authenticated call lease. They
    // are detached before that lease can scrub. Only process-lifetime journal
    // objects (or the standalone fake) remain for readback completion.
    detachAuthenticatedInputs(journaled);
    if (!journaled) {
        return fail(PlatformRescueOtaStatus::JournalFailure, true);
    }
    journal_published_ = true;
    if (!platform_.armFlashMutation()) {
        return fail(PlatformRescueOtaStatus::FlashFailure, true);
    }
    manifest_ = manifest;
    binding_ = binding;
    streamed_length_ = 0;
    status_ = PlatformRescueOtaStatus::Ok;
    return RescueOtaInstallerStatus::Ok;
}

RescueOtaInstallerStatus ProductionRescueOtaInstaller::writeImage(
    uint32_t offset,
    const uint8_t *bytes,
    size_t length
) {
    if (!flash_active_ || bytes == nullptr || length == 0 ||
        offset != streamed_length_ ||
        streamed_length_ > manifest_.image_size ||
        length > static_cast<size_t>(manifest_.image_size -
                                     streamed_length_) ||
        !platform_.writeFlash(offset, bytes, length)) {
        return fail(PlatformRescueOtaStatus::FlashFailure, true);
    }
    streamed_length_ += static_cast<uint32_t>(length);
    return RescueOtaInstallerStatus::Ok;
}

RescueOtaInstallerStatus ProductionRescueOtaInstaller::endImageStream() {
    if (!flash_active_ || streamed_length_ != manifest_.image_size) {
        return fail(PlatformRescueOtaStatus::ShortImage, true);
    }
    FinishInstallWorkingSetOwner::Lease working_lease =
        finish_install_working_set_.tryAcquire();
    if (!working_lease.valid()) {
        return RescueOtaInstallerStatus::ResourceLimit;
    }
    FinishInstallWorkingSet *const working = &*working_lease;
    uint8_t *const streaming_digest = working->streaming_digest;
    if (!platform_.finishFlash(streaming_digest)) {
        return fail(PlatformRescueOtaStatus::FlashFailure, true);
    }
    flash_active_ = false;
    if (!bytesEqual(streaming_digest, manifest_.image_digest,
                    sizeof(working->streaming_digest))) {
        platform_.abortFlash();
        return fail(PlatformRescueOtaStatus::DigestMismatch, false);
    }
    OtaPartitionIdentity &target = working->target;
    RescueOtaFullReadbackEvidence &readback = working->readback;
    if (!partitionFromTarget(claims_.authorized_target, target) ||
        !platform_.fullReadback(target, manifest_.image_size, readback)) {
        platform_.abortFlash();
        return fail(PlatformRescueOtaStatus::ReadbackFailure, false);
    }
    const bool exact_readback =
        readback.partition.slot == target.slot &&
        readback.partition.address == target.address &&
        readback.partition.size == target.size &&
        readback.image_length == manifest_.image_size &&
        readback.valid_descriptor_count == 1 &&
        bytesEqual(readback.image_sha256, manifest_.image_digest,
                   sizeof(readback.image_sha256)) &&
        bytesEqual(readback.image_sha256, streaming_digest,
                   sizeof(readback.image_sha256)) &&
        otaImageDescriptorMatchesManifest(readback.descriptor, manifest_);
    if (!exact_readback) {
        const PlatformRescueOtaStatus failure =
            readback.valid_descriptor_count != 1 ||
            !otaImageDescriptorMatchesManifest(readback.descriptor, manifest_)
                ? PlatformRescueOtaStatus::DescriptorMismatch
                : PlatformRescueOtaStatus::DigestMismatch;
        platform_.abortFlash();
        return fail(failure, false);
    }
    OtaTargetWriteReadbackEvidence &intent_readback =
        working->intent_readback;
    intent_readback.partition = readback.partition;
    intent_readback.image_length = readback.image_length;
    memcpy(intent_readback.image_sha256, readback.image_sha256,
           sizeof(intent_readback.image_sha256));
    intent_readback.software_version = readback.descriptor.software_version;
    intent_readback.secure_version = readback.descriptor.secure_version;
    intent_readback.capability =
        capabilityFromOperationalTarget(claims_.authorized_target);
    // ImageVerified is forbidden until the entire target was independently
    // read and its exact transaction tuple was accepted by the one-shot
    // TargetWriteIntent permit.
    if (!completeTargetWriteIntent(intent_readback)) {
        platform_.abortFlash();
        return fail(PlatformRescueOtaStatus::JournalFailure, false);
    }
    memset(&terminal_claims_, 0, sizeof(terminal_claims_));
    terminal_claims_.authority_serial = binding_.authority_serial;
    terminal_claims_.boot_session_nonce = binding_.boot_session_nonce;
    terminal_claims_.client_id = authenticated_claims_.client_id;
    terminal_claims_.target_partition = binding_.target_partition;
    terminal_claims_.target_partition_address = target.address;
    terminal_claims_.target_partition_size = target.size;
    terminal_claims_.streamed_length = streamed_length_;
    terminal_claims_.full_readback_length = readback.image_length;
    memcpy(terminal_claims_.manifest_authorization_digest,
           binding_.intended_verified_manifest_digest,
           sizeof(terminal_claims_.manifest_authorization_digest));
    memcpy(terminal_claims_.streaming_digest, streaming_digest,
           sizeof(terminal_claims_.streaming_digest));
    memcpy(terminal_claims_.full_readback_digest, readback.image_sha256,
           sizeof(terminal_claims_.full_readback_digest));
    memcpy(terminal_claims_.tls_session_nonce,
           authenticated_claims_.tls_session_nonce,
           sizeof(terminal_claims_.tls_session_nonce));
    memcpy(terminal_claims_.challenge_nonce,
           authenticated_claims_.challenge_nonce,
           sizeof(terminal_claims_.challenge_nonce));
    terminal_ready_ = true;
    status_ = PlatformRescueOtaStatus::Ok;
    return RescueOtaInstallerStatus::Ok;
}

bool ProductionRescueOtaInstaller::completeTargetWriteIntent(
    const OtaTargetWriteReadbackEvidence &readback
) {
    if (!target_write_intent_pending_) return false;
    bool completed = false;
#if defined(RANGELINK_NATIVE_TESTING) || \
    defined(RANGELINK_PHASE2_C3_STANDALONE) || \
    defined(RANGELINK_RESCUE_OTA_PLATFORM_STANDALONE)
    if (test_gate_ != nullptr) {
        completed = test_gate_->completeTargetWriteIntent(readback);
    } else
#endif
    {
        completed = journal_store_ != nullptr && journal_blobs_ != nullptr &&
            target_write_permit_.valid() &&
            journal_store_->completeTargetWriteIntent(
                *journal_blobs_, intent_journal_, target_write_permit_,
                readback) == OtaJournalStatus::Ok;
    }
    if (!completed) return false;
    journal_store_ = nullptr;
    journal_blobs_ = nullptr;
#if defined(RANGELINK_NATIVE_TESTING) || \
    defined(RANGELINK_PHASE2_C3_STANDALONE) || \
    defined(RANGELINK_RESCUE_OTA_PLATFORM_STANDALONE)
    test_gate_ = nullptr;
#endif
    resetTargetWriteIntentCapability();
    return true;
}

RescueOtaInstallerStatus
ProductionRescueOtaInstaller::commitVerifiedInstall() {
    if (!terminal_ready_ || !terminal_issued_ || !journal_published_ ||
        flash_active_) {
        return fail(PlatformRescueOtaStatus::InvalidState, true);
    }
    // Deliberately no boot selection here. C2a boot reconciliation is the sole
    // owner of the later BootSelected transition.
    status_ = PlatformRescueOtaStatus::Completed;
    return RescueOtaInstallerStatus::Ok;
}

void ProductionRescueOtaInstaller::abortInstall() {
    reset(true);
    status_ = PlatformRescueOtaStatus::InvalidState;
}

void ProductionRescueOtaInstaller::zeroizeInstallerSession() {
    const PlatformRescueOtaStatus final_status = status_;
    reset(false);
    status_ = final_status;
}

bool ProductionRescueOtaInstaller::sealTerminalEvidence(
    RescueOtaInstallTerminalEvidence &output
) {
    if (!terminal_ready_ || terminal_issued_ ||
        !output.seal(terminal_claims_)) {
        return false;
    }
    terminal_issued_ = true;
    return true;
}

void ProductionRescueOtaInstaller::cancelStaged() {
    reset(true);
    status_ = PlatformRescueOtaStatus::Idle;
}

bool ProductionRescueOtaInstaller::active() const {
    return staged_ || flash_active_ || terminal_ready_;
}

bool ProductionRescueOtaInstaller::journalPublished() const {
    return journal_published_;
}

PlatformRescueOtaStatus ProductionRescueOtaInstaller::status() const {
    return status_;
}

void ProductionRescueOtaInstaller::reset(bool abort_flash) {
    if (abort_flash && flash_active_) platform_.abortFlash();
    detachAuthenticatedInputs(false);
    resetTargetWriteIntentCapability();
    CryptoProvider::secureZero(&verification_context_,
                               sizeof(verification_context_));
    CryptoProvider::secureZero(&authenticated_claims_,
                               sizeof(authenticated_claims_));
    CryptoProvider::secureZero(&claims_, sizeof(claims_));
    CryptoProvider::secureZero(&manifest_, sizeof(manifest_));
    CryptoProvider::secureZero(&binding_, sizeof(binding_));
    CryptoProvider::secureZero(&terminal_claims_, sizeof(terminal_claims_));
    streamed_length_ = 0;
    staged_ = false;
    flash_active_ = false;
    journal_published_ = false;
    terminal_ready_ = false;
    terminal_issued_ = false;
    staged_journal_admission_ = StagedJournalAdmission::None;
}

RescueOtaInstallerStatus ProductionRescueOtaInstaller::fail(
    PlatformRescueOtaStatus status,
    bool abort_flash
) {
    reset(abort_flash);
    status_ = status;
    return status == PlatformRescueOtaStatus::ResourceLimit
        ? RescueOtaInstallerStatus::ResourceLimit
        : status == PlatformRescueOtaStatus::ManifestRejected ||
              status == PlatformRescueOtaStatus::AdmissionRejected ||
              status == PlatformRescueOtaStatus::HardwareRejected ||
              status == PlatformRescueOtaStatus::TransactionRejected
            ? RescueOtaInstallerStatus::Rejected
            : RescueOtaInstallerStatus::IoFailure;
}

ProductionRescueOtaCoordinator::ProductionRescueOtaCoordinator(
    ProductionRescueOtaAuthenticator &authenticator,
    ProductionRescueOtaInstaller &installer,
    RescueOtaPlatformOps &platform
) : authenticator_(authenticator), installer_(installer), platform_(platform),
    session_(installer), armed_(false) {
    CryptoProvider::secureZero(&binding_, sizeof(binding_));
    CryptoProvider::secureZero(&policy_, sizeof(policy_));
    CryptoProvider::secureZero(&config_, sizeof(config_));
}

ProductionRescueOtaCoordinator::~ProductionRescueOtaCoordinator() {
    shutdown();
}

PlatformRescueOtaStatus ProductionRescueOtaCoordinator::arm(
    RescueOtaSessionAdmission &session_admission,
    const RescueOtaSessionBinding &expected_binding,
    const RescueOtaRole2ServicePolicy &policy,
    const RescueOtaSessionConfig &config,
    uint64_t now_ms
) {
    const RescueOtaSessionState prior_state = session_.state();
    if (armed_ && prior_state != RescueOtaSessionState::Completed &&
        prior_state != RescueOtaSessionState::Faulted &&
        prior_state != RescueOtaSessionState::Expired &&
        prior_state != RescueOtaSessionState::Disabled) {
        return PlatformRescueOtaStatus::InvalidState;
    }
    shutdown();
    RescueOtaRuntimeObservation observation = {};
    const bool observed = platform_.observeRuntime(observation);
    OtaPartitionIdentity rescue = {};
    const bool exact = observed && policy.valid() &&
        policy.rescue_discovery_enabled == config.publish_discovery_hint &&
        expected_binding.production_hardware_lockdown_complete &&
        observation.hardware_hardening_flags ==
            kMigrationRequiredHardwareHardeningFlags &&
        observation.running_from_rescue &&
        observation.stored_sta_profile_present ==
            policy.stored_sta_profile_present &&
        observation.stored_sta_associated &&
        observation.active_normal_services == 0 &&
        observation.boot_session_nonce ==
            expected_binding.boot_session_nonce &&
        bytesEqual(observation.board_id, expected_binding.board_id,
                   sizeof(observation.board_id)) &&
        partitionFromMigration(observation.running_rescue, rescue) &&
        static_cast<uint8_t>(rescue.slot) ==
            static_cast<uint8_t>(
                expected_binding.running_rescue_partition) &&
        rescue.address == expected_binding.running_rescue_partition_address &&
        rescue.size == expected_binding.running_rescue_partition_size &&
        bytesEqual(observation.running_rescue.image_sha256,
                   expected_binding.rescue_image_digest,
                   sizeof(observation.running_rescue.image_sha256));
    CryptoProvider::secureZero(&observation, sizeof(observation));
    CryptoProvider::secureZero(&rescue, sizeof(rescue));
    if (!exact) return observed ? PlatformRescueOtaStatus::PolicyRejected
                                : PlatformRescueOtaStatus::ObservationRejected;
    const RescueOtaSessionStatus armed = session_.armExact(
        session_admission, expected_binding, config, now_ms);
    if (armed != RescueOtaSessionStatus::Ok) {
        return PlatformRescueOtaStatus::AdmissionRejected;
    }
    binding_ = expected_binding;
    policy_ = policy;
    config_ = config;
    armed_ = true;
    return PlatformRescueOtaStatus::Ok;
}

RescueOtaSessionStatus ProductionRescueOtaCoordinator::openClient(
    uint64_t client_id, uint32_t peer_ipv4, uint64_t now_ms
) { return session_.openClient(client_id, peer_ipv4, now_ms); }

RescueOtaSessionStatus
ProductionRescueOtaCoordinator::acceptTlsChannel(
    const RescueOtaTlsChannelObservation &channel,
    uint64_t now_ms,
    RescueOtaChallenge &challenge,
    RescueOtaChallengeProofContext &proof_context
) {
    RescueOtaTlsChannelEvidence evidence;
    if (!armed_ || session_.state() != RescueOtaSessionState::TlsHandshake ||
        session_.activeClient() != channel.client_id ||
        authenticator_.beginTlsChannel(
            binding_, channel, now_ms, config_.authentication_timeout_ms,
            evidence, challenge, proof_context) !=
                PlatformRescueOtaStatus::Ok) {
        return RescueOtaSessionStatus::AuthenticationRejected;
    }
    const RescueOtaSessionStatus result = session_.tlsReady(
        channel.client_id, evidence, now_ms);
    if (result != RescueOtaSessionStatus::Ok) authenticator_.clear();
    return result;
}

RescueOtaSessionStatus ProductionRescueOtaCoordinator::authenticate(
    const RescueOtaChallengeResponse &response,
    uint64_t now_ms
) {
    RescueOtaAuthenticatedSession authenticated;
    if (!armed_ ||
        session_.state() != RescueOtaSessionState::AwaitingAuthentication ||
        session_.activeClient() != response.client_id ||
        authenticator_.authenticate(
            binding_, response, now_ms,
            authenticated) != PlatformRescueOtaStatus::Ok) {
        return RescueOtaSessionStatus::AuthenticationRejected;
    }
    const RescueOtaSessionStatus result = session_.acceptAuthenticatedSession(
        response.client_id, authenticated, now_ms);
    if (result != RescueOtaSessionStatus::Ok) authenticator_.clear();
    return result;
}

RescueOtaSessionStatus ProductionRescueOtaCoordinator::receiveBytes(
    uint64_t client_id,
    const uint8_t *bytes,
    size_t length,
    uint64_t now_ms
) {
    const RescueOtaSessionStatus result = session_.receiveBytes(
        client_id, bytes, length, now_ms);
    if (stateEndsAuthenticationLifetime(session_.state())) {
        authenticator_.clear();
    }
    return result;
}

RescueOtaSessionStatus ProductionRescueOtaCoordinator::verifyManifest(
    uint64_t client_id,
    const OtaV2VerificationContext &context,
    RescueOtaManifestAuthorization &authorization,
    uint64_t now_ms
) {
    const RescueOtaSessionStatus result =
        session_.verifyPendingManifestAuthorization(
        client_id, context, authorization, now_ms);
    if (stateEndsAuthenticationLifetime(session_.state())) {
        authenticator_.clear();
    }
    return result;
}

RescueOtaSessionStatus ProductionRescueOtaCoordinator::beginInstall(
    uint64_t client_id,
    RescueOtaManifestAuthorization &authorization,
    MigrationRescueOtaSessionAdmission &migration_admission,
    AtomicMigrationAuthorityStore &authority,
    AtomicOtaJournalStore &journal_store,
    OtaJournalBlobStore &journal_blobs,
    OtaJournalRecord &journal,
    const OtaTerminalReceipt &maintenance_receipt,
    OtaDurableAuthorityAcceptance &acceptance,
    uint8_t *workspace,
    size_t workspace_capacity,
    uint64_t now_ms
) {
    if (!armed_ ||
        session_.state() !=
            RescueOtaSessionState::AwaitingManifestAuthorization ||
        session_.activeClient() != client_id) {
        return client_id == 0 || session_.activeClient() != client_id
            ? RescueOtaSessionStatus::WrongClient
            : RescueOtaSessionStatus::InvalidState;
    }
    RescueOtaAuthenticatedSessionClaims claims = {};
    if (!authenticator_.consumeInstallClaims(claims) ||
        installer_.stage(
            migration_admission, claims, authority,
            journal_store, journal_blobs, journal, maintenance_receipt,
            acceptance, workspace, workspace_capacity) !=
            PlatformRescueOtaStatus::Ok) {
        CryptoProvider::secureZero(&claims, sizeof(claims));
        authorization.invalidate();
        installer_.cancelStaged();
        return RescueOtaSessionStatus::AdmissionRejected;
    }
    CryptoProvider::secureZero(&claims, sizeof(claims));
    const RescueOtaSessionStatus result = session_.beginAuthorizedInstall(
        client_id, authorization, now_ms);
    if (result != RescueOtaSessionStatus::Ok) installer_.cancelStaged();
    return result;
}

RescueOtaSessionStatus
ProductionRescueOtaCoordinator::resumeTargetWriteInstall(
    uint64_t client_id,
    RescueOtaManifestAuthorization &authorization,
    MigrationRescueOtaSessionAdmission &migration_admission,
    AtomicMigrationAuthorityStore &authority,
    AtomicOtaJournalStore &journal_store,
    OtaJournalBlobStore &journal_blobs,
    OtaJournalRecord &target_write_intent,
    uint8_t *workspace,
    size_t workspace_capacity,
    uint64_t now_ms
) {
    if (!armed_ ||
        session_.state() !=
            RescueOtaSessionState::AwaitingManifestAuthorization ||
        session_.activeClient() != client_id ||
        target_write_intent.phase != OtaJournalPhase::TargetWriteIntent) {
        return client_id == 0 || session_.activeClient() != client_id
            ? RescueOtaSessionStatus::WrongClient
            : RescueOtaSessionStatus::InvalidState;
    }
    RescueOtaAuthenticatedSessionClaims claims = {};
    if (!authenticator_.consumeInstallClaims(claims) ||
        installer_.stageTargetWriteRetry(
            migration_admission, claims, authority, journal_store,
            journal_blobs, target_write_intent, workspace,
            workspace_capacity) != PlatformRescueOtaStatus::Ok) {
        CryptoProvider::secureZero(&claims, sizeof(claims));
        authorization.invalidate();
        installer_.cancelStaged();
        return RescueOtaSessionStatus::AdmissionRejected;
    }
    CryptoProvider::secureZero(&claims, sizeof(claims));
    const RescueOtaSessionStatus result = session_.beginAuthorizedInstall(
        client_id, authorization, now_ms);
    if (result != RescueOtaSessionStatus::Ok) installer_.cancelStaged();
    return result;
}

RescueOtaSessionStatus ProductionRescueOtaCoordinator::complete(
    uint64_t client_id, uint64_t now_ms
) {
    if (!armed_ ||
        session_.state() != RescueOtaSessionState::AwaitingTerminalEvidence ||
        session_.activeClient() != client_id) {
        return client_id == 0 || session_.activeClient() != client_id
            ? RescueOtaSessionStatus::WrongClient
            : RescueOtaSessionStatus::InvalidState;
    }
    RescueOtaInstallTerminalEvidence evidence;
    if (!installer_.sealTerminalEvidence(evidence)) {
        return RescueOtaSessionStatus::TerminalEvidenceRejected;
    }
    const RescueOtaSessionStatus result =
        session_.completeWithTerminalEvidence(
        client_id, evidence, now_ms);
    if (stateEndsAuthenticationLifetime(session_.state())) {
        authenticator_.clear();
    }
    return result;
}

RescueOtaSessionStatus ProductionRescueOtaCoordinator::disconnect(
    uint64_t client_id,
    RescueOtaDisconnectReason reason,
    uint64_t now_ms
) {
    if (client_id == 0 || session_.activeClient() != client_id) {
        return RescueOtaSessionStatus::WrongClient;
    }
    const RescueOtaSessionStatus result = session_.disconnect(
        client_id, reason, now_ms);
    if (result != RescueOtaSessionStatus::WrongClient) {
        authenticator_.clear();
    }
    return result;
}

RescueOtaSessionStatus ProductionRescueOtaCoordinator::tick(
    uint64_t now_ms
) {
    const RescueOtaSessionStatus result = session_.tick(now_ms);
    if (stateEndsAuthenticationLifetime(session_.state())) {
        authenticator_.clear();
    }
    return result;
}

RescueOtaSessionStatus ProductionRescueOtaCoordinator::discoveryHint(
    RescueOtaDiscoveryHint &output
) const {
    if (!armed_ || !policy_.permitsRescueDiscovery()) {
        CryptoProvider::secureZero(&output, sizeof(output));
        return RescueOtaSessionStatus::NotAvailable;
    }
    return session_.discoveryHint(output);
}

void ProductionRescueOtaCoordinator::shutdown() {
    session_.shutdown();
    authenticator_.clear();
    installer_.cancelStaged();
    CryptoProvider::secureZero(&binding_, sizeof(binding_));
    CryptoProvider::secureZero(&policy_, sizeof(policy_));
    CryptoProvider::secureZero(&config_, sizeof(config_));
    armed_ = false;
}

RescueOtaSessionState ProductionRescueOtaCoordinator::state() const {
    return session_.state();
}

const RescueOtaRole2ServicePolicy &
ProductionRescueOtaCoordinator::policy() const { return policy_; }

} // namespace production
} // namespace rangelink

#if defined(ARDUINO_ARCH_ESP32)

#include <esp_app_format.h>
#include <esp_heap_caps.h>
#include <esp_image_format.h>
#include <esp_ota_ops.h>
#include <esp_partition.h>
#include <esp_task_wdt.h>
#include <freertos/FreeRTOS.h>
#include <freertos/semphr.h>
#include <freertos/task.h>
#include <mbedtls/sha256.h>
#include <new>

namespace rangelink {
namespace production {
namespace {

constexpr size_t kRescueReadChunkBytes = 2048;
constexpr size_t kRescueDescriptorOverlapBytes =
    kOtaImageDescriptorBytes - 1U;
constexpr size_t kRescueReadYieldIntervalBytes = 64U * 1024U;

struct Role2RescueOtaReadWorkingSet final {
    uint8_t buffer[
        kRescueReadChunkBytes + kRescueDescriptorOverlapBytes];

    Role2RescueOtaReadWorkingSet() : buffer{} {}
};

using Role2RescueOtaReadWorkingSetOwner =
    Role2RescueWorkingSetOwner<Role2RescueOtaReadWorkingSet>;

bool espHashStarts(mbedtls_sha256_context &context) {
    mbedtls_sha256_init(&context);
    if (mbedtls_sha256_starts(&context, 0) == 0) return true;
    mbedtls_sha256_free(&context);
    return false;
}

const esp_partition_t *espCanonicalPartition(
    const OtaPartitionIdentity &identity
) {
    if (!isCanonicalOtaPartition(identity)) return nullptr;
    const esp_partition_subtype_t subtype =
        identity.slot == OtaImageSlot::Ota0
            ? ESP_PARTITION_SUBTYPE_APP_OTA_0
            : ESP_PARTITION_SUBTYPE_APP_OTA_1;
    const esp_partition_t *partition = esp_partition_find_first(
        ESP_PARTITION_TYPE_APP, subtype, nullptr);
    return partition != nullptr && partition->address == identity.address &&
            partition->size == identity.size
        ? partition : nullptr;
}

bool readEspImage(
    const OtaPartitionIdentity &identity,
    uint32_t exact_length,
    RescueOtaFullReadbackEvidence &output,
    Role2RescueOtaReadWorkingSetOwner &working_set
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    Role2RescueOtaReadWorkingSetOwner::Lease working =
        working_set.tryAcquire();
    if (!working.valid()) return false;
    const esp_partition_t *partition = espCanonicalPartition(identity);
    if (partition == nullptr || exact_length == 0 ||
        exact_length > partition->size) {
        return false;
    }
    const esp_partition_pos_t position = {
        partition->address, partition->size};
    esp_image_metadata_t metadata = {};
    esp_app_desc_t app_description = {};
    if (esp_image_verify(ESP_IMAGE_VERIFY_SILENT, &position, &metadata) !=
            ESP_OK ||
        metadata.image_len != exact_length ||
        esp_ota_get_partition_description(partition, &app_description) !=
            ESP_OK ||
        app_description.secure_version == 0) {
        return false;
    }
    uint8_t *const buffer = working->buffer;
    mbedtls_sha256_context hash;
    bool ok = espHashStarts(hash);
    size_t offset = 0;
    size_t carry = 0;
    size_t descriptor_count = 0;
    OtaImageDescriptor selected = {};
    while (ok && offset < exact_length) {
        const size_t remaining = exact_length - offset;
        const size_t count = remaining < kRescueReadChunkBytes
            ? remaining : kRescueReadChunkBytes;
        ok = esp_partition_read(
                partition, offset, buffer + carry, count) == ESP_OK &&
            mbedtls_sha256_update(&hash, buffer + carry, count) == 0;
        if (!ok) break;
        const size_t available = carry + count;
        for (size_t index = 0;
             index + kOtaImageDescriptorBytes <= available; ++index) {
            if (buffer[index] != 'R' || buffer[index + 1] != 'L' ||
                buffer[index + 2] != 'I' || buffer[index + 3] != 'C') {
                continue;
            }
            OtaImageDescriptor candidate = {};
            if (decodeOtaImageDescriptor(
                    buffer + index, kOtaImageDescriptorBytes, candidate) ==
                    OtaImageDescriptorStatus::Ok) {
                ++descriptor_count;
                selected = candidate;
            }
        }
        carry = available < kRescueDescriptorOverlapBytes
            ? available : kRescueDescriptorOverlapBytes;
        memmove(buffer, buffer + available - carry, carry);
        offset += count;
        if (offset % kRescueReadYieldIntervalBytes == 0) {
            taskYIELD();
            if (esp_task_wdt_status(nullptr) == ESP_OK) {
                (void)esp_task_wdt_reset();
            }
        }
    }
    uint8_t digest[32] = {};
    if (ok) ok = mbedtls_sha256_finish(&hash, digest) == 0;
    mbedtls_sha256_free(&hash);
    if (!ok || descriptor_count != 1 ||
        selected.secure_version != app_description.secure_version) {
        CryptoProvider::secureZero(digest, sizeof(digest));
        CryptoProvider::secureZero(&selected, sizeof(selected));
        return false;
    }
    output.partition = identity;
    output.image_length = exact_length;
    memcpy(output.image_sha256, digest, sizeof(output.image_sha256));
    output.descriptor = selected;
    output.valid_descriptor_count = descriptor_count;
    CryptoProvider::secureZero(digest, sizeof(digest));
    CryptoProvider::secureZero(&selected, sizeof(selected));
    return true;
}

bool readbackMatchesMigration(
    const RescueOtaFullReadbackEvidence &evidence,
    const MigrationRescueIdentity &expected
) {
    OtaPartitionIdentity partition = {};
    return partitionFromMigration(expected, partition) &&
        evidence.partition.slot == partition.slot &&
        evidence.partition.address == partition.address &&
        evidence.partition.size == partition.size &&
        evidence.image_length == expected.image_length &&
        evidence.valid_descriptor_count == 1 &&
        evidence.descriptor.reader_abi == expected.reader_abi &&
        evidence.descriptor.software_version == expected.software_version &&
        evidence.descriptor.secure_version == expected.secure_version &&
        bytesEqual(evidence.descriptor.product_id, kRangeLinkOtaProductId,
                   sizeof(evidence.descriptor.product_id)) &&
        bytesEqual(evidence.image_sha256, expected.image_sha256,
                   sizeof(evidence.image_sha256));
}

OtaImageCapabilityBinding capabilityFromDescriptor(
    const OtaImageDescriptor &descriptor,
    uint32_t verified_length
) {
    OtaImageCapabilityBinding capability = {};
    memcpy(capability.product_id, descriptor.product_id,
           sizeof(capability.product_id));
    capability.role = descriptor.role;
    capability.reader_abi = descriptor.reader_abi;
    capability.writer_schema = descriptor.writer_schema;
    capability.readable_schema_mask = descriptor.readable_schema_mask;
    capability.journal_abi = descriptor.journal_abi;
    capability.authority_abi = descriptor.authority_abi;
    capability.feature_mask = descriptor.feature_mask;
    capability.verified_image_length = verified_length;
    return capability;
}

void *allocateRescueOtaPlatformInternal(void *, size_t bytes) {
    static_assert(alignof(Role2RescueOtaReadWorkingSet) <=
                      alignof(uint64_t),
                  "Role-2 OTA working-set alignment changed");
    return heap_caps_aligned_alloc(
        alignof(uint64_t), bytes,
        MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
}

void scrubRescueOtaPlatformInternal(
    void *, void *memory, size_t bytes
) {
    if (memory != nullptr && bytes != 0U) {
        CryptoProvider::secureZero(memory, bytes);
    }
}

void releaseRescueOtaPlatformInternal(void *, void *memory) {
    if (memory != nullptr) heap_caps_free(memory);
}

RescueOtaInternalMemoryBand internalMemoryBand(size_t largest_block) {
    if (largest_block == 0U) {
        return RescueOtaInternalMemoryBand::Unobserved;
    }
    if (largest_block < 8U * 1024U) {
        return RescueOtaInternalMemoryBand::Below8KiB;
    }
    if (largest_block < 16U * 1024U) {
        return RescueOtaInternalMemoryBand::KiB8To16;
    }
    if (largest_block < 32U * 1024U) {
        return RescueOtaInternalMemoryBand::KiB16To32;
    }
    return RescueOtaInternalMemoryBand::AtLeast32KiB;
}

} // namespace

struct EspRescueOtaPlatformOps::Impl {
    EspRescueOtaRuntimeIdentityProvider &identity_provider;
    StaticSemaphore_t mutex_storage;
    SemaphoreHandle_t mutex;
    Role2RescueOtaReadWorkingSetOwner read_working_set;
    const esp_partition_t *target;
    esp_ota_handle_t handle;
    mbedtls_sha256_context hash;
    uint32_t expected_length;
    uint32_t written;
    bool hash_initialized;
    bool active;
    bool mutation_armed;
    TaskHandle_t owner_task;
    size_t largest_internal_before_resume;
    size_t largest_internal_before_end;

    class Guard {
    public:
        explicit Guard(Impl &owner)
            : owner_(owner), locked_(owner_.mutex != nullptr &&
                  xSemaphoreTake(owner_.mutex, 0) == pdTRUE) {}
        ~Guard() {
            if (locked_) (void)xSemaphoreGive(owner_.mutex);
        }
        bool locked() const { return locked_; }
        Guard(const Guard &) = delete;
        Guard &operator=(const Guard &) = delete;
    private:
        Impl &owner_;
        bool locked_;
    };

    explicit Impl(EspRescueOtaRuntimeIdentityProvider &provider)
        : identity_provider(provider), mutex_storage{}, mutex(nullptr),
          read_working_set{}, target(nullptr), handle(0), hash{},
          expected_length(0), written(0), hash_initialized(false),
          active(false), mutation_armed(false), owner_task(nullptr),
          largest_internal_before_resume(0),
          largest_internal_before_end(0) {
        static_assert(alignof(Impl) <= alignof(uint64_t),
                      "Role-2 OTA owner alignment changed");
        mutex = xSemaphoreCreateMutexStatic(&mutex_storage);
        const Role2RescueOtaReadWorkingSetOwner::Operations operations = {
            nullptr,
            &allocateRescueOtaPlatformInternal,
            &scrubRescueOtaPlatformInternal,
            &releaseRescueOtaPlatformInternal,
        };
        (void)read_working_set.reserve(operations);
    }

    bool calledByOwner() const {
        return owner_task != nullptr &&
            owner_task == xTaskGetCurrentTaskHandle();
    }

    void clear(bool abort_flash) {
        if (abort_flash && handle != 0) (void)esp_ota_abort(handle);
        if (hash_initialized) mbedtls_sha256_free(&hash);
        target = nullptr;
        handle = 0;
        expected_length = 0;
        written = 0;
        hash_initialized = false;
        active = false;
        mutation_armed = false;
        owner_task = nullptr;
    }
};

EspRescueOtaPlatformOps::EspRescueOtaPlatformOps(
    EspRescueOtaRuntimeIdentityProvider &identity_provider
) : impl_owner_{}, impl_(nullptr) {
    const Role2InternalObjectOwner<Impl>::Operations operations = {
        nullptr,
        &allocateRescueOtaPlatformInternal,
        &scrubRescueOtaPlatformInternal,
        &releaseRescueOtaPlatformInternal,
    };
    if (impl_owner_.reserve(operations, identity_provider)) {
        impl_ = impl_owner_.get();
    }
}

EspRescueOtaPlatformOps::~EspRescueOtaPlatformOps() {
    if (impl_ != nullptr) impl_->clear(true);
    impl_ = nullptr;
}

bool EspRescueOtaPlatformOps::resourcesReady() const {
    return impl_ != nullptr && impl_owner_.ready() && impl_->mutex != nullptr &&
        impl_->read_working_set.ready() &&
        !impl_->read_working_set.busy();
}

bool EspRescueOtaPlatformOps::readInternalMemoryTelemetry(
    RescueOtaInternalMemoryTelemetry &output
) const {
    output = {
        RescueOtaInternalMemoryBand::Unobserved,
        RescueOtaInternalMemoryBand::Unobserved,
    };
    if (impl_ == nullptr) return false;
    Impl::Guard guard(*impl_);
    if (!guard.locked()) return false;
    output.before_handle_reservation =
        internalMemoryBand(impl_->largest_internal_before_resume);
    output.before_sdk_end_verification =
        internalMemoryBand(impl_->largest_internal_before_end);
    return true;
}

bool EspRescueOtaPlatformOps::observeRuntime(
    RescueOtaRuntimeObservation &output
) {
    if (impl_ == nullptr) return false;
    Impl::Guard guard(*impl_);
    if (!guard.locked() || impl_->active) return false;
    RescueOtaRuntimeObservation supplied = {};
    if (!impl_->identity_provider.readRuntimeIdentity(supplied)) return false;
    OtaPartitionIdentity running_partition = {};
    OtaPartitionIdentity primary_partition = {};
    if (!partitionFromMigration(supplied.running_rescue,
                                running_partition) ||
        !partitionFromMigration(supplied.primary_partition,
                                primary_partition) ||
        running_partition.slot == primary_partition.slot) {
        CryptoProvider::secureZero(&supplied, sizeof(supplied));
        return false;
    }
    RescueOtaFullReadbackEvidence running = {};
    RescueOtaFullReadbackEvidence primary = {};
    const esp_partition_t *boot = esp_ota_get_running_partition();
    const bool exact = boot != nullptr &&
        boot->address == running_partition.address &&
        readEspImage(running_partition,
                     supplied.running_rescue.image_length, running,
                     impl_->read_working_set) &&
        readEspImage(primary_partition,
                     supplied.primary_partition.image_length, primary,
                     impl_->read_working_set) &&
        readbackMatchesMigration(running, supplied.running_rescue) &&
        readbackMatchesMigration(primary, supplied.primary_partition) &&
        running.descriptor.role == OtaImageRole::V5RescueMigrator;
    if (!exact) {
        CryptoProvider::secureZero(&supplied, sizeof(supplied));
        CryptoProvider::secureZero(&running, sizeof(running));
        CryptoProvider::secureZero(&primary, sizeof(primary));
        return false;
    }
    const OtaImageCapabilityBinding measured = capabilityFromDescriptor(
        running.descriptor, running.image_length);
    if (!capabilityEqual(measured, supplied.running_rescue_capability)) {
        CryptoProvider::secureZero(&supplied, sizeof(supplied));
        CryptoProvider::secureZero(&running, sizeof(running));
        CryptoProvider::secureZero(&primary, sizeof(primary));
        return false;
    }
    output = supplied;
    CryptoProvider::secureZero(&supplied, sizeof(supplied));
    CryptoProvider::secureZero(&running, sizeof(running));
    CryptoProvider::secureZero(&primary, sizeof(primary));
    return true;
}

bool EspRescueOtaPlatformOps::beginFlash(
    const OtaPartitionIdentity &target,
    uint32_t exact_image_length
) {
    if (impl_ == nullptr) return false;
    Impl::Guard guard(*impl_);
    if (!guard.locked() || impl_->active || impl_->target != nullptr ||
        impl_->owner_task != nullptr || exact_image_length == 0 ||
        exact_image_length > target.size) {
        return false;
    }
    const esp_partition_t *partition = espCanonicalPartition(target);
    const esp_partition_t *running = esp_ota_get_running_partition();
    if (partition == nullptr || running == nullptr ||
        partition->address == running->address) {
        return false;
    }
    impl_->target = partition;
    impl_->expected_length = exact_image_length;
    impl_->largest_internal_before_resume =
        heap_caps_get_largest_free_block(
            MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    impl_->largest_internal_before_end = 0;
    // esp_ota_begin() invalidates inactive OTA metadata when rollback is
    // enabled, even in sequential mode. offset-zero esp_ota_resume() reserves
    // the same SDK entry and defers erase/write until esp_ota_write().
    if (esp_ota_resume(
            partition, OTA_WITH_SEQUENTIAL_WRITES, 0, &impl_->handle) !=
            ESP_OK ||
        !espHashStarts(impl_->hash)) {
        impl_->clear(true);
        return false;
    }
    impl_->hash_initialized = true;
    impl_->active = true;
    impl_->mutation_armed = false;
    impl_->owner_task = xTaskGetCurrentTaskHandle();
    return true;
}

bool EspRescueOtaPlatformOps::armFlashMutation() {
    if (impl_ == nullptr) return false;
    Impl::Guard guard(*impl_);
    if (!guard.locked() || !impl_->calledByOwner() || !impl_->active ||
        impl_->mutation_armed || impl_->handle == 0 ||
        impl_->target == nullptr) {
        return false;
    }
    const esp_partition_t *const running = esp_ota_get_running_partition();
    const esp_partition_t *const boot = esp_ota_get_boot_partition();
    esp_ota_img_states_t running_state = ESP_OTA_IMG_UNDEFINED;
    const bool source_exact = running != nullptr && boot != nullptr &&
        running->address == boot->address &&
        running->address != impl_->target->address &&
        esp_ota_get_state_partition(running, &running_state) == ESP_OK &&
        running_state == ESP_OTA_IMG_VALID;
    if (!source_exact) {
        impl_->clear(true);
        return false;
    }

    const esp_err_t invalidated =
        esp_ota_invalidate_inactive_ota_data_slot();
    const esp_partition_t *const running_after =
        esp_ota_get_running_partition();
    const esp_partition_t *const boot_after = esp_ota_get_boot_partition();
    esp_ota_img_states_t running_state_after = ESP_OTA_IMG_UNDEFINED;
    esp_ota_img_states_t target_state = ESP_OTA_IMG_UNDEFINED;
    const esp_err_t target_state_status =
        esp_ota_get_state_partition(impl_->target, &target_state);
    const bool target_not_selectable = inactiveTargetStateAccepted(
        target_state_status, ESP_OK, ESP_ERR_NOT_FOUND, target_state,
        ESP_OTA_IMG_VALID, ESP_OTA_IMG_UNDEFINED, ESP_OTA_IMG_INVALID,
        ESP_OTA_IMG_ABORTED);
    const bool source_still_exact = running_after != nullptr &&
        boot_after != nullptr &&
        running_after->address == running->address &&
        boot_after->address == running->address &&
        esp_ota_get_state_partition(
            running_after, &running_state_after) == ESP_OK &&
        running_state_after == ESP_OTA_IMG_VALID;
    // Only the documented success or already-invalid retry result is
    // admissible. Both still require fresh interpreted SDK evidence that the
    // exact VALID source remains running/selected and the target is absent or
    // reports one of VALID/UNDEFINED/INVALID/ABORTED. VALID here is only the
    // inactive stale image and cannot be selected because running and boot
    // were freshly re-read as the distinct source. NEW, PENDING_VERIFY,
    // unknown states and every other query errno remain fail-closed.
    if (!invalidateOutcomeAccepted(
            invalidated, ESP_OK, ESP_FAIL,
            source_still_exact, target_not_selectable)) {
        impl_->clear(true);
        return false;
    }
    impl_->mutation_armed = true;
    return true;
}

bool EspRescueOtaPlatformOps::writeFlash(
    uint32_t offset,
    const uint8_t *bytes,
    size_t length
) {
    if (impl_ == nullptr) return false;
    Impl::Guard guard(*impl_);
    if (!guard.locked() || !impl_->calledByOwner() || !impl_->active ||
        !impl_->mutation_armed ||
        impl_->handle == 0 ||
        bytes == nullptr || length == 0 || offset != impl_->written ||
        length > static_cast<size_t>(impl_->expected_length -
                                     impl_->written)) {
        return false;
    }
    if (esp_ota_write(impl_->handle, bytes, length) != ESP_OK ||
        mbedtls_sha256_update(&impl_->hash, bytes, length) != 0) {
        return false;
    }
    impl_->written += static_cast<uint32_t>(length);
    return true;
}

bool EspRescueOtaPlatformOps::finishFlash(
    uint8_t streaming_sha256[32]
) {
    if (impl_ == nullptr) {
        if (streaming_sha256 != nullptr) {
            CryptoProvider::secureZero(streaming_sha256, 32);
        }
        return false;
    }
    Impl::Guard guard(*impl_);
    if (!guard.locked() || !impl_->calledByOwner() ||
        streaming_sha256 == nullptr || !impl_->active ||
        impl_->handle == 0 || !impl_->hash_initialized ||
        impl_->written != impl_->expected_length) {
        if (streaming_sha256 != nullptr) {
            CryptoProvider::secureZero(streaming_sha256, 32);
        }
        return false;
    }
    const bool hashed = mbedtls_sha256_finish(
        &impl_->hash, streaming_sha256) == 0;
    mbedtls_sha256_free(&impl_->hash);
    impl_->hash_initialized = false;
    const esp_ota_handle_t completed = impl_->handle;
    impl_->handle = 0;
    // esp_ota_end may allocate while verifying the image (secure-boot and SHA
    // implementation dependent). Capture support evidence, but never use this
    // racy preflight as a correctness guarantee.
    impl_->largest_internal_before_end =
        heap_caps_get_largest_free_block(
            MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    const bool ended = esp_ota_end(completed) == ESP_OK;
    impl_->active = false;
    if (!hashed || !ended) {
        CryptoProvider::secureZero(streaming_sha256, 32);
        impl_->clear(false);
        return false;
    }
    return true;
}

void EspRescueOtaPlatformOps::abortFlash() {
    if (impl_ == nullptr) return;
    Impl::Guard guard(*impl_);
    if (guard.locked()) impl_->clear(true);
}

bool EspRescueOtaPlatformOps::fullReadback(
    const OtaPartitionIdentity &target,
    uint32_t exact_image_length,
    RescueOtaFullReadbackEvidence &output
) {
    if (impl_ == nullptr) {
        CryptoProvider::secureZero(&output, sizeof(output));
        return false;
    }
    Impl::Guard guard(*impl_);
    if (!guard.locked() || !impl_->calledByOwner() || impl_->active ||
        impl_->target == nullptr ||
        impl_->target->address != target.address ||
        exact_image_length != impl_->expected_length) {
        CryptoProvider::secureZero(&output, sizeof(output));
        return false;
    }
    const bool read = readEspImage(
        target, exact_image_length, output, impl_->read_working_set);
    impl_->clear(false);
    return read;
}

} // namespace production
} // namespace rangelink

#endif
