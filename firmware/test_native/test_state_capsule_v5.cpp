#define RANGELINK_PHASE2_C2B_STANDALONE 1
#include "test_support.h"

#include <string.h>
#include <type_traits>

#include "rangelink_production/byte_order.h"
#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/migration_authority.h"
#include "rangelink_production/state_capsule_v5.h"
#include "rangelink_production/v5_active_publication.h"

using namespace rangelink::core;
using namespace rangelink::production;
using namespace test_support;

namespace {

constexpr size_t kCapsuleCrcOffset = 160;

bool imageSha256(const uint8_t *image, size_t length, uint8_t output[32]);

bool sourceIdentityEqualForTest(
    const V5LegacySourceIdentity &left,
    const V5LegacySourceIdentity &right
) {
    return left.schema == right.schema &&
        left.storage_generation == right.storage_generation &&
        left.board_epoch == right.board_epoch &&
        left.encoded_length == right.encoded_length &&
        memcmp(left.image_sha256, right.image_sha256,
               sizeof(left.image_sha256)) == 0;
}

class CapsuleMemoryStore final : public V5CapsuleBlobStore {
public:
    CapsuleMemoryStore()
        : fail_reads(false), fail_writes(false), tear_next_write(false),
          commit_then_fail(false), read_calls(0), write_calls(0),
          fail_on_read_call(0),
          substitute_on_read_call(0), substitute_slot(0),
          substitute_image(nullptr), substitute_length(0) {
        memset(images, 0, sizeof(images));
        memset(lengths, 0, sizeof(lengths));
    }

    bool readCapsuleSlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override {
        length = 0;
        ++read_calls;
        if (fail_reads || read_calls == fail_on_read_call || slot > 1U) {
            return false;
        }
        if (read_calls == substitute_on_read_call && slot == substitute_slot) {
            if (substitute_image == nullptr || substitute_length > capacity) {
                return false;
            }
            memcpy(output, substitute_image, substitute_length);
            length = substitute_length;
            return true;
        }
        if (lengths[slot] > capacity) return false;
        memcpy(output, images[slot], lengths[slot]);
        length = lengths[slot];
        return true;
    }

    bool writeCapsuleSlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) override {
        ++write_calls;
        if (fail_writes || slot > 1U || input == nullptr ||
            length > sizeof(images[slot])) {
            return false;
        }
        const size_t stored_length = tear_next_write ? length / 2U : length;
        tear_next_write = false;
        memcpy(images[slot], input, stored_length);
        lengths[slot] = stored_length;
        if (commit_then_fail) {
            commit_then_fail = false;
            return false;
        }
        return true;
    }

    uint8_t images[2][kV5CapsuleMaximumBytes];
    size_t lengths[2];
    bool fail_reads;
    bool fail_writes;
    bool tear_next_write;
    bool commit_then_fail;
    size_t read_calls;
    size_t write_calls;
    size_t fail_on_read_call;
    size_t substitute_on_read_call;
    uint8_t substitute_slot;
    const uint8_t *substitute_image;
    size_t substitute_length;
};

class LegacyCapsuleSourceStore final : public StateBlobStore {
public:
    LegacyCapsuleSourceStore() : lengths{} { memset(images, 0, sizeof(images)); }

    bool readSlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override {
        length = 0;
        if (slot > 1U || output == nullptr || lengths[slot] > capacity) {
            return false;
        }
        memcpy(output, images[slot], lengths[slot]);
        length = lengths[slot];
        return true;
    }

    bool writeSlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) override {
        if (slot > 1U || input == nullptr || length > sizeof(images[slot])) {
            return false;
        }
        memcpy(images[slot], input, length);
        lengths[slot] = length;
        return true;
    }

    uint8_t images[2][kPersistentImageMaximumBytes];
    size_t lengths[2];
};

class PermitAuthorityMemoryStore final : public MigrationAuthorityBlobStore {
public:
    PermitAuthorityMemoryStore() {
        memset(images, 0, sizeof(images));
        memset(lengths, 0, sizeof(lengths));
    }

    bool readAuthoritySlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override {
        length = 0;
        if (slot > 1U || output == nullptr || lengths[slot] > capacity) {
            return false;
        }
        memcpy(output, images[slot], lengths[slot]);
        length = lengths[slot];
        return true;
    }

    bool writeAuthoritySlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) override {
        if (slot > 1U || input == nullptr || length > sizeof(images[slot])) {
            return false;
        }
        memcpy(images[slot], input, length);
        lengths[slot] = length;
        return true;
    }

    bool put(uint8_t slot, const MigrationAuthorityRecord &record) {
        if (slot > 1U) return false;
        return encodeMigrationAuthority(
                   record, images[slot], sizeof(images[slot]),
                   lengths[slot]) == MigrationAuthorityStatus::Ok;
    }

    uint8_t images[2][kMigrationAuthorityRecordBytes];
    size_t lengths[2];
};

class PermitCommitJournal final : public MigrationAuthorityCommitJournal {
public:
    PermitCommitJournal() {
        memset(images, 0, sizeof(images));
        memset(lengths, 0, sizeof(lengths));
    }

    bool readCommitSlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override {
        length = 0;
        if (slot > 1U || output == nullptr || lengths[slot] > capacity) {
            return false;
        }
        memcpy(output, images[slot], lengths[slot]);
        length = lengths[slot];
        return true;
    }

    bool writeCommitSlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) override {
        if (slot > 1U || input == nullptr || length > sizeof(images[slot])) {
            return false;
        }
        memcpy(images[slot], input, length);
        lengths[slot] = length;
        return true;
    }

    uint8_t images[2][kMigrationAuthorityCommitRecordBytes];
    size_t lengths[2];
};

bool seedAuthority(
    PermitAuthorityMemoryStore &roots,
    PermitCommitJournal &journal,
    const MigrationAuthorityRecord &root
) {
    if (!roots.put(0, root)) return false;
    MigrationAuthorityCommitRecord marker = {};
    marker.journal_generation = 2;
    marker.state = MigrationAuthorityCommitState::Completed;
    marker.target_slot = 0;
    marker.previous_present = false;
    marker.previous_slot = kMigrationNoCapsuleSlot;
    marker.previous_phase = MigrationPhase::Legacy;
    marker.next_phase = root.phase;
    marker.next_record_generation = root.record_generation;
    memcpy(marker.next_authority_image, roots.images[0],
           sizeof(marker.next_authority_image));
    if (!imageSha256(roots.images[0], roots.lengths[0],
                     marker.next_image_sha256)) {
        return false;
    }
    for (uint8_t slot = 0; slot < 2U; ++slot) {
        if (encodeMigrationAuthorityCommit(
                marker, journal.images[slot],
                sizeof(journal.images[slot]), journal.lengths[slot]) !=
            MigrationAuthorityStatus::Ok) {
            return false;
        }
    }
    return true;
}

bool seedAuthorityPair(
    PermitAuthorityMemoryStore &roots,
    PermitCommitJournal &journal,
    const MigrationAuthorityRecord &previous,
    const MigrationAuthorityRecord &current
) {
    if (!roots.put(0, previous) || !roots.put(1, current)) return false;
    MigrationAuthorityCommitRecord marker = {};
    marker.journal_generation = 2;
    marker.state = MigrationAuthorityCommitState::Completed;
    marker.target_slot = 1;
    marker.previous_present = true;
    marker.previous_slot = 0;
    marker.previous_phase = previous.phase;
    marker.next_phase = current.phase;
    marker.previous_record_generation = previous.record_generation;
    marker.next_record_generation = current.record_generation;
    memcpy(marker.next_authority_image, roots.images[1],
           sizeof(marker.next_authority_image));
    if (!imageSha256(roots.images[0], roots.lengths[0],
                     marker.previous_image_sha256) ||
        !imageSha256(roots.images[1], roots.lengths[1],
                     marker.next_image_sha256)) {
        return false;
    }
    for (uint8_t slot = 0; slot < 2U; ++slot) {
        if (encodeMigrationAuthorityCommit(
                marker, journal.images[slot], sizeof(journal.images[slot]),
                journal.lengths[slot]) != MigrationAuthorityStatus::Ok) {
            return false;
        }
    }
    return true;
}

class PermitEvidenceVerifier final : public MigrationEvidenceVerifier {
public:
    PermitEvidenceVerifier()
        : accept(true), calls(0),
          last_purpose(MigrationEvidencePurpose::CompatibilityReceipt),
          last_kind(MigrationReceiptKind::Primary) {}

    bool verifyMigrationEvidence(
        MigrationEvidencePurpose purpose,
        MigrationReceiptKind kind,
        const MigrationAuthorityRecord &expected
    ) override {
        ++calls;
        last_purpose = purpose;
        last_kind = kind;
        return accept && expected.record_generation != 0;
    }

    bool attestOperationalInstallFreshness(
        const MigrationAuthorityRecord &,
        OperationalInstallFreshness &freshness
    ) override {
        memset(&freshness, 0, sizeof(freshness));
        return false;
    }

    bool accept;
    size_t calls;
    MigrationEvidencePurpose last_purpose;
    MigrationReceiptKind last_kind;
};

class PermitLifecycleVerifier final : public MigrationLifecycleVerifier {
public:
    PermitLifecycleVerifier()
        : state(MigrationLifecycleState::LegacyPermitted),
          accept(true), bind_expected(false), expected_generation(0),
          calls(0) {}

    bool attestMigrationLifecycle(
        const MigrationLifecycleRootIdentity &expected,
        MigrationLifecycleState &output
    ) override {
        ++calls;
        if (!accept || (bind_expected &&
            expected.authority.record_generation != expected_generation)) {
            return false;
        }
        output = state;
        return true;
    }

    bool attestPristineCompatibilityLifecycle(
        const uint8_t expected_board_id[16]
    ) override {
        return expected_board_id != nullptr && accept;
    }

    bool attestLegacyMutationAdmission(
        const MigrationLifecycleRootIdentity &expected,
        MigrationLegacyMutationAction action,
        uint64_t boot_session_nonce,
        uint64_t observation_sequence,
        const MigrationLegacyJournalIdentity &journal
    ) override {
        return accept && expected.authority.record_generation != 0U &&
            (action == MigrationLegacyMutationAction::BeginFlash ||
             action == MigrationLegacyMutationAction::PublishJournal) &&
            boot_session_nonce != 0U && observation_sequence != 0U &&
            journal.schema_version == kOtaJournalSchemaVersion &&
            journal.phase == OtaJournalPhase::None;
    }

    MigrationLifecycleState state;
    bool accept;
    bool bind_expected;
    uint64_t expected_generation;
    size_t calls;
};

void fillBytes(uint8_t *output, size_t length, uint8_t seed) {
    for (size_t index = 0; index < length; ++index) {
        output[index] = static_cast<uint8_t>(seed + index * 17U);
    }
}

void fillRichState(PersistentState &state) {
    initializeEmptyState(state, 0x1122334455667788ULL);
    state.storage_generation = 17;
    state.board_revision = 91;

    PersistentRegistration &tombstone = state.registrations[0];
    tombstone.occupied = true;
    tombstone.tombstone = true;
    tombstone.deleted = true;
    tombstone.state = PersistentRegistrationState::Revoked;
    tombstone.device_id = fixedValue<DeviceId>(3);
    tombstone.registration_id = fixedValue<FixedBytes<16>>(4);
    tombstone.status_generation = 7;
    tombstone.credential_generation = 2;
    tombstone.policy_revision = 8;
    tombstone.updated_at_ms = 1000;
    tombstone.last_seen_ms = 999;

    PersistentRegistration &approved = state.registrations[1];
    approved.occupied = true;
    approved.state = PersistentRegistrationState::Approved;
    approved.device_id = fixedValue<DeviceId>(11);
    approved.active_request_id = fixedValue<RequestId>(12);
    approved.registration_id = fixedValue<FixedBytes<16>>(13);
    approved.identity_fingerprint = fixedValue<PublicKeyFingerprint>(14);
    approved.identity_public_key[0] = 0x04;
    fillBytes(approved.identity_public_key + 1,
              sizeof(approved.identity_public_key) - 1U, 15);
    approved.alias = validAlias("Capsule Phone");
    approved.status_generation = 9;
    approved.credential_generation = 3;
    approved.policy_revision = 10;
    approved.threshold_mm = 2400;
    fillBytes(approved.capability_digest,
              sizeof(approved.capability_digest), 16);
    approved.updated_at_ms = 2000;
    approved.last_seen_ms = 2100;

    PersistentRequestResult &request = state.request_results[0];
    request.occupied = true;
    request.request_id = fixedValue<RequestId>(21);
    fillBytes(request.body_hash, sizeof(request.body_hash), 22);
    request.result_code = 1;
    request.result_generation = 12;
    request.record_index = 1;
    request.device_id = approved.device_id;
    request.registration_id = approved.registration_id;
    request.state = approved.state;
    request.status_generation = approved.status_generation;
    request.credential_generation = approved.credential_generation;
    request.updated_at_ms = approved.updated_at_ms;

    PersistentLanOperationResult &operation =
        state.lan_operation_results[0];
    operation.occupied = true;
    operation.kind = PersistentLanOperationKind::ThresholdSet;
    operation.operation_id = fixedValue<RequestId>(31);
    fillBytes(operation.operation_hash, sizeof(operation.operation_hash), 32);
    operation.record_index = 1;
    operation.resulting_state = PersistentRegistrationState::Approved;
    operation.status_generation = approved.status_generation;
    operation.credential_generation = approved.credential_generation;
    operation.board_revision = state.board_revision;
    operation.policy_revision = approved.policy_revision;
    operation.threshold_mm = approved.threshold_mm;

    PersistentLanResult &replay = state.lan_results[0];
    replay.occupied = true;
    replay.epoch = 3;
    replay.sequence = 4;
    replay.message_id = fixedValue<RequestId>(41);
    fillBytes(replay.canonical_payload_hash,
              sizeof(replay.canonical_payload_hash), 42);
    replay.response_kind = 2;
    replay.result_generation = 13;

    state.pairing.claim_code_provisioned = true;
    state.pairing.claim_consumed = true;
    state.pairing.pairing_provisioned = true;
    state.pairing.claim_generation = 5;
    state.pairing.claim_credential_id = fixedValue<FixedBytes<16>>(51);
    state.pairing.credential_id = fixedValue<FixedBytes<16>>(52);
    fillBytes(state.pairing.token_verifier,
              sizeof(state.pairing.token_verifier), 53);
    state.pairing.key_id = 6;
    state.pairing.epoch = 7;
    state.pairing.credential_generation = 8;
    state.pairing.next_receive_sequence = 9;
    state.pairing.next_transmit_sequence = 10;

    PersistentProvisioning &provisioning = state.provisioning;
    provisioning.board_identity_provisioned = true;
    provisioning.tls_identity_provisioned = true;
    provisioning.ota_key_provisioned = true;
    provisioning.wifi_provisioned = true;
    provisioning.wifi_security2_provisioned = true;
    provisioning.board_id = fixedValue<FixedBytes<16>>(61);
    fillBytes(provisioning.board_identity_private_key,
              sizeof(provisioning.board_identity_private_key), 62);
    provisioning.board_identity_public_key[0] = 0x04;
    fillBytes(provisioning.board_identity_public_key + 1,
              sizeof(provisioning.board_identity_public_key) - 1U, 63);
    fillBytes(provisioning.board_identity_fingerprint,
              sizeof(provisioning.board_identity_fingerprint), 64);
    provisioning.tls_certificate_length = 96;
    provisioning.tls_private_key_length = 64;
    fillBytes(provisioning.tls_certificate_der,
              sizeof(provisioning.tls_certificate_der), 65);
    fillBytes(provisioning.tls_private_key_der,
              sizeof(provisioning.tls_private_key_der), 66);
    provisioning.ota_public_key[0] = 0x04;
    fillBytes(provisioning.ota_public_key + 1,
              sizeof(provisioning.ota_public_key) - 1U, 67);
    provisioning.minimum_secure_version = 4;
    provisioning.installed_software_version = 19;
    static const uint8_t ssid[] = {'R', 'a', 'n', 'g', 'e'};
    static const uint8_t psk[] = {'s', 'e', 'c', 'r', 'e', 't'};
    provisioning.wifi_ssid_length = sizeof(ssid);
    provisioning.wifi_psk_length = sizeof(psk);
    memcpy(provisioning.wifi_ssid, ssid, sizeof(ssid));
    memcpy(provisioning.wifi_psk, psk, sizeof(psk));
    provisioning.wifi_security2_salt_length =
        kPersistentWifiSecurity2SaltBytes;
    provisioning.wifi_security2_verifier_length =
        kPersistentWifiSecurity2VerifierBytes;
    fillBytes(provisioning.wifi_security2_salt,
              sizeof(provisioning.wifi_security2_salt), 68);
    fillBytes(provisioning.wifi_security2_verifier,
              sizeof(provisioning.wifi_security2_verifier), 69);
}

void fillActivation(V5ActivationId &activation, uint8_t seed) {
    fillBytes(activation.bytes, sizeof(activation.bytes), seed);
}

V5CapsuleReference capsuleReference(
    const V5CapsuleMetadata &metadata,
    uint8_t slot
) {
    V5CapsuleReference reference = {};
    reference.slot = slot;
    reference.capsule_generation = metadata.capsule_generation;
    reference.payload_storage_generation =
        metadata.payload_storage_generation;
    reference.encoded_length = metadata.encoded_length;
    reference.activation_id = metadata.activation_id;
    memcpy(reference.image_sha256, metadata.image_sha256,
           sizeof(reference.image_sha256));
    return reference;
}

MigrationRescueIdentity appImage(
    uint8_t subtype,
    uint8_t digest_seed,
    uint64_t software_version
) {
    MigrationRescueIdentity image = {};
    image.partition_type = kMigrationAppPartitionType;
    image.partition_subtype = subtype;
    image.reader_abi = kMigrationV5ReaderAbi;
    image.partition_address = subtype == kMigrationOta0PartitionSubtype
        ? kMigrationOta0PartitionAddress
        : kMigrationOta1PartitionAddress;
    image.partition_size = kMigrationOperationalPartitionBytes;
    image.image_length = UINT32_C(0x00190000);
    image.secure_version = 4;
    image.software_version = software_version;
    fillBytes(image.image_sha256, sizeof(image.image_sha256), digest_seed);
    return image;
}

MigrationOtaJournalIdentity receipt(
    uint64_t generation,
    MigrationBoundOtaPhase phase,
    uint8_t seed
) {
    MigrationOtaJournalIdentity value = {};
    value.generation = generation;
    value.phase = phase;
    fillBytes(value.transaction_digest,
              sizeof(value.transaction_digest), seed);
    return value;
}

MigrationMaintenanceIntentIdentity maintenanceIntent(
    const MigrationRescueIdentity &primary,
    const MigrationRescueIdentity &rescue,
    uint64_t generation,
    uint8_t seed
) {
    MigrationMaintenanceIntentIdentity value = {};
    value.generation = generation;
    value.source_partition_type = primary.partition_type;
    value.source_partition_subtype = primary.partition_subtype;
    value.rescue_partition_type = rescue.partition_type;
    value.rescue_partition_subtype = rescue.partition_subtype;
    value.source_partition_address = primary.partition_address;
    value.source_partition_size = primary.partition_size;
    value.rescue_partition_address = rescue.partition_address;
    value.rescue_partition_size = rescue.partition_size;
    fillBytes(value.transaction_digest,
              sizeof(value.transaction_digest), seed);
    return value;
}

MigrationAuthorityRecord activeAuthorityFixture(
    const V5CapsuleMetadata &metadata,
    uint8_t capsule_slot,
    uint64_t generation,
    MigrationPhase phase
) {
    MigrationAuthorityRecord authority = {};
    authority.record_generation = generation;
    authority.phase = phase;
    authority.required_reader_abi = kMigrationV5ReaderAbi;
    authority.feature_mask = kV5Phase2FeatureMask;
    authority.board_epoch = metadata.board_epoch;
    memcpy(authority.board_id, metadata.board_id,
           sizeof(authority.board_id));
    authority.activation_id = metadata.activation_id;
    authority.capsule = capsuleReference(metadata, capsule_slot);
    authority.source = metadata.source;
    authority.rescue = appImage(
        kMigrationOta1PartitionSubtype, 0xA1, 29);
    authority.ota_journal = receipt(
        12, MigrationBoundOtaPhase::ParkedRescueConfirmed, 0xB1);
    authority.primary_image = appImage(
        kMigrationOta0PartitionSubtype,
        phase == MigrationPhase::Active ? 0xC1 : 0x91,
        phase == MigrationPhase::Active ? 31 : 20);
    authority.primary_ota = receipt(
        phase == MigrationPhase::Active ? 13 : 10,
        phase == MigrationPhase::Active
            ? MigrationBoundOtaPhase::OperationalConfirmed
            : MigrationBoundOtaPhase::Confirmed,
        phase == MigrationPhase::Active ? 0xD1 : 0x92);
    if (phase == MigrationPhase::CutoverArmed ||
        phase == MigrationPhase::Active) {
        authority.maintenance_intent = maintenanceIntent(
            authority.primary_image, authority.rescue, 1, 0xE1);
    }
    if (phase == MigrationPhase::Active) {
        authority.maintenance_ota = receipt(
            11, MigrationBoundOtaPhase::RescueMaintenanceConfirmed, 0xE2);
    }
    authority.secure_floor.source_image_secure_version = 4;
    authority.secure_floor.observed_hardware_secure_floor = 4;
    return authority;
}

void updateLegacyCrc(uint8_t *image, size_t length) {
    memset(image + 32, 0, 4);
    writeLe32(image + 32, crc32(image, length));
}

void updateCapsuleCrc(uint8_t *image, size_t length) {
    memset(image + kCapsuleCrcOffset, 0, 4);
    writeLe32(image + kCapsuleCrcOffset, crc32(image, length));
}

bool convertV4ToV3(
    const uint8_t *v4,
    size_t v4_length,
    uint8_t *v3,
    size_t capacity,
    size_t &v3_length
) {
    constexpr size_t kHeaderBytes = 40;
    constexpr size_t kV4RegistrationBytes = 292;
    constexpr size_t kV3RegistrationBytes = 291;
    constexpr size_t kRequestResultBytes = 121;
    constexpr size_t kLanOperationResultBytes = 81;
    constexpr size_t kRemovedBytes = kPersistentRegistrationCapacity +
        kPersistentLanOperationCacheCapacity * kLanOperationResultBytes;
    v3_length = 0;
    if (v4 == nullptr || v3 == nullptr ||
        v4_length != kLegacyPersistentV4EncodedBytes ||
        capacity < kLegacyPersistentV3EncodedBytes ||
        v4_length <= kRemovedBytes) {
        return false;
    }
    memcpy(v3, v4, kHeaderBytes);
    size_t source = kHeaderBytes;
    size_t target = kHeaderBytes;
    memcpy(v3 + target, v4 + source, 8);
    source += 8;
    target += 8;
    for (size_t index = 0; index < kPersistentRegistrationCapacity; ++index) {
        memcpy(v3 + target, v4 + source, 2);
        source += 3;
        target += 2;
        memcpy(v3 + target, v4 + source, kV3RegistrationBytes - 2U);
        source += kV4RegistrationBytes - 3U;
        target += kV3RegistrationBytes - 2U;
    }
    const size_t request_bytes =
        kPersistentRequestCacheCapacity * kRequestResultBytes;
    memcpy(v3 + target, v4 + source, request_bytes);
    source += request_bytes +
        kPersistentLanOperationCacheCapacity * kLanOperationResultBytes;
    target += request_bytes;
    memcpy(v3 + target, v4 + source, v4_length - source);
    target += v4_length - source;
    v3_length = target;
    writeLe16(v3 + 4, kPersistentSchemaVersionV3);
    writeLe32(v3 + 8, static_cast<uint32_t>(v3_length));
    writeLe32(v3 + 12, static_cast<uint32_t>(v3_length - kHeaderBytes));
    updateLegacyCrc(v3, v3_length);
    return v3_length == kLegacyPersistentV3EncodedBytes;
}

bool imageSha256(const uint8_t *image, size_t length, uint8_t output[32]) {
    const ByteSpan span = {image, length};
    return CryptoProvider::sha256(&span, 1, output) == CryptoStatus::Ok;
}

bool putCapsule(
    CapsuleMemoryStore &store,
    uint8_t slot,
    const uint8_t *legacy,
    size_t legacy_length,
    PersistentState &scratch,
    const V5ActivationId &activation,
    uint64_t generation,
    V5CapsuleMetadata &metadata
) {
    if (slot > 1U) return false;
    size_t length = 0;
    const V5CapsuleStatus status = encodeV5CapsuleFromLegacy(
        legacy, legacy_length, scratch, activation, generation,
        kV5Phase2FeatureMask, store.images[slot],
        sizeof(store.images[slot]), length, metadata);
    if (status != V5CapsuleStatus::Ok) return false;
    store.lengths[slot] = length;
    return true;
}

bool allZero(const uint8_t *bytes, size_t length) {
    uint8_t aggregate = 0;
    for (size_t index = 0; index < length; ++index) {
        aggregate |= bytes[index];
    }
    return aggregate == 0;
}

MigrationAuthorityRecord legacyAuthorityFixture(
    const PersistentState &state,
    const V5LegacySourceIdentity &source,
    uint64_t generation
) {
    MigrationAuthorityRecord authority = {};
    authority.record_generation = generation;
    authority.phase = MigrationPhase::Legacy;
    authority.feature_mask = kV5Phase2FeatureMask;
    authority.board_epoch = source.board_epoch;
    memcpy(authority.board_id, state.provisioning.board_id.bytes,
           sizeof(authority.board_id));
    authority.capsule.slot = kMigrationNoCapsuleSlot;
    authority.source = source;
    authority.primary_image = appImage(
        kMigrationOta0PartitionSubtype, 0x91, 20);
    authority.ota_journal = receipt(
        10, MigrationBoundOtaPhase::Confirmed, 0x92);
    authority.primary_ota = authority.ota_journal;
    authority.secure_floor.source_image_secure_version = 4;
    authority.secure_floor.observed_hardware_secure_floor = 4;
    return authority;
}

MigrationAuthorityRecord shadowAuthorityFixture(
    const V5CapsuleMetadata &metadata,
    uint8_t capsule_slot,
    uint64_t generation
) {
    MigrationAuthorityRecord authority = {};
    authority.record_generation = generation;
    authority.phase = MigrationPhase::ShadowValidated;
    authority.required_reader_abi = kMigrationV5ReaderAbi;
    authority.feature_mask = kV5Phase2FeatureMask;
    authority.board_epoch = metadata.board_epoch;
    memcpy(authority.board_id, metadata.board_id,
           sizeof(authority.board_id));
    authority.activation_id = metadata.activation_id;
    authority.capsule = capsuleReference(metadata, capsule_slot);
    authority.source = metadata.source;
    authority.primary_image = appImage(
        kMigrationOta0PartitionSubtype, 0x91, 20);
    authority.ota_journal = receipt(
        10, MigrationBoundOtaPhase::Confirmed, 0x92);
    authority.primary_ota = authority.ota_journal;
    authority.secure_floor.source_image_secure_version = 4;
    authority.secure_floor.observed_hardware_secure_floor = 4;
    return authority;
}

bool issueShadowPermit(
    AtomicMigrationAuthorityStore &authority,
    PermitLifecycleVerifier &lifecycle,
    AtomicV5CapsuleStore &capsules,
    CapsuleMemoryStore &blobs,
    bool capsule_required,
    const V5ActivationId &activation,
    uint8_t *workspace,
    size_t workspace_capacity,
    V5ShadowWritePermit &permit
) {
    MigrationLifecycleAttestation attestation;
    V5LoadedCapsuleEvidence capsule_evidence;
    V5LoadedCapsuleEvidence *capsule_ptr = nullptr;
    if (capsule_required) {
        if (capsules.issueLoadedEvidence(
                blobs, workspace, workspace_capacity,
                capsule_evidence) != V5CapsuleStatus::Ok) {
            return false;
        }
        capsule_ptr = &capsule_evidence;
    }
    return authority.issueLifecycleAttestation(
               lifecycle, attestation) ==
            MigrationAuthorityStatus::Ok &&
        authority.issueShadowWritePermit(
            attestation, capsule_ptr, activation, workspace,
            workspace_capacity, permit) == MigrationAuthorityStatus::Ok;
}

bool issueActivePermit(
    AtomicMigrationAuthorityStore &authority,
    PermitEvidenceVerifier &evidence,
    PermitLifecycleVerifier &lifecycle,
    AtomicV5CapsuleStore &capsules,
    CapsuleMemoryStore &blobs,
    uint8_t *workspace,
    size_t workspace_capacity,
    V5ActiveWritePermit &permit
) {
    MigrationRuntimeEvidence runtime;
    MigrationLifecycleAttestation lifecycle_attestation;
    V5LoadedCapsuleEvidence capsule_evidence;
    if (capsules.issueLoadedEvidence(
            blobs, workspace, workspace_capacity,
            capsule_evidence) != V5CapsuleStatus::Ok) {
        return false;
    }
    return authority.verifyRuntimeEvidence(
               evidence, capsule_evidence, workspace,
               workspace_capacity, runtime) ==
            MigrationAuthorityStatus::Ok &&
        authority.issueLifecycleAttestation(
            lifecycle, lifecycle_attestation) ==
            MigrationAuthorityStatus::Ok &&
        authority.issueActiveWritePermit(
            runtime, lifecycle_attestation, permit) ==
            MigrationAuthorityStatus::Ok;
}

MigrationAuthorityStatus commitBoundAuthority(
    AtomicMigrationAuthorityStore &authority,
    PermitAuthorityMemoryStore &roots,
    PermitCommitJournal &journal,
    const MigrationAuthorityRecord &next,
    AtomicV5CapsuleStore &capsules,
    CapsuleMemoryStore &blobs,
    const uint8_t *legacy,
    size_t legacy_length,
    MigrationEvidenceVerifier *verifier,
    uint8_t *workspace,
    size_t workspace_capacity,
    MigrationAuthorityMetadata &metadata
) {
    V5LoadedCapsuleEvidence capsule_evidence;
    const V5CapsuleStatus issued = capsules.issueLoadedEvidence(
        blobs, workspace, workspace_capacity, capsule_evidence);
    if (issued != V5CapsuleStatus::Ok) {
        return issued == V5CapsuleStatus::ResourceLimit
            ? MigrationAuthorityStatus::ResourceLimit
            : MigrationAuthorityStatus::CapsuleMismatch;
    }
    return authority.commit(
        roots, journal, next, &capsule_evidence, legacy, legacy_length,
        verifier, workspace, workspace_capacity, metadata);
}

bool testCapsuleDualSlotFailClosed() {
    PersistentState state = {};
    fillRichState(state);
    uint8_t legacy[kPersistentImageMaximumBytes] = {};
    size_t legacy_length = 0;
    RL_CHECK_EQ(encodePersistentState(
                    state, legacy, sizeof(legacy), legacy_length),
                StateCodecStatus::Ok);
    V5LegacySourceIdentity source = {};
    RL_CHECK_EQ(inspectLegacySourceForV5(
                    legacy, legacy_length, state, source),
                V5CapsuleStatus::Ok);
    V5ActivationId activation = {};
    fillActivation(activation, 91);
    uint8_t workspace[kV5CapsuleMaximumBytes] = {};

    CapsuleMemoryStore adjacent;
    V5CapsuleMetadata first = {};
    V5CapsuleMetadata second = {};
    RL_CHECK(putCapsule(
        adjacent, 0, legacy, legacy_length, state, activation, 1, first));
    RL_CHECK(putCapsule(
        adjacent, 1, legacy, legacy_length, state, activation, 2, second));
    AtomicV5CapsuleStore latest;
    V5CapsuleMetadata loaded = {};
    RL_CHECK_EQ(latest.loadLatest(
                    adjacent, workspace, sizeof(workspace), state, loaded),
                V5CapsuleStatus::Ok);
    RL_CHECK_EQ(loaded.capsule_generation, 2U);
    RL_CHECK(allZero(workspace, sizeof(workspace)));

    // A caller-provided authority reference is exact; changing only its
    // digest must fail closed even though both physical slots are valid.
    V5CapsuleReference wrong_reference = capsuleReference(second, 1);
    wrong_reference.image_sha256[0] ^= 1U;
    AtomicV5CapsuleStore wrong_reference_reader;
    PersistentState wrong_state = {};
    RL_CHECK_EQ(wrong_reference_reader.loadReferenced(
                    adjacent, wrong_reference, workspace, sizeof(workspace),
                    wrong_state, loaded),
                V5CapsuleStatus::RootMismatch);
    RL_CHECK(wrong_reference_reader.quarantined());

    // An unsupported schema with a stale CRC is ordinary torn/corrupt peer
    // data. Once its CRC is valid, it is authoritative and blocks fallback.
    CapsuleMemoryStore future = adjacent;
    writeLe16(future.images[0] + 4, kV5CapsuleSchemaVersion + 1U);
    AtomicV5CapsuleStore stale_version_reader;
    RL_CHECK_EQ(stale_version_reader.loadLatest(
                    future, workspace, sizeof(workspace), state, loaded),
                V5CapsuleStatus::Ok);
    updateCapsuleCrc(future.images[0], future.lengths[0]);
    AtomicV5CapsuleStore future_reader;
    RL_CHECK_EQ(future_reader.loadLatest(
                    future, workspace, sizeof(workspace), state, loaded),
                V5CapsuleStatus::UnsupportedSchema);
    RL_CHECK(future_reader.quarantined());

    // A CRC-valid semantic violation is authoritative and cannot be ignored
    // in favour of a valid peer.
    CapsuleMemoryStore authoritative_invalid = adjacent;
    authoritative_invalid.images[0][164] = 1U;
    updateCapsuleCrc(authoritative_invalid.images[0],
                     authoritative_invalid.lengths[0]);
    AtomicV5CapsuleStore invalid_reader;
    RL_CHECK_EQ(invalid_reader.loadLatest(
                    authoritative_invalid, workspace, sizeof(workspace),
                    state, loaded),
                V5CapsuleStatus::InvalidField);
    RL_CHECK(invalid_reader.quarantined());

    // Equal-generation, individually valid but distinct images are never
    // tie-broken.
    CapsuleMemoryStore divergent;
    V5CapsuleMetadata divergent_first = {};
    V5CapsuleMetadata divergent_second = {};
    RL_CHECK(putCapsule(
        divergent, 0, legacy, legacy_length, state, activation, 9,
        divergent_first));
    ++state.board_revision;
    uint8_t divergent_legacy[kPersistentImageMaximumBytes] = {};
    size_t divergent_legacy_length = 0;
    RL_CHECK_EQ(encodePersistentState(
                    state, divergent_legacy, sizeof(divergent_legacy),
                    divergent_legacy_length),
                StateCodecStatus::Ok);
    RL_CHECK(putCapsule(
        divergent, 1, divergent_legacy, divergent_legacy_length, state,
        activation, 9, divergent_second));
    AtomicV5CapsuleStore divergent_reader;
    RL_CHECK_EQ(divergent_reader.loadLatest(
                    divergent, workspace, sizeof(workspace), state, loaded),
                V5CapsuleStatus::DivergentSlots);
    RL_CHECK(divergent_reader.quarantined());

    // The selected slot is decoded again after selection. Substitution on
    // that read is a TOCTOU failure, not a valid fallback.
    CapsuleMemoryStore racing;
    V5CapsuleMetadata racing_first = {};
    V5CapsuleMetadata racing_second = {};
    RL_CHECK(putCapsule(
        racing, 0, legacy, legacy_length, state, activation, 1,
        racing_first));
    RL_CHECK(putCapsule(
        racing, 1, legacy, legacy_length, state, activation, 2,
        racing_second));
    racing.substitute_on_read_call = 3;
    racing.substitute_slot = 1;
    racing.substitute_image = racing.images[0];
    racing.substitute_length = racing.lengths[0];
    AtomicV5CapsuleStore racing_reader;
    RL_CHECK_EQ(racing_reader.loadLatest(
                    racing, workspace, sizeof(workspace), state, loaded),
                V5CapsuleStatus::ReadbackFailure);
    RL_CHECK(racing_reader.quarantined());

    // A/B history is adjacent from generation one. Neither a two-generation
    // gap nor a sole generation greater than one is a recoverable history.
    CapsuleMemoryStore gap;
    V5CapsuleMetadata gap_metadata = {};
    RL_CHECK(putCapsule(
        gap, 0, legacy, legacy_length, state, activation, 1, gap_metadata));
    RL_CHECK(putCapsule(
        gap, 1, legacy, legacy_length, state, activation, 3, gap_metadata));
    AtomicV5CapsuleStore gap_reader;
    RL_CHECK_EQ(gap_reader.loadLatest(
                    gap, workspace, sizeof(workspace), state, loaded),
                V5CapsuleStatus::DivergentSlots);
    RL_CHECK(gap_reader.quarantined());

    CapsuleMemoryStore absent_gap;
    RL_CHECK(putCapsule(
        absent_gap, 0, legacy, legacy_length, state, activation, 2,
        gap_metadata));
    AtomicV5CapsuleStore absent_gap_reader;
    RL_CHECK_EQ(absent_gap_reader.loadLatest(
                    absent_gap, workspace, sizeof(workspace), state, loaded),
                V5CapsuleStatus::DivergentSlots);
    RL_CHECK(absent_gap_reader.quarantined());

    CapsuleMemoryStore io_failure;
    io_failure.fail_reads = true;
    AtomicV5CapsuleStore io_reader;
    RL_CHECK_EQ(io_reader.loadLatest(
                    io_failure, workspace, sizeof(workspace), state, loaded),
                V5CapsuleStatus::IoFailure);
    RL_CHECK(io_reader.quarantined());
    CapsuleMemoryStore resource_failure;
    AtomicV5CapsuleStore resource_reader;
    RL_CHECK_EQ(resource_reader.loadLatest(
                    resource_failure, workspace, sizeof(workspace) - 1U,
                    state, loaded),
                V5CapsuleStatus::ResourceLimit);
    RL_CHECK(resource_reader.quarantined());

    clearPersistentState(wrong_state);
    clearPersistentState(state);
    return true;
}

bool testCapsuleShadowWriteFaults() {
    PersistentState state = {};
    fillRichState(state);
    uint8_t legacy[kPersistentImageMaximumBytes] = {};
    size_t legacy_length = 0;
    RL_CHECK_EQ(encodePersistentState(
                    state, legacy, sizeof(legacy), legacy_length),
                StateCodecStatus::Ok);
    V5LegacySourceIdentity source = {};
    RL_CHECK_EQ(inspectLegacySourceForV5(
                    legacy, legacy_length, state, source),
                V5CapsuleStatus::Ok);
    V5ActivationId activation = {};
    fillActivation(activation, 91);
    uint8_t workspace[kV5CapsuleMaximumBytes] = {};

    PermitAuthorityMemoryStore roots;
    PermitCommitJournal journal;
    MigrationAuthorityRecord root = legacyAuthorityFixture(state, source, 1);
    RL_CHECK(seedAuthority(roots, journal, root));
    AtomicMigrationAuthorityStore authority;
    MigrationAuthorityRecord loaded_authority = {};
    MigrationAuthorityMetadata authority_metadata = {};
    RL_CHECK_EQ(authority.load(
                    roots, journal, workspace, sizeof(workspace),
                    loaded_authority, authority_metadata),
                MigrationAuthorityStatus::Ok);
    PermitLifecycleVerifier lifecycle;
    PermitEvidenceVerifier evidence;

    CapsuleMemoryStore blobs;
    AtomicV5CapsuleStore capsules;
    V5CapsuleMetadata metadata = {};
    RL_CHECK_EQ(capsules.loadLatest(
                    blobs, workspace, sizeof(workspace), state, metadata),
                V5CapsuleStatus::Empty);

    // A valid authority permit cannot authorize an unobserved capsule-store
    // object. The failed attempt consumes the permit without writing a slot.
    V5ShadowWritePermit unobserved_permit;
    RL_CHECK(issueShadowPermit(
        authority, lifecycle, capsules, blobs, false, activation,
        workspace, sizeof(workspace), unobserved_permit));
    AtomicV5CapsuleStore unobserved_capsules;
    RL_CHECK_EQ(unobserved_capsules.commitShadow(
                    blobs, unobserved_permit, legacy, legacy_length, state,
                    workspace, sizeof(workspace), metadata),
                V5CapsuleStatus::NotLoaded);
    RL_CHECK(!unobserved_permit.valid());
    RL_CHECK_EQ(blobs.lengths[0], 0U);
    RL_CHECK_EQ(blobs.lengths[1], 0U);
    RL_CHECK_EQ(authority.load(
                    roots, journal, workspace, sizeof(workspace),
                    loaded_authority, authority_metadata),
                MigrationAuthorityStatus::Ok);

    V5ShadowWritePermit first_permit;
    RL_CHECK(issueShadowPermit(
        authority, lifecycle, capsules, blobs, false, activation,
        workspace, sizeof(workspace), first_permit));
    RL_CHECK_EQ(capsules.commitShadow(
                    blobs, first_permit, legacy, legacy_length, state,
                    workspace, sizeof(workspace), metadata),
                V5CapsuleStatus::Ok);
    const V5CapsuleMetadata published = metadata;
    const uint8_t published_slot = capsules.activeSlot();
    root = shadowAuthorityFixture(published, published_slot, 2);
    RL_CHECK_EQ(commitBoundAuthority(
                    authority, roots, journal, root, capsules, blobs,
                    nullptr, 0, &evidence, workspace, sizeof(workspace),
                    authority_metadata),
                MigrationAuthorityStatus::Ok);

    // A torn inactive shadow write quarantines the writer, preserves the
    // caller's secret-bearing state, and leaves the referenced predecessor
    // recoverable.
    V5ShadowWritePermit torn_permit;
    RL_CHECK(issueShadowPermit(
        authority, lifecycle, capsules, blobs, true, activation,
        workspace, sizeof(workspace), torn_permit));
    uint8_t live_before[kPersistentImageMaximumBytes] = {};
    uint8_t live_after[kPersistentImageMaximumBytes] = {};
    size_t live_before_length = 0;
    size_t live_after_length = 0;
    RL_CHECK_EQ(encodePersistentState(
                    state, live_before, sizeof(live_before),
                    live_before_length),
                StateCodecStatus::Ok);
    blobs.tear_next_write = true;
    RL_CHECK_EQ(capsules.commitShadow(
                    blobs, torn_permit, legacy, legacy_length, state,
                    workspace, sizeof(workspace), metadata),
                V5CapsuleStatus::ReadbackFailure);
    RL_CHECK(!torn_permit.valid());
    RL_CHECK(capsules.quarantined());
    RL_CHECK(allZero(workspace, sizeof(workspace)));
    RL_CHECK_EQ(encodePersistentState(
                    state, live_after, sizeof(live_after),
                    live_after_length),
                StateCodecStatus::Ok);
    RL_CHECK_EQ(live_after_length, live_before_length);
    RL_CHECK(memcmp(live_before, live_after, live_before_length) == 0);

    AtomicV5CapsuleStore recovered;
    V5CapsuleMetadata recovered_metadata = {};
    RL_CHECK_EQ(recovered.loadReferenced(
                    blobs, capsuleReference(published, published_slot),
                    workspace, sizeof(workspace), state,
                    recovered_metadata),
                V5CapsuleStatus::Ok);
    RL_CHECK_EQ(recovered_metadata.capsule_generation,
                published.capsule_generation);

    // A full inactive write whose adapter reports failure is still not
    // authority-promoted. It quarantines the writer, and a fresh exact-root
    // load reports the complete adjacent successor as PromotionRequired.
    RL_CHECK_EQ(authority.load(
                    roots, journal, workspace, sizeof(workspace),
                    loaded_authority, authority_metadata),
                MigrationAuthorityStatus::Ok);
    V5ShadowWritePermit uncertain_permit;
    RL_CHECK(issueShadowPermit(
        authority, lifecycle, recovered, blobs, true, activation,
        workspace, sizeof(workspace), uncertain_permit));
    blobs.commit_then_fail = true;
    RL_CHECK_EQ(recovered.commitShadow(
                    blobs, uncertain_permit, legacy, legacy_length, state,
                    workspace, sizeof(workspace), recovered_metadata),
                V5CapsuleStatus::IoFailure);
    RL_CHECK(!uncertain_permit.valid());
    RL_CHECK(recovered.quarantined());
    RL_CHECK(allZero(workspace, sizeof(workspace)));
    AtomicV5CapsuleStore promotion_reader;
    RL_CHECK_EQ(promotion_reader.loadReferenced(
                    blobs, capsuleReference(published, published_slot),
                    workspace, sizeof(workspace), state,
                    recovered_metadata),
                V5CapsuleStatus::PromotionRequired);
    RL_CHECK_EQ(recovered_metadata.capsule_generation,
                published.capsule_generation + 1U);

    clearPersistentState(state);
    return true;
}

bool testFirstShadowRecovery() {
    PersistentState state = {};
    fillRichState(state);
    uint8_t legacy[kPersistentImageMaximumBytes] = {};
    size_t legacy_length = 0;
    RL_CHECK_EQ(encodePersistentState(
                    state, legacy, sizeof(legacy), legacy_length),
                StateCodecStatus::Ok);
    V5LegacySourceIdentity source = {};
    RL_CHECK_EQ(inspectLegacySourceForV5(
                    legacy, legacy_length, state, source),
                V5CapsuleStatus::Ok);
    LegacyCapsuleSourceStore legacy_blobs;
    RL_CHECK(legacy_blobs.writeSlot(0, legacy, legacy_length));

    V5ActivationId activation = {};
    fillActivation(activation, 0x61);
    uint8_t workspace[kV5CapsuleMaximumBytes] = {};
    PermitAuthorityMemoryStore roots;
    PermitCommitJournal journal;
    const MigrationAuthorityRecord root =
        legacyAuthorityFixture(state, source, 1);
    RL_CHECK(seedAuthority(roots, journal, root));
    AtomicMigrationAuthorityStore authority;
    MigrationAuthorityRecord loaded_authority = {};
    MigrationAuthorityMetadata authority_metadata = {};
    RL_CHECK_EQ(authority.load(
                    roots, journal, workspace, sizeof(workspace),
                    loaded_authority, authority_metadata),
                MigrationAuthorityStatus::Ok);
    PermitLifecycleVerifier lifecycle;

    // A half-written first capsule is recoverable only after a reboot-fresh
    // authority observation and a newly issued exact permit.
    CapsuleMemoryStore torn_blobs;
    AtomicV5CapsuleStore torn_writer;
    V5ShadowWritePermit torn_permit;
    RL_CHECK(issueShadowPermit(
        authority, lifecycle, torn_writer, torn_blobs, false, activation,
        workspace, sizeof(workspace), torn_permit));
    torn_blobs.tear_next_write = true;
    V5CapsuleMetadata metadata = {};
    RL_CHECK_EQ(torn_writer.recoverOrCommitFirstShadow(
                    torn_blobs, torn_permit, legacy_blobs, 0, state,
                    workspace, sizeof(workspace), metadata),
                V5CapsuleStatus::ReadbackFailure);
    RL_CHECK(!torn_permit.valid());
    RL_CHECK(torn_blobs.lengths[0] > 0U);
    RL_CHECK(torn_blobs.lengths[0] < kV5Phase2CapsuleEncodedBytes);
    RL_CHECK_EQ(authority.load(
                    roots, journal, workspace, sizeof(workspace),
                    loaded_authority, authority_metadata),
                MigrationAuthorityStatus::Ok);
    AtomicV5CapsuleStore torn_recovery;
    V5ShadowWritePermit recovery_permit;
    RL_CHECK(issueShadowPermit(
        authority, lifecycle, torn_recovery, torn_blobs, false, activation,
        workspace, sizeof(workspace), recovery_permit));
    RL_CHECK_EQ(torn_recovery.recoverOrCommitFirstShadow(
                    torn_blobs, recovery_permit, legacy_blobs, 0, state,
                    workspace, sizeof(workspace), metadata),
                V5CapsuleStatus::Ok);
    RL_CHECK_EQ(torn_blobs.lengths[0], kV5Phase2CapsuleEncodedBytes);
    RL_CHECK_EQ(metadata.capsule_generation, 1U);
    RL_CHECK(sourceIdentityEqualForTest(metadata.source, source));

    // A complete write followed by an adapter error is accepted without a
    // second flash write when reboot derives the same activation and source.
    CapsuleMemoryStore uncertain_blobs;
    AtomicV5CapsuleStore uncertain_writer;
    RL_CHECK_EQ(authority.load(
                    roots, journal, workspace, sizeof(workspace),
                    loaded_authority, authority_metadata),
                MigrationAuthorityStatus::Ok);
    V5ShadowWritePermit uncertain_permit;
    RL_CHECK(issueShadowPermit(
        authority, lifecycle, uncertain_writer, uncertain_blobs, false,
        activation, workspace, sizeof(workspace), uncertain_permit));
    uncertain_blobs.commit_then_fail = true;
    RL_CHECK_EQ(uncertain_writer.recoverOrCommitFirstShadow(
                    uncertain_blobs, uncertain_permit, legacy_blobs, 0,
                    state, workspace, sizeof(workspace), metadata),
                V5CapsuleStatus::IoFailure);
    RL_CHECK_EQ(uncertain_blobs.lengths[0],
                kV5Phase2CapsuleEncodedBytes);
    const size_t writes_after_uncertain = uncertain_blobs.write_calls;
    RL_CHECK_EQ(authority.load(
                    roots, journal, workspace, sizeof(workspace),
                    loaded_authority, authority_metadata),
                MigrationAuthorityStatus::Ok);
    AtomicV5CapsuleStore uncertain_recovery;
    V5ShadowWritePermit exact_permit;
    RL_CHECK(issueShadowPermit(
        authority, lifecycle, uncertain_recovery, uncertain_blobs, false,
        activation, workspace, sizeof(workspace), exact_permit));
    RL_CHECK_EQ(uncertain_recovery.recoverOrCommitFirstShadow(
                    uncertain_blobs, exact_permit, legacy_blobs, 0, state,
                    workspace, sizeof(workspace), metadata),
                V5CapsuleStatus::Ok);
    RL_CHECK_EQ(uncertain_blobs.write_calls, writes_after_uncertain);

    // The same complete orphan is divergent under a different deterministic
    // activation; recovery must not rewrite or adopt it.
    RL_CHECK_EQ(authority.load(
                    roots, journal, workspace, sizeof(workspace),
                    loaded_authority, authority_metadata),
                MigrationAuthorityStatus::Ok);
    V5ActivationId wrong_activation = activation;
    wrong_activation.bytes[0] ^= 1U;
    AtomicV5CapsuleStore wrong_recovery;
    V5ShadowWritePermit wrong_permit;
    RL_CHECK(issueShadowPermit(
        authority, lifecycle, wrong_recovery, uncertain_blobs, false,
        wrong_activation, workspace, sizeof(workspace), wrong_permit));
    const size_t writes_before_wrong = uncertain_blobs.write_calls;
    RL_CHECK_EQ(wrong_recovery.recoverOrCommitFirstShadow(
                    uncertain_blobs, wrong_permit, legacy_blobs, 0, state,
                    workspace, sizeof(workspace), metadata),
                V5CapsuleStatus::DivergentSlots);
    RL_CHECK_EQ(uncertain_blobs.write_calls, writes_before_wrong);

    clearPersistentState(state);
    return true;
}

} // namespace

bool testStateCapsuleV5RoundTripAndValidation() {
    PersistentState original = {};
    fillRichState(original);
    uint8_t raw_v4[kPersistentImageMaximumBytes] = {};
    size_t raw_v4_length = 0;
    RL_CHECK_EQ(encodePersistentState(
                    original, raw_v4, sizeof(raw_v4), raw_v4_length),
                StateCodecStatus::Ok);
    RL_CHECK_EQ(raw_v4_length, kLegacyPersistentV4EncodedBytes);

    PersistentState source_state = {};
    V5LegacySourceIdentity source = {};
    RL_CHECK_EQ(inspectLegacySourceForV5(
                    raw_v4, raw_v4_length, source_state, source),
                V5CapsuleStatus::Ok);
    RL_CHECK_EQ(source.schema, kPersistentSchemaVersionV4);
    RL_CHECK_EQ(source.storage_generation, original.storage_generation);
    RL_CHECK_EQ(source.board_epoch, original.board_epoch);
    RL_CHECK_EQ(verifyLegacySourceImageForV5(
                    raw_v4, raw_v4_length, source),
                V5CapsuleStatus::Ok);
    raw_v4[raw_v4_length - 1U] ^= 1U;
    RL_CHECK_EQ(verifyLegacySourceImageForV5(
                    raw_v4, raw_v4_length, source),
                V5CapsuleStatus::RootMismatch);
    raw_v4[raw_v4_length - 1U] ^= 1U;

    V5ActivationId activation = {};
    fillActivation(activation, 81);
    uint8_t capsule[kV5CapsuleMaximumBytes] = {};
    size_t capsule_length = 0;
    V5CapsuleMetadata encoded = {};
    RL_CHECK_EQ(encodeV5CapsuleFromLegacy(
                    raw_v4, raw_v4_length, source_state, activation, 1,
                    kV5Phase2FeatureMask, capsule, sizeof(capsule),
                    capsule_length, encoded),
                V5CapsuleStatus::Ok);
    RL_CHECK_EQ(capsule_length, kV5Phase2CapsuleEncodedBytes);
    RL_CHECK(memcmp(capsule + kV5CapsuleHeaderBytes,
                    raw_v4, raw_v4_length) == 0);

    PersistentState decoded = {};
    V5CapsuleMetadata decoded_metadata = {};
    RL_CHECK_EQ(decodeV5Capsule(
                    capsule, capsule_length, decoded, decoded_metadata),
                V5CapsuleStatus::Ok);
    RL_CHECK_EQ(decoded_metadata.capsule_generation, 1U);
    RL_CHECK_EQ(decoded_metadata.source.schema,
                kPersistentSchemaVersionV4);
    RL_CHECK_EQ(decoded_metadata.payload_storage_generation,
                source.storage_generation);
    uint8_t reencoded[kPersistentImageMaximumBytes] = {};
    size_t reencoded_length = 0;
    RL_CHECK_EQ(encodePersistentState(
                    decoded, reencoded, sizeof(reencoded), reencoded_length),
                StateCodecStatus::Ok);
    RL_CHECK_EQ(reencoded_length, raw_v4_length);
    RL_CHECK(memcmp(reencoded, raw_v4, raw_v4_length) == 0);
    RL_CHECK(decoded.registrations[0].deleted);
    RL_CHECK(decoded.lan_operation_results[0].occupied);
    RL_CHECK(decoded.lan_results[0].occupied);
    RL_CHECK(memcmp(decoded.pairing.token_verifier,
                    original.pairing.token_verifier,
                    sizeof(decoded.pairing.token_verifier)) == 0);
    RL_CHECK(memcmp(decoded.provisioning.tls_private_key_der,
                    original.provisioning.tls_private_key_der,
                    sizeof(decoded.provisioning.tls_private_key_der)) == 0);

    // A v3 source is decoded using the frozen legacy reader and canonicalized
    // to a v4 payload with deleted=false and an empty LAN-operation cache.
    uint8_t raw_v3[kPersistentImageMaximumBytes] = {};
    size_t raw_v3_length = 0;
    RL_CHECK(convertV4ToV3(raw_v4, raw_v4_length, raw_v3,
                           sizeof(raw_v3), raw_v3_length));
    PersistentState v3_state = {};
    V5LegacySourceIdentity v3_source = {};
    RL_CHECK_EQ(inspectLegacySourceForV5(
                    raw_v3, raw_v3_length, v3_state, v3_source),
                V5CapsuleStatus::Ok);
    RL_CHECK_EQ(v3_source.schema, kPersistentSchemaVersionV3);
    RL_CHECK(!v3_state.registrations[0].deleted);
    RL_CHECK(!v3_state.lan_operation_results[0].occupied);
    V5CapsuleMetadata v3_capsule_metadata = {};
    size_t v3_capsule_length = 0;
    RL_CHECK_EQ(encodeV5CapsuleFromLegacy(
                    raw_v3, raw_v3_length, v3_state, activation, 2, 0,
                    capsule, sizeof(capsule), v3_capsule_length,
                    v3_capsule_metadata),
                V5CapsuleStatus::Ok);
    RL_CHECK_EQ(readLe16(capsule + kV5CapsuleHeaderBytes + 4),
                kPersistentSchemaVersionV4);
    RL_CHECK_EQ(decodeV5Capsule(
                    capsule, v3_capsule_length, decoded, decoded_metadata),
                V5CapsuleStatus::Ok);
    RL_CHECK_EQ(decoded_metadata.source.schema,
                kPersistentSchemaVersionV3);
    RL_CHECK(!decoded.registrations[0].deleted);
    RL_CHECK(!decoded.lan_operation_results[0].occupied);

    // Framing, CRC, future schema, reserved bytes and every bound identity are
    // rejected independently.  Semantic mutations recompute the outer CRC.
    uint8_t mutated[kV5CapsuleMaximumBytes] = {};
    memcpy(mutated, capsule, v3_capsule_length);
    mutated[v3_capsule_length - 1U] ^= 1U;
    RL_CHECK_EQ(decodeV5Capsule(
                    mutated, v3_capsule_length, decoded, decoded_metadata),
                V5CapsuleStatus::CrcMismatch);
    memcpy(mutated, capsule, v3_capsule_length);
    writeLe16(mutated + 4, kV5CapsuleSchemaVersion + 1U);
    RL_CHECK_EQ(decodeV5Capsule(
                    mutated, v3_capsule_length, decoded, decoded_metadata),
                V5CapsuleStatus::CrcMismatch);
    updateCapsuleCrc(mutated, v3_capsule_length);
    RL_CHECK_EQ(decodeV5Capsule(
                    mutated, v3_capsule_length, decoded, decoded_metadata),
                V5CapsuleStatus::UnsupportedSchema);
    memcpy(mutated, capsule, v3_capsule_length);
    mutated[0] ^= 1U;
    RL_CHECK_EQ(decodeV5Capsule(
                    mutated, v3_capsule_length, decoded, decoded_metadata),
                V5CapsuleStatus::CrcMismatch);
    updateCapsuleCrc(mutated, v3_capsule_length);
    RL_CHECK_EQ(decodeV5Capsule(
                    mutated, v3_capsule_length, decoded, decoded_metadata),
                V5CapsuleStatus::BadMagic);
    memcpy(mutated, capsule, v3_capsule_length);
    mutated[92] = 1;
    updateCapsuleCrc(mutated, v3_capsule_length);
    RL_CHECK_EQ(decodeV5Capsule(
                    mutated, v3_capsule_length, decoded, decoded_metadata),
                V5CapsuleStatus::InvalidField);
    memcpy(mutated, capsule, v3_capsule_length);
    writeLe32(mutated + 8,
              static_cast<uint32_t>(v3_capsule_length - 1U));
    RL_CHECK_EQ(decodeV5Capsule(
                    mutated, v3_capsule_length, decoded, decoded_metadata),
                V5CapsuleStatus::CrcMismatch);
    updateCapsuleCrc(mutated, v3_capsule_length);
    RL_CHECK_EQ(decodeV5Capsule(
                    mutated, v3_capsule_length, decoded, decoded_metadata),
                V5CapsuleStatus::LengthMismatch);
    const size_t zero_field_offsets[] = {16, 24, 32, 48, 72, 84, 96};
    const size_t zero_field_lengths[] = {8, 8, 16, 16, 8, 8, 32};
    for (size_t index = 0;
         index < sizeof(zero_field_offsets) / sizeof(zero_field_offsets[0]);
         ++index) {
        memcpy(mutated, capsule, v3_capsule_length);
        memset(mutated + zero_field_offsets[index], 0,
               zero_field_lengths[index]);
        updateCapsuleCrc(mutated, v3_capsule_length);
        RL_CHECK_EQ(decodeV5Capsule(
                        mutated, v3_capsule_length, decoded,
                        decoded_metadata),
                    V5CapsuleStatus::InvalidField);
    }
    memcpy(mutated, capsule, v3_capsule_length);
    writeLe32(mutated + 68, 1);
    updateCapsuleCrc(mutated, v3_capsule_length);
    RL_CHECK_EQ(decodeV5Capsule(
                    mutated, v3_capsule_length, decoded, decoded_metadata),
                V5CapsuleStatus::InvalidField);
    memcpy(mutated, capsule, v3_capsule_length);
    mutated[164] = 1;
    updateCapsuleCrc(mutated, v3_capsule_length);
    RL_CHECK_EQ(decodeV5Capsule(
                    mutated, v3_capsule_length, decoded, decoded_metadata),
                V5CapsuleStatus::InvalidField);
    const size_t invalid_u16_offsets[] = {64, 66};
    for (size_t index = 0;
         index < sizeof(invalid_u16_offsets) /
             sizeof(invalid_u16_offsets[0]);
         ++index) {
        memcpy(mutated, capsule, v3_capsule_length);
        writeLe16(mutated + invalid_u16_offsets[index], 1);
        updateCapsuleCrc(mutated, v3_capsule_length);
        RL_CHECK_EQ(decodeV5Capsule(
                        mutated, v3_capsule_length, decoded,
                        decoded_metadata),
                    V5CapsuleStatus::InvalidField);
    }
    memcpy(mutated, capsule, v3_capsule_length);
    writeLe32(mutated + 80,
              static_cast<uint32_t>(kLegacyPersistentV3EncodedBytes - 1U));
    updateCapsuleCrc(mutated, v3_capsule_length);
    RL_CHECK_EQ(decodeV5Capsule(
                    mutated, v3_capsule_length, decoded, decoded_metadata),
                V5CapsuleStatus::InvalidField);
    memcpy(mutated, capsule, v3_capsule_length);
    mutated[128] ^= 1U;
    updateCapsuleCrc(mutated, v3_capsule_length);
    RL_CHECK_EQ(decodeV5Capsule(
                    mutated, v3_capsule_length, decoded, decoded_metadata),
                V5CapsuleStatus::HashFailure);

    // A CRC-valid outer capsule cannot downgrade a corrupt canonical payload
    // into recoverable top-level CRC damage.
    memcpy(mutated, capsule, v3_capsule_length);
    mutated[kV5CapsuleHeaderBytes + 32] ^= 1U;
    RL_CHECK(imageSha256(
        mutated + kV5CapsuleHeaderBytes,
        v3_capsule_length - kV5CapsuleHeaderBytes,
        mutated + 128));
    updateCapsuleCrc(mutated, v3_capsule_length);
    RL_CHECK_EQ(decodeV5Capsule(
                    mutated, v3_capsule_length, decoded, decoded_metadata),
                V5CapsuleStatus::InvalidField);

    RL_CHECK_EQ(decodeV5Capsule(capsule, 100, decoded, decoded_metadata),
                V5CapsuleStatus::TooShort);
    RL_CHECK_EQ(decodeV5Capsule(capsule, 164, decoded, decoded_metadata),
                V5CapsuleStatus::CrcMismatch);
    memcpy(mutated, capsule, 164);
    updateCapsuleCrc(mutated, 164);
    RL_CHECK_EQ(decodeV5Capsule(mutated, 164, decoded, decoded_metadata),
                V5CapsuleStatus::LengthMismatch);

    PersistentState missing_identity = source_state;
    missing_identity.provisioning.board_identity_provisioned = false;
    uint8_t missing_identity_image[kPersistentImageMaximumBytes] = {};
    size_t missing_identity_length = 0;
    RL_CHECK_EQ(encodePersistentState(
                    missing_identity, missing_identity_image,
                    sizeof(missing_identity_image), missing_identity_length),
                StateCodecStatus::Ok);
    RL_CHECK_EQ(encodeV5CapsuleFromLegacy(
                    missing_identity_image, missing_identity_length,
                    missing_identity, activation, 3, 0,
                    capsule, sizeof(capsule), capsule_length, encoded),
                V5CapsuleStatus::InvalidArgument);

    // Caller mutations cannot be smuggled under the raw source identity: the
    // one-shot API overwrites the scratch from the exact legacy bytes.
    PersistentState tainted = source_state;
    ++tainted.board_revision;
    RL_CHECK_EQ(encodeV5CapsuleFromLegacy(
                    raw_v4, raw_v4_length, tainted, activation, 3, 0,
                    capsule, sizeof(capsule), capsule_length, encoded),
                V5CapsuleStatus::Ok);
    RL_CHECK_EQ(tainted.board_revision, source_state.board_revision);
    RL_CHECK(memcmp(capsule + kV5CapsuleHeaderBytes,
                    raw_v4, raw_v4_length) == 0);

    // Source and destination may be the same reusable 20 KiB workspace.
    memcpy(capsule, raw_v4, raw_v4_length);
    RL_CHECK_EQ(encodeV5CapsuleFromLegacy(
                    capsule, raw_v4_length, tainted, activation, 4, 0,
                    capsule, sizeof(capsule), capsule_length, encoded),
                V5CapsuleStatus::Ok);
    RL_CHECK_EQ(capsule_length, kV5Phase2CapsuleEncodedBytes);

    clearPersistentState(tainted);
    clearPersistentState(missing_identity);
    clearPersistentState(v3_state);
    clearPersistentState(decoded);
    clearPersistentState(source_state);
    clearPersistentState(original);
    return true;
}

bool testStateCapsuleV5AtomicRecovery() {
    static_assert(!std::is_copy_constructible<V5ShadowWritePermit>::value,
                  "shadow permit must be non-copyable");
    static_assert(!std::is_move_constructible<V5ShadowWritePermit>::value,
                  "shadow permit must be non-movable");
    static_assert(!std::is_copy_constructible<V5ActiveWritePermit>::value,
                  "active permit must be non-copyable");
    static_assert(!std::is_move_constructible<V5ActiveWritePermit>::value,
                  "active permit must be non-movable");

    RL_CHECK(testCapsuleDualSlotFailClosed());
    RL_CHECK(testCapsuleShadowWriteFaults());
    RL_CHECK(testFirstShadowRecovery());

    PersistentState state = {};
    fillRichState(state);
    uint8_t legacy[kPersistentImageMaximumBytes] = {};
    size_t legacy_length = 0;
    RL_CHECK_EQ(encodePersistentState(
                    state, legacy, sizeof(legacy), legacy_length),
                StateCodecStatus::Ok);
    V5LegacySourceIdentity source = {};
    RL_CHECK_EQ(inspectLegacySourceForV5(
                    legacy, legacy_length, state, source),
                V5CapsuleStatus::Ok);
    uint8_t legacy_digest_before[kV5DigestBytes] = {};
    uint8_t legacy_digest_after[kV5DigestBytes] = {};
    RL_CHECK(imageSha256(legacy, legacy_length, legacy_digest_before));

    V5ActivationId activation = {};
    fillActivation(activation, 91);
    uint8_t workspace[kV5CapsuleMaximumBytes] = {};
    MigrationAuthorityRecord loaded_authority = {};
    MigrationAuthorityMetadata authority_metadata = {};
    PermitAuthorityMemoryStore roots;
    PermitCommitJournal journal;
    PermitEvidenceVerifier evidence;
    PermitLifecycleVerifier lifecycle;
    AtomicMigrationAuthorityStore authority;
    MigrationAuthorityRecord root = legacyAuthorityFixture(state, source, 1);
    RL_CHECK(seedAuthority(roots, journal, root));
    RL_CHECK_EQ(authority.load(
                    roots, journal, workspace, sizeof(workspace),
                    loaded_authority, authority_metadata),
                MigrationAuthorityStatus::Ok);

    CapsuleMemoryStore blobs;
    AtomicV5CapsuleStore capsules;
    V5CapsuleMetadata capsule = {};
    RL_CHECK_EQ(capsules.loadLatest(
                    blobs, workspace, sizeof(workspace), state, capsule),
                V5CapsuleStatus::Empty);
    RL_CHECK(allZero(workspace, sizeof(workspace)));
    V5ShadowWritePermit stale_shadow_permit;
    V5ShadowWritePermit shadow_permit;
    RL_CHECK(issueShadowPermit(
        authority, lifecycle, capsules, blobs, false,
        activation, workspace, sizeof(workspace), stale_shadow_permit));
    // A dropped shadow token is superseded by a fresh exact observation.
    // Presenting stale A burns A only; it must not clear current B or write a
    // capsule image.
    RL_CHECK(issueShadowPermit(
        authority, lifecycle, capsules, blobs, false,
        activation, workspace, sizeof(workspace), shadow_permit));
    RL_CHECK_EQ(capsules.commitShadow(
                    blobs, stale_shadow_permit, legacy, legacy_length, state,
                    workspace, sizeof(workspace), capsule),
                V5CapsuleStatus::RootMismatch);
    RL_CHECK(!stale_shadow_permit.valid());
    RL_CHECK(shadow_permit.valid());
    RL_CHECK_EQ(blobs.lengths[0], 0U);
    RL_CHECK_EQ(blobs.lengths[1], 0U);
    RL_CHECK_EQ(capsules.commitShadow(
                    blobs, shadow_permit, legacy, legacy_length, state,
                    workspace, sizeof(workspace), capsule),
                V5CapsuleStatus::Ok);
    RL_CHECK(!shadow_permit.valid());
    RL_CHECK(allZero(workspace, sizeof(workspace)));
    RL_CHECK_EQ(capsule.capsule_generation, 1U);
    RL_CHECK_EQ(capsule.payload_storage_generation,
                source.storage_generation);

    root = shadowAuthorityFixture(capsule, capsules.activeSlot(), 2);
    RL_CHECK_EQ(commitBoundAuthority(
                    authority, roots, journal, root, capsules, blobs,
                    nullptr, 0, &evidence, workspace, sizeof(workspace),
                    authority_metadata),
                MigrationAuthorityStatus::Ok);

    // The loaded authority, not a caller-selected generation, grants the next
    // shadow write and binds it to the exact current capsule.
    V5ShadowWritePermit second_shadow_permit;
    RL_CHECK(issueShadowPermit(
        authority, lifecycle, capsules, blobs, true, activation,
        workspace, sizeof(workspace), second_shadow_permit));
    RL_CHECK_EQ(capsules.commitShadow(
                    blobs, second_shadow_permit, legacy, legacy_length,
                    state, workspace, sizeof(workspace), capsule),
                V5CapsuleStatus::Ok);
    RL_CHECK_EQ(capsule.capsule_generation, 2U);
    RL_CHECK_EQ(capsule.payload_storage_generation,
                source.storage_generation);
    RL_CHECK(allZero(workspace, sizeof(workspace)));
    root = shadowAuthorityFixture(capsule, capsules.activeSlot(), 3);
    RL_CHECK_EQ(commitBoundAuthority(
                    authority, roots, journal, root, capsules, blobs,
                    nullptr, 0, nullptr, workspace, sizeof(workspace),
                    authority_metadata),
                MigrationAuthorityStatus::Ok);

    // Rescue verification and two ARMED publications precede ACTIVE.  Every
    // ARMED/ACTIVE authority publication proves the immutable raw v4 source.
    const MigrationAuthorityRecord shadow_pre_rescue = root;
    root = activeAuthorityFixture(
        capsule, capsules.activeSlot(), 4,
        MigrationPhase::RescueVerified);
    roots = PermitAuthorityMemoryStore();
    journal = PermitCommitJournal();
    authority.resetForTesting();
    RL_CHECK(seedAuthorityPair(
        roots, journal, shadow_pre_rescue, root));
    RL_CHECK_EQ(authority.load(
                    roots, journal, workspace, sizeof(workspace),
                    loaded_authority, authority_metadata),
                MigrationAuthorityStatus::Ok);
    const MigrationAuthorityRecord rescue_verified = root;
    root = activeAuthorityFixture(
        capsule, capsules.activeSlot(), 5,
        MigrationPhase::CutoverArmed);
    // First-arm publication is coordinator-only and is covered by the
    // dedicated trusted-plan suite.  Seed its durable result here so this
    // capsule test remains scoped to peer replication and ACTIVE recovery.
    roots = PermitAuthorityMemoryStore();
    journal = PermitCommitJournal();
    authority.resetForTesting();
    RL_CHECK(seedAuthorityPair(
        roots, journal, rescue_verified, root));
    RL_CHECK_EQ(authority.load(
                    roots, journal, workspace, sizeof(workspace),
                    loaded_authority, authority_metadata),
                MigrationAuthorityStatus::Ok);
    const MigrationAuthorityRecord first_armed_root = root;
    root.record_generation = 6;
    // The coordinator-only typed peer replication (including every WAL cut)
    // is exercised by the trusted role-1 migration-plan suite.  Seed its exact
    // generation+1, otherwise-identical result here; a raw authority commit is
    // intentionally no longer a production-capable bypass.
    roots = PermitAuthorityMemoryStore();
    journal = PermitCommitJournal();
    authority.resetForTesting();
    RL_CHECK(seedAuthorityPair(
        roots, journal, first_armed_root, root));
    RL_CHECK_EQ(authority.load(
                    roots, journal, workspace, sizeof(workspace),
                    loaded_authority, authority_metadata),
                MigrationAuthorityStatus::Ok);
    RL_CHECK(authority.bothSlotsAtLeastArmed());

    MigrationAuthorityRecord armed_receipted = root;
    armed_receipted.record_generation = 7;
    armed_receipted.maintenance_ota = receipt(
        11, MigrationBoundOtaPhase::RescueMaintenanceConfirmed, 0xE2);
    const MigrationAuthorityRecord armed_pre_receipt = root;
    roots = PermitAuthorityMemoryStore();
    journal = PermitCommitJournal();
    authority.resetForTesting();
    RL_CHECK(seedAuthorityPair(
        roots, journal, armed_pre_receipt, armed_receipted));
    RL_CHECK_EQ(authority.load(
                    roots, journal, workspace, sizeof(workspace),
                    loaded_authority, authority_metadata),
                MigrationAuthorityStatus::Ok);

    MigrationAuthorityRecord active_root = activeAuthorityFixture(
        capsule, capsules.activeSlot(), 8, MigrationPhase::Active);
    uint8_t changed_legacy[kPersistentImageMaximumBytes] = {};
    memcpy(changed_legacy, legacy, legacy_length);
    changed_legacy[legacy_length - 1U] ^= 1U;
    RL_CHECK_EQ(commitBoundAuthority(
                    authority, roots, journal, active_root, capsules, blobs,
                    changed_legacy, legacy_length, &evidence, workspace,
                    sizeof(workspace), authority_metadata),
                MigrationAuthorityStatus::SourceMismatch);
    roots = PermitAuthorityMemoryStore();
    journal = PermitCommitJournal();
    authority.resetForTesting();
    RL_CHECK(seedAuthorityPair(
        roots, journal, armed_receipted, active_root));
    RL_CHECK_EQ(authority.load(
                    roots, journal, workspace, sizeof(workspace),
                    loaded_authority, authority_metadata),
                MigrationAuthorityStatus::Ok);
    lifecycle.state = MigrationLifecycleState::LegacyForbidden;
    const V5CapsuleMetadata active_base = capsule;

    // Shadow publication cannot be revived after ACTIVE, even by reusing the
    // same activation and legacy image.
    MigrationLifecycleAttestation forbidden_lifecycle;
    RL_CHECK_EQ(authority.issueLifecycleAttestation(
                    lifecycle, forbidden_lifecycle),
                MigrationAuthorityStatus::Ok);
    V5ShadowWritePermit forbidden_shadow;
    RL_CHECK_EQ(authority.issueShadowWritePermit(
                    forbidden_lifecycle, nullptr, activation, workspace,
                    sizeof(workspace),
                    forbidden_shadow),
                MigrationAuthorityStatus::IllegalTransition);
    RL_CHECK(!forbidden_shadow.valid());
    memset(workspace, 0xA5, sizeof(workspace));
    V5CapsuleMetadata rejected_metadata = {};
    RL_CHECK_EQ(capsules.commitShadow(
                    blobs, forbidden_shadow, legacy, legacy_length, state,
                    workspace, sizeof(workspace), rejected_metadata),
                V5CapsuleStatus::RootMismatch);
    RL_CHECK(allZero(workspace, sizeof(workspace)));

    // Runtime evidence is not minted when the live rescue verification fails.
    // The capsule evidence is consumed and no active-write permit can be
    // derived from the failed observation.
    V5LoadedCapsuleEvidence rejected_capsule_evidence;
    RL_CHECK_EQ(capsules.issueLoadedEvidence(
                    blobs, workspace, sizeof(workspace),
                    rejected_capsule_evidence),
                V5CapsuleStatus::Ok);
    evidence.accept = false;
    MigrationRuntimeEvidence rejected_runtime;
    RL_CHECK_EQ(authority.verifyRuntimeEvidence(
                    evidence, rejected_capsule_evidence, workspace,
                    sizeof(workspace), rejected_runtime),
                MigrationAuthorityStatus::EvidenceMismatch);
    RL_CHECK(!rejected_runtime.valid());
    evidence.accept = true;

    // Opaque evidence from another valid capsule store is still rejected when
    // it does not match the exact capsule bound into the loaded authority.
    CapsuleMemoryStore wrong_capsule_blobs;
    AtomicV5CapsuleStore wrong_capsules;
    PersistentState wrong_capsule_state = {};
    V5ActivationId wrong_activation = activation;
    wrong_activation.bytes[0] ^= 0x80U;
    V5CapsuleMetadata wrong_capsule_metadata = {};
    RL_CHECK(putCapsule(
        wrong_capsule_blobs, 0, legacy, legacy_length, wrong_capsule_state,
        wrong_activation, 1, wrong_capsule_metadata));
    RL_CHECK_EQ(wrong_capsules.loadLatest(
                    wrong_capsule_blobs, workspace, sizeof(workspace),
                    wrong_capsule_state, wrong_capsule_metadata),
                V5CapsuleStatus::Ok);
    V5LoadedCapsuleEvidence wrong_capsule_evidence;
    RL_CHECK_EQ(wrong_capsules.issueLoadedEvidence(
                    wrong_capsule_blobs, workspace, sizeof(workspace),
                    wrong_capsule_evidence),
                V5CapsuleStatus::Ok);
    RL_CHECK_EQ(authority.verifyRuntimeEvidence(
                    evidence, wrong_capsule_evidence, workspace,
                    sizeof(workspace), rejected_runtime),
                MigrationAuthorityStatus::CapsuleMismatch);
    RL_CHECK(!rejected_runtime.valid());
    clearPersistentState(wrong_capsule_state);
    RL_CHECK_EQ(authority.load(
                    roots, journal, workspace, sizeof(workspace),
                    loaded_authority, authority_metadata),
                MigrationAuthorityStatus::Ok);

    V5ActiveWritePermit stale_permit;
    V5ActiveWritePermit live_permit;
    RL_CHECK(issueActivePermit(
        authority, evidence, lifecycle, capsules, blobs,
        workspace, sizeof(workspace), stale_permit));
    RL_CHECK(issueActivePermit(
        authority, evidence, lifecycle, capsules, blobs,
        workspace, sizeof(workspace), live_permit));
    ++state.storage_generation;
    ++state.board_revision;
    RL_CHECK_EQ(capsules.commitActive(
                    blobs, stale_permit, state, workspace,
                    sizeof(workspace), rejected_metadata),
                V5CapsuleStatus::RootMismatch);
    RL_CHECK(!stale_permit.valid());
    RL_CHECK(live_permit.valid());
    V5ActivePublicationCoordinator active_publisher(
        authority, roots, journal, capsules, blobs);
    const V5ActivePublicationResult first_publication =
        active_publisher.publish(
            live_permit, state, workspace, sizeof(workspace));
    RL_CHECK_EQ(first_publication.status,
                V5ActivePublicationStatus::Published);
    RL_CHECK(!live_permit.valid());
    RL_CHECK(allZero(workspace, sizeof(workspace)));
    RL_CHECK_EQ(authority.load(
                    roots, journal, workspace, sizeof(workspace), active_root,
                    authority_metadata),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(capsules.loadReferenced(
                    blobs, active_root.capsule, workspace, sizeof(workspace),
                    state, capsule),
                V5CapsuleStatus::Ok);
    RL_CHECK_EQ(capsule.capsule_generation,
                active_base.capsule_generation + 1U);
    RL_CHECK_EQ(capsule.payload_storage_generation,
                active_base.payload_storage_generation + 1U);
    const uint8_t committed_slot = capsules.activeSlot();
    const size_t committed_length_zero = blobs.lengths[0];
    const size_t committed_length_one = blobs.lengths[1];
    RL_CHECK_EQ(capsules.commitActive(
                    blobs, live_permit, state, workspace,
                    sizeof(workspace), rejected_metadata),
                V5CapsuleStatus::RootMismatch);
    RL_CHECK_EQ(capsules.activeSlot(), committed_slot);
    RL_CHECK_EQ(blobs.lengths[0], committed_length_zero);
    RL_CHECK_EQ(blobs.lengths[1], committed_length_one);
    RL_CHECK(allZero(workspace, sizeof(workspace)));
    RL_CHECK_EQ(active_root.record_generation, 9U);
    const V5CapsuleMetadata active_one = capsule;

    // A fresh observation is required before the next ACTIVE mutation.
    ++state.storage_generation;
    ++state.board_revision;
    V5ActiveWritePermit second_active_permit;
    RL_CHECK(issueActivePermit(
        authority, evidence, lifecycle, capsules, blobs,
        workspace, sizeof(workspace), second_active_permit));
    const V5ActivePublicationResult second_publication =
        active_publisher.publish(
            second_active_permit, state, workspace, sizeof(workspace));
    RL_CHECK_EQ(second_publication.status,
                V5ActivePublicationStatus::Published);
    RL_CHECK_EQ(authority.load(
                    roots, journal, workspace, sizeof(workspace), active_root,
                    authority_metadata),
                MigrationAuthorityStatus::Ok);
    RL_CHECK_EQ(capsules.loadReferenced(
                    blobs, active_root.capsule, workspace, sizeof(workspace),
                    state, capsule),
                V5CapsuleStatus::Ok);
    RL_CHECK_EQ(capsule.capsule_generation,
                active_one.capsule_generation + 1U);
    RL_CHECK_EQ(active_root.record_generation, 10U);
    RL_CHECK(imageSha256(legacy, legacy_length, legacy_digest_after));
    RL_CHECK(memcmp(legacy_digest_before, legacy_digest_after,
                    sizeof(legacy_digest_before)) == 0);

    // A torn inactive write preserves the caller's live secret-bearing state;
    // a fresh reader can still select the authority-referenced predecessor.
    const V5CapsuleMetadata published = capsule;
    const uint8_t published_slot = capsules.activeSlot();
    V5ActiveWritePermit torn_permit;
    RL_CHECK(issueActivePermit(
        authority, evidence, lifecycle, capsules, blobs,
        workspace, sizeof(workspace), torn_permit));
    ++state.storage_generation;
    ++state.board_revision;
    uint8_t live_before[kPersistentImageMaximumBytes] = {};
    uint8_t live_after[kPersistentImageMaximumBytes] = {};
    size_t live_before_length = 0;
    size_t live_after_length = 0;
    RL_CHECK_EQ(encodePersistentState(
                    state, live_before, sizeof(live_before),
                    live_before_length),
                StateCodecStatus::Ok);
    blobs.tear_next_write = true;
    RL_CHECK_EQ(capsules.commitActive(
                    blobs, torn_permit, state, workspace,
                    sizeof(workspace), capsule),
                V5CapsuleStatus::ReadbackFailure);
    RL_CHECK(!torn_permit.valid());
    RL_CHECK(capsules.quarantined());
    RL_CHECK(allZero(workspace, sizeof(workspace)));
    RL_CHECK_EQ(encodePersistentState(
                    state, live_after, sizeof(live_after),
                    live_after_length),
                StateCodecStatus::Ok);
    RL_CHECK_EQ(live_after_length, live_before_length);
    RL_CHECK(memcmp(live_before, live_after, live_before_length) == 0);
    AtomicV5CapsuleStore recovered;
    V5CapsuleMetadata recovered_metadata = {};
    RL_CHECK_EQ(recovered.loadReferenced(
                    blobs, capsuleReference(published, published_slot),
                    workspace, sizeof(workspace), state,
                    recovered_metadata),
                V5CapsuleStatus::Ok);
    RL_CHECK(allZero(workspace, sizeof(workspace)));

    // A full write whose adapter reports failure stays non-authoritative until
    // the root is promoted; the exact old reference remains loadable.
    RL_CHECK_EQ(authority.load(
                    roots, journal, workspace, sizeof(workspace),
                    loaded_authority, authority_metadata),
                MigrationAuthorityStatus::Ok);
    V5ActiveWritePermit uncertain_permit;
    RL_CHECK(issueActivePermit(
        authority, evidence, lifecycle, recovered, blobs,
        workspace, sizeof(workspace), uncertain_permit));
    ++state.storage_generation;
    ++state.board_revision;
    blobs.commit_then_fail = true;
    RL_CHECK_EQ(recovered.commitActive(
                    blobs, uncertain_permit, state, workspace,
                    sizeof(workspace), recovered_metadata),
                V5CapsuleStatus::IoFailure);
    RL_CHECK(!uncertain_permit.valid());
    RL_CHECK(recovered.quarantined());
    RL_CHECK(allZero(workspace, sizeof(workspace)));
    AtomicV5CapsuleStore authoritative_reader;
    RL_CHECK_EQ(authoritative_reader.loadReferenced(
                    blobs, capsuleReference(published, published_slot),
                    workspace, sizeof(workspace), state,
                    recovered_metadata),
                V5CapsuleStatus::PromotionRequired);
    RL_CHECK(allZero(workspace, sizeof(workspace)));

    clearPersistentState(state);
    return true;
}
