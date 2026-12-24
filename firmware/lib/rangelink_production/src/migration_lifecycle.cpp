#include "rangelink_production/migration_lifecycle.h"

#include <string.h>

#include "rangelink_production/byte_order.h"
#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/legacy_ota_bridge.h"
#include "rangelink_production/ota_journal.h"
#include "rangelink_production/persistent_state.h"
#include "rangelink_production/private_working_frame.h"
#include "rangelink_production/role1_replay_floor_catchup.h"

namespace rangelink {
namespace production {
namespace {

constexpr uint8_t kMagic[4] = {'R', 'L', 'L', '2'};
constexpr size_t kCrcOffset = kMigrationLifecycleRecordBytes - 4U;
constexpr uint8_t kRole1CatchUpMarker[4] = {'R', '1', 'F', 'C'};
constexpr size_t kRole1CatchUpMarkerOffset =
    kMigrationLifecycleRole1CatchUpMarkerOffset;
constexpr size_t kRole1PreviousGenerationOffset = 144U;
constexpr size_t kRole1PreviousDigestOffset = 152U;
static_assert(
    kRole1PreviousDigestOffset + kV5DigestBytes ==
        kMigrationLifecycleRole1CatchUpExtensionEnd,
    "Role-1 lifecycle extension layout drift");
static_assert(
    kMigrationLifecycleRole1CatchUpExtensionEnd <= kCrcOffset,
    "Role-1 lifecycle extension overlaps CRC");

struct LifecycleRecord {
    uint64_t generation;
    MigrationLifecycleState state;
    uint8_t board_id[16];
    uint64_t board_epoch;
    V5LegacySourceIdentity source;
    MigrationSecureFloorIdentity secure_floor;
    uint8_t bridge_receipt_digest[kV5DigestBytes];
    bool role1_replay_floor_catchup_applied;
    uint64_t role1_previous_source_generation;
    uint8_t role1_previous_source_digest[kV5DigestBytes];
};

struct LifecycleLoadFrame {
    uint8_t images[2][kMigrationLifecycleRecordBytes];
    size_t lengths[2];
    bool absent[2];
    bool decoded[2];
    bool valid[2];
    LifecycleRecord records[2];
    uint8_t readback[kMigrationLifecycleRecordBytes];
};

struct LifecycleFreshAuthorityFrame {
    MigrationAuthorityRecord record;
    MigrationAuthorityMetadata metadata;
};

struct ScopedRole1LifecycleCatchUpInputs {
    uint8_t export_digest[kV5DigestBytes];
    MigrationLifecycleRootIdentity expected_current;
    V5LegacySourceIdentity frozen_source;
    V5LegacySourceIdentity merged_source;
    ~ScopedRole1LifecycleCatchUpInputs() {
        CryptoProvider::secureZero(this, sizeof(*this));
    }
};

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

bool sourceEqual(
    const V5LegacySourceIdentity &left,
    const V5LegacySourceIdentity &right
) {
    return left.schema == right.schema &&
        left.storage_generation == right.storage_generation &&
        left.board_epoch == right.board_epoch &&
        left.encoded_length == right.encoded_length &&
        bytesEqual(left.image_sha256, right.image_sha256,
                   sizeof(left.image_sha256));
}

bool floorEqual(
    const MigrationSecureFloorIdentity &left,
    const MigrationSecureFloorIdentity &right
) {
    return left.source_image_secure_version ==
            right.source_image_secure_version &&
        left.observed_hardware_secure_floor ==
            right.observed_hardware_secure_floor;
}

bool catchUpProvenanceEqual(
    const LifecycleRecord &left,
    const LifecycleRecord &right
) {
    return left.role1_replay_floor_catchup_applied ==
            right.role1_replay_floor_catchup_applied &&
        left.role1_previous_source_generation ==
            right.role1_previous_source_generation &&
        bytesEqual(left.role1_previous_source_digest,
                   right.role1_previous_source_digest,
                   sizeof(left.role1_previous_source_digest));
}

bool catchUpProvenanceValid(const LifecycleRecord &record) {
    if (!record.role1_replay_floor_catchup_applied) {
        return record.role1_previous_source_generation == 0 &&
            bytesZero(record.role1_previous_source_digest,
                      sizeof(record.role1_previous_source_digest));
    }
    return record.state !=
            MigrationLifecycleState::PristineCompatibilityBootstrap &&
        record.role1_previous_source_generation != 0 &&
        record.role1_previous_source_generation != UINT64_MAX &&
        record.source.storage_generation ==
            record.role1_previous_source_generation + 1U &&
        !bytesZero(record.role1_previous_source_digest,
                   sizeof(record.role1_previous_source_digest)) &&
        !bytesEqual(record.role1_previous_source_digest,
                    record.source.image_sha256,
                    sizeof(record.role1_previous_source_digest));
}

bool recordValid(const LifecycleRecord &record) {
    return record.generation != 0 && record.generation != UINT64_MAX &&
        static_cast<uint8_t>(record.state) <=
            static_cast<uint8_t>(MigrationLifecycleState::LegacyForbidden) &&
        !bytesZero(record.board_id, sizeof(record.board_id)) &&
        record.board_epoch != 0 &&
        record.source.schema == kPersistentSchemaVersionV4 &&
        record.source.storage_generation != 0 &&
        record.source.board_epoch == record.board_epoch &&
        record.source.encoded_length == kLegacyPersistentV4EncodedBytes &&
        !bytesZero(record.source.image_sha256,
                   sizeof(record.source.image_sha256)) &&
        record.secure_floor.source_image_secure_version != 0 &&
        record.secure_floor.source_image_secure_version ==
            record.secure_floor.observed_hardware_secure_floor &&
        !bytesZero(record.bridge_receipt_digest,
                   sizeof(record.bridge_receipt_digest)) &&
        catchUpProvenanceValid(record);
}

bool encode(
    const LifecycleRecord &record,
    uint8_t output[kMigrationLifecycleRecordBytes]
) {
    if (output == nullptr || !recordValid(record)) return false;
    memset(output, 0, kMigrationLifecycleRecordBytes);
    memcpy(output, kMagic, sizeof(kMagic));
    writeBe16(output + 4, kMigrationLifecycleSchemaVersion);
    writeBe16(output + 6,
              static_cast<uint16_t>(kMigrationLifecycleRecordBytes));
    writeBe64(output + 8, record.generation);
    output[16] = static_cast<uint8_t>(record.state);
    memcpy(output + 20, record.board_id, sizeof(record.board_id));
    writeBe64(output + 36, record.board_epoch);
    writeBe16(output + 44, record.source.schema);
    writeBe64(output + 48, record.source.storage_generation);
    writeBe64(output + 56, record.source.board_epoch);
    writeBe32(output + 64, record.source.encoded_length);
    writeBe32(output + 68,
              record.secure_floor.source_image_secure_version);
    memcpy(output + 72, record.source.image_sha256,
           sizeof(record.source.image_sha256));
    memcpy(output + 104, record.bridge_receipt_digest,
           sizeof(record.bridge_receipt_digest));
    writeBe32(output + 136,
              record.secure_floor.observed_hardware_secure_floor);
    if (record.role1_replay_floor_catchup_applied) {
        memcpy(output + kRole1CatchUpMarkerOffset, kRole1CatchUpMarker,
               sizeof(kRole1CatchUpMarker));
        writeBe64(output + kRole1PreviousGenerationOffset,
                  record.role1_previous_source_generation);
        memcpy(output + kRole1PreviousDigestOffset,
               record.role1_previous_source_digest,
               sizeof(record.role1_previous_source_digest));
    }
    writeBe32(output + kCrcOffset,
              otaJournalCrc32(output, kCrcOffset));
    return true;
}

bool decode(
    const uint8_t *input,
    size_t length,
    LifecycleRecord &record
) {
    CryptoProvider::secureZero(&record, sizeof(record));
    if (input == nullptr || length != kMigrationLifecycleRecordBytes ||
        memcmp(input, kMagic, sizeof(kMagic)) != 0 ||
        readBe16(input + 4) != kMigrationLifecycleSchemaVersion ||
        readBe16(input + 6) != kMigrationLifecycleRecordBytes ||
        readBe32(input + kCrcOffset) !=
            otaJournalCrc32(input, kCrcOffset) ||
        input[17] != 0 || input[18] != 0 || input[19] != 0) {
        return false;
    }
    const bool no_catchup_marker = bytesZero(
        input + kRole1CatchUpMarkerOffset, sizeof(kRole1CatchUpMarker));
    const bool catchup_marker = bytesEqual(
        input + kRole1CatchUpMarkerOffset, kRole1CatchUpMarker,
        sizeof(kRole1CatchUpMarker));
    if (!no_catchup_marker && !catchup_marker) return false;
    for (size_t index = kRole1PreviousDigestOffset + kV5DigestBytes;
         index < kCrcOffset; ++index) {
        if (input[index] != 0) return false;
    }
    record.generation = readBe64(input + 8);
    record.state = static_cast<MigrationLifecycleState>(input[16]);
    memcpy(record.board_id, input + 20, sizeof(record.board_id));
    record.board_epoch = readBe64(input + 36);
    record.source.schema = readBe16(input + 44);
    if (input[46] != 0 || input[47] != 0) return false;
    record.source.storage_generation = readBe64(input + 48);
    record.source.board_epoch = readBe64(input + 56);
    record.source.encoded_length = readBe32(input + 64);
    record.secure_floor.source_image_secure_version = readBe32(input + 68);
    memcpy(record.source.image_sha256, input + 72,
           sizeof(record.source.image_sha256));
    memcpy(record.bridge_receipt_digest, input + 104,
           sizeof(record.bridge_receipt_digest));
    record.secure_floor.observed_hardware_secure_floor = readBe32(input + 136);
    record.role1_replay_floor_catchup_applied = catchup_marker;
    record.role1_previous_source_generation =
        readBe64(input + kRole1PreviousGenerationOffset);
    memcpy(record.role1_previous_source_digest,
           input + kRole1PreviousDigestOffset,
           sizeof(record.role1_previous_source_digest));
    return recordValid(record);
}

bool fixedLineageEqual(
    const LifecycleRecord &left,
    const LifecycleRecord &right
) {
    return left.board_epoch == right.board_epoch &&
        bytesEqual(left.board_id, right.board_id, sizeof(left.board_id)) &&
        floorEqual(left.secure_floor, right.secure_floor) &&
        bytesEqual(left.bridge_receipt_digest, right.bridge_receipt_digest,
                   sizeof(left.bridge_receipt_digest));
}

bool monotonicSuccessor(
    const LifecycleRecord &older,
    const LifecycleRecord &newer
) {
    if (older.generation == UINT64_MAX ||
        newer.generation != older.generation + 1U ||
        !fixedLineageEqual(older, newer) ||
        static_cast<uint8_t>(newer.state) <
            static_cast<uint8_t>(older.state)) {
        return false;
    }
    const bool source_retained = sourceEqual(older.source, newer.source) &&
        catchUpProvenanceEqual(older, newer);
    const bool pristine_bridge_advance =
        older.state ==
            MigrationLifecycleState::PristineCompatibilityBootstrap &&
        newer.state ==
            MigrationLifecycleState::PristineCompatibilityBootstrap &&
        !older.role1_replay_floor_catchup_applied &&
        !newer.role1_replay_floor_catchup_applied;
    // The sole post-Permitted source advance is explicitly tagged in the
    // successor image and binds the exact frozen predecessor.  This lets a
    // reboot distinguish an interrupted typed Role-1 catch-up from an
    // arbitrary independently advanced lifecycle record.
    const bool typed_role1_catchup =
        older.state == MigrationLifecycleState::LegacyPermitted &&
        newer.state == MigrationLifecycleState::LegacyPermitted &&
        !older.role1_replay_floor_catchup_applied &&
        newer.role1_replay_floor_catchup_applied &&
        older.source.storage_generation ==
            newer.role1_previous_source_generation &&
        bytesEqual(older.source.image_sha256,
                   newer.role1_previous_source_digest,
                   sizeof(older.source.image_sha256)) &&
        older.source.schema == newer.source.schema &&
        older.source.board_epoch == newer.source.board_epoch &&
        older.source.encoded_length == newer.source.encoded_length &&
        older.source.storage_generation != UINT64_MAX &&
        newer.source.storage_generation ==
            older.source.storage_generation + 1U;
    return source_retained || pristine_bridge_advance || typed_role1_catchup;
}

bool recordEqual(const LifecycleRecord &left, const LifecycleRecord &right) {
    return left.generation == right.generation && left.state == right.state &&
        fixedLineageEqual(left, right) && sourceEqual(left.source, right.source) &&
        catchUpProvenanceEqual(left, right);
}

bool journalEqual(
    const MigrationLegacyJournalIdentity &left,
    const MigrationLegacyJournalIdentity &right
) {
    return left.schema_version == right.schema_version &&
        left.generation == right.generation && left.phase == right.phase &&
        left.persisted == right.persisted &&
        left.active_slot == right.active_slot &&
        left.encoded_length == right.encoded_length &&
        bytesEqual(left.image_sha256, right.image_sha256,
                   sizeof(left.image_sha256));
}

bool authorityRecordEqual(
    const MigrationAuthorityRecord &left,
    const MigrationAuthorityRecord &right,
    uint8_t *workspace,
    size_t capacity
) {
    if (workspace == nullptr || capacity <
            2U * kMigrationAuthorityRecordBytes) return false;
    size_t left_length = 0;
    size_t right_length = 0;
    const bool encoded = encodeMigrationAuthority(
            left, workspace, kMigrationAuthorityRecordBytes, left_length) ==
            MigrationAuthorityStatus::Ok &&
        encodeMigrationAuthority(
            right, workspace + kMigrationAuthorityRecordBytes,
            kMigrationAuthorityRecordBytes, right_length) ==
            MigrationAuthorityStatus::Ok;
    const bool equal = encoded && left_length == right_length &&
        left_length == kMigrationAuthorityRecordBytes &&
        bytesEqual(workspace, workspace + kMigrationAuthorityRecordBytes,
                   left_length);
    CryptoProvider::secureZero(
        workspace, 2U * kMigrationAuthorityRecordBytes);
    return equal;
}

bool actionUsesRollbackLineage(LegacyOtaBridgeAction action) {
    return action == LegacyOtaBridgeAction::StageRollback ||
        action == LegacyOtaBridgeAction::RollbackRunningImage ||
        action == LegacyOtaBridgeAction::ClearRolledBackPendingState ||
        action == LegacyOtaBridgeAction::FinalizeRolledBackBootstrap;
}

void recordFromBridge(
    const LegacyOtaBridgeIdentity &identity,
    LegacyOtaBridgeAction action,
    uint64_t generation,
    LifecycleRecord &record
) {
    CryptoProvider::secureZero(&record, sizeof(record));
    record.generation = generation;
    record.state =
        MigrationLifecycleState::PristineCompatibilityBootstrap;
    memcpy(record.board_id, identity.board_id, sizeof(record.board_id));
    record.board_epoch = identity.board_epoch;
    record.source.schema = kPersistentSchemaVersionV4;
    record.source.storage_generation = actionUsesRollbackLineage(action)
        ? identity.rollback_state_generation
        : identity.target_state_generation;
    record.source.board_epoch = identity.board_epoch;
    record.source.encoded_length = kLegacyPersistentV4EncodedBytes;
    memcpy(record.source.image_sha256,
           actionUsesRollbackLineage(action)
               ? identity.rollback_state_digest
               : identity.target_state_digest,
           sizeof(record.source.image_sha256));
    record.secure_floor.source_image_secure_version =
        identity.observed_hardware_secure_floor;
    record.secure_floor.observed_hardware_secure_floor =
        identity.observed_hardware_secure_floor;
    memcpy(record.bridge_receipt_digest, identity.receipt_digest,
           sizeof(record.bridge_receipt_digest));
}

bool rootMatchesRecord(
    const MigrationLifecycleRootIdentity &root,
    const LifecycleRecord &record
) {
    return root.authority.record_generation != 0 &&
        !bytesZero(root.authority_image_sha256,
                   sizeof(root.authority_image_sha256)) &&
        root.authority.board_epoch == record.board_epoch &&
        bytesEqual(root.authority.board_id, record.board_id,
                   sizeof(record.board_id)) &&
        sourceEqual(root.authority.source, record.source) &&
        floorEqual(root.authority.secure_floor, record.secure_floor);
}

} // namespace

AtomicMigrationLifecycleLatch::AtomicMigrationLifecycleLatch()
    : fresh_authority_store_(), private_working_frame_{},
      private_working_frame_in_use_(false), loaded_(false),
      degraded_(false), quarantined_(false),
      first_write_torn_(false), active_slot_(0xff), repair_slot_(0xff),
      generation_(0),
      state_(MigrationLifecycleState::PristineCompatibilityBootstrap),
      board_id_{}, board_epoch_(0), source_{}, secure_floor_{},
      bridge_receipt_digest_{},
      role1_replay_floor_catchup_applied_(false),
      role1_previous_source_generation_(0),
      role1_previous_source_digest_{}, lifecycle_blobs_(nullptr),
      authority_blobs_(nullptr),
      authority_journal_(nullptr), workspace_(nullptr), workspace_capacity_(0),
      legacy_observation_bound_(false),
      legacy_action_(MigrationLegacyMutationAction::BeginFlash),
      legacy_boot_nonce_(0), legacy_observation_sequence_(0),
      legacy_journal_{} {}

AtomicMigrationLifecycleLatch::~AtomicMigrationLifecycleLatch() {
    clearTransientBindings();
    scrubPrivateWorkingStorage(
        private_working_frame_, private_working_frame_in_use_);
}

void AtomicMigrationLifecycleLatch::clearTransientBindings() {
    authority_blobs_ = nullptr;
    authority_journal_ = nullptr;
    workspace_ = nullptr;
    workspace_capacity_ = 0;
    legacy_observation_bound_ = false;
    legacy_boot_nonce_ = 0;
    legacy_observation_sequence_ = 0;
    CryptoProvider::secureZero(&legacy_journal_, sizeof(legacy_journal_));
}

MigrationLifecycleStatus AtomicMigrationLifecycleLatch::load(
    MigrationLifecycleBlobStore &store,
    const uint8_t expected_board_id[16]
) {
    ScopedPrivateWorkingFrame<LifecycleLoadFrame,
        sizeof(private_working_frame_)> scoped_frame(
            private_working_frame_, private_working_frame_in_use_);
    if (!scoped_frame.valid()) {
        return MigrationLifecycleStatus::InvalidArgument;
    }
    LifecycleLoadFrame &frame = scoped_frame.get();
    clearTransientBindings();
    lifecycle_blobs_ = nullptr;
    loaded_ = false;
    degraded_ = false;
    quarantined_ = false;
    first_write_torn_ = false;
    active_slot_ = 0xff;
    repair_slot_ = 0xff;
    generation_ = 0;
    state_ = MigrationLifecycleState::PristineCompatibilityBootstrap;
    CryptoProvider::secureZero(board_id_, sizeof(board_id_));
    board_epoch_ = 0;
    CryptoProvider::secureZero(&source_, sizeof(source_));
    CryptoProvider::secureZero(&secure_floor_, sizeof(secure_floor_));
    CryptoProvider::secureZero(bridge_receipt_digest_,
                               sizeof(bridge_receipt_digest_));
    role1_replay_floor_catchup_applied_ = false;
    role1_previous_source_generation_ = 0;
    CryptoProvider::secureZero(role1_previous_source_digest_,
                               sizeof(role1_previous_source_digest_));
    if (expected_board_id == nullptr || bytesZero(expected_board_id, 16)) {
        quarantined_ = true;
        return MigrationLifecycleStatus::InvalidArgument;
    }
    memcpy(board_id_, expected_board_id, sizeof(board_id_));
    lifecycle_blobs_ = &store;

    uint8_t (&images)[2][kMigrationLifecycleRecordBytes] = frame.images;
    size_t (&lengths)[2] = frame.lengths;
    bool (&absent)[2] = frame.absent;
    bool (&decoded)[2] = frame.decoded;
    bool (&valid)[2] = frame.valid;
    LifecycleRecord (&records)[2] = frame.records;
    for (uint8_t slot = 0; slot < 2; ++slot) {
        if (!store.readLifecycleSlot(
                slot, images[slot], sizeof(images[slot]), lengths[slot])) {
            quarantined_ = true;
            CryptoProvider::secureZero(images, sizeof(images));
            CryptoProvider::secureZero(records, sizeof(records));
            return MigrationLifecycleStatus::IoFailure;
        }
        absent[slot] = lengths[slot] == 0;
        decoded[slot] = !absent[slot] &&
            decode(images[slot], lengths[slot], records[slot]);
        valid[slot] = decoded[slot] &&
            bytesEqual(records[slot].board_id, expected_board_id, 16);
    }
    // A valid record for another board is identity divergence, not a torn
    // peer that may be overwritten during redundancy repair.
    if ((decoded[0] && !valid[0]) || (decoded[1] && !valid[1])) {
        quarantined_ = true;
        CryptoProvider::secureZero(images, sizeof(images));
        CryptoProvider::secureZero(records, sizeof(records));
        return MigrationLifecycleStatus::DivergentSlots;
    }
    if (absent[0] && absent[1]) {
        loaded_ = true;
        CryptoProvider::secureZero(images, sizeof(images));
        CryptoProvider::secureZero(records, sizeof(records));
        return MigrationLifecycleStatus::Empty;
    }
    if (!valid[0] && !valid[1]) {
        if (absent[0] != absent[1]) {
            loaded_ = true;
            first_write_torn_ = true;
            repair_slot_ = absent[0] ? 1U : 0U;
            CryptoProvider::secureZero(images, sizeof(images));
            CryptoProvider::secureZero(records, sizeof(records));
            return MigrationLifecycleStatus::PristineRepairRequired;
        }
        quarantined_ = true;
        CryptoProvider::secureZero(images, sizeof(images));
        CryptoProvider::secureZero(records, sizeof(records));
        return MigrationLifecycleStatus::InvalidEncoding;
    }

    uint8_t selected = valid[0] ? 0U : 1U;
    if (valid[0] && valid[1]) {
        if (records[0].generation == records[1].generation) {
            if (!recordEqual(records[0], records[1])) {
                quarantined_ = true;
                CryptoProvider::secureZero(images, sizeof(images));
                CryptoProvider::secureZero(records, sizeof(records));
                return MigrationLifecycleStatus::DivergentSlots;
            }
            selected = 0;
        } else {
            const uint8_t newer = records[0].generation >
                    records[1].generation ? 0U : 1U;
            const uint8_t older = newer ^ 1U;
            if (!monotonicSuccessor(records[older], records[newer])) {
                quarantined_ = true;
                CryptoProvider::secureZero(images, sizeof(images));
                CryptoProvider::secureZero(records, sizeof(records));
                return MigrationLifecycleStatus::DivergentSlots;
            }
            selected = newer;
            degraded_ = true;
            repair_slot_ = older;
        }
    } else {
        degraded_ = true;
        repair_slot_ = selected ^ 1U;
    }

    uint8_t (&readback)[kMigrationLifecycleRecordBytes] = frame.readback;
    size_t readback_length = 0;
    const bool reread = store.readLifecycleSlot(
        selected, readback, sizeof(readback), readback_length);
    const bool exact = reread && readback_length == sizeof(readback) &&
        bytesEqual(readback, images[selected], sizeof(readback));
    CryptoProvider::secureZero(readback, sizeof(readback));
    if (!exact) {
        quarantined_ = true;
        CryptoProvider::secureZero(images, sizeof(images));
        CryptoProvider::secureZero(records, sizeof(records));
        return reread ? MigrationLifecycleStatus::ReadbackFailure
                      : MigrationLifecycleStatus::IoFailure;
    }
    const LifecycleRecord &current = records[selected];
    active_slot_ = selected;
    generation_ = current.generation;
    state_ = current.state;
    memcpy(board_id_, current.board_id, sizeof(board_id_));
    board_epoch_ = current.board_epoch;
    source_ = current.source;
    secure_floor_ = current.secure_floor;
    memcpy(bridge_receipt_digest_, current.bridge_receipt_digest,
           sizeof(bridge_receipt_digest_));
    role1_replay_floor_catchup_applied_ =
        current.role1_replay_floor_catchup_applied;
    role1_previous_source_generation_ =
        current.role1_previous_source_generation;
    memcpy(role1_previous_source_digest_,
           current.role1_previous_source_digest,
           sizeof(role1_previous_source_digest_));
    loaded_ = true;
    CryptoProvider::secureZero(images, sizeof(images));
    CryptoProvider::secureZero(records, sizeof(records));
    if (degraded_) {
        return state_ == MigrationLifecycleState::LegacyForbidden
            ? MigrationLifecycleStatus::ForbiddenRepairRequired
            : MigrationLifecycleStatus::Degraded;
    }
    return MigrationLifecycleStatus::Ok;
}

MigrationLifecycleStatus AtomicMigrationLifecycleLatch::persistCurrent(
    MigrationLifecycleBlobStore &store,
    bool write_both
) {
    LifecycleRecord record = {};
    record.generation = generation_;
    record.state = state_;
    memcpy(record.board_id, board_id_, sizeof(record.board_id));
    record.board_epoch = board_epoch_;
    record.source = source_;
    record.secure_floor = secure_floor_;
    memcpy(record.bridge_receipt_digest, bridge_receipt_digest_,
           sizeof(record.bridge_receipt_digest));
    record.role1_replay_floor_catchup_applied =
        role1_replay_floor_catchup_applied_;
    record.role1_previous_source_generation =
        role1_previous_source_generation_;
    memcpy(record.role1_previous_source_digest,
           role1_previous_source_digest_,
           sizeof(record.role1_previous_source_digest));
    uint8_t expected[kMigrationLifecycleRecordBytes] = {};
    uint8_t readback[kMigrationLifecycleRecordBytes] = {};
    if (!encode(record, expected)) {
        CryptoProvider::secureZero(&record, sizeof(record));
        return MigrationLifecycleStatus::InvalidEncoding;
    }
    const uint8_t first = active_slot_ <= 1U
        ? static_cast<uint8_t>(active_slot_ ^ 1U) : 0U;
    const uint8_t count = write_both ? 2U : 1U;
    for (uint8_t index = 0; index < count; ++index) {
        const uint8_t slot = index == 0 ? first : static_cast<uint8_t>(first ^ 1U);
        size_t length = 0;
        const bool wrote = store.writeLifecycleSlot(
            slot, expected, sizeof(expected));
        const bool read = store.readLifecycleSlot(
            slot, readback, sizeof(readback), length);
        const bool exact = wrote && read && length == sizeof(readback) &&
            bytesEqual(expected, readback, sizeof(expected));
        CryptoProvider::secureZero(readback, sizeof(readback));
        if (!exact) {
            loaded_ = false;
            quarantined_ = true;
            CryptoProvider::secureZero(expected, sizeof(expected));
            CryptoProvider::secureZero(&record, sizeof(record));
            return read ? MigrationLifecycleStatus::ReadbackFailure
                        : MigrationLifecycleStatus::IoFailure;
        }
        active_slot_ = slot;
    }
    degraded_ = false;
    first_write_torn_ = false;
    repair_slot_ = 0xff;
    loaded_ = true;
    CryptoProvider::secureZero(expected, sizeof(expected));
    CryptoProvider::secureZero(&record, sizeof(record));
    return MigrationLifecycleStatus::Ok;
}

MigrationLifecycleStatus AtomicMigrationLifecycleLatch::repairRedundancy(
    MigrationLifecycleBlobStore &store
) {
    if (quarantined_) return MigrationLifecycleStatus::Quarantined;
    if (!loaded_) return MigrationLifecycleStatus::NotLoaded;
    if (!degraded_ || repair_slot_ > 1 || generation_ == 0 ||
        first_write_torn_) {
        return MigrationLifecycleStatus::InvalidArgument;
    }
    // Force the selected image into only the stale peer. persistCurrent uses
    // active^1 as its first target, which is the repair slot by construction.
    return persistCurrent(store, false);
}

MigrationLifecycleStatus
AtomicMigrationLifecycleLatch::stagePristineCompatibilityBootstrap(
    MigrationLifecycleBlobStore &store,
    const LegacyOtaBridgeIdentity &identity,
    LegacyOtaBridgeAction action
) {
    if (quarantined_) return MigrationLifecycleStatus::Quarantined;
    if (!loaded_) return MigrationLifecycleStatus::NotLoaded;
    LifecycleRecord next = {};
    recordFromBridge(identity, action,
                     generation_ == 0 ? 1U : generation_, next);
    if (!recordValid(next) ||
        !bytesEqual(next.board_id, board_id_, sizeof(board_id_))) {
        CryptoProvider::secureZero(&next, sizeof(next));
        return MigrationLifecycleStatus::InvalidArgument;
    }
    if (generation_ != 0 && !first_write_torn_) {
        LifecycleRecord current = {};
        current.generation = generation_;
        current.state = state_;
        memcpy(current.board_id, board_id_, sizeof(current.board_id));
        current.board_epoch = board_epoch_;
        current.source = source_;
        current.secure_floor = secure_floor_;
        memcpy(current.bridge_receipt_digest, bridge_receipt_digest_,
               sizeof(current.bridge_receipt_digest));
        current.role1_replay_floor_catchup_applied =
            role1_replay_floor_catchup_applied_;
        current.role1_previous_source_generation =
            role1_previous_source_generation_;
        memcpy(current.role1_previous_source_digest,
               role1_previous_source_digest_,
               sizeof(current.role1_previous_source_digest));
        if (state_ !=
                MigrationLifecycleState::PristineCompatibilityBootstrap ||
            !fixedLineageEqual(current, next)) {
            CryptoProvider::secureZero(&current, sizeof(current));
            CryptoProvider::secureZero(&next, sizeof(next));
            return MigrationLifecycleStatus::LifecycleMismatch;
        }
        if (sourceEqual(current.source, next.source)) {
            CryptoProvider::secureZero(&current, sizeof(current));
            CryptoProvider::secureZero(&next, sizeof(next));
            return degraded_ ? repairRedundancy(store)
                             : MigrationLifecycleStatus::Ok;
        }
        if (generation_ == UINT64_MAX) {
            CryptoProvider::secureZero(&current, sizeof(current));
            CryptoProvider::secureZero(&next, sizeof(next));
            return MigrationLifecycleStatus::GenerationExhausted;
        }
        next.generation = generation_ + 1U;
        CryptoProvider::secureZero(&current, sizeof(current));
    }
    generation_ = next.generation;
    state_ = next.state;
    board_epoch_ = next.board_epoch;
    source_ = next.source;
    secure_floor_ = next.secure_floor;
    memcpy(bridge_receipt_digest_, next.bridge_receipt_digest,
           sizeof(bridge_receipt_digest_));
    CryptoProvider::secureZero(&next, sizeof(next));
    return persistCurrent(store, true);
}

MigrationLifecycleStatus
AtomicMigrationLifecycleLatch::completeCompatibilityBootstrap(
    MigrationLifecycleBlobStore &store,
    const MigrationBootstrapIdentity &bootstrap,
    const MigrationLifecycleRootIdentity &root
) {
    if (quarantined_) return MigrationLifecycleStatus::Quarantined;
    if (!loaded_ || generation_ == 0 || degraded_ || first_write_torn_) {
        return MigrationLifecycleStatus::NotLoaded;
    }
    LifecycleRecord current = {};
    current.generation = generation_;
    current.state = state_;
    memcpy(current.board_id, board_id_, sizeof(current.board_id));
    current.board_epoch = board_epoch_;
    current.source = source_;
    current.secure_floor = secure_floor_;
    memcpy(current.bridge_receipt_digest, bridge_receipt_digest_,
           sizeof(current.bridge_receipt_digest));
    current.role1_replay_floor_catchup_applied =
        role1_replay_floor_catchup_applied_;
    current.role1_previous_source_generation =
        role1_previous_source_generation_;
    memcpy(current.role1_previous_source_digest,
           role1_previous_source_digest_,
           sizeof(current.role1_previous_source_digest));
    const bool exact = bootstrap.board_epoch == board_epoch_ &&
        bytesEqual(bootstrap.board_id, board_id_, sizeof(board_id_)) &&
        sourceEqual(bootstrap.legacy_source, source_) &&
        floorEqual(bootstrap.secure_floor, secure_floor_) &&
        rootMatchesRecord(root, current) && authorityRootFreshExact(root);
    CryptoProvider::secureZero(&current, sizeof(current));
    if (!exact) return MigrationLifecycleStatus::LifecycleMismatch;
    if (state_ == MigrationLifecycleState::LegacyPermitted) {
        return MigrationLifecycleStatus::Ok;
    }
    if (state_ !=
            MigrationLifecycleState::PristineCompatibilityBootstrap) {
        return MigrationLifecycleStatus::LifecycleMismatch;
    }
    if (generation_ == UINT64_MAX) {
        return MigrationLifecycleStatus::GenerationExhausted;
    }
    ++generation_;
    state_ = MigrationLifecycleState::LegacyPermitted;
    return persistCurrent(store, true);
}

bool AtomicMigrationLifecycleLatch::bindAuthorityStorage(
    MigrationAuthorityBlobStore &authority_blobs,
    MigrationAuthorityCommitJournal &authority_journal,
    uint8_t *workspace,
    size_t workspace_capacity
) {
    authority_blobs_ = nullptr;
    authority_journal_ = nullptr;
    workspace_ = nullptr;
    workspace_capacity_ = 0;
    if (!loaded_ || quarantined_ || workspace == nullptr ||
        workspace_capacity < kMigrationAuthorityCommitRecordBytes) {
        return false;
    }
    authority_blobs_ = &authority_blobs;
    authority_journal_ = &authority_journal;
    workspace_ = workspace;
    workspace_capacity_ = workspace_capacity;
    return true;
}

bool AtomicMigrationLifecycleLatch::authorityRootFreshExact(
    const MigrationLifecycleRootIdentity &expected
) {
    ScopedPrivateWorkingFrame<LifecycleFreshAuthorityFrame,
        sizeof(private_working_frame_)> scoped_frame(
            private_working_frame_, private_working_frame_in_use_);
    if (!scoped_frame.valid()) return false;
    LifecycleFreshAuthorityFrame &frame = scoped_frame.get();
    if (authority_blobs_ == nullptr || authority_journal_ == nullptr ||
        workspace_ == nullptr ||
        workspace_capacity_ < kMigrationAuthorityCommitRecordBytes) {
        return false;
    }
    MigrationAuthorityRecord &fresh = frame.record;
    MigrationAuthorityMetadata &metadata = frame.metadata;
    const MigrationAuthorityStatus status = fresh_authority_store_.load(
        *authority_blobs_, *authority_journal_, workspace_,
        workspace_capacity_, fresh, metadata);
    const bool exact = status == MigrationAuthorityStatus::Ok &&
        metadata.record_generation == expected.authority.record_generation &&
        bytesEqual(metadata.image_sha256, expected.authority_image_sha256,
                   sizeof(metadata.image_sha256)) &&
        authorityRecordEqual(
            fresh, expected.authority, workspace_, workspace_capacity_);
    CryptoProvider::secureZero(&fresh, sizeof(fresh));
    CryptoProvider::secureZero(&metadata, sizeof(metadata));
    return exact;
}

bool AtomicMigrationLifecycleLatch::attestMigrationLifecycle(
    const MigrationLifecycleRootIdentity &expected,
    MigrationLifecycleState &state
) {
    state = MigrationLifecycleState::PristineCompatibilityBootstrap;
    if (!loaded_ || quarantined_ || degraded_ || first_write_torn_ ||
        generation_ == 0 || !authorityRootFreshExact(expected)) {
        return false;
    }
    LifecycleRecord current = {};
    current.generation = generation_;
    current.state = state_;
    memcpy(current.board_id, board_id_, sizeof(current.board_id));
    current.board_epoch = board_epoch_;
    current.source = source_;
    current.secure_floor = secure_floor_;
    memcpy(current.bridge_receipt_digest, bridge_receipt_digest_,
           sizeof(current.bridge_receipt_digest));
    current.role1_replay_floor_catchup_applied =
        role1_replay_floor_catchup_applied_;
    current.role1_previous_source_generation =
        role1_previous_source_generation_;
    memcpy(current.role1_previous_source_digest,
           role1_previous_source_digest_,
           sizeof(current.role1_previous_source_digest));
    const bool exact = rootMatchesRecord(expected, current);
    CryptoProvider::secureZero(&current, sizeof(current));
    if (!exact) return false;
    state = state_;
    return true;
}

bool AtomicMigrationLifecycleLatch::
attestRescueVerifiedReplayFloorCatchUp(
    const MigrationLifecycleRootIdentity &expected_current,
    const V5LegacySourceIdentity &frozen_source,
    const V5LegacySourceIdentity &merged_source,
    MigrationLifecycleState &state
) {
    state = MigrationLifecycleState::PristineCompatibilityBootstrap;
    const MigrationAuthorityRecord &authority = expected_current.authority;
    const bool lineage_valid =
        frozen_source.schema == kPersistentSchemaVersionV4 &&
        merged_source.schema == kPersistentSchemaVersionV4 &&
        frozen_source.storage_generation != 0 &&
        frozen_source.storage_generation != UINT64_MAX &&
        merged_source.storage_generation ==
            frozen_source.storage_generation + 1U &&
        frozen_source.board_epoch == merged_source.board_epoch &&
        frozen_source.encoded_length == kLegacyPersistentV4EncodedBytes &&
        merged_source.encoded_length == kLegacyPersistentV4EncodedBytes &&
        !bytesZero(frozen_source.image_sha256,
                   sizeof(frozen_source.image_sha256)) &&
        !bytesZero(merged_source.image_sha256,
                   sizeof(merged_source.image_sha256)) &&
        !bytesEqual(frozen_source.image_sha256,
                    merged_source.image_sha256,
                    sizeof(frozen_source.image_sha256));
    const bool current_valid =
        authority.phase == MigrationPhase::RescueVerified &&
        authority.ota_journal.phase ==
            MigrationBoundOtaPhase::ParkedRescueConfirmed &&
        sourceEqual(authority.source, merged_source) &&
        authority.capsule.payload_storage_generation ==
            merged_source.storage_generation &&
        authority.capsule.capsule_generation != 0 &&
        authority.capsule.slot <= 1U &&
        !bytesZero(authority.capsule.image_sha256,
                   sizeof(authority.capsule.image_sha256));
    const bool common_lifecycle = loaded_ && !quarantined_ &&
        !first_write_torn_ && generation_ != 0 &&
        state_ == MigrationLifecycleState::LegacyPermitted &&
        board_epoch_ == frozen_source.board_epoch &&
        bytesEqual(board_id_, authority.board_id, sizeof(board_id_)) &&
        floorEqual(secure_floor_, authority.secure_floor);
    const bool frozen_pending = sourceEqual(source_, frozen_source) &&
        !role1_replay_floor_catchup_applied_ &&
        role1_previous_source_generation_ == 0 &&
        bytesZero(role1_previous_source_digest_,
                  sizeof(role1_previous_source_digest_));
    const bool merged_recovery = sourceEqual(source_, merged_source) &&
        role1_replay_floor_catchup_applied_ &&
        role1_previous_source_generation_ ==
            frozen_source.storage_generation &&
        bytesEqual(role1_previous_source_digest_,
                   frozen_source.image_sha256,
                   sizeof(role1_previous_source_digest_));
    if (!lineage_valid || !current_valid || !common_lifecycle ||
        (!frozen_pending && !merged_recovery) ||
        authority.board_epoch != frozen_source.board_epoch ||
        !authorityRootFreshExact(expected_current)) {
        return false;
    }
    state = state_;
    return true;
}

bool AtomicMigrationLifecycleLatch::
recoverOrCommitRescueVerifiedReplayFloorCatchUp(
    Role1ReplayFloorLifecycleCatchUpPermit &permit,
    MigrationLifecycleState &state
) {
    state = MigrationLifecycleState::PristineCompatibilityBootstrap;
    if (!permit.valid_) return false;

    const uint64_t source_journal_generation =
        permit.source_journal_generation_;
    ScopedRole1LifecycleCatchUpInputs inputs = {};
    memcpy(inputs.export_digest, permit.export_digest_,
           sizeof(inputs.export_digest));
    inputs.expected_current = permit.current_root_;
    inputs.frozen_source = permit.frozen_source_;
    inputs.merged_source = permit.merged_source_;
    // Consume before the first durable callback. A failed attempt can only be
    // retried with a newly attested transport-journal export.
    permit.clear();

    const MigrationAuthorityRecord &authority =
        inputs.expected_current.authority;
    const V5LegacySourceIdentity &frozen_source = inputs.frozen_source;
    const V5LegacySourceIdentity &merged_source = inputs.merged_source;
    const bool lineage_valid = source_journal_generation != 0 &&
        !bytesZero(inputs.export_digest, sizeof(inputs.export_digest)) &&
        frozen_source.schema == kPersistentSchemaVersionV4 &&
        merged_source.schema == kPersistentSchemaVersionV4 &&
        frozen_source.storage_generation != 0 &&
        frozen_source.storage_generation != UINT64_MAX &&
        merged_source.storage_generation ==
            frozen_source.storage_generation + 1U &&
        frozen_source.board_epoch == merged_source.board_epoch &&
        frozen_source.encoded_length == kLegacyPersistentV4EncodedBytes &&
        merged_source.encoded_length == kLegacyPersistentV4EncodedBytes &&
        !bytesZero(frozen_source.image_sha256,
                   sizeof(frozen_source.image_sha256)) &&
        !bytesZero(merged_source.image_sha256,
                   sizeof(merged_source.image_sha256)) &&
        !bytesEqual(frozen_source.image_sha256,
                    merged_source.image_sha256,
                    sizeof(frozen_source.image_sha256));
    const bool authority_valid =
        authority.phase == MigrationPhase::RescueVerified &&
        authority.ota_journal.phase ==
            MigrationBoundOtaPhase::ParkedRescueConfirmed &&
        authority.board_epoch == frozen_source.board_epoch &&
        sourceEqual(authority.source, merged_source) &&
        authority.capsule.payload_storage_generation ==
            merged_source.storage_generation &&
        authority.capsule.capsule_generation != 0 &&
        authority.capsule.slot <= 1U &&
        !bytesZero(authority.capsule.image_sha256,
                   sizeof(authority.capsule.image_sha256));
    const bool latch_valid = lifecycle_blobs_ != nullptr && loaded_ &&
        !quarantined_ && !first_write_torn_ && generation_ != 0 &&
        state_ == MigrationLifecycleState::LegacyPermitted &&
        board_epoch_ == frozen_source.board_epoch &&
        bytesEqual(board_id_, authority.board_id, sizeof(board_id_)) &&
        floorEqual(secure_floor_, authority.secure_floor);
    if (!lineage_valid || !authority_valid || !latch_valid ||
        !authorityRootFreshExact(inputs.expected_current)) {
        return false;
    }

    const bool already_merged = sourceEqual(source_, merged_source) &&
        role1_replay_floor_catchup_applied_ &&
        role1_previous_source_generation_ ==
            frozen_source.storage_generation &&
        bytesEqual(role1_previous_source_digest_,
                   frozen_source.image_sha256,
                   sizeof(role1_previous_source_digest_));
    const bool frozen_pending = sourceEqual(source_, frozen_source) &&
        !role1_replay_floor_catchup_applied_ &&
        role1_previous_source_generation_ == 0 &&
        bytesZero(role1_previous_source_digest_,
                  sizeof(role1_previous_source_digest_));
    if (!already_merged && !frozen_pending) {
        return false;
    }

    if (degraded_) {
        if (repairRedundancy(*lifecycle_blobs_) !=
                MigrationLifecycleStatus::Ok) {
            return false;
        }
    }
    if (frozen_pending) {
        if (generation_ == UINT64_MAX) {
            return false;
        }
        ++generation_;
        source_ = merged_source;
        role1_replay_floor_catchup_applied_ = true;
        role1_previous_source_generation_ =
            frozen_source.storage_generation;
        memcpy(role1_previous_source_digest_,
               frozen_source.image_sha256,
               sizeof(role1_previous_source_digest_));
        if (persistCurrent(*lifecycle_blobs_, true) !=
                MigrationLifecycleStatus::Ok) {
            return false;
        }
    }
    return attestMigrationLifecycle(inputs.expected_current, state) &&
        state == MigrationLifecycleState::LegacyPermitted;
}

bool AtomicMigrationLifecycleLatch::attestPristineCompatibilityLifecycle(
    const uint8_t expected_board_id[16]
) {
    return expected_board_id != nullptr && loaded_ && !quarantined_ &&
        !degraded_ && !first_write_torn_ && generation_ != 0 &&
        state_ == MigrationLifecycleState::PristineCompatibilityBootstrap &&
        bytesEqual(board_id_, expected_board_id, sizeof(board_id_));
}

void AtomicMigrationLifecycleLatch::bindLegacyMutationObservation(
    MigrationLegacyMutationAction action,
    uint64_t boot_session_nonce,
    uint64_t observation_sequence,
    const MigrationLegacyJournalIdentity &journal_identity
) {
    legacy_observation_bound_ = false;
    CryptoProvider::secureZero(&legacy_journal_, sizeof(legacy_journal_));
    if (boot_session_nonce == 0 || observation_sequence == 0 ||
        journal_identity.schema_version != kOtaJournalSchemaVersion ||
        journal_identity.phase != OtaJournalPhase::None) {
        return;
    }
    legacy_action_ = action;
    legacy_boot_nonce_ = boot_session_nonce;
    legacy_observation_sequence_ = observation_sequence;
    legacy_journal_ = journal_identity;
    legacy_observation_bound_ = true;
}

bool AtomicMigrationLifecycleLatch::attestLegacyMutationAdmission(
    const MigrationLifecycleRootIdentity &expected_root,
    MigrationLegacyMutationAction expected_action,
    uint64_t expected_boot_session_nonce,
    uint64_t expected_observation_sequence,
    const MigrationLegacyJournalIdentity &expected_journal
) {
    MigrationLifecycleState observed =
        MigrationLifecycleState::PristineCompatibilityBootstrap;
    return legacy_observation_bound_ &&
        legacy_action_ == expected_action &&
        legacy_boot_nonce_ == expected_boot_session_nonce &&
        legacy_observation_sequence_ == expected_observation_sequence &&
        journalEqual(legacy_journal_, expected_journal) &&
        attestMigrationLifecycle(expected_root, observed) &&
        observed == MigrationLifecycleState::LegacyPermitted;
}

MigrationLifecycleStatus AtomicMigrationLifecycleLatch::
permanentlyForbidLegacy(
    MigrationLifecycleBlobStore &store,
    AtomicMigrationAuthorityStore &authority,
    MigrationLifecycleForbidPermit &permit
) {
    if (quarantined_) return MigrationLifecycleStatus::Quarantined;
    if (!permit.valid()) return MigrationLifecycleStatus::InvalidArgument;
    const MigrationLifecycleRootIdentity root = permit.root_;
    LifecycleRecord next = {};
    next.generation = generation_ == 0 ? 1U : generation_ + 1U;
    next.state = MigrationLifecycleState::LegacyForbidden;
    memcpy(next.board_id, root.authority.board_id, sizeof(next.board_id));
    next.board_epoch = root.authority.board_epoch;
    next.source = root.authority.source;
    next.secure_floor = root.authority.secure_floor;
    if (generation_ != 0) {
        // This digest is the immutable factory/bootstrap lineage identifier,
        // not the latest authority receipt.  Changing it while publishing the
        // one-way Forbidden successor makes a legitimate one-peer power cut
        // look like equal-board lineage divergence on the next boot.
        memcpy(next.bridge_receipt_digest, bridge_receipt_digest_,
               sizeof(next.bridge_receipt_digest));
        next.role1_replay_floor_catchup_applied =
            role1_replay_floor_catchup_applied_;
        next.role1_previous_source_generation =
            role1_previous_source_generation_;
        memcpy(next.role1_previous_source_digest,
               role1_previous_source_digest_,
               sizeof(next.role1_previous_source_digest));
    } else {
        const MigrationOtaJournalIdentity *receipt =
            &root.authority.ota_journal;
        if (bytesZero(receipt->transaction_digest,
                      sizeof(receipt->transaction_digest))) {
            receipt = &root.authority.primary_ota;
        }
        memcpy(next.bridge_receipt_digest, receipt->transaction_digest,
               sizeof(next.bridge_receipt_digest));
    }
    const bool shape = recordValid(next) &&
        migrationAuthorityForbidsLegacyFallback(root.authority) &&
        authorityRootFreshExact(root) &&
        (generation_ == 0 ||
         (bytesEqual(board_id_, next.board_id, sizeof(board_id_)) &&
          board_epoch_ == next.board_epoch &&
          sourceEqual(source_, next.source) &&
          floorEqual(secure_floor_, next.secure_floor)));
    if (!shape) {
        CryptoProvider::secureZero(&next, sizeof(next));
        return MigrationLifecycleStatus::LifecycleMismatch;
    }
    // This private issuer callback is the linearization point. No lifecycle
    // byte is changed until the exact fresh authority reservation is consumed.
    if (!authority.consumeLifecycleForbidPermitBinding(permit)) {
        CryptoProvider::secureZero(&next, sizeof(next));
        return MigrationLifecycleStatus::LifecycleMismatch;
    }
    generation_ = next.generation;
    state_ = next.state;
    memcpy(board_id_, next.board_id, sizeof(board_id_));
    board_epoch_ = next.board_epoch;
    source_ = next.source;
    secure_floor_ = next.secure_floor;
    memcpy(bridge_receipt_digest_, next.bridge_receipt_digest,
           sizeof(bridge_receipt_digest_));
    role1_replay_floor_catchup_applied_ =
        next.role1_replay_floor_catchup_applied;
    role1_previous_source_generation_ =
        next.role1_previous_source_generation;
    memcpy(role1_previous_source_digest_,
           next.role1_previous_source_digest,
           sizeof(role1_previous_source_digest_));
    loaded_ = true;
    degraded_ = false;
    first_write_torn_ = false;
    active_slot_ = active_slot_ <= 1U ? active_slot_ : 0xff;
    CryptoProvider::secureZero(&next, sizeof(next));
    return persistCurrent(store, true);
}

bool AtomicMigrationLifecycleLatch::loaded() const { return loaded_; }
MigrationLifecycleState AtomicMigrationLifecycleLatch::state() const {
    return state_;
}
bool AtomicMigrationLifecycleLatch::legacyPermanentlyForbidden() const {
    return loaded_ && generation_ != 0 &&
        state_ == MigrationLifecycleState::LegacyForbidden;
}
bool AtomicMigrationLifecycleLatch::degraded() const { return degraded_; }
bool AtomicMigrationLifecycleLatch::quarantined() const { return quarantined_; }

#if defined(RANGELINK_FACTORY_PROVISIONING_TOOL)
bool encodeFactoryProvisionedLegacyPermittedLifecycle(
    const MigrationLifecycleRootIdentity &root,
    const uint8_t factory_release_binding_sha256[kV5DigestBytes],
    uint8_t *output,
    size_t capacity,
    size_t &output_length
) {
    output_length = 0;
    if (factory_release_binding_sha256 == nullptr || output == nullptr ||
        capacity < kMigrationLifecycleRecordBytes ||
        bytesZero(factory_release_binding_sha256, kV5DigestBytes) ||
        root.authority.record_generation != 1U ||
        root.authority.phase != MigrationPhase::Legacy ||
        root.authority.required_reader_abi != 0U ||
        root.authority.source.schema != kPersistentSchemaVersionV4 ||
        root.authority.source.storage_generation == 0U ||
        root.authority.source.board_epoch != root.authority.board_epoch ||
        root.authority.source.encoded_length !=
            kLegacyPersistentV4EncodedBytes ||
        root.authority.secure_floor.source_image_secure_version == 0U ||
        root.authority.secure_floor.source_image_secure_version !=
            root.authority.secure_floor.observed_hardware_secure_floor) {
        return false;
    }

    uint8_t authority_image[kMigrationAuthorityRecordBytes] = {};
    uint8_t authority_digest[kV5DigestBytes] = {};
    size_t authority_length = 0;
    const MigrationAuthorityStatus authority_status =
        encodeMigrationAuthority(
            root.authority, authority_image, sizeof(authority_image),
            authority_length);
    const ByteSpan authority_span = {authority_image, authority_length};
    const bool exact_root =
        authority_status == MigrationAuthorityStatus::Ok &&
        authority_length == sizeof(authority_image) &&
        CryptoProvider::sha256(&authority_span, 1, authority_digest) ==
            CryptoStatus::Ok &&
        bytesEqual(authority_digest, root.authority_image_sha256,
                   sizeof(authority_digest));
    CryptoProvider::secureZero(authority_image, sizeof(authority_image));
    CryptoProvider::secureZero(authority_digest, sizeof(authority_digest));
    if (!exact_root) return false;

    LifecycleRecord record = {};
    record.generation = 1U;
    record.state = MigrationLifecycleState::LegacyPermitted;
    memcpy(record.board_id, root.authority.board_id,
           sizeof(record.board_id));
    record.board_epoch = root.authority.board_epoch;
    record.source = root.authority.source;
    record.secure_floor = root.authority.secure_floor;
    memcpy(record.bridge_receipt_digest,
           factory_release_binding_sha256,
           sizeof(record.bridge_receipt_digest));
    const bool encoded = encode(record, output);
    CryptoProvider::secureZero(&record, sizeof(record));
    if (!encoded) {
        CryptoProvider::secureZero(output, capacity);
        return false;
    }
    output_length = kMigrationLifecycleRecordBytes;
    return true;
}
#endif

#if defined(RANGELINK_PHASE2_C3_STANDALONE) || \
    defined(RANGELINK_NATIVE_TESTING)
MigrationLifecycleStatus AtomicMigrationLifecycleLatch::stagePristineForTesting(
    MigrationLifecycleBlobStore &store,
    const LegacyOtaBridgeIdentity &identity,
    LegacyOtaBridgeAction action
) {
    return stagePristineCompatibilityBootstrap(store, identity, action);
}

MigrationLifecycleStatus AtomicMigrationLifecycleLatch::
completeBootstrapForTesting(
    MigrationLifecycleBlobStore &store,
    const MigrationBootstrapIdentity &bootstrap,
    const MigrationLifecycleRootIdentity &root
) {
    return completeCompatibilityBootstrap(store, bootstrap, root);
}

MigrationLifecycleStatus AtomicMigrationLifecycleLatch::
permanentlyForbidForTesting(
    MigrationLifecycleBlobStore &store,
    const MigrationLifecycleRootIdentity &root
) {
    if (quarantined_) return MigrationLifecycleStatus::Quarantined;
    if (!loaded_) return MigrationLifecycleStatus::NotLoaded;
    if (generation_ == UINT64_MAX) {
        return MigrationLifecycleStatus::GenerationExhausted;
    }
    LifecycleRecord next = {};
    next.generation = generation_ == 0 ? 1U : generation_ + 1U;
    next.state = MigrationLifecycleState::LegacyForbidden;
    memcpy(next.board_id, root.authority.board_id, sizeof(next.board_id));
    next.board_epoch = root.authority.board_epoch;
    next.source = root.authority.source;
    next.secure_floor = root.authority.secure_floor;
    const MigrationOtaJournalIdentity *receipt = &root.authority.ota_journal;
    if (bytesZero(receipt->transaction_digest,
                  sizeof(receipt->transaction_digest))) {
        receipt = &root.authority.primary_ota;
    }
    memcpy(next.bridge_receipt_digest, receipt->transaction_digest,
           sizeof(next.bridge_receipt_digest));
    if (generation_ != 0) {
        next.role1_replay_floor_catchup_applied =
            role1_replay_floor_catchup_applied_;
        next.role1_previous_source_generation =
            role1_previous_source_generation_;
        memcpy(next.role1_previous_source_digest,
               role1_previous_source_digest_,
               sizeof(next.role1_previous_source_digest));
    }
    const bool shape = recordValid(next) &&
        migrationAuthorityForbidsLegacyFallback(root.authority) &&
        (generation_ == 0 || first_write_torn_ ||
         (bytesEqual(board_id_, next.board_id, sizeof(board_id_)) &&
          board_epoch_ == next.board_epoch &&
          sourceEqual(source_, next.source) &&
          floorEqual(secure_floor_, next.secure_floor)));
    if (!shape) {
        CryptoProvider::secureZero(&next, sizeof(next));
        return MigrationLifecycleStatus::LifecycleMismatch;
    }
    generation_ = next.generation;
    state_ = next.state;
    memcpy(board_id_, next.board_id, sizeof(board_id_));
    board_epoch_ = next.board_epoch;
    source_ = next.source;
    secure_floor_ = next.secure_floor;
    memcpy(bridge_receipt_digest_, next.bridge_receipt_digest,
           sizeof(bridge_receipt_digest_));
    role1_replay_floor_catchup_applied_ =
        next.role1_replay_floor_catchup_applied;
    role1_previous_source_generation_ =
        next.role1_previous_source_generation;
    memcpy(role1_previous_source_digest_,
           next.role1_previous_source_digest,
           sizeof(role1_previous_source_digest_));
    loaded_ = true;
    degraded_ = false;
    first_write_torn_ = false;
    active_slot_ = active_slot_ <= 1U ? active_slot_ : 0xff;
    CryptoProvider::secureZero(&next, sizeof(next));
    return persistCurrent(store, true);
}
#endif

} // namespace production
} // namespace rangelink
