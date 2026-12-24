#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "rangelink_production/byte_order.h"
#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/role1_migration_transport_journal.h"

using namespace rangelink;
using namespace rangelink::production;

#define CHECK(expression)                                                       \
    do {                                                                        \
        if (!(expression)) {                                                    \
            fprintf(stderr, "CHECK failed at %s:%d: %s\n",                  \
                    __FILE__, __LINE__, #expression);                           \
            return false;                                                       \
        }                                                                       \
    } while (false)

#define CHECK_EQ(left, right) CHECK((left) == (right))

namespace {

Role1MigrationTransportJournalWorkingSet &transportJournalWorkingSet() {
    static Role1MigrationTransportJournalWorkingSet working;
    return working;
}

class MemoryTransportJournalStore final
    : public Role1MigrationTransportJournalBlobStore {
public:
    MemoryTransportJournalStore()
        : read_calls(0), write_calls(0), fail_read_call(0),
          write_result(true), write_limit(SIZE_MAX), mutate_read_call(0),
          mutate_offset(0) {
        memset(images, 0, sizeof(images));
        memset(lengths, 0, sizeof(lengths));
    }

    bool readRole1MigrationTransportSlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override {
        length = 0;
        ++read_calls;
        if (read_calls == fail_read_call || slot > 1U || output == nullptr ||
            lengths[slot] > capacity) {
            return false;
        }
        if (lengths[slot] == 0) return true;
        memcpy(output, images[slot], lengths[slot]);
        length = lengths[slot];
        if (read_calls == mutate_read_call && length != 0) {
            output[mutate_offset % length] ^= 0x01U;
        }
        return true;
    }

    bool writeRole1MigrationTransportSlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) override {
        ++write_calls;
        if (slot > 1U || input == nullptr ||
            length > kRole1MigrationTransportJournalEncodedBytes) {
            return false;
        }
        const size_t stored = write_limit < length ? write_limit : length;
        // A cut before the first byte leaves the previous key untouched. Any
        // positive prefix models a torn replacement blob.
        if (stored != 0) {
            memset(images[slot], 0, sizeof(images[slot]));
            memcpy(images[slot], input, stored);
            lengths[slot] = stored;
        }
        return write_result;
    }

    bool put(uint8_t slot, const Role1MigrationTransportRecord &record) {
        if (slot > 1U ||
            encodeRole1MigrationTransportRecord(record, images[slot]) !=
                Role1MigrationTransportStatus::Ok) {
            return false;
        }
        lengths[slot] = kRole1MigrationTransportJournalEncodedBytes;
        return true;
    }

    uint8_t images[2][kRole1MigrationTransportJournalEncodedBytes];
    size_t lengths[2];
    size_t read_calls;
    size_t write_calls;
    size_t fail_read_call;
    bool write_result;
    size_t write_limit;
    size_t mutate_read_call;
    size_t mutate_offset;
};

class ReentrantTransportJournalStore final
    : public Role1MigrationTransportJournalBlobStore {
public:
    explicit ReentrantTransportJournalStore(
        Role1MigrationTransportJournalWorkingSet &working
    ) : nested(working), attempted(false), nested_status(
            Role1MigrationTransportStatus::InvalidArgument), backing{},
        nested_backing{} {}

    bool readRole1MigrationTransportSlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override {
        if (!attempted) {
            attempted = true;
            Role1MigrationTransportRecord nested_record = {};
            Role1MigrationTransportBootDecision nested_decision = {};
            nested_status = nested.load(
                nested_backing, nested_record, nested_decision);
        }
        return backing.readRole1MigrationTransportSlot(
            slot, output, capacity, length);
    }

    bool writeRole1MigrationTransportSlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) override {
        return backing.writeRole1MigrationTransportSlot(
            slot, input, length);
    }

    AtomicRole1MigrationTransportJournal nested;
    bool attempted;
    Role1MigrationTransportStatus nested_status;
    MemoryTransportJournalStore backing;
    MemoryTransportJournalStore nested_backing;
};

class ReentrantStrictObserverStore final
    : public Role1MigrationTransportJournalBlobStore {
public:
    explicit ReentrantStrictObserverStore(
        Role1MigrationTransportJournalWorkingSet &working
    ) : nested(working), attempted(false), nested_status(
            Role1MigrationTransportStatus::InvalidArgument), backing{},
        nested_backing{}, nested_record{}, nested_decision{} {
        memset(&nested_record, 0xA5, sizeof(nested_record));
        memset(&nested_decision, 0xA5, sizeof(nested_decision));
    }

    bool readRole1MigrationTransportSlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override {
        if (!attempted) {
            attempted = true;
            nested_status = nested.observe(
                nested_backing, nested_record, nested_decision);
        }
        return backing.readRole1MigrationTransportSlot(
            slot, output, capacity, length);
    }

    bool writeRole1MigrationTransportSlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) override {
        return backing.writeRole1MigrationTransportSlot(
            slot, input, length);
    }

    Role1MigrationTransportJournalStrictObserver nested;
    bool attempted;
    Role1MigrationTransportStatus nested_status;
    MemoryTransportJournalStore backing;
    MemoryTransportJournalStore nested_backing;
    Role1MigrationTransportRecord nested_record;
    Role1MigrationTransportBootDecision nested_decision;
};

void fillBytes(uint8_t *output, size_t length, uint8_t seed) {
    for (size_t index = 0; index < length; ++index) {
        output[index] = static_cast<uint8_t>(seed + index * 17U);
    }
}

core::RequestId requestId(uint8_t seed) {
    core::RequestId result = {};
    fillBytes(result.bytes, sizeof(result.bytes), seed);
    return result;
}

Role1MigrationTransportCampaignBinding campaign(uint8_t seed = 0x10U) {
    Role1MigrationTransportCampaignBinding value = {};
    fillBytes(value.board_id.bytes, sizeof(value.board_id.bytes), seed);
    value.board_epoch = 41;
    fillBytes(value.pairing_credential_id.bytes,
              sizeof(value.pairing_credential_id.bytes),
              static_cast<uint8_t>(seed + 1U));
    value.credential_key_id = 9;
    value.credential_generation = 13;
    value.credential_epoch = 17;
    value.frozen_v4_generation = 23;
    fillBytes(value.frozen_v4_digest,
              sizeof(value.frozen_v4_digest),
              static_cast<uint8_t>(seed + 2U));
    fillBytes(value.signed_manifest_digest,
              sizeof(value.signed_manifest_digest),
              static_cast<uint8_t>(seed + 3U));
    value.root_campaign_operation_id = requestId(
        static_cast<uint8_t>(seed + 4U));
    return value;
}

Role1MigrationTransportPreparation preparation(
    Role1MaintenanceIngressPlane ingress_plane =
        Role1MaintenanceIngressPlane::LegacyApplicationSession,
    uint64_t application_receive_floor = 301U,
    uint64_t maintenance_open_sequence = 301U
) {
    Role1MigrationTransportPreparation value = {};
    value.campaign = campaign();
    value.ingress_plane = ingress_plane;
    value.initial_attempt_operation_id = requestId(0x31U);
    value.initial_session_serial = value.campaign.frozen_v4_generation;
    value.frozen_v4_receive_floor = application_receive_floor;
    value.migration_open_sequence = maintenance_open_sequence;
    value.reserved_transmit_begin = 501;
    value.reserved_transmit_end = value.reserved_transmit_begin +
        kRole1MigrationTransportReservedTransmitSequences;
    return value;
}

Role1MigrationTransportPreFreezeIntent preFreezeIntent(
    const Role1MigrationTransportPreparation &final
) {
    Role1MigrationTransportPreFreezeIntent value = {};
    value.expected_frozen_campaign = final.campaign;
    value.ingress_plane = final.ingress_plane;
    value.expected_old_v4_generation =
        final.campaign.frozen_v4_generation - 1U;
    fillBytes(value.expected_old_v4_digest,
              sizeof(value.expected_old_v4_digest), 0x07U);
    value.initial_attempt_operation_id =
        final.initial_attempt_operation_id;
    value.initial_session_serial = final.initial_session_serial;
    value.frozen_v4_receive_floor = final.frozen_v4_receive_floor;
    value.migration_open_sequence = final.migration_open_sequence;
    value.reserved_transmit_begin = final.reserved_transmit_begin;
    value.reserved_transmit_end = final.reserved_transmit_end;
    return value;
}

Role1MigrationTransportPreFreezeIntent preFreezeIntent() {
    return preFreezeIntent(preparation());
}

bool loadEmpty(
    MemoryTransportJournalStore &storage,
    AtomicRole1MigrationTransportJournal &journal,
    Role1MigrationTransportRecord &record
) {
    Role1MigrationTransportBootDecision decision = {};
    CHECK_EQ(journal.load(storage, record, decision),
             Role1MigrationTransportStatus::Empty);
    CHECK(journal.loaded());
    CHECK(!journal.hasRecord());
    CHECK_EQ(decision.mode,
             Role1MigrationTransportBootMode::NormalRuntime);
    return true;
}

bool prepareJournal(
    MemoryTransportJournalStore &storage,
    AtomicRole1MigrationTransportJournal &journal,
    Role1MigrationTransportRecord &record,
    const Role1MigrationTransportPreparation &input
) {
    CHECK(loadEmpty(storage, journal, record));
    const Role1MigrationTransportPreFreezeIntent intent =
        preFreezeIntent(input);
    CHECK_EQ(journal.preparePreFreezeIntent(storage, intent, record),
             Role1MigrationTransportStatus::Ok);
    CHECK_EQ(record.journal_generation, 1U);
    CHECK_EQ(record.stage,
             Role1MigrationTransportStage::PreFreezeIntent);
    CHECK_EQ(record.rx_cursor, intent.migration_open_sequence);
    Role1MigrationTransportPreFreezeIntent recovered_intent = {};
    CHECK_EQ(journal.currentPreFreezeIntent(recovered_intent),
             Role1MigrationTransportStatus::Ok);
    CHECK_EQ(recovered_intent.expected_old_v4_generation,
             intent.expected_old_v4_generation);
    CHECK(memcmp(recovered_intent.expected_old_v4_digest,
                 intent.expected_old_v4_digest,
                 sizeof(intent.expected_old_v4_digest)) == 0);
    Role1MigrationTransportAttemptAdmission admission = {};
    CHECK_EQ(journal.finalizePreparedCampaign(
                 storage, intent, input, record, admission),
             Role1MigrationTransportStatus::Ok);
    CHECK_EQ(record.journal_generation, 2U);
    CHECK_EQ(record.stage, Role1MigrationTransportStage::Prepared);
    CHECK_EQ(record.rx_cursor, input.migration_open_sequence + 1U);
    CHECK_EQ(record.tx_next_sequence, input.reserved_transmit_begin);
    CHECK_EQ(admission.required_image_offset, 0U);
    CHECK_EQ(admission.attempt_serial, 1U);
    return true;
}

bool prepareJournal(
    MemoryTransportJournalStore &storage,
    AtomicRole1MigrationTransportJournal &journal,
    Role1MigrationTransportRecord &record
) {
    return prepareJournal(storage, journal, record, preparation());
}

bool recordsEqual(
    const Role1MigrationTransportRecord &left,
    const Role1MigrationTransportRecord &right
) {
    uint8_t left_image[kRole1MigrationTransportJournalEncodedBytes] = {};
    uint8_t right_image[kRole1MigrationTransportJournalEncodedBytes] = {};
    return encodeRole1MigrationTransportRecord(left, left_image) ==
            Role1MigrationTransportStatus::Ok &&
        encodeRole1MigrationTransportRecord(right, right_image) ==
            Role1MigrationTransportStatus::Ok &&
        memcmp(left_image, right_image, sizeof(left_image)) == 0;
}

bool bytesAreZero(const void *value, size_t length) {
    const uint8_t *bytes = static_cast<const uint8_t *>(value);
    uint8_t aggregate = 0;
    for (size_t index = 0; index < length; ++index) {
        aggregate = static_cast<uint8_t>(aggregate | bytes[index]);
    }
    return aggregate == 0;
}

uint32_t transportImageCrc(const uint8_t *bytes, size_t length) {
    uint32_t crc = UINT32_C(0xFFFFFFFF);
    for (size_t index = 0; index < length; ++index) {
        crc ^= bytes[index];
        for (uint8_t bit = 0; bit < 8; ++bit) {
            const uint32_t mask = static_cast<uint32_t>(
                -(static_cast<int32_t>(crc & 1U)));
            crc = (crc >> 1U) ^
                (UINT32_C(0xEDB88320) & mask);
        }
    }
    return ~crc;
}

bool resealTransportImage(
    uint8_t image[kRole1MigrationTransportJournalEncodedBytes]
) {
    constexpr size_t kDigestOffset = 732U;
    constexpr size_t kCrcOffset = 764U;
    uint8_t digest[32] = {};
    const ByteSpan span = {image, kDigestOffset};
    const bool hashed = CryptoProvider::sha256(
        &span, 1, digest) == CryptoStatus::Ok;
    if (hashed) {
        memcpy(image + kDigestOffset, digest, sizeof(digest));
        writeBe32(image + kCrcOffset,
                  transportImageCrc(image, kCrcOffset));
    }
    CryptoProvider::secureZero(digest, sizeof(digest));
    return hashed;
}

class MergeVerifier final : public Role1MigrationReplayFloorMergeVerifier {
public:
    MergeVerifier() : calls(0), valid(true), omit_capsule(false),
                      short_rx(false), last_export{} {}

    bool recoverOrConsumeReplayFloorMerge(
        const Role1MigrationReplayFloorExport &requested,
        Role1MigrationReplayFloorMergeObservation &observation
    ) override {
        ++calls;
        last_export = requested;
        memset(&observation, 0, sizeof(observation));
        if (!valid) return false;
        observation.source_journal_generation =
            requested.source_journal_generation;
        observation.campaign = requested.campaign;
        observation.merged_v4_generation =
            requested.campaign.frozen_v4_generation + 1U;
        fillBytes(observation.merged_v4_digest,
                  sizeof(observation.merged_v4_digest), 0x71U);
        observation.merged_rx_next_sequence = short_rx
            ? requested.rx_next_sequence - 1U
            : requested.rx_next_sequence;
        observation.merged_tx_next_sequence = requested.tx_next_sequence;
        observation.catchup_capsule_generation = omit_capsule ? 0U : 31U;
        if (!omit_capsule) {
            fillBytes(observation.catchup_capsule_digest,
                      sizeof(observation.catchup_capsule_digest), 0x81U);
        }
        observation.catchup_authority_generation = 37;
        fillBytes(observation.catchup_authority_digest,
                  sizeof(observation.catchup_authority_digest), 0x91U);
        memcpy(observation.export_digest, requested.export_digest,
               sizeof(observation.export_digest));
        fillBytes(observation.merge_receipt_digest,
                  sizeof(observation.merge_receipt_digest), 0xA1U);
        observation.catchup_phase =
            Role1MigrationReplayFloorCatchUpPhase::RescueVerified;
        observation.parked_terminal_generation = 43;
        fillBytes(observation.parked_terminal_digest,
                  sizeof(observation.parked_terminal_digest), 0xB1U);
        return true;
    }

    size_t calls;
    bool valid;
    bool omit_capsule;
    bool short_rx;
    Role1MigrationReplayFloorExport last_export;
};

bool exactFullWrite(
    MemoryTransportJournalStore &storage,
    AtomicRole1MigrationTransportJournal &journal,
    Role1MigrationTransportRecord &record,
    Role1MigrationExactWriteKind kind,
    uint8_t digest_seed,
    Role1MigrationExactWritePermit *captured = nullptr
) {
    uint8_t digest[32] = {};
    fillBytes(digest, sizeof(digest), digest_seed);
    Role1MigrationExactWritePermit permit = {};
    CHECK_EQ(journal.beginExactWrite(
                 storage, kind, record.attempt_operation_id,
                 record.session_serial, digest, record, permit),
             Role1MigrationTransportStatus::Ok);
    if (captured != nullptr) *captured = permit;
    CHECK_EQ(journal.finishExactWrite(
                 storage, permit,
                 Role1MigrationExactWriteOutcome::ExactFullWrite, record),
             Role1MigrationTransportStatus::Ok);
    return true;
}

bool completeFreshHandshake(
    MemoryTransportJournalStore &storage,
    AtomicRole1MigrationTransportJournal &journal,
    Role1MigrationTransportRecord &record
) {
    CHECK_EQ(record.transport_progress,
             Role1MigrationTransportProgress::AwaitingHelloResult);
    CHECK(exactFullWrite(
        storage, journal, record,
        Role1MigrationExactWriteKind::HelloResult, 0x22U));
    CHECK_EQ(record.transport_progress,
             Role1MigrationTransportProgress::AwaitingMandatorySnapshot);
    CHECK(exactFullWrite(
        storage, journal, record,
        Role1MigrationExactWriteKind::MandatorySnapshot, 0x32U));
    CHECK_EQ(record.transport_progress,
             Role1MigrationTransportProgress::ReadyPermitted);
    return true;
}

bool advanceToCompleted(
    MemoryTransportJournalStore &storage,
    AtomicRole1MigrationTransportJournal &journal,
    Role1MigrationTransportRecord &record
) {
    CHECK_EQ(journal.advanceStage(
                 storage, Role1MigrationTransportStage::Prepared,
                 Role1MigrationTransportStage::Accepted, record),
             Role1MigrationTransportStatus::Ok);
    uint8_t digest[32] = {};
    fillBytes(digest, sizeof(digest), 0x52U);
    Role1MigrationExactWritePermit ready = {};
    CHECK_EQ(journal.beginExactWrite(
                 storage, Role1MigrationExactWriteKind::Ready,
                 record.attempt_operation_id, record.session_serial,
                 digest, record, ready),
             Role1MigrationTransportStatus::Ok);
    CHECK_EQ(ready.sequence, preparation().reserved_transmit_begin);
    CHECK_EQ(journal.finishExactWrite(
                 storage, ready,
                 Role1MigrationExactWriteOutcome::ExactFullWrite, record),
             Role1MigrationTransportStatus::Ok);
    CHECK_EQ(journal.advanceStage(
                 storage, Role1MigrationTransportStage::Accepted,
                 Role1MigrationTransportStage::Frozen, record),
             Role1MigrationTransportStatus::Ok);
    CHECK_EQ(journal.advanceStage(
                 storage, Role1MigrationTransportStage::Frozen,
                 Role1MigrationTransportStage::CompatibilityTerminal,
                 record),
             Role1MigrationTransportStatus::Ok);
    uint8_t premature_terminal_digest[32] = {};
    fillBytes(premature_terminal_digest,
              sizeof(premature_terminal_digest), 0x5FU);
    Role1MigrationExactWritePermit premature_terminal = {};
    CHECK_EQ(journal.beginExactWrite(
                 storage, Role1MigrationExactWriteKind::Terminal,
                 record.attempt_operation_id, record.session_serial,
                 premature_terminal_digest, record, premature_terminal),
             Role1MigrationTransportStatus::WrongAttempt);
    CHECK_EQ(journal.advanceStage(
                 storage,
                 Role1MigrationTransportStage::CompatibilityTerminal,
                 Role1MigrationTransportStage::Completed, record),
             Role1MigrationTransportStatus::Ok);
    CHECK_EQ(record.attempt_state,
             Role1MigrationTransportAttemptState::Completed);
    return true;
}

bool testCodecAndCorruption() {
    MemoryTransportJournalStore storage;
    AtomicRole1MigrationTransportJournal journal(transportJournalWorkingSet());
    Role1MigrationTransportRecord record = {};
    CHECK(prepareJournal(storage, journal, record));

    uint8_t image[kRole1MigrationTransportJournalEncodedBytes] = {};
    CHECK_EQ(encodeRole1MigrationTransportRecord(record, image),
             Role1MigrationTransportStatus::Ok);
    Role1MigrationTransportRecord decoded = {};
    CHECK_EQ(decodeRole1MigrationTransportRecord(
                 image, sizeof(image), decoded),
             Role1MigrationTransportStatus::Ok);
    CHECK(recordsEqual(record, decoded));
    CHECK_EQ(image[23], static_cast<uint8_t>(
        Role1MaintenanceIngressPlane::LegacyApplicationSession));

    // Existing schema-1 images had a reserved zero at byte 23.  They remain
    // readable only as the legacy application plane; schema 1 can never
    // manufacture direct-maintenance semantics.
    writeBe16(image + 4,
              kRole1MigrationTransportJournalLegacySchemaVersion);
    image[23] = 0;
    CHECK(resealTransportImage(image));
    CHECK_EQ(decodeRole1MigrationTransportRecord(
                 image, sizeof(image), decoded),
             Role1MigrationTransportStatus::Ok);
    CHECK_EQ(decoded.ingress_plane,
             Role1MaintenanceIngressPlane::LegacyApplicationSession);
    image[23] = 1U;
    CHECK_EQ(decodeRole1MigrationTransportRecord(
                 image, sizeof(image), decoded),
             Role1MigrationTransportStatus::InvalidField);

    CHECK_EQ(encodeRole1MigrationTransportRecord(record, image),
             Role1MigrationTransportStatus::Ok);
    image[23] = 2U;
    CHECK(resealTransportImage(image));
    CHECK_EQ(decodeRole1MigrationTransportRecord(
                 image, sizeof(image), decoded),
             Role1MigrationTransportStatus::InvalidField);
    CHECK_EQ(encodeRole1MigrationTransportRecord(record, image),
             Role1MigrationTransportStatus::Ok);
    image[100] ^= 0x80U;
    CHECK_EQ(decodeRole1MigrationTransportRecord(
                 image, sizeof(image), decoded),
             Role1MigrationTransportStatus::CrcMismatch);

    CHECK_EQ(encodeRole1MigrationTransportRecord(record, image),
             Role1MigrationTransportStatus::Ok);
    image[700] ^= 0x01U;
    CHECK_EQ(decodeRole1MigrationTransportRecord(
                 image, sizeof(image), decoded),
             Role1MigrationTransportStatus::CrcMismatch);
    CHECK_EQ(encodeRole1MigrationTransportRecord(record, image),
             Role1MigrationTransportStatus::Ok);
    image[728] = 1U;
    CHECK_EQ(decodeRole1MigrationTransportRecord(
                 image, sizeof(image), decoded),
             Role1MigrationTransportStatus::InvalidField);

    MemoryTransportJournalStore corrupt = storage;
    corrupt.images[0][111] ^= 0x01U;
    AtomicRole1MigrationTransportJournal corrupt_loader(transportJournalWorkingSet());
    Role1MigrationTransportBootDecision decision = {};
    CHECK_EQ(corrupt_loader.load(corrupt, decoded, decision),
             Role1MigrationTransportStatus::CrcMismatch);
    CHECK(corrupt_loader.quarantined());
    CHECK_EQ(decision.mode,
             Role1MigrationTransportBootMode::Quarantined);
    return true;
}

bool testPreFreezeTwoPhaseBindingAndStickyRecovery() {
    MemoryTransportJournalStore storage;
    AtomicRole1MigrationTransportJournal journal(transportJournalWorkingSet());
    Role1MigrationTransportRecord record = {};
    CHECK(loadEmpty(storage, journal, record));

    Role1MigrationTransportPreFreezeIntent invalid = preFreezeIntent();
    invalid.expected_old_v4_generation += 1U;
    CHECK_EQ(journal.preparePreFreezeIntent(storage, invalid, record),
             Role1MigrationTransportStatus::InvalidArgument);
    invalid = preFreezeIntent();
    invalid.reserved_transmit_end += 1U;
    CHECK_EQ(journal.preparePreFreezeIntent(storage, invalid, record),
             Role1MigrationTransportStatus::InvalidArgument);
    CHECK_EQ(storage.write_calls, 0U);

    const Role1MigrationTransportPreFreezeIntent intent = preFreezeIntent();
    CHECK_EQ(journal.preparePreFreezeIntent(storage, intent, record),
             Role1MigrationTransportStatus::Ok);
    CHECK_EQ(storage.write_calls, 1U);
    CHECK_EQ(record.stage,
             Role1MigrationTransportStage::PreFreezeIntent);
    CHECK_EQ(record.pre_freeze_old_v4_generation,
             intent.expected_old_v4_generation);

    AtomicRole1MigrationTransportJournal rebooted(transportJournalWorkingSet());
    Role1MigrationTransportRecord recovered = {};
    Role1MigrationTransportBootDecision decision = {};
    CHECK_EQ(rebooted.load(storage, recovered, decision),
             Role1MigrationTransportStatus::Ok);
    CHECK_EQ(decision.mode,
             Role1MigrationTransportBootMode::StickyPreparation);
    CHECK(!decision.abandon_active_attempt_before_reconnect);
    CHECK(!decision.abandon_pending_exact_write_before_reconnect);
    Role1MigrationTransportPreFreezeIntent recovered_intent = {};
    CHECK_EQ(rebooted.currentPreFreezeIntent(recovered_intent),
             Role1MigrationTransportStatus::Ok);
    CHECK_EQ(recovered_intent.expected_old_v4_generation,
             intent.expected_old_v4_generation);
    CHECK(memcmp(recovered_intent.expected_old_v4_digest,
                 intent.expected_old_v4_digest,
                 sizeof(intent.expected_old_v4_digest)) == 0);
    CHECK_EQ(rebooted.recoverAfterBoot(
                 storage, recovered, decision),
             Role1MigrationTransportStatus::InvalidTransition);
    CHECK_EQ(recovered.stage,
             Role1MigrationTransportStage::PreFreezeIntent);

    Role1MigrationTransportPreparation wrong_final = preparation();
    wrong_final.campaign.frozen_v4_digest[0] ^= 0x01U;
    Role1MigrationTransportAttemptAdmission admission = {};
    CHECK_EQ(rebooted.finalizePreparedCampaign(
                 storage, intent, wrong_final, recovered, admission),
             Role1MigrationTransportStatus::WrongCampaign);
    CHECK(bytesAreZero(&admission, sizeof(admission)));

    Role1MigrationTransportPreFreezeIntent wrong_intent = intent;
    wrong_intent.expected_old_v4_digest[0] ^= 0x01U;
    CHECK_EQ(rebooted.finalizePreparedCampaign(
                 storage, wrong_intent, preparation(), recovered,
                 admission),
             Role1MigrationTransportStatus::WrongCampaign);
    CHECK_EQ(recovered.journal_generation, 1U);

    CHECK_EQ(rebooted.finalizePreparedCampaign(
                 storage, intent, preparation(), recovered, admission),
             Role1MigrationTransportStatus::Ok);
    CHECK_EQ(recovered.journal_generation, 2U);
    CHECK_EQ(recovered.stage, Role1MigrationTransportStage::Prepared);
    CHECK_EQ(recovered.rx_cursor, intent.migration_open_sequence + 1U);
    CHECK_EQ(admission.session_serial, intent.initial_session_serial);
    memset(&recovered_intent, 0xA5, sizeof(recovered_intent));
    CHECK_EQ(rebooted.currentPreFreezeIntent(recovered_intent),
             Role1MigrationTransportStatus::InvalidTransition);
    CHECK(bytesAreZero(&recovered_intent, sizeof(recovered_intent)));
    CHECK_EQ(rebooted.finalizePreparedCampaign(
                 storage, intent, preparation(), recovered, admission),
             Role1MigrationTransportStatus::InvalidTransition);

    MemoryTransportJournalStore third_root_storage;
    AtomicRole1MigrationTransportJournal third_root_journal(transportJournalWorkingSet());
    Role1MigrationTransportRecord third_root_record = {};
    CHECK(loadEmpty(third_root_storage, third_root_journal,
                    third_root_record));
    CHECK_EQ(third_root_journal.preparePreFreezeIntent(
                 third_root_storage, intent, third_root_record),
             Role1MigrationTransportStatus::Ok);
    CHECK_EQ(third_root_journal.advanceStage(
                 third_root_storage,
                 Role1MigrationTransportStage::PreFreezeIntent,
                 Role1MigrationTransportStage::Quarantined,
                 third_root_record),
             Role1MigrationTransportStatus::Quarantined);
    AtomicRole1MigrationTransportJournal quarantined_boot(transportJournalWorkingSet());
    CHECK_EQ(quarantined_boot.load(
                 third_root_storage, third_root_record, decision),
             Role1MigrationTransportStatus::Quarantined);
    CHECK_EQ(decision.mode,
             Role1MigrationTransportBootMode::Quarantined);
    return true;
}

bool testDivergenceGapAndImpossibleHistory() {
    MemoryTransportJournalStore storage;
    AtomicRole1MigrationTransportJournal journal(transportJournalWorkingSet());
    Role1MigrationTransportRecord record = {};
    CHECK(prepareJournal(storage, journal, record));

    const Role1MigrationTransportRecord initial = record;
    CHECK_EQ(journal.advanceStage(
                 storage, Role1MigrationTransportStage::Prepared,
                 Role1MigrationTransportStage::Accepted, record),
             Role1MigrationTransportStatus::Ok);

    Role1MigrationTransportRecord divergent = record;
    divergent.session_serial += 1U;
    CHECK(storage.put(0, record));
    CHECK(storage.put(1, divergent));
    AtomicRole1MigrationTransportJournal divergent_loader(transportJournalWorkingSet());
    Role1MigrationTransportBootDecision decision = {};
    CHECK_EQ(divergent_loader.load(storage, divergent, decision),
             Role1MigrationTransportStatus::DivergentSlots);

    MemoryTransportJournalStore gap;
    Role1MigrationTransportRecord old = initial;
    Role1MigrationTransportRecord newer = initial;
    newer.journal_generation = 4;
    newer.last_mutation = Role1MigrationTransportMutation::Inbound;
    newer.rx_cursor += 1U;
    newer.rx_high_watermark = newer.rx_cursor;
    CHECK(gap.put(1, old));
    CHECK(gap.put(0, newer));
    AtomicRole1MigrationTransportJournal gap_loader(transportJournalWorkingSet());
    CHECK_EQ(gap_loader.load(gap, newer, decision),
             Role1MigrationTransportStatus::GenerationGap);

    MemoryTransportJournalStore impossible;
    Role1MigrationTransportRecord wrong = initial;
    wrong.journal_generation = 3;
    wrong.last_mutation = Role1MigrationTransportMutation::Inbound;
    wrong.rx_cursor += 1U;
    wrong.rx_high_watermark = wrong.rx_cursor;
    wrong.campaign.board_epoch += 1U;
    CHECK(impossible.put(1, initial));
    CHECK(impossible.put(0, wrong));
    AtomicRole1MigrationTransportJournal impossible_loader(transportJournalWorkingSet());
    CHECK_EQ(impossible_loader.load(impossible, wrong, decision),
             Role1MigrationTransportStatus::ImpossibleHistory);

    MemoryTransportJournalStore wrong_slot;
    CHECK(wrong_slot.put(1, record));
    memcpy(wrong_slot.images[0], storage.images[0], 17U);
    wrong_slot.lengths[0] = 17U;
    AtomicRole1MigrationTransportJournal wrong_slot_loader(transportJournalWorkingSet());
    CHECK_EQ(wrong_slot_loader.load(wrong_slot, wrong, decision),
             Role1MigrationTransportStatus::ImpossibleHistory);
    return true;
}

bool testRebootFreshAttemptAndOffsetZero() {
    MemoryTransportJournalStore storage;
    AtomicRole1MigrationTransportJournal journal(transportJournalWorkingSet());
    Role1MigrationTransportRecord record = {};
    CHECK(prepareJournal(storage, journal, record));
    CHECK_EQ(journal.advanceStage(
                 storage, Role1MigrationTransportStage::Prepared,
                 Role1MigrationTransportStage::Accepted, record),
             Role1MigrationTransportStatus::Ok);

    AtomicRole1MigrationTransportJournal rebooted(transportJournalWorkingSet());
    Role1MigrationTransportBootDecision decision = {};
    CHECK_EQ(rebooted.load(storage, record, decision),
             Role1MigrationTransportStatus::Ok);
    CHECK_EQ(decision.mode,
             Role1MigrationTransportBootMode::StickyMaintenance);
    CHECK(decision.abandon_active_attempt_before_reconnect);
    CHECK(decision.fresh_attempt_must_start_at_offset_zero);
    uint8_t stale_digest[32] = {};
    fillBytes(stale_digest, sizeof(stale_digest), 0x20U);
    Role1MigrationExactWritePermit stale_permit = {};
    CHECK_EQ(rebooted.beginExactWrite(
                 storage, Role1MigrationExactWriteKind::Ready,
                 record.attempt_operation_id, record.session_serial,
                 stale_digest, record, stale_permit),
             Role1MigrationTransportStatus::WrongAttempt);
    CHECK_EQ(rebooted.recoverAfterBoot(storage, record, decision),
             Role1MigrationTransportStatus::Ok);
    CHECK_EQ(record.attempt_state,
             Role1MigrationTransportAttemptState::Abandoned);

    Role1MigrationTransportAttemptAdmission admission = {};
    const core::RequestId fresh = requestId(0xB1U);
    const uint64_t hello_sequence = record.rx_cursor;
    const size_t writes_before_gap = storage.write_calls;
    CHECK_EQ(rebooted.beginFreshAttempt(
                 storage, record.campaign, fresh,
                 record.session_serial + 1U, hello_sequence + 1U,
                 record, admission),
             Role1MigrationTransportStatus::WrongAttempt);
    CHECK_EQ(storage.write_calls, writes_before_gap);
    CHECK_EQ(rebooted.beginFreshAttempt(
                 storage, record.campaign, fresh,
                 record.session_serial + 1U, hello_sequence,
                 record, admission),
             Role1MigrationTransportStatus::Ok);
    CHECK_EQ(admission.required_image_offset, 0U);
    CHECK_EQ(admission.attempt_serial, 2U);
    CHECK_EQ(record.rx_cursor, hello_sequence + 1U);

    uint8_t early_digest[32] = {};
    fillBytes(early_digest, sizeof(early_digest), 0x21U);
    Role1MigrationExactWritePermit early = {};
    CHECK_EQ(rebooted.beginExactWrite(
                 storage, Role1MigrationExactWriteKind::Ready,
                 fresh, admission.session_serial, early_digest,
                 record, early),
             Role1MigrationTransportStatus::WrongAttempt);
    CHECK_EQ(rebooted.beginExactWrite(
                 storage,
                 Role1MigrationExactWriteKind::MandatorySnapshot,
                 fresh, admission.session_serial, early_digest,
                 record, early),
             Role1MigrationTransportStatus::WrongAttempt);
    CHECK(completeFreshHandshake(storage, rebooted, record));

    CHECK_EQ(rebooted.abandonAttempt(
                 storage, fresh, admission.session_serial, record),
             Role1MigrationTransportStatus::Ok);
    Role1MigrationTransportCampaignBinding wrong_campaign = record.campaign;
    wrong_campaign.signed_manifest_digest[0] ^= 0x01U;
    CHECK_EQ(rebooted.beginFreshAttempt(
                 storage, wrong_campaign, requestId(0xC1U),
                 record.session_serial + 1U, record.rx_cursor,
                 record, admission),
             Role1MigrationTransportStatus::WrongCampaign);
    CHECK_EQ(rebooted.beginFreshAttempt(
                 storage, record.campaign,
                 preparation().initial_attempt_operation_id,
                 record.session_serial + 1U, record.rx_cursor,
                 record, admission),
             Role1MigrationTransportStatus::WrongAttempt);
    return true;
}

bool testPendingWriteRebootNeverReusesSequence() {
    MemoryTransportJournalStore storage;
    AtomicRole1MigrationTransportJournal journal(transportJournalWorkingSet());
    Role1MigrationTransportRecord record = {};
    CHECK(prepareJournal(storage, journal, record));
    CHECK_EQ(journal.advanceStage(
                 storage, Role1MigrationTransportStage::Prepared,
                 Role1MigrationTransportStage::Accepted, record),
             Role1MigrationTransportStatus::Ok);
    uint8_t digest[32] = {};
    fillBytes(digest, sizeof(digest), 0xD1U);
    Role1MigrationExactWritePermit first = {};
    CHECK_EQ(journal.beginExactWrite(
                 storage, Role1MigrationExactWriteKind::Ready,
                 record.attempt_operation_id, record.session_serial,
                 digest, record, first),
             Role1MigrationTransportStatus::Ok);
    const uint64_t consumed_sequence = first.sequence;

    AtomicRole1MigrationTransportJournal rebooted(transportJournalWorkingSet());
    Role1MigrationTransportBootDecision decision = {};
    CHECK_EQ(rebooted.load(storage, record, decision),
             Role1MigrationTransportStatus::Ok);
    CHECK(decision.abandon_pending_exact_write_before_reconnect);
    CHECK(decision.abandon_active_attempt_before_reconnect);
    CHECK_EQ(rebooted.finishExactWrite(
                 storage, first,
                 Role1MigrationExactWriteOutcome::ExactFullWrite, record),
             Role1MigrationTransportStatus::WrongAttempt);
    CHECK_EQ(rebooted.recoverAfterBoot(storage, record, decision),
             Role1MigrationTransportStatus::Ok);
    CHECK_EQ(record.exact_write_state,
             Role1MigrationExactWriteState::Abandoned);
    CHECK(record.tx_next_sequence > consumed_sequence);

    Role1MigrationTransportAttemptAdmission admission = {};
    const core::RequestId retry = requestId(0xE1U);
    CHECK_EQ(rebooted.beginFreshAttempt(
                 storage, record.campaign, retry,
                 record.session_serial + 1U, record.rx_cursor,
                 record, admission),
             Role1MigrationTransportStatus::Ok);
    CHECK(completeFreshHandshake(storage, rebooted, record));
    Role1MigrationExactWritePermit second = {};
    CHECK_EQ(rebooted.beginExactWrite(
                 storage, Role1MigrationExactWriteKind::Ready,
                 retry, admission.session_serial, digest, record, second),
             Role1MigrationTransportStatus::Ok);
    CHECK(second.sequence > consumed_sequence);
    CHECK_EQ(rebooted.finishExactWrite(
                 storage, second,
                 Role1MigrationExactWriteOutcome::
                     AbandonedWithoutExactFullWrite,
                 record),
             Role1MigrationTransportStatus::Ok);
    CHECK_EQ(record.exact_write_state,
             Role1MigrationExactWriteState::Abandoned);
    CHECK(record.tx_next_sequence > second.sequence);
    CHECK_EQ(rebooted.advanceStage(
                 storage, Role1MigrationTransportStage::Accepted,
                 Role1MigrationTransportStage::Frozen, record),
             Role1MigrationTransportStatus::InvalidTransition);
    return true;
}

bool testDirectPlaneBoundsGapAndPreservesApplicationFloor() {
    MemoryTransportJournalStore storage;
    AtomicRole1MigrationTransportJournal journal(transportJournalWorkingSet());
    Role1MigrationTransportRecord record = {};
    const Role1MigrationTransportPreparation direct = preparation(
        Role1MaintenanceIngressPlane::DirectMaintenanceSession,
        301U, 9001U);
    CHECK(prepareJournal(storage, journal, record, direct));
    CHECK_EQ(record.ingress_plane,
             Role1MaintenanceIngressPlane::DirectMaintenanceSession);
    CHECK_EQ(record.rx_replay_floor, 301U);
    CHECK_EQ(record.rx_cursor, 9002U);
    CHECK_EQ(journal.advanceStage(
                 storage, Role1MigrationTransportStage::Prepared,
                 Role1MigrationTransportStage::Accepted, record),
             Role1MigrationTransportStatus::Ok);

    AtomicRole1MigrationTransportJournal rebooted(transportJournalWorkingSet());
    Role1MigrationTransportBootDecision decision = {};
    CHECK_EQ(rebooted.load(storage, record, decision),
             Role1MigrationTransportStatus::Ok);
    CHECK_EQ(rebooted.recoverAfterBoot(storage, record, decision),
             Role1MigrationTransportStatus::Ok);
    CHECK_EQ(record.attempt_state,
             Role1MigrationTransportAttemptState::Abandoned);

    const Role1MigrationTransportRecord before_gap = record;
    const size_t writes_before_gap = storage.write_calls;
    Role1MigrationTransportAttemptAdmission admission = {};
    CHECK_EQ(rebooted.beginFreshAttempt(
                 storage, record.campaign, requestId(0xD2U),
                 record.session_serial + 1U,
                 record.rx_cursor +
                     rangelink::protocol::
                         kLanMaintenanceMaximumAuthenticatedForwardGap +
                     1U,
                 record, admission),
             Role1MigrationTransportStatus::WrongAttempt);
    CHECK_EQ(storage.write_calls, writes_before_gap);
    CHECK(recordsEqual(record, before_gap));

    const uint64_t maximum_gap_sequence = record.rx_cursor +
        rangelink::protocol::
            kLanMaintenanceMaximumAuthenticatedForwardGap;
    CHECK_EQ(rebooted.beginFreshAttempt(
                 storage, record.campaign, requestId(0xD3U),
                 record.session_serial + 1U, maximum_gap_sequence,
                 record, admission),
             Role1MigrationTransportStatus::Ok);
    CHECK_EQ(record.rx_cursor, maximum_gap_sequence + 1U);
    CHECK(completeFreshHandshake(storage, rebooted, record));
    CHECK(exactFullWrite(
        storage, rebooted, record,
        Role1MigrationExactWriteKind::Ready, 0x71U));
    CHECK_EQ(rebooted.advanceStage(
                 storage, Role1MigrationTransportStage::Accepted,
                 Role1MigrationTransportStage::Frozen, record),
             Role1MigrationTransportStatus::Ok);
    CHECK_EQ(rebooted.advanceStage(
                 storage, Role1MigrationTransportStage::Frozen,
                 Role1MigrationTransportStage::CompatibilityTerminal,
                 record),
             Role1MigrationTransportStatus::Ok);
    CHECK_EQ(rebooted.advanceStage(
                 storage,
                 Role1MigrationTransportStage::CompatibilityTerminal,
                 Role1MigrationTransportStage::Completed, record),
             Role1MigrationTransportStatus::Ok);
    CHECK(exactFullWrite(
        storage, rebooted, record,
        Role1MigrationExactWriteKind::Terminal, 0x72U));

    Role1MigrationReplayFloorExport exported = {};
    CHECK_EQ(rebooted.exportFinalReplayFloors(exported),
             Role1MigrationTransportStatus::Ok);
    CHECK_EQ(exported.rx_next_sequence, 301U);
    CHECK(record.rx_high_watermark > exported.rx_next_sequence);
    MergeVerifier verifier;
    CHECK_EQ(rebooted.consumeFinalReplayFloorMerge(
                 storage, verifier, record),
             Role1MigrationTransportStatus::Ok);
    CHECK_EQ(record.merged_rx_next_sequence, 301U);
    CHECK_EQ(record.stage, Role1MigrationTransportStage::Consumed);
    return true;
}

bool testCompletedMergeConsumedOrdering() {
    MemoryTransportJournalStore storage;
    AtomicRole1MigrationTransportJournal journal(transportJournalWorkingSet());
    Role1MigrationTransportRecord record = {};
    CHECK(prepareJournal(storage, journal, record));
    CHECK(advanceToCompleted(storage, journal, record));

    Role1MigrationTransportBootDecision decision = journal.bootDecision();
    CHECK_EQ(decision.mode,
             Role1MigrationTransportBootMode::StickyFloorMerge);
    Role1MigrationReplayFloorExport exported = {};
    CHECK_EQ(journal.exportFinalReplayFloors(exported),
             Role1MigrationTransportStatus::InvalidTransition);
    {
        AtomicRole1MigrationTransportJournal rebooted_before_terminal(transportJournalWorkingSet());
        Role1MigrationTransportRecord rebooted_record = {};
        Role1MigrationTransportBootDecision rebooted_decision = {};
        CHECK_EQ(rebooted_before_terminal.load(
                     storage, rebooted_record, rebooted_decision),
                 Role1MigrationTransportStatus::Ok);
        CHECK_EQ(rebooted_decision.mode,
                 Role1MigrationTransportBootMode::StickyFloorMerge);
        CHECK(rebooted_decision.fresh_attempt_must_start_at_offset_zero);
        CHECK_EQ(rebooted_before_terminal.exportFinalReplayFloors(exported),
                 Role1MigrationTransportStatus::InvalidTransition);
        uint8_t stale_terminal_digest[32] = {};
        fillBytes(stale_terminal_digest,
                  sizeof(stale_terminal_digest), 0x61U);
        Role1MigrationExactWritePermit stale_terminal = {};
        CHECK_EQ(rebooted_before_terminal.beginExactWrite(
                     storage, Role1MigrationExactWriteKind::Terminal,
                     rebooted_record.attempt_operation_id,
                     rebooted_record.session_serial,
                     stale_terminal_digest, rebooted_record,
                     stale_terminal),
                 Role1MigrationTransportStatus::WrongAttempt);
    }
    MergeVerifier premature;
    CHECK_EQ(journal.consumeFinalReplayFloorMerge(
                 storage, premature, record),
             Role1MigrationTransportStatus::InvalidTransition);
    CHECK_EQ(premature.calls, 0U);

    uint8_t terminal_digest[32] = {};
    fillBytes(terminal_digest, sizeof(terminal_digest), 0x62U);
    Role1MigrationExactWritePermit short_terminal = {};
    CHECK_EQ(journal.beginExactWrite(
                 storage, Role1MigrationExactWriteKind::Terminal,
                 record.attempt_operation_id, record.session_serial,
                 terminal_digest, record, short_terminal),
             Role1MigrationTransportStatus::Ok);
    {
        AtomicRole1MigrationTransportJournal rebooted_pending_terminal(transportJournalWorkingSet());
        Role1MigrationTransportRecord rebooted_record = {};
        Role1MigrationTransportBootDecision rebooted_decision = {};
        CHECK_EQ(rebooted_pending_terminal.load(
                     storage, rebooted_record, rebooted_decision),
                 Role1MigrationTransportStatus::Ok);
        CHECK(rebooted_decision.
              abandon_pending_exact_write_before_reconnect);
        CHECK_EQ(rebooted_pending_terminal.exportFinalReplayFloors(exported),
                 Role1MigrationTransportStatus::PendingWrite);
    }
    CHECK_EQ(journal.finishExactWrite(
                 storage, short_terminal,
                 Role1MigrationExactWriteOutcome::
                     AbandonedWithoutExactFullWrite,
                 record),
             Role1MigrationTransportStatus::Ok);
    CHECK_EQ(journal.exportFinalReplayFloors(exported),
             Role1MigrationTransportStatus::InvalidTransition);

    Role1MigrationTransportAttemptAdmission terminal_retry = {};
    CHECK_EQ(journal.beginFreshAttempt(
                 storage, record.campaign, requestId(0xA7U),
                 record.session_serial + 1U, record.rx_cursor,
                 record, terminal_retry),
             Role1MigrationTransportStatus::Ok);
    CHECK_EQ(terminal_retry.required_image_offset, 0U);
    CHECK(completeFreshHandshake(storage, journal, record));
    CHECK(exactFullWrite(
        storage, journal, record,
        Role1MigrationExactWriteKind::Ready, 0x63U));
    CHECK(exactFullWrite(
        storage, journal, record,
        Role1MigrationExactWriteKind::Terminal, 0x64U));
    CHECK_EQ(record.transport_progress,
             Role1MigrationTransportProgress::TerminalDelivered);
    CHECK_EQ(journal.exportFinalReplayFloors(exported),
             Role1MigrationTransportStatus::Ok);
    CHECK_EQ(exported.rx_next_sequence, record.rx_high_watermark);
    CHECK_EQ(exported.tx_next_sequence,
             record.tx_reserved_high_watermark);

    MergeVerifier incomplete;
    incomplete.omit_capsule = true;
    CHECK_EQ(journal.consumeFinalReplayFloorMerge(
                 storage, incomplete, record),
             Role1MigrationTransportStatus::InvalidTransition);
    CHECK_EQ(record.stage, Role1MigrationTransportStage::Completed);
    MergeVerifier short_floor;
    short_floor.short_rx = true;
    CHECK_EQ(journal.consumeFinalReplayFloorMerge(
                 storage, short_floor, record),
             Role1MigrationTransportStatus::InvalidTransition);

    MergeVerifier verifier;
    CHECK_EQ(journal.consumeFinalReplayFloorMerge(
                 storage, verifier, record),
             Role1MigrationTransportStatus::Ok);
    CHECK_EQ(record.stage, Role1MigrationTransportStage::Consumed);
    decision = journal.bootDecision();
    CHECK_EQ(decision.mode,
             Role1MigrationTransportBootMode::StickyPostMerge);
    CHECK(!decision.fresh_attempt_must_start_at_offset_zero);
    CHECK(record.merged_rx_next_sequence >= exported.rx_next_sequence);
    CHECK(record.merged_tx_next_sequence >= exported.tx_next_sequence);
    CHECK(record.catchup_capsule_generation != 0);
    CHECK(record.catchup_authority_generation != 0);
    return true;
}

enum class MutationCase : uint8_t {
    PreFreezeIntent,
    Prepare,
    Accept,
    Inbound,
    BeginWrite,
    FinishWrite,
    RecoverBoot,
    FreshAttempt,
    AbandonAttempt,
    CompleteStage,
    ConsumeFloors,
    Quarantine,
};

bool seedMutationCase(
    MutationCase which,
    MemoryTransportJournalStore &storage,
    AtomicRole1MigrationTransportJournal &journal,
    Role1MigrationTransportRecord &record,
    Role1MigrationExactWritePermit &permit,
    MergeVerifier &verifier
) {
    if (which == MutationCase::PreFreezeIntent) {
        CHECK(loadEmpty(storage, journal, record));
        return true;
    }
    if (which == MutationCase::Prepare) {
        CHECK(loadEmpty(storage, journal, record));
        CHECK_EQ(journal.preparePreFreezeIntent(
                     storage, preFreezeIntent(), record),
                 Role1MigrationTransportStatus::Ok);
        return true;
    }
    CHECK(prepareJournal(storage, journal, record));
    if (which == MutationCase::Accept) return true;
    CHECK_EQ(journal.advanceStage(
                 storage, Role1MigrationTransportStage::Prepared,
                 Role1MigrationTransportStage::Accepted, record),
             Role1MigrationTransportStatus::Ok);
    if (which == MutationCase::Inbound ||
        which == MutationCase::BeginWrite ||
        which == MutationCase::AbandonAttempt ||
        which == MutationCase::Quarantine) return true;
    uint8_t digest[32] = {};
    fillBytes(digest, sizeof(digest), 0x41U);
    CHECK_EQ(journal.beginExactWrite(
                 storage, Role1MigrationExactWriteKind::Ready,
                 record.attempt_operation_id, record.session_serial,
                 digest, record, permit),
             Role1MigrationTransportStatus::Ok);
    if (which == MutationCase::FinishWrite ||
        which == MutationCase::RecoverBoot) return true;
    CHECK_EQ(journal.finishExactWrite(
                 storage, permit,
                 Role1MigrationExactWriteOutcome::
                     AbandonedWithoutExactFullWrite,
                 record),
             Role1MigrationTransportStatus::Ok);
    if (which == MutationCase::FreshAttempt) return true;

    Role1MigrationTransportAttemptAdmission admission = {};
    const core::RequestId retry = requestId(0xF1U);
    CHECK_EQ(journal.beginFreshAttempt(
                 storage, record.campaign, retry,
                 record.session_serial + 1U, record.rx_cursor,
                 record, admission),
             Role1MigrationTransportStatus::Ok);
    CHECK(completeFreshHandshake(storage, journal, record));
    CHECK(exactFullWrite(
        storage, journal, record,
        Role1MigrationExactWriteKind::Ready, 0x51U));
    CHECK_EQ(journal.advanceStage(
                 storage, Role1MigrationTransportStage::Accepted,
                 Role1MigrationTransportStage::Frozen, record),
             Role1MigrationTransportStatus::Ok);
    CHECK_EQ(journal.advanceStage(
                 storage, Role1MigrationTransportStage::Frozen,
                 Role1MigrationTransportStage::CompatibilityTerminal,
                 record),
             Role1MigrationTransportStatus::Ok);
    if (which == MutationCase::CompleteStage) return true;
    CHECK_EQ(journal.advanceStage(
                 storage,
                 Role1MigrationTransportStage::CompatibilityTerminal,
                 Role1MigrationTransportStage::Completed, record),
             Role1MigrationTransportStatus::Ok);
    CHECK(exactFullWrite(
        storage, journal, record,
        Role1MigrationExactWriteKind::Terminal, 0x71U));
    (void)verifier;
    return true;
}

Role1MigrationTransportStatus executeMutation(
    MutationCase which,
    MemoryTransportJournalStore &storage,
    AtomicRole1MigrationTransportJournal &journal,
    Role1MigrationTransportRecord &record,
    Role1MigrationExactWritePermit &permit,
    MergeVerifier &verifier
) {
    switch (which) {
        case MutationCase::PreFreezeIntent:
            return journal.preparePreFreezeIntent(
                storage, preFreezeIntent(), record);
        case MutationCase::Prepare: {
            Role1MigrationTransportAttemptAdmission admission = {};
            return journal.finalizePreparedCampaign(
                storage, preFreezeIntent(), preparation(), record,
                admission);
        }
        case MutationCase::Accept:
            return journal.advanceStage(
                storage, Role1MigrationTransportStage::Prepared,
                Role1MigrationTransportStage::Accepted, record);
        case MutationCase::Inbound:
            return journal.recordInboundSequence(
                storage, record.attempt_operation_id,
                record.session_serial, record.rx_cursor, record);
        case MutationCase::BeginWrite: {
            uint8_t digest[32] = {};
            fillBytes(digest, sizeof(digest), 0x61U);
            return journal.beginExactWrite(
                storage, Role1MigrationExactWriteKind::Ready,
                record.attempt_operation_id, record.session_serial,
                digest, record, permit);
        }
        case MutationCase::FinishWrite:
            return journal.finishExactWrite(
                storage, permit,
                Role1MigrationExactWriteOutcome::ExactFullWrite, record);
        case MutationCase::RecoverBoot: {
            Role1MigrationTransportBootDecision decision = {};
            return journal.recoverAfterBoot(storage, record, decision);
        }
        case MutationCase::FreshAttempt: {
            Role1MigrationTransportAttemptAdmission admission = {};
            return journal.beginFreshAttempt(
                storage, record.campaign, requestId(0xF1U),
                record.session_serial + 1U, record.rx_cursor,
                record, admission);
        }
        case MutationCase::AbandonAttempt:
            return journal.abandonAttempt(
                storage, record.attempt_operation_id,
                record.session_serial, record);
        case MutationCase::CompleteStage:
            return journal.advanceStage(
                storage,
                Role1MigrationTransportStage::CompatibilityTerminal,
                Role1MigrationTransportStage::Completed, record);
        case MutationCase::ConsumeFloors:
            return journal.consumeFinalReplayFloorMerge(
                storage, verifier, record);
        case MutationCase::Quarantine:
            return journal.advanceStage(
                storage, record.stage,
                Role1MigrationTransportStage::Quarantined, record);
    }
    return Role1MigrationTransportStatus::InvalidArgument;
}

bool testEveryMutationPowerCutBoundary() {
    const MutationCase cases[] = {
        MutationCase::PreFreezeIntent,
        MutationCase::Prepare,
        MutationCase::Accept,
        MutationCase::Inbound,
        MutationCase::BeginWrite,
        MutationCase::FinishWrite,
        MutationCase::RecoverBoot,
        MutationCase::FreshAttempt,
        MutationCase::AbandonAttempt,
        MutationCase::CompleteStage,
        MutationCase::ConsumeFloors,
        MutationCase::Quarantine,
    };
    size_t boundaries = 0;
    for (MutationCase which : cases) {
        for (size_t cut = 0;
             cut <= kRole1MigrationTransportJournalEncodedBytes; ++cut) {
            ++boundaries;
            MemoryTransportJournalStore storage;
            AtomicRole1MigrationTransportJournal journal(transportJournalWorkingSet());
            Role1MigrationTransportRecord record = {};
            Role1MigrationExactWritePermit permit = {};
            MergeVerifier verifier;
            CHECK(seedMutationCase(
                which, storage, journal, record, permit, verifier));
            const Role1MigrationTransportRecord before = record;
            storage.write_limit = cut;
            storage.write_result = false;
            const Role1MigrationTransportStatus mutated = executeMutation(
                which, storage, journal, record, permit, verifier);
            if (cut == kRole1MigrationTransportJournalEncodedBytes) {
                CHECK_EQ(mutated,
                         which == MutationCase::Quarantine
                             ? Role1MigrationTransportStatus::Quarantined
                             : Role1MigrationTransportStatus::Ok);
            } else {
                CHECK(mutated == Role1MigrationTransportStatus::IoFailure ||
                      mutated ==
                          Role1MigrationTransportStatus::ReadbackFailure);
            }

            AtomicRole1MigrationTransportJournal recovered(transportJournalWorkingSet());
            Role1MigrationTransportRecord recovered_record = {};
            Role1MigrationTransportBootDecision decision = {};
            const Role1MigrationTransportStatus loaded = recovered.load(
                storage, recovered_record, decision);
            if (which == MutationCase::PreFreezeIntent &&
                cut < kRole1MigrationTransportJournalEncodedBytes) {
                if (cut == 0) {
                    CHECK_EQ(loaded, Role1MigrationTransportStatus::Empty);
                    CHECK(!recovered.hasRecord());
                    CHECK_EQ(decision.mode,
                             Role1MigrationTransportBootMode::NormalRuntime);
                } else {
                    CHECK_EQ(loaded,
                             Role1MigrationTransportStatus::GenerationGap);
                    CHECK(recovered.quarantined());
                    CHECK_EQ(decision.mode,
                             Role1MigrationTransportBootMode::Quarantined);
                }
                continue;
            }
            CHECK_EQ(loaded,
                     which == MutationCase::Quarantine &&
                             cut ==
                                 kRole1MigrationTransportJournalEncodedBytes
                         ? Role1MigrationTransportStatus::Quarantined
                         : Role1MigrationTransportStatus::Ok);
            if (cut < kRole1MigrationTransportJournalEncodedBytes) {
                CHECK(recordsEqual(recovered_record, before));
                // A pending write or active attempt always retains a sticky
                // recovery decision; power loss never enables normal runtime.
                CHECK(decision.mode !=
                      Role1MigrationTransportBootMode::NormalRuntime);
            }
        }
    }
    CHECK_EQ(boundaries,
             sizeof(cases) / sizeof(cases[0]) *
                 (kRole1MigrationTransportJournalEncodedBytes + 1U));
    return true;
}

bool testWorkingSetIsExclusiveAndScrubbed() {
    Role1MigrationTransportJournalWorkingSet working;
    CHECK(!working.tryReserveForTesting(
        kRole1MigrationTransportJournalWorkingSetBytes + 1U,
        alignof(max_align_t)));
    CHECK(working.idle());
    CHECK(working.scrubbedForTesting());
    CHECK(working.tryReserveForTesting(
        kRole1MigrationTransportJournalWorkingSetBytes,
        alignof(max_align_t)));
    CHECK(!working.tryReserveForTesting(1U, 1U));
    working.releaseForTesting();
    CHECK(working.idle());
    CHECK(working.scrubbedForTesting());

    AtomicRole1MigrationTransportJournal journal(working);
    ReentrantTransportJournalStore reentrant(working);
    Role1MigrationTransportRecord record = {};
    Role1MigrationTransportBootDecision decision = {};
    CHECK_EQ(journal.load(reentrant, record, decision),
             Role1MigrationTransportStatus::Empty);
    CHECK(reentrant.attempted);
    CHECK_EQ(reentrant.nested_status,
             Role1MigrationTransportStatus::ResourceLimit);
    CHECK_EQ(reentrant.nested_backing.read_calls, 0U);
    CHECK(working.idle());
    CHECK(working.scrubbedForTesting());

    MemoryTransportJournalStore failed;
    failed.fail_read_call = 1;
    AtomicRole1MigrationTransportJournal failed_journal(working);
    CHECK_EQ(failed_journal.load(failed, record, decision),
             Role1MigrationTransportStatus::IoFailure);
    CHECK(working.idle());
    CHECK(working.scrubbedForTesting());
    return true;
}

bool testStrictObserverNeverRebindsLiveFreshAttempt() {
    Role1MigrationTransportJournalWorkingSet working;
    MemoryTransportJournalStore storage;
    AtomicRole1MigrationTransportJournal journal(working);
    Role1MigrationTransportRecord record = {};
    CHECK(prepareJournal(storage, journal, record));
    CHECK_EQ(journal.advanceStage(
                 storage, Role1MigrationTransportStage::Prepared,
                 Role1MigrationTransportStage::Accepted, record),
             Role1MigrationTransportStatus::Ok);

    Role1MigrationTransportBootDecision boot = {};
    CHECK_EQ(journal.load(storage, record, boot),
             Role1MigrationTransportStatus::Ok);
    CHECK_EQ(journal.recoverAfterBoot(storage, record, boot),
             Role1MigrationTransportStatus::Ok);
    Role1MigrationTransportAttemptAdmission admission = {};
    const core::RequestId fresh = requestId(0xD3U);
    CHECK_EQ(journal.beginFreshAttempt(
                 storage, record.campaign, fresh,
                 record.session_serial + 1U, record.rx_cursor,
                 record, admission),
             Role1MigrationTransportStatus::Ok);
    const Role1MigrationTransportRecord expected = record;

    Role1MigrationTransportJournalStrictObserver observer(working);
    Role1MigrationTransportRecord observed = {};
    Role1MigrationTransportBootDecision observed_boot = {};
    CHECK_EQ(observer.observe(storage, observed, observed_boot),
             Role1MigrationTransportStatus::Ok);
    CHECK(recordsEqual(observed, expected));
    CHECK_EQ(observed_boot.mode,
             Role1MigrationTransportBootMode::StickyMaintenance);
    CHECK(working.idle());
    CHECK(working.scrubbedForTesting());

    // This is the regression boundary: the strict observation above must not
    // recreate the reboot-only rebind fence on the authoritative object.
    CHECK(completeFreshHandshake(storage, journal, record));
    CHECK(exactFullWrite(
        storage, journal, record,
        Role1MigrationExactWriteKind::Ready, 0xD4U));
    return true;
}

bool testStrictObserverFailureIsZeroAndLeavesLiveOwnerUnchanged() {
    Role1MigrationTransportJournalWorkingSet working;
    MemoryTransportJournalStore storage;
    AtomicRole1MigrationTransportJournal journal(working);
    Role1MigrationTransportRecord record = {};
    CHECK(prepareJournal(storage, journal, record));
    CHECK_EQ(journal.advanceStage(
                 storage, Role1MigrationTransportStage::Prepared,
                 Role1MigrationTransportStage::Accepted, record),
             Role1MigrationTransportStatus::Ok);
    Role1MigrationTransportBootDecision boot = {};
    CHECK_EQ(journal.load(storage, record, boot),
             Role1MigrationTransportStatus::Ok);
    CHECK_EQ(journal.recoverAfterBoot(storage, record, boot),
             Role1MigrationTransportStatus::Ok);
    Role1MigrationTransportAttemptAdmission admission = {};
    CHECK_EQ(journal.beginFreshAttempt(
                 storage, record.campaign, requestId(0xE3U),
                 record.session_serial + 1U, record.rx_cursor,
                 record, admission),
             Role1MigrationTransportStatus::Ok);

    Role1MigrationTransportJournalStrictObserver observer(working);
    Role1MigrationTransportRecord observed;
    Role1MigrationTransportBootDecision observed_boot;
    memset(&observed, 0xA5, sizeof(observed));
    memset(&observed_boot, 0xA5, sizeof(observed_boot));
    storage.fail_read_call = storage.read_calls + 1U;
    CHECK_EQ(observer.observe(storage, observed, observed_boot),
             Role1MigrationTransportStatus::IoFailure);
    CHECK(bytesAreZero(&observed, sizeof(observed)));
    CHECK(bytesAreZero(&observed_boot, sizeof(observed_boot)));
    CHECK(working.idle());
    CHECK(working.scrubbedForTesting());

    storage.fail_read_call = 0;
    CHECK(exactFullWrite(
        storage, journal, record,
        Role1MigrationExactWriteKind::HelloResult, 0xE4U));
    return true;
}

bool testStrictObserverRejectsTornOrDivergentPeerWithoutPoisoningLiveOwner() {
    Role1MigrationTransportJournalWorkingSet working;
    MemoryTransportJournalStore storage;
    AtomicRole1MigrationTransportJournal journal(working);
    Role1MigrationTransportRecord record = {};
    CHECK(prepareJournal(storage, journal, record));
    CHECK_EQ(journal.advanceStage(
                 storage, Role1MigrationTransportStage::Prepared,
                 Role1MigrationTransportStage::Accepted, record),
             Role1MigrationTransportStatus::Ok);
    Role1MigrationTransportBootDecision boot = {};
    CHECK_EQ(journal.load(storage, record, boot),
             Role1MigrationTransportStatus::Ok);
    CHECK_EQ(journal.recoverAfterBoot(storage, record, boot),
             Role1MigrationTransportStatus::Ok);
    Role1MigrationTransportAttemptAdmission admission = {};
    CHECK_EQ(journal.beginFreshAttempt(
                 storage, record.campaign, requestId(0xF3U),
                 record.session_serial + 1U, record.rx_cursor,
                 record, admission),
             Role1MigrationTransportStatus::Ok);

    Role1MigrationTransportJournalStrictObserver observer(working);
    Role1MigrationTransportRecord observed;
    Role1MigrationTransportBootDecision observed_boot;

    MemoryTransportJournalStore torn = storage;
    const uint8_t selected = static_cast<uint8_t>(
        (record.journal_generation - 1U) & 1U);
    const uint8_t peer = selected ^ 1U;
    torn.lengths[peer] = 17U;
    memset(&observed, 0xA5, sizeof(observed));
    memset(&observed_boot, 0xA5, sizeof(observed_boot));
    CHECK_EQ(observer.observe(torn, observed, observed_boot),
             Role1MigrationTransportStatus::ImpossibleHistory);
    CHECK(bytesAreZero(&observed, sizeof(observed)));
    CHECK(bytesAreZero(&observed_boot, sizeof(observed_boot)));

    // Stateful reboot load retains its existing torn-peer recovery contract.
    AtomicRole1MigrationTransportJournal boot_loader(working);
    CHECK_EQ(boot_loader.load(torn, observed, observed_boot),
             Role1MigrationTransportStatus::Ok);

    MemoryTransportJournalStore divergent = storage;
    Role1MigrationTransportRecord conflicting = record;
    conflicting.campaign.board_epoch += 1U;
    CHECK(divergent.put(peer, conflicting));
    memset(&observed, 0xA5, sizeof(observed));
    memset(&observed_boot, 0xA5, sizeof(observed_boot));
    CHECK_EQ(observer.observe(divergent, observed, observed_boot),
             Role1MigrationTransportStatus::DivergentSlots);
    CHECK(bytesAreZero(&observed, sizeof(observed)));
    CHECK(bytesAreZero(&observed_boot, sizeof(observed_boot)));

    // Neither observer failure poisoned the authoritative live binding.
    CHECK(exactFullWrite(
        storage, journal, record,
        Role1MigrationExactWriteKind::HelloResult, 0xF4U));
    CHECK(working.idle());
    CHECK(working.scrubbedForTesting());
    return true;
}

bool testStrictObserverReentryAliasAndEmptyContracts() {
    Role1MigrationTransportJournalWorkingSet working;
    Role1MigrationTransportJournalStrictObserver observer(working);
    ReentrantStrictObserverStore reentrant(working);
    Role1MigrationTransportRecord record = {};
    Role1MigrationTransportBootDecision decision = {};
    CHECK_EQ(observer.observe(reentrant, record, decision),
             Role1MigrationTransportStatus::Empty);
    CHECK(reentrant.attempted);
    CHECK_EQ(reentrant.nested_status,
             Role1MigrationTransportStatus::ResourceLimit);
    CHECK(bytesAreZero(
        &reentrant.nested_record, sizeof(reentrant.nested_record)));
    CHECK(bytesAreZero(
        &reentrant.nested_decision, sizeof(reentrant.nested_decision)));
    CHECK(bytesAreZero(&record, sizeof(record)));
    CHECK_EQ(decision.mode,
             Role1MigrationTransportBootMode::NormalRuntime);
    CHECK(working.idle());
    CHECK(working.scrubbedForTesting());

    MemoryTransportJournalStore empty;
    Role1MigrationTransportRecord alias_record = {};
    Role1MigrationTransportBootDecision &alias_decision =
        *reinterpret_cast<Role1MigrationTransportBootDecision *>(
            static_cast<void *>(&alias_record));
    CHECK_EQ(observer.observe(empty, alias_record, alias_decision),
             Role1MigrationTransportStatus::InvalidArgument);
    CHECK(bytesAreZero(&alias_record, sizeof(alias_record)));
    CHECK_EQ(empty.read_calls, 0U);
    CHECK(working.idle());
    CHECK(working.scrubbedForTesting());
    return true;
}

} // namespace

int main() {
    const struct {
        const char *name;
        bool (*run)();
    } tests[] = {
        {"codec and corruption fail closed", testCodecAndCorruption},
        {"pre-freeze 2PC binding and sticky recovery",
         testPreFreezeTwoPhaseBindingAndStickyRecovery},
        {"divergence gap and impossible history",
         testDivergenceGapAndImpossibleHistory},
        {"reboot fresh attempt starts at offset zero",
         testRebootFreshAttemptAndOffsetZero},
        {"pending or short write never reuses sequence",
         testPendingWriteRebootNeverReusesSequence},
        {"direct plane bounds gaps and preserves application floor",
         testDirectPlaneBoundsGapAndPreservesApplicationFloor},
        {"completed merge catch-up precedes consumed",
         testCompletedMergeConsumedOrdering},
        {"every mutation power-cut boundary",
         testEveryMutationPowerCutBoundary},
        {"working set is exclusive and scrubbed",
         testWorkingSetIsExclusiveAndScrubbed},
        {"strict observation preserves live fresh attempt",
         testStrictObserverNeverRebindsLiveFreshAttempt},
        {"strict observation failure is non-mutating",
         testStrictObserverFailureIsZeroAndLeavesLiveOwnerUnchanged},
        {"strict observation rejects torn and divergent peers",
         testStrictObserverRejectsTornOrDivergentPeerWithoutPoisoningLiveOwner},
        {"strict observation reentry alias and empty contracts",
         testStrictObserverReentryAliasAndEmptyContracts},
    };
    size_t passed = 0;
    for (const auto &test : tests) {
        if (!test.run()) {
            fprintf(stderr, "[FAIL] %s\n", test.name);
            return 1;
        }
        ++passed;
        printf("[PASS] %s\n", test.name);
    }
    printf("Role1 migration transport journal: PASS (%zu tests)\n",
           passed);
    return 0;
}
