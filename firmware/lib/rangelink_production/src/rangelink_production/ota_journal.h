#pragma once

#include <stddef.h>
#include <stdint.h>

#include "rangelink_production/signed_ota.h"

namespace rangelink {
namespace production {

class AtomicMigrationAuthorityStore;
class OtaMaintenanceLeaseManager;
class VerifiedOtaTransaction;
class VerifiedOtaTerminalReceipt;
class TrustedRole1MigrationPlanCoordinator;
struct OtaBootObservation;

constexpr uint16_t kOtaJournalLegacySchemaVersion = 1;
constexpr size_t kOtaJournalLegacyEncodedBytes = 256;
constexpr uint16_t kOtaJournalSchemaVersion = 2;
constexpr size_t kOtaJournalEncodedBytes = 512;
// Reserved compatibility-contract bit. Journal records deliberately reject
// it because importing an already-pending legacy OTA cannot be made atomic
// with the independent protected-state store.
constexpr uint8_t kOtaJournalFlagLegacyImported = 0x01U;

// Zero is intentionally invalid for every active schema-2 transaction. This
// makes an omitted kind fail closed instead of silently becoming operational.
enum class OtaTransactionKind : uint8_t {
    Unknown = 0,
    OperationalUpdate = 1,
    CompatibilityUpdate = 2,
    RescueValidation = 3,
    EnterParkedRescueForMaintenance = 4,
    RescueToOperational = 5,
};

enum class OtaJournalPhase : uint8_t {
    None = 0,
    ImageVerified = 1,
    BootSelected = 2,
    RunningPending = 3,
    HealthPassed = 4,
    Confirmed = 5,
    // RescueValidation only. The target is already VALID and this durable
    // record is the write-ahead intent to select the protected source again.
    RescueReturnPrepared = 6,
    // Compatibility source is running/selected, protected root is unchanged,
    // and the exact inactive rescue remains VALID.
    RescueParked = 7,
    // EnterParkedRescueForMaintenance only. The exact parked rescue is running
    // with an unchanged compatibility protected root; only authenticated OTA
    // maintenance may proceed from this terminal.
    RescueMaintenance = 8,
    // RescueToOperational only.  The attempted operational target reached an
    // IDF terminal rollback state and the exact rescue source is again
    // running/selected.  This is deliberately not logical NONE: an
    // authenticated, receipt-bound retry must remain possible without losing
    // the parked rescue/protected-root chain.
    RescueRecoveryMaintenance = 9,
    // RescueValidation only.  Selecting the protected compatibility source
    // caused it to fail offline health or IDF rollback; the exact rescue is
    // again VALID/running/selected and the protected root remains unchanged.
    // This terminal keeps authenticated OTA recovery available and never
    // pretends that RescueParked was achieved.
    RescueReturnRecoveryMaintenance = 10,
    // RescueToOperational only.  This is the durable write-ahead boundary
    // after an SDK handle has been reserved but before target erase/write.
    // It never authorizes boot selection.  A reboot may safely re-authenticate
    // and overwrite a partial inactive target while the exact rescue source
    // and protected root remain selected.
    TargetWriteIntent = 11,
    // RescueValidation only. Durable after the exact signed role-1 plan and
    // inactive target have been authorized, but before any target erase/write.
    // It grants no selection or terminal-receipt authority.
    RescueValidationTargetWriteIntent = 12,
};

// Values 11 and 12 are append-only state-machine extensions inside the
// unchanged schema-2 record and journalAbi=1 envelope; no existing field was
// reinterpreted.  A pre-extension reader rejects either value as an unknown
// phase and therefore fails closed.  Release orchestration MUST install and
// select the matching role reader before either intent can be written and
// MUST forbid downgrade while one is durable.  A future rollout that needs
// mixed-reader interoperability must bump the ABI instead of weakening this
// invariant.

enum class OtaImageSlot : uint8_t {
    Ota0 = 0,
    Ota1 = 1,
};

struct OtaPartitionIdentity {
    OtaImageSlot slot;
    uint32_t address;
    uint32_t size;
};

// Security-relevant fields decoded from the Secure-Boot-covered embedded
// descriptor. The full image digest also binds the descriptor bytes; retaining
// the typed fields lets reconciliation reject role/capability confusion and
// lets authority independently re-check a terminal receipt.
struct OtaImageCapabilityBinding {
    uint8_t product_id[16];
    OtaImageRole role;
    uint16_t reader_abi;
    uint16_t writer_schema;
    uint32_t readable_schema_mask;
    uint16_t journal_abi;
    uint16_t authority_abi;
    uint32_t feature_mask;
    uint32_t verified_image_length;
};

struct OtaReceiptLink {
    uint64_t journal_generation;
    OtaJournalPhase phase;
    OtaTransactionKind transaction_kind;
    uint8_t transaction_digest[32];
};

struct OtaJournalTransaction {
    OtaTransactionKind kind;
    // Schema 2 defines no flags. This byte is encoded for fixed-layout forward
    // compatibility and must be zero.
    uint8_t flags;
    uint8_t transaction_digest[32];
    uint8_t board_id[16];
    OtaPartitionIdentity source_partition;
    OtaPartitionIdentity target_partition;
    uint32_t source_image_size;
    uint32_t target_image_size;
    uint64_t source_software_version;
    uint64_t target_software_version;
    uint32_t source_secure_version;
    uint32_t source_minimum_secure_version;
    uint32_t target_secure_version;
    uint8_t source_image_digest[32];
    uint8_t target_image_digest[32];
    OtaImageCapabilityBinding source_capability;
    OtaImageCapabilityBinding target_capability;
    uint64_t persistent_state_generation;
    // Logical installed version in the protected root. It normally equals the
    // source app version. RescueToOperational is the deliberate exception:
    // role-2 runs with the compatibility root/version still frozen.
    uint64_t persistent_state_installed_software_version;
    uint8_t persistent_state_digest[32];
    // Exact canonical v4 image precomputed while mutable state is frozen.
    // Its generation is persistent_state_generation + 1.
    uint8_t target_persistent_state_digest[32];
    // Non-zero only for authenticated continuation transactions. It binds
    // EnterParkedRescueForMaintenance to RescueParked and binds
    // RescueToOperational to the exact normal or recovery rescue-maintenance
    // terminal accepted by migration authority.
    OtaReceiptLink predecessor_receipt;
};

struct OtaJournalRecord {
    uint16_t schema_version;
    uint64_t generation;
    OtaJournalPhase phase;
    OtaJournalTransaction transaction;
};

enum class OtaJournalStorageSlot : uint8_t {
    A = 0,
    B = 1,
};

enum class OtaJournalStorageStatus : uint8_t {
    Ok = 0,
    NotFound,
    IoFailure,
    ResourceLimit,
};

enum class OtaJournalStatus : uint8_t {
    Ok = 0,
    InvalidArgument,
    NotLoaded,
    LengthMismatch,
    BadMagic,
    UnsupportedSchema,
    CrcMismatch,
    InvalidField,
    IoFailure,
    ResourceLimit,
    HashFailure,
    ReadbackFailure,
    DivergentSlots,
    GenerationGap,
    ImpossibleHistory,
    GenerationExhausted,
    PhaseViolation,
    RepairRequired,
    RollbackProofMismatch,
    ConfirmedProofMismatch,
    ReceiptProofMismatch,
    ReceiptAcknowledgementMismatch,
    Quarantined,
};

enum class OtaObservedRollbackState : uint8_t {
    Invalid = 1,
    Aborted = 2,
};

enum class OtaObservedProtectedRootState : uint8_t {
    Loaded = 1,
};

// This proof is deliberately value-bearing rather than a boolean assertion.
// A platform adapter may request a reset only after it has freshly observed
// the verified source running and selected, and the recorded target terminal.
class OtaRollbackProof {
public:
    OtaRollbackProof();
    ~OtaRollbackProof();
    OtaRollbackProof(const OtaRollbackProof &) = delete;
    OtaRollbackProof &operator=(const OtaRollbackProof &) = delete;
    OtaRollbackProof(OtaRollbackProof &&) = delete;
    OtaRollbackProof &operator=(OtaRollbackProof &&) = delete;
    bool valid() const;

#if defined(RANGELINK_OTA_C2A_STANDALONE) || \
    defined(RANGELINK_NATIVE_TESTING)
    static OtaRollbackProof &sealForTesting(
        OtaRollbackProof &proof,
        const OtaJournalRecord &record,
        uint64_t nonzero_boot_session_nonce
    );
#endif

private:
    void clear();

    bool valid_;
    uint64_t journal_generation;
    uint8_t transaction_digest[32];
    uint64_t boot_session_nonce;
    OtaPartitionIdentity running_partition;
    OtaPartitionIdentity boot_partition;
    uint32_t running_image_size;
    uint8_t running_image_digest[32];
    uint64_t running_software_version;
    uint32_t running_secure_version;
    bool hardware_secure_floor_observed;
    uint32_t hardware_secure_floor;
    OtaPartitionIdentity target_partition;
    OtaObservedRollbackState target_state;
    OtaObservedProtectedRootState protected_state;
    bool board_identity_provisioned;
    uint8_t board_id[16];
    uint64_t persistent_state_generation;
    uint8_t persistent_state_digest[32];
    uint64_t persistent_installed_software_version;
    uint32_t persistent_minimum_secure_version;
    bool ota_pending_confirmation;
    OtaImageSlot ota_pending_partition;
    uint64_t ota_pending_software_version;
    uint32_t ota_pending_secure_version;
    uint8_t ota_pending_image_digest[32];

    friend bool makeOtaRollbackProof(
        const OtaJournalRecord &, const OtaBootObservation &,
        OtaRollbackProof &);
    friend class AtomicOtaJournalStore;
};

class OtaRescueReturnRecoveryProof {
public:
    OtaRescueReturnRecoveryProof();
    ~OtaRescueReturnRecoveryProof();
    OtaRescueReturnRecoveryProof(
        const OtaRescueReturnRecoveryProof &
    ) = delete;
    OtaRescueReturnRecoveryProof &operator=(
        const OtaRescueReturnRecoveryProof &
    ) = delete;
    OtaRescueReturnRecoveryProof(
        OtaRescueReturnRecoveryProof &&
    ) = delete;
    OtaRescueReturnRecoveryProof &operator=(
        OtaRescueReturnRecoveryProof &&
    ) = delete;
    bool valid() const;
#if defined(RANGELINK_OTA_C2A_STANDALONE) || \
    defined(RANGELINK_NATIVE_TESTING)
    static OtaRescueReturnRecoveryProof &sealForTesting(
        OtaRescueReturnRecoveryProof &proof,
        const OtaJournalRecord &record,
        uint64_t nonzero_boot_session_nonce
    );
#endif

private:
    void clear();

    bool valid_;
    uint64_t journal_generation;
    uint8_t transaction_digest[32];
    uint64_t boot_session_nonce;
    OtaPartitionIdentity running_partition;
    OtaPartitionIdentity boot_partition;
    uint32_t running_image_size;
    uint8_t running_image_digest[32];
    uint64_t running_software_version;
    uint32_t running_secure_version;
    OtaPartitionIdentity failed_source_partition;
    OtaObservedRollbackState failed_source_state;
    bool hardware_secure_floor_observed;
    uint32_t hardware_secure_floor;
    OtaObservedProtectedRootState protected_state;
    bool board_identity_provisioned;
    uint8_t board_id[16];
    uint64_t persistent_state_generation;
    uint8_t persistent_state_digest[32];
    uint64_t persistent_installed_software_version;
    uint32_t persistent_minimum_secure_version;
    bool ota_pending_confirmation;
    OtaImageSlot ota_pending_partition;
    uint64_t ota_pending_software_version;
    uint32_t ota_pending_secure_version;
    uint8_t ota_pending_image_digest[32];

    friend bool makeOtaRescueReturnRecoveryProof(
        const OtaJournalRecord &, const OtaBootObservation &,
        OtaRescueReturnRecoveryProof &);
    friend class AtomicOtaJournalStore;
};

enum class OtaObservedConfirmedState : uint8_t {
    Valid = 1,
};

// Re-arming after CONFIRMED is also value-bearing.  The caller must freshly
// bind the running app, boot selection, platform VALID state, and protected
// logical version floor to the target recorded by this transaction.
struct OtaConfirmedResetProof {
    OtaPartitionIdentity running_partition;
    OtaPartitionIdentity boot_partition;
    OtaPartitionIdentity target_partition;
    uint32_t running_image_size;
    uint8_t running_image_digest[32];
    uint64_t running_software_version;
    uint32_t running_secure_version;
    bool hardware_secure_floor_observed;
    uint32_t hardware_secure_floor;
    uint64_t persistent_installed_software_version;
    uint32_t persistent_minimum_secure_version;
    uint64_t persistent_state_generation;
    uint8_t persistent_state_digest[32];
    OtaObservedProtectedRootState protected_state;
    bool board_identity_provisioned;
    uint8_t board_id[16];
    OtaObservedConfirmedState target_state;
};

enum class OtaTerminalImageState : uint8_t {
    Valid = 1,
    Invalid = 2,
    Aborted = 3,
};

struct OtaTerminalImageIdentity {
    OtaImageCapabilityBinding capability;
    OtaPartitionIdentity partition;
    uint32_t image_size;
    uint8_t image_digest[32];
    uint64_t software_version;
    uint32_t secure_version;
    OtaTerminalImageState state;
};

// Complete, value-bearing terminal proof. It intentionally contains both
// images and the protected root, rather than a boolean, so migration authority
// can persist it and later revalidate it against fresh platform evidence.
struct OtaTerminalReceipt {
    uint64_t journal_generation;
    OtaJournalPhase phase;
    OtaTransactionKind transaction_kind;
    uint8_t transaction_digest[32];
    // Exact continuation edge copied from the terminal journal transaction.
    // It is volatile evidence (not a new persistent wire field) and lets
    // migration authority distinguish a legitimate parked-rescue successor
    // from an injected same-image transaction with another predecessor.
    OtaReceiptLink predecessor_receipt;
    uint8_t board_id[16];
    OtaPartitionIdentity running_partition;
    OtaPartitionIdentity boot_partition;
    bool hardware_secure_floor_observed;
    uint32_t hardware_secure_floor;
    OtaTerminalImageIdentity source;
    OtaTerminalImageIdentity target;
    OtaObservedProtectedRootState protected_state;
    bool board_identity_provisioned;
    uint64_t persistent_state_generation;
    uint8_t persistent_state_digest[32];
    uint64_t persistent_installed_software_version;
    uint32_t persistent_minimum_secure_version;
    bool ota_pending_confirmation;
    OtaImageSlot ota_pending_partition;
    uint64_t ota_pending_software_version;
    uint32_t ota_pending_secure_version;
    uint8_t ota_pending_image_digest[32];
};

// One-shot proof that the complete value above was reconstructed from the
// exact record currently selected by a loaded journal store and a fresh,
// healthy boot observation.  Raw receipts remain serializable data; only this
// capability may enter migration authority.
class VerifiedOtaTerminalReceipt {
public:
    VerifiedOtaTerminalReceipt();
    ~VerifiedOtaTerminalReceipt();
    VerifiedOtaTerminalReceipt(
        const VerifiedOtaTerminalReceipt &
    ) = delete;
    VerifiedOtaTerminalReceipt &operator=(
        const VerifiedOtaTerminalReceipt &
    ) = delete;
    VerifiedOtaTerminalReceipt(
        VerifiedOtaTerminalReceipt &&
    ) = delete;
    VerifiedOtaTerminalReceipt &operator=(
        VerifiedOtaTerminalReceipt &&
    ) = delete;
    bool valid() const;
    // Read-only exact value binding used by trusted cross-store coordinators
    // before they spend this proof on an irreversible authority commit.  It
    // exposes no receipt fields and does not consume or refresh the proof.
    bool currentForJournal(
        const class AtomicOtaJournalStore &expected_issuer
    ) const;
    bool bindsExactReceipt(
        const class AtomicOtaJournalStore &expected_issuer,
        const OtaTerminalReceipt &expected
    ) const;

#if defined(RANGELINK_OTA_C2A_STANDALONE) || \
    defined(RANGELINK_NATIVE_TESTING)
    bool takeForTesting(
        OtaTerminalReceipt &receipt,
        uint64_t &boot_session_nonce,
        uint64_t &observation_sequence
    );
#endif

private:
    void clear();
    void seal(
        class AtomicOtaJournalStore *issuer,
        uint64_t nonzero_issuer_serial,
        const OtaTerminalReceipt &receipt,
        uint64_t nonzero_boot_session_nonce,
        uint64_t nonzero_observation_sequence
    );
    bool take(
        OtaTerminalReceipt &receipt,
        uint64_t &boot_session_nonce,
        uint64_t &observation_sequence
    );

    bool valid_;
    class AtomicOtaJournalStore *issuer_;
    uint64_t issuer_serial_;
    uint64_t boot_session_nonce_;
    uint64_t observation_sequence_;
    OtaTerminalReceipt receipt_;

    friend class AtomicOtaJournalStore;
    friend class AtomicMigrationAuthorityStore;
};

enum class OtaAuthorityAcceptancePurpose : uint8_t {
    ConsumeTerminalReceipt = 1,
    BeginRescueValidation = 2,
    BeginParkedRescueMaintenance = 3,
    AcquireRescueMaintenanceLease = 4,
    BeginRescueToOperational = 5,
};

// One-shot capability issued only by the durable migration authority after it
// has committed, mirrored, and exact-readback verified the complete receipt.
// A receipt value, boolean callback, or structurally valid journal transaction
// cannot manufacture this authority.
class OtaDurableAuthorityAcceptance {
public:
    OtaDurableAuthorityAcceptance();
    ~OtaDurableAuthorityAcceptance();
    OtaDurableAuthorityAcceptance(
        const OtaDurableAuthorityAcceptance &
    ) = delete;
    OtaDurableAuthorityAcceptance &operator=(
        const OtaDurableAuthorityAcceptance &
    ) = delete;
    OtaDurableAuthorityAcceptance(
        OtaDurableAuthorityAcceptance &&
    ) = delete;
    OtaDurableAuthorityAcceptance &operator=(
        OtaDurableAuthorityAcceptance &&
    ) = delete;
    bool valid() const;
    OtaAuthorityAcceptancePurpose purpose() const;

#if defined(RANGELINK_OTA_C2A_STANDALONE) || \
    defined(RANGELINK_NATIVE_TESTING)
    static OtaDurableAuthorityAcceptance &sealForTesting(
        OtaDurableAuthorityAcceptance &acceptance,
        OtaAuthorityAcceptancePurpose purpose,
        uint64_t nonzero_issuer_serial,
        const OtaTerminalReceipt &receipt
    );
#endif

private:
    void clear();
    void seal(
        class AtomicMigrationAuthorityStore *issuer,
        uint64_t nonzero_issuer_serial,
        OtaAuthorityAcceptancePurpose purpose,
        const OtaTerminalReceipt &receipt
    );
    bool matches(
        OtaAuthorityAcceptancePurpose expected_purpose,
        const OtaTerminalReceipt &receipt
    ) const;

    bool valid_;
    class AtomicMigrationAuthorityStore *issuer_;
    uint64_t issuer_serial_;
    OtaAuthorityAcceptancePurpose purpose_;
    OtaTerminalReceipt accepted_receipt_;

    friend class AtomicMigrationAuthorityStore;
    friend class AtomicOtaJournalStore;
    friend class OtaMaintenanceLeaseManager;
};

// Complete offline readback facts checked against the transaction already
// sealed in TargetWriteIntent.  This value is evidence only: the non-copyable
// one-shot permit below is required to authorize the durable transition.
struct OtaTargetWriteReadbackEvidence {
    OtaPartitionIdentity partition;
    uint32_t image_length;
    uint8_t image_sha256[32];
    uint64_t software_version;
    uint32_t secure_version;
    OtaImageCapabilityBinding capability;
};

// Reboot revokes the volatile target-write permit. Authority may seal this
// replacement only after consuming a fresh authenticated admission whose
// exact transaction/predecessor is still anchored in the loaded authority
// root. It is consumed immediately by resumeTargetWriteIntent; it is never a
// terminal receipt and cannot authorize a durable journal transition.
class OtaTargetWriteRetryPermit final {
public:
    OtaTargetWriteRetryPermit();
    ~OtaTargetWriteRetryPermit();
    OtaTargetWriteRetryPermit(const OtaTargetWriteRetryPermit &) = delete;
    OtaTargetWriteRetryPermit &operator=(
        const OtaTargetWriteRetryPermit &) = delete;
    OtaTargetWriteRetryPermit(OtaTargetWriteRetryPermit &&) = delete;
    OtaTargetWriteRetryPermit &operator=(
        OtaTargetWriteRetryPermit &&) = delete;
    bool valid() const;

private:
    void clear();

    bool valid_;
    class AtomicMigrationAuthorityStore *authority_issuer_;
    class AtomicOtaJournalStore *journal_issuer_;
    class OtaJournalBlobStore *store_;
    uint64_t journal_observation_serial_;
    uint64_t journal_generation_;
    OtaReceiptLink predecessor_receipt_;
    uint8_t transaction_digest_[32];

    friend class AtomicMigrationAuthorityStore;
    friend class AtomicOtaJournalStore;
};

// Role-1 reboot retry proof. The migration-plan coordinator seals this only
// after re-deriving the same signed plan and verifying the authority-bound
// compatibility checkpoint, exact source/root, and retry-only boot evidence.
class RescueValidationWriteRetryPermit final {
public:
    RescueValidationWriteRetryPermit();
    ~RescueValidationWriteRetryPermit();
    RescueValidationWriteRetryPermit(
        const RescueValidationWriteRetryPermit &) = delete;
    RescueValidationWriteRetryPermit &operator=(
        const RescueValidationWriteRetryPermit &) = delete;
    RescueValidationWriteRetryPermit(
        RescueValidationWriteRetryPermit &&) = delete;
    RescueValidationWriteRetryPermit &operator=(
        RescueValidationWriteRetryPermit &&) = delete;
    bool valid() const;

private:
    void clear();

    bool valid_;
    class TrustedRole1MigrationPlanCoordinator *issuer_;
    class AtomicOtaJournalStore *journal_issuer_;
    class OtaJournalBlobStore *store_;
    uint64_t journal_observation_serial_;
    uint64_t journal_generation_;
    uint8_t transaction_digest_[32];

    friend class TrustedRole1MigrationPlanCoordinator;
    friend class AtomicOtaJournalStore;
};

class OtaTargetWriteIntentPermit final {
public:
    OtaTargetWriteIntentPermit();
    ~OtaTargetWriteIntentPermit();
    OtaTargetWriteIntentPermit(const OtaTargetWriteIntentPermit &) = delete;
    OtaTargetWriteIntentPermit &operator=(
        const OtaTargetWriteIntentPermit &) = delete;
    OtaTargetWriteIntentPermit(OtaTargetWriteIntentPermit &&) = delete;
    OtaTargetWriteIntentPermit &operator=(
        OtaTargetWriteIntentPermit &&) = delete;
    bool valid() const;

private:
    void clear();

    bool valid_;
    class AtomicOtaJournalStore *issuer_;
    class OtaJournalBlobStore *store_;
    uint64_t issuer_serial_;
    uint64_t journal_observation_serial_;
    uint64_t journal_generation_;
    OtaJournalPhase phase_;
    OtaTransactionKind transaction_kind_;
    uint8_t transaction_digest_[32];

    friend class AtomicOtaJournalStore;
    friend class AtomicMigrationAuthorityStore;
};

// Reboot-resumable, one-shot proof that a compatibility terminal receipt is
// already anchored in migration authority and that its journal was consumed
// to an exact, physically re-read logical-NONE successor.  Unlike a generic
// receipt acceptance, this capability can authorize only the first
// RescueValidation/ImageVerified publication.
class RescueValidationBeginPermit final {
public:
    RescueValidationBeginPermit();
    ~RescueValidationBeginPermit();
    RescueValidationBeginPermit(
        const RescueValidationBeginPermit &) = delete;
    RescueValidationBeginPermit &operator=(
        const RescueValidationBeginPermit &) = delete;
    RescueValidationBeginPermit(
        RescueValidationBeginPermit &&) = delete;
    RescueValidationBeginPermit &operator=(
        RescueValidationBeginPermit &&) = delete;
    bool valid() const;

private:
    void clear();

    bool valid_;
    AtomicMigrationAuthorityStore *issuer_;
    uint64_t issuer_serial_;
    uint64_t authority_observation_serial_;
    uint64_t authority_generation_;
    uint8_t authority_image_sha256_[32];
    class AtomicOtaJournalStore *journal_issuer_;
    class OtaJournalBlobStore *journal_store_;
    uint64_t journal_observation_serial_;
    OtaJournalStorageSlot journal_active_slot_;
    uint64_t none_generation_;
    uint8_t none_image_sha256_[32];
    OtaTerminalReceipt compatibility_receipt_;

    friend class AtomicMigrationAuthorityStore;
    friend class AtomicOtaJournalStore;
    friend class TrustedRole1MigrationPlanCoordinator;
};

void initializeOtaJournalNone(OtaJournalRecord &record);
// Validates either the generation-zero logical NONE returned for empty media
// or an exact persisted record (generation >= 1).
OtaJournalStatus validateOtaJournalRecord(const OtaJournalRecord &record);
bool otaPartitionIdentityEqual(
    const OtaPartitionIdentity &left,
    const OtaPartitionIdentity &right
);

// Standard CRC-32/ISO-HDLC over arbitrary bytes.
uint32_t otaJournalCrc32(const uint8_t *bytes, size_t length);
// CRC for an exact journal image, treating its stored CRC field as zero.
uint32_t otaJournalImageCrc(
    const uint8_t image[kOtaJournalEncodedBytes]
);

OtaJournalStatus encodeOtaJournal(
    const OtaJournalRecord &record,
    uint8_t *output,
    size_t capacity,
    size_t &output_length
);
OtaJournalStatus decodeOtaJournal(
    const uint8_t *input,
    size_t length,
    OtaJournalRecord &output
);

class OtaJournalBlobStore {
public:
    virtual ~OtaJournalBlobStore() {}
    virtual OtaJournalStorageStatus readJournalSlot(
        OtaJournalStorageSlot slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) = 0;
    virtual OtaJournalStorageStatus writeJournalSlot(
        OtaJournalStorageSlot slot,
        const uint8_t *input,
        size_t length
    ) = 0;
};

class AtomicOtaJournalStore {
public:
    AtomicOtaJournalStore();
    AtomicOtaJournalStore(const AtomicOtaJournalStore &) = delete;
    AtomicOtaJournalStore &operator=(const AtomicOtaJournalStore &) = delete;
    AtomicOtaJournalStore(AtomicOtaJournalStore &&) = delete;
    AtomicOtaJournalStore &operator=(AtomicOtaJournalStore &&) = delete;

    // Two absent slots load successfully as generation-zero logical NONE.
    // The successful load binds this object to the exact blob-store instance;
    // every mutation and verified terminal-receipt readback must use that same
    // single-writer backend until the next load. The backend must outlive any
    // terminal proof minted from this journal store.
    OtaJournalStatus load(OtaJournalBlobStore &store, OtaJournalRecord &output);
    OtaJournalStatus makeVerifiedTerminalReceipt(
        OtaJournalBlobStore &store,
        const OtaJournalRecord &current,
        const OtaBootObservation &fresh_observation,
        uint64_t observation_sequence,
        VerifiedOtaTerminalReceipt &output
    );
    OtaJournalStatus beginVerifiedTransaction(
        OtaJournalBlobStore &store,
        OtaJournalRecord &current,
        VerifiedOtaTransaction &transaction
    );
    OtaJournalStatus beginRescueValidationTargetWriteIntent(
        OtaJournalBlobStore &store,
        OtaJournalRecord &current,
        RescueValidationBeginPermit &permit,
        VerifiedOtaTransaction &transaction,
        OtaTargetWriteIntentPermit &write_permit
    );
#if defined(RANGELINK_OTA_C2A_STANDALONE) || \
    defined(RANGELINK_NATIVE_TESTING)
    // Legacy unit-test-only compatibility overload.  Production cannot mint
    // or consume a generic acceptance for this transition.
    OtaJournalStatus beginRescueValidationAfterCompatibility(
        OtaJournalBlobStore &store,
        OtaJournalRecord &current,
        const OtaTerminalReceipt &compatibility_receipt,
        OtaDurableAuthorityAcceptance &acceptance,
        VerifiedOtaTransaction &transaction
    );
#endif
    OtaJournalStatus beginTransactionAfterParkedRescue(
        OtaJournalBlobStore &store,
        OtaJournalRecord &current,
        const OtaTerminalReceipt &parked_receipt,
        OtaDurableAuthorityAcceptance &acceptance,
        VerifiedOtaTransaction &transaction
    );
    // Accepted-receipt continuation: the complete parked receipt remains
    // sealed inside the authority acceptance and is never reconstructed or
    // returned by the caller after its physical journal was consumed to NONE.
    OtaJournalStatus beginTransactionAfterAcceptedParkedRescue(
        OtaJournalBlobStore &store,
        OtaJournalRecord &current,
        OtaDurableAuthorityAcceptance &acceptance,
        VerifiedOtaTransaction &transaction
    );
    OtaJournalStatus advance(
        OtaJournalBlobStore &store,
        OtaJournalRecord &current,
        OtaJournalPhase expected,
        OtaJournalPhase next
    );
    // Explicitly replaces only a peer already classified as short/CRC-torn
    // with the exact selected schema-length image at the same generation.
    OtaJournalStatus repairRedundancy(
        OtaJournalBlobStore &store,
        const OtaJournalRecord &current
    );
    OtaJournalStatus resetAfterObservedRollback(
        OtaJournalBlobStore &store,
        OtaJournalRecord &current,
        OtaRollbackProof &proof
    );
    // RescueToOperational rollback is parked as a typed retry terminal rather
    // than erased to NONE.  This prevents a role-2 rescue runtime from being
    // stranded with neither normal service nor an authenticated OTA path.
    OtaJournalStatus parkRescueAfterOperationalRollback(
        OtaJournalBlobStore &store,
        OtaJournalRecord &current,
        OtaRollbackProof &proof
    );
    OtaJournalStatus parkRescueAfterSourceReturnRollback(
        OtaJournalBlobStore &store,
        OtaJournalRecord &current,
        OtaRescueReturnRecoveryProof &proof
    );
    OtaJournalStatus resetAfterConfirmed(
        OtaJournalBlobStore &store,
        OtaJournalRecord &current,
        const OtaConfirmedResetProof &proof
    );
    OtaJournalStatus consumeTerminalReceipt(
        OtaJournalBlobStore &store,
        OtaJournalRecord &current,
        VerifiedOtaTerminalReceipt &verified
    );
    OtaJournalStatus consumeTerminalReceipt(
        OtaJournalBlobStore &store,
        OtaJournalRecord &current,
        const OtaTerminalReceipt &receipt,
        OtaDurableAuthorityAcceptance &acceptance
    );
    OtaJournalStatus beginTransactionAfterRescueMaintenance(
        OtaJournalBlobStore &store,
        OtaJournalRecord &current,
        const OtaTerminalReceipt &maintenance_receipt,
        OtaDurableAuthorityAcceptance &acceptance,
        VerifiedOtaTransaction &transaction,
        OtaTargetWriteIntentPermit &permit
    );
    OtaJournalStatus completeTargetWriteIntent(
        OtaJournalBlobStore &store,
        OtaJournalRecord &current,
        OtaTargetWriteIntentPermit &permit,
        const OtaTargetWriteReadbackEvidence &readback
    );
    // Voluntarily abandons the volatile one-shot target-write capability
    // without changing durable phase.  This is the only supported failure
    // cleanup before an installer drops its journal bindings; every result
    // zeroizes the presented token, while only the exact current issuer
    // reservation is released.
    OtaJournalStatus revokeTargetWriteIntentPermit(
        OtaTargetWriteIntentPermit &permit
    );
    OtaJournalStatus resumeTargetWriteIntent(
        OtaJournalBlobStore &store,
        OtaJournalRecord &current,
        OtaTargetWriteRetryPermit &retry,
        OtaTargetWriteIntentPermit &permit
    );
    OtaJournalStatus resumeRescueValidationTargetWriteIntent(
        OtaJournalBlobStore &store,
        OtaJournalRecord &current,
        RescueValidationWriteRetryPermit &retry,
        OtaTargetWriteIntentPermit &permit
    );
    // Read-only authorization-envelope check used immediately before the
    // first target mutation. It binds the opaque one-shot permit to this exact
    // loaded store, physical journal image, generation, phase, kind and digest.
    bool targetWriteIntentPermitMatches(
        const OtaTargetWriteIntentPermit &permit,
        OtaJournalBlobStore &store,
        const OtaJournalRecord &current
    );

    bool loaded() const;
    bool quarantined() const;
    bool hasActiveSlot() const;
    bool recoveredFromCorruptPeer() const;
    OtaJournalStorageSlot activeSlot() const;
    // Monotonic identity of the current loaded observation.  This exposes no
    // mutation authority; typed reboot capabilities bind it together with
    // the exact store, generation, phase, transaction kind and digest.
    uint64_t observationSerial() const;

private:
    bool loaded_;
    bool quarantined_;
    bool has_active_slot_;
    bool recovered_from_corrupt_peer_;
    OtaJournalStorageSlot active_slot_;
    OtaJournalStorageSlot recoverable_peer_slot_;
    size_t recoverable_peer_length_;
    uint8_t slot_images_[2][kOtaJournalEncodedBytes];
    size_t slot_lengths_[2];
    uint8_t readback_[kOtaJournalEncodedBytes];
    uint64_t terminal_receipt_serial_;
    uint64_t outstanding_terminal_receipt_serial_;
    uint64_t last_terminal_boot_session_nonce_;
    uint64_t last_terminal_observation_sequence_;
    uint64_t observation_serial_;
    uint64_t target_write_intent_serial_;
    uint64_t outstanding_target_write_intent_serial_;
    OtaJournalBlobStore *bound_store_;
    alignas(max_align_t) uint8_t private_working_storage_[2048];
    alignas(uint32_t) uint32_t private_working_in_use_;

    OtaJournalStatus commitCandidate(
        OtaJournalBlobStore &store,
        OtaJournalRecord &current,
        const OtaJournalRecord &candidate
    );
    bool rollbackProofMatches(
        const OtaJournalRecord &record,
        const OtaRollbackProof &proof
    ) const;
    bool sourceReturnRecoveryProofMatches(
        const OtaJournalRecord &record,
        const OtaRescueReturnRecoveryProof &proof
    ) const;
    bool consumeVerifiedTerminalReceiptBinding(
        VerifiedOtaTerminalReceipt &verified,
        OtaTerminalReceipt &receipt,
        uint64_t &boot_session_nonce,
        uint64_t &observation_sequence
    );
    bool consumeDurableAuthorityAcceptance(
        OtaDurableAuthorityAcceptance &acceptance,
        OtaAuthorityAcceptancePurpose expected_purpose,
        const OtaTerminalReceipt &expected_receipt
    );
    OtaJournalStatus verifyActiveSlotUnchanged(
        OtaJournalBlobStore &store
    );
    void invalidateVerifiedTerminalReceipts();
    OtaJournalStatus currentMatchesLoaded(const OtaJournalRecord &current);
    OtaJournalStatus verifyRecoverablePeerUnchanged(
        OtaJournalBlobStore &store,
        OtaJournalStorageSlot target_slot
    );
    OtaJournalStatus sealRescueValidationWriteRetryPermit(
        TrustedRole1MigrationPlanCoordinator &issuer,
        OtaJournalBlobStore &store,
        const OtaJournalRecord &current,
        const uint8_t expected_transaction_digest[32],
        RescueValidationWriteRetryPermit &permit
    );
    void enterQuarantine();

    friend class VerifiedOtaTerminalReceipt;
    friend class AtomicMigrationAuthorityStore;
    friend class RescueValidationBeginPermit;
    friend class TrustedRole1MigrationPlanCoordinator;
};

} // namespace production
} // namespace rangelink
