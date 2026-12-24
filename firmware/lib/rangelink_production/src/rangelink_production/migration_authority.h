#pragma once

#include <stddef.h>
#include <stdint.h>

#include "rangelink_production/ota_journal.h"
#include "rangelink_production/rescue_ota_session.h"
#include "rangelink_production/state_capsule_v5.h"

namespace rangelink {
namespace production {

class AtomicMigrationLifecycleLatch;
class Role1ReplayFloorLifecycleCatchUpPermit;
class AtomicMigrationOperationalIntentStore;
class EspMigrationEvidenceVerifier;
class ProductionRole1CutoverParkingEvidenceSource;
class EspLegacyOtaBridgePlatform;
class ProductionOtaInstaller;
class ProductionRescueOtaInstaller;
class ProductionRescueOtaPreTlsEvidenceVerifier;
class VerifiedLegacyOtaBridgeAction;
class VerifiedOtaTransaction;
class MigrationOperationalIntentBlobStore;
class MigrationOperationalIntentStagePermit;
class TrustedRole1MigrationPlanCoordinator;
class Role1CutoverParkingOrchestrator;
class Role1RescueMaintenanceBootSelector;
class V5ActivePublicationCoordinator;
class AcceptedParkedRescueContinuationPermit;
struct LegacyOtaBridgeIdentity;
enum class LegacyOtaBridgeAction : uint8_t;
enum class LegacyOtaBridgeDurableStageStatus : uint8_t;
enum class MigrationLifecycleState : uint8_t;
enum class OtaTransactionContractStatus : uint8_t;

constexpr uint16_t kMigrationAuthoritySchemaVersion = 1;
constexpr size_t kMigrationAuthorityRecordBytes = 512;
constexpr uint16_t kMigrationV5ReaderAbi = 5;
constexpr uint8_t kMigrationNoCapsuleSlot = 0xFF;
constexpr uint8_t kMigrationAppPartitionType = 0x00;
constexpr uint8_t kMigrationOta0PartitionSubtype = 0x10;
constexpr uint8_t kMigrationOta1PartitionSubtype = 0x11;
constexpr uint32_t kMigrationOta0PartitionAddress = 0x00030000;
constexpr uint32_t kMigrationOta1PartitionAddress = 0x00430000;
constexpr uint32_t kMigrationOperationalPartitionBytes = 0x00400000;
constexpr uint16_t kMigrationAuthorityCommitSchemaVersion = 1;
constexpr size_t kMigrationAuthorityCommitHeaderBytes = 128;
constexpr size_t kMigrationAuthorityCommitRecordBytes =
    kMigrationAuthorityCommitHeaderBytes + kMigrationAuthorityRecordBytes;
constexpr size_t kMigrationLegacyBridgeCanonicalBytes = 368;
constexpr uint32_t kMigrationHardwareSecureBootEnabled = 1U << 0;
constexpr uint32_t kMigrationHardwareFlashEncryptionEnabled = 1U << 1;
constexpr uint32_t kMigrationHardwareUartDownloadDisabled = 1U << 2;
constexpr uint32_t kMigrationHardwareJtagDisabled = 1U << 3;
constexpr uint32_t kMigrationHardwareDlEncryptDisabled = 1U << 4;
constexpr uint32_t kMigrationHardwareDlDecryptDisabled = 1U << 5;
constexpr uint32_t kMigrationHardwareDlCacheDisabled = 1U << 6;
constexpr uint32_t kMigrationRequiredHardwareHardeningFlags =
    kMigrationHardwareSecureBootEnabled |
    kMigrationHardwareFlashEncryptionEnabled |
    kMigrationHardwareUartDownloadDisabled |
    kMigrationHardwareJtagDisabled |
    kMigrationHardwareDlEncryptDisabled |
    kMigrationHardwareDlDecryptDisabled |
    kMigrationHardwareDlCacheDisabled;

enum class MigrationPhase : uint8_t {
    Legacy = 0,
    ShadowValidated = 1,
    RescueVerified = 2,
    CutoverArmed = 3,
    Active = 4,
};

struct MigrationRescueIdentity {
    uint8_t partition_type;
    uint8_t partition_subtype;
    uint16_t reader_abi;
    uint32_t partition_address;
    uint32_t partition_size;
    uint32_t image_length;
    uint32_t secure_version;
    uint64_t software_version;
    uint8_t image_sha256[kV5DigestBytes];
};

// Intentionally local to the authority wire format.  The OTA journal may use a
// richer phase enum, but every non-legacy migration root accepts only an
// explicit confirmed binding.
enum class MigrationBoundOtaPhase : uint8_t {
    None = 0,
    // One-time baseline bridge: the legacy v4 ota_pending target is VALID,
    // pending is cleared, the exact protected v4 root is read back, and the
    // new typed OTA journal is still logically NONE.  It must come from the
    // platform's role-1-only opaque bridge proof, never from raw booleans.
    CompatibilityBridgeConfirmed = 1,
    // The compatibility target failed health and the exact prior source was
    // restored.  This is a completed, durable rollback provenance, never a
    // target confirmation and never sufficient to enter shadow migration.
    CompatibilityRollbackBridgeCompleted = 2,
    Confirmed = 3,
    // The compatibility/source image is running again; the inactive rescue
    // image has been fully read back, boot/self-tested, marked VALID, and its
    // exact typed OTA transaction/root receipt has been durably parked.
    ParkedRescueConfirmed = 4,
    // A rescue runtime installed and confirmed a v5 operational image into
    // the alternate application slot.  This value is never interchangeable
    // with an ordinary operational OTA CONFIRMED receipt.
    RescueMaintenanceConfirmed = 5,
    RescueRecoveryMaintenanceConfirmed = 6,
    RescueReturnRecoveryMaintenanceConfirmed = 7,
    OperationalConfirmed = 8,
};

struct MigrationOtaJournalIdentity {
    uint64_t generation;
    MigrationBoundOtaPhase phase;
    uint8_t transaction_digest[kV5DigestBytes];
};

// Exact, durable intent to leave the primary image, boot the parked rescue in
// maintenance-only mode, and install the next primary image back into the
// alternate slot.  The platform mints evidence for this value only from its
// typed one-shot maintenance-intent store.
struct MigrationMaintenanceIntentIdentity {
    uint64_t generation;
    uint8_t source_partition_type;
    uint8_t source_partition_subtype;
    uint8_t rescue_partition_type;
    uint8_t rescue_partition_subtype;
    uint32_t source_partition_address;
    uint32_t source_partition_size;
    uint32_t rescue_partition_address;
    uint32_t rescue_partition_size;
    // Canonical SHA-256 returned by
    // calculateMigrationOperationalTargetAuthorization for the one exact
    // release-selected v5 operational artifact.  It is not a generic boot
    // intent ID and may not authorize a different signed image.
    uint8_t transaction_digest[kV5DigestBytes];
};

// Phase-2 no-floor-raise proof.  The compatibility image must retain the
// exact nonzero source secure version and the observed hardware floor must
// equal it before a same-version rescue is parked.  Even floor<source is
// rejected because confirming the compatibility image would mutate the
// eFuse floor.  Raising the floor requires a different forward-only protocol
// and is deliberately release-blocked here.
struct MigrationSecureFloorIdentity {
    uint32_t source_image_secure_version;
    uint32_t observed_hardware_secure_floor;
};

// Exact release-selected v5 operational artifact.  Its canonical
// authorization digest is persisted in
// MigrationMaintenanceIntentIdentity::transaction_digest, so the 512-byte
// authority root binds all fields without storing this expanded projection.
// The platform may reconstruct the projection only from freshly verified
// signed-manifest evidence; authority recomputes and compares the digest.
struct MigrationOperationalTargetIdentity {
    uint8_t product_id[16];
    OtaImageRole role;
    uint16_t reader_abi;
    uint16_t writer_schema;
    uint32_t readable_schema_mask;
    uint16_t journal_abi;
    uint16_t authority_abi;
    uint32_t feature_mask;
    uint8_t partition_type;
    uint8_t partition_subtype;
    uint32_t partition_address;
    uint32_t partition_size;
    uint32_t image_length;
    uint32_t verified_image_length;
    uint32_t secure_version;
    uint64_t software_version;
    uint8_t image_sha256[kV5DigestBytes];
    // Digest of the exact canonical signed manifest evidence selected by the
    // release authority (not merely its TBS projection).
    uint8_t verified_manifest_sha256[kV5DigestBytes];
    uint8_t manifest_tbs_sha256[kV5DigestBytes];
    // Exact digest of the C2a RescueToOperational journal transaction built
    // from that verified manifest.  The private session-admission consumer
    // matches this against the opaque VerifiedOtaTransaction before any
    // installer mutation.
    uint8_t ota_transaction_digest[kV5DigestBytes];
};

enum class MigrationBootstrapProofKind : uint8_t {
    ConfirmedCompatibilityImage = 1,
    FactoryProvisionedAllowedLatch = 2,
    LegacyConfirmedCompatibilityBridge = 3,
    LegacyRollbackCompatibilityBridge = 4,
};

struct MigrationBootstrapIdentity {
    MigrationBootstrapProofKind proof_kind;
    uint64_t board_epoch;
    uint8_t board_id[16];
    V5LegacySourceIdentity legacy_source;
    MigrationRescueIdentity compatibility_image;
    // Non-empty only for LegacyRollbackCompatibilityBridge.  It binds the
    // failed target separately from the restored source/root so the resulting
    // Legacy authority can never be interpreted as target confirmation.
    MigrationRescueIdentity failed_compatibility_image;
    MigrationOtaJournalIdentity compatibility_ota;
    MigrationSecureFloorIdentity secure_floor;
};

struct MigrationAuthorityRecord {
    uint64_t record_generation;
    MigrationPhase phase;
    uint16_t required_reader_abi;
    uint32_t feature_mask;
    uint64_t board_epoch;
    uint8_t board_id[16];
    V5ActivationId activation_id;
    V5CapsuleReference capsule;
    V5LegacySourceIdentity source;
    // In a Legacy rollback-bridge root only, `primary_image` is the restored
    // compatibility source and `rescue` is the exact failed compatibility
    // target.  Every confirmed/migrating root uses the normal rescue meaning.
    MigrationRescueIdentity rescue;
    MigrationOtaJournalIdentity ota_journal;
    // Before ACTIVE this is the compatibility image and its retained
    // CONFIRMED receipt.  At ACTIVE it is the v5 operational image and the
    // rescue-originated OperationalConfirmed receipt.  Keeping it separate
    // from the parked-rescue receipt prevents receipt-role confusion.
    MigrationRescueIdentity primary_image;
    MigrationOtaJournalIdentity primary_ota;
    MigrationMaintenanceIntentIdentity maintenance_intent;
    MigrationSecureFloorIdentity secure_floor;
    MigrationOtaJournalIdentity maintenance_ota;
};

struct MigrationAuthorityMetadata {
    uint8_t slot;
    uint64_t record_generation;
    MigrationPhase phase;
    uint8_t image_sha256[kV5DigestBytes];
};

struct MigrationLifecycleRootIdentity {
    MigrationAuthorityRecord authority;
    uint8_t authority_image_sha256[kV5DigestBytes];
};

enum class MigrationAuthorityCommitState : uint8_t {
    Prepared = 1,
    Completed = 2,
};

// PREPARED contains the complete next authority image.  Once PREPARED has
// exact readback, recovery always rolls forward.  COMPLETED makes subsequent
// target corruption authoritative and fail-closed rather than auto-repairing
// it as though it were an interrupted operation.
struct MigrationAuthorityCommitRecord {
    uint64_t journal_generation;
    MigrationAuthorityCommitState state;
    uint8_t target_slot;
    bool previous_present;
    uint8_t previous_slot;
    MigrationPhase previous_phase;
    MigrationPhase next_phase;
    uint64_t previous_record_generation;
    uint64_t next_record_generation;
    uint8_t previous_image_sha256[kV5DigestBytes];
    uint8_t next_image_sha256[kV5DigestBytes];
    uint8_t next_authority_image[kMigrationAuthorityRecordBytes];
};

enum class MigrationAuthorityStatus : uint8_t {
    Ok = 0,
    Empty,
    InvalidArgument,
    TooShort,
    BadMagic,
    UnsupportedSchema,
    LengthMismatch,
    CrcMismatch,
    InvalidField,
    ResourceLimit,
    GenerationExhausted,
    IoFailure,
    ReadbackFailure,
    HashFailure,
    DivergentSlots,
    IllegalTransition,
    CapsuleMismatch,
    SourceMismatch,
    EvidenceMismatch,
    LifecycleFailure,
    CommitJournalMismatch,
    RecoveryPending,
    NotLoaded,
    Quarantined,
};

enum class MigrationBootMode : uint8_t {
    LegacyV4 = 0,
    V5Maintenance,
    V5Active,
    Quarantined,
};

struct MigrationBootPolicy {
    MigrationBootMode mode;
    bool legacy_fallback_allowed;
    bool feature_activation_allowed;
};

class MigrationAuthorityBlobStore {
public:
    virtual ~MigrationAuthorityBlobStore() {}
    virtual bool readAuthoritySlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) = 0;
    virtual bool writeAuthoritySlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) = 0;
};

class MigrationAuthorityCommitJournal {
public:
    virtual ~MigrationAuthorityCommitJournal() {}
    virtual bool readCommitSlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) = 0;
    virtual bool writeCommitSlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) = 0;
};

enum class MigrationEvidencePurpose : uint8_t {
    CompatibilityBridge = 1,
    CompatibilityReceipt = 2,
    ParkedRescueReceipt = 3,
    EnterRescueMaintenance = 4,
    RescueMaintenanceReceipt = 5,
    OperationalInstall = 6,
    ActiveOperationalCutover = 7,
    CurrentRescueImage = 8,
    ReceiptReset = 9,
    RescueRecoveryReceipt = 10,
    RescueReturnRecoveryReceipt = 11,
    ArmRescueRecovery = 12,
    CompatibilityRollbackBridge = 13,
};

enum class MigrationReceiptKind : uint8_t {
    Primary = 1,
    ParkedRescue = 2,
    Maintenance = 3,
    Recovery = 4,
};

enum class MigrationPristineMutationPurpose : uint8_t {
    Normal = 1,
    RecoverFirstCompatibilityWrite = 2,
    RecoverFirstRollbackWrite = 3,
};

// A normal Legacy authority never grants a generic "may mutate" bit.  The
// compatibility installer must obtain a fresh, one-shot admission for each
// side effect: opening the image writer and, after a new authority/lifecycle/
// journal observation, publishing the verified OTA journal transaction.
enum class MigrationLegacyMutationAction : uint8_t {
    BeginFlash = 1,
    PublishJournal = 2,
};

// Exact logical-NONE C2a journal view bound into a Legacy mutation permit.
// `persisted == false` means both typed journal slots were freshly observed
// absent and generation/encoded_length are zero; `image_sha256` then covers a
// fixed empty-media domain marker.  Otherwise it covers the exact selected
// encoded image and `active_slot` names its physical slot.  This value is
// evidence metadata only; it cannot authorize a mutation by itself.
struct MigrationLegacyJournalIdentity {
    uint16_t schema_version;
    uint64_t generation;
    OtaJournalPhase phase;
    bool persisted;
    OtaJournalStorageSlot active_slot;
    uint16_t encoded_length;
    uint8_t image_sha256[kV5DigestBytes];
};

// Signed-firmware/platform trust boundary.  These callbacks are not remote
// inputs.  Production must bind an exact live CONFIRMED receipt to the exact
// rescue tuple during receipt/rescue transitions, and must independently
// flash-read/verify the current rescue image at runtime.  Durable authenticity
// still depends on qualified Secure Boot, encrypted NVS, flash encryption and
// device-lifecycle controls; this codec does not invent a hardware MAC key.
class MigrationEvidenceVerifier {
public:
    virtual ~MigrationEvidenceVerifier() {}
    // The callback must match the complete value-bearing authority tuple to
    // typed platform observations.  In particular ParkedRescueReceipt binds
    // source compatibility running+boot, inactive rescue VALID, full rescue
    // image/capability, protected source root, transaction kind and receipt;
    // ActiveOperationalCutover additionally binds a consumed maintenance
    // intent, rescue-running source -> primary target confirmation, and a
    // fresh full readback of the now-inactive rescue image.
    virtual bool verifyMigrationEvidence(
        MigrationEvidencePurpose purpose,
        MigrationReceiptKind receipt_kind,
        const MigrationAuthorityRecord &expected
    ) = 0;

    // Operational-install freshness is value-bearing.  The final platform
    // verifier obtains these values from the authenticated rescue transport
    // and current boot session; authority rejects zero/replayed values and
    // seals them into the one-shot rescue-session admission.
    struct OperationalInstallFreshness {
        // Exact successfully consumed pre-TLS authority serial.  This serial
        // belongs to a distinct family from the installer admission serial.
        uint64_t pre_tls_admission_serial;
        uint64_t boot_session_nonce;
        uint64_t observation_sequence;
        uint64_t credential_epoch;
        uint64_t credential_generation;
        uint32_t credential_key_id;
        uint8_t controller_credential_id[16];
        uint8_t controller_token_verifier[kV5DigestBytes];
        uint8_t session_nonce[kV5DigestBytes];
        uint8_t tls_transcript_sha256[kV5DigestBytes];
        uint8_t challenge_sha256[kV5DigestBytes];
        uint8_t running_rescue_sha256[kV5DigestBytes];
        OtaImageCapabilityBinding running_rescue_capability;
        MigrationOperationalTargetIdentity authorized_target;
        uint64_t hardware_observation_sequence;
        uint32_t hardware_hardening_flags;
        // SHA-256 over the platform's canonical flash-ID/eFuse/security-
        // register readback tuple for this boot.  It is not a software MAC;
        // authenticity still depends on qualified Secure Boot and encrypted
        // protected storage.
        uint8_t hardware_identity_sha256[kV5DigestBytes];
    };
    virtual bool attestOperationalInstallFreshness(
        const MigrationAuthorityRecord &expected,
        OperationalInstallFreshness &freshness
    ) = 0;

    // Pre-TLS role-2 admission is a separate authority family from the
    // installer-time OperationalInstall permit above.  The production
    // implementation obtains every field below from one local observation:
    // the final HardwareSecurityStatus, full live partition readback and
    // compiled role-2 descriptor, protected credential/OTA identities, and
    // the immutable release-generated product-CA SPKI binding.  Remote TLS,
    // HTTP, mDNS, or manifest fields may never be copied into this structure.
    struct RescueOtaPreTlsFreshness {
        uint64_t boot_session_nonce;
        uint64_t observation_sequence;
        uint64_t credential_epoch;
        uint64_t credential_generation;
        uint32_t credential_key_id;
        uint8_t controller_credential_id[16];
        uint8_t controller_token_verifier[kV5DigestBytes];
        uint64_t hardware_observation_sequence;
        uint64_t board_epoch;
        uint8_t board_id[16];
        MigrationRescueIdentity running_rescue;
        OtaImageCapabilityBinding running_rescue_capability;
        MigrationRescueIdentity primary_partition;
        MigrationOperationalTargetIdentity authorized_target;
        uint64_t maintenance_intent_generation;
        uint32_t hardware_hardening_flags;
        uint8_t hardware_identity_sha256[kV5DigestBytes];
        bool running_from_rescue;
        bool compiled_role2_descriptor_verified;
        bool hardware_security_production_authorization_allowed;
        // The verifier must cryptographically validate the local board leaf
        // against immutable compiled CA SPKI DER/raw public-key bytes and
        // then enforce exactly one board-ID URI SAN.  Digest comparison by
        // itself is not sufficient for either boolean.
        bool product_ca_path_verified_against_compiled_anchor;
        bool single_board_uri_san_verified;
        // notBefore/notAfter is deliberately not claimed here: role-2 has no
        // rollback-resistant trusted clock.  The controller must enforce
        // validity in its TLS policy before sending any credential material.
        bool stored_sta_profile_present;
        bool stored_sta_associated;
        uint32_t active_normal_services;
        uint8_t discovery_scope_hash[kV5DigestBytes];
        uint8_t product_ca_spki_digest[kV5DigestBytes];
        uint8_t tls_uri_san_digest[kV5DigestBytes];
        uint8_t ota_public_key_digest[kV5DigestBytes];
    };
    virtual bool attestRescueOtaPreTlsFreshness(
        const MigrationAuthorityRecord &expected,
        RescueOtaPreTlsFreshness &freshness
    ) {
        (void)expected;
        freshness = {};
        return false;
    }

    // Reconstructs a fresh complete RescueParked terminal observation from
    // local boot/partition/protected-root evidence after the physical OTA
    // journal has already advanced to logical NONE.  The receipt never leaves
    // AtomicMigrationAuthorityStore: authority must match it to the exact
    // accepted receipt identity before sealing a volatile continuation.
    virtual bool attestAcceptedParkedRescueContinuation(
        const MigrationAuthorityRecord &expected,
        OtaTerminalReceipt &fresh_receipt
    ) {
        (void)expected;
        fresh_receipt = {};
        return false;
    }

#if defined(RANGELINK_PHASE2_C2B_STANDALONE) || \
    defined(RANGELINK_PHASE2_C3_STANDALONE) || \
    defined(RANGELINK_NATIVE_TESTING)
protected:
    MigrationEvidenceVerifier() = default;
#else
private:
    MigrationEvidenceVerifier() = default;
    friend class EspMigrationEvidenceVerifier;
    friend class ProductionRole1CutoverParkingEvidenceSource;
    friend class ProductionRescueOtaPreTlsEvidenceVerifier;
    friend class ProductionRescueOperationalInstallEvidenceVerifier;
#endif
};

enum class MigrationLifecycleState : uint8_t {
    PristineCompatibilityBootstrap = 0,
    LegacyPermitted = 1,
    LegacyForbidden = 2,
};

class MigrationLifecycleVerifier {
public:
    virtual ~MigrationLifecycleVerifier() {}
    virtual bool attestMigrationLifecycle(
        const MigrationLifecycleRootIdentity &expected,
        MigrationLifecycleState &state
    ) = 0;
    // Narrow reboot-recovery attestation for the intermediate mismatch after
    // the RescueVerified authority successor is durable but before the typed
    // lifecycle source publication completes.  The production latch matches
    // a freshly loaded authority root plus the exact frozen->merged lineage;
    // normal boot still requires the ordinary exact-root attestation after
    // lifecycle catch-up. Other verifiers fail closed by default.
    virtual bool attestRescueVerifiedReplayFloorCatchUp(
        const MigrationLifecycleRootIdentity &expected_current,
        const V5LegacySourceIdentity &frozen_source,
        const V5LegacySourceIdentity &merged_source,
        MigrationLifecycleState &state
    ) {
        (void)expected_current;
        (void)frozen_source;
        (void)merged_source;
        state = MigrationLifecycleState::PristineCompatibilityBootstrap;
        return false;
    }
    // Consumes a coordinator-minted, value-bearing permit and makes the
    // lifecycle's retained source lineage equal to the already durable
    // RescueVerified replay-floor successor.  The default is fail-closed;
    // only the production atomic lifecycle store implements the write.
    virtual bool recoverOrCommitRescueVerifiedReplayFloorCatchUp(
        Role1ReplayFloorLifecycleCatchUpPermit &permit,
        MigrationLifecycleState &state
    ) {
        (void)permit;
        state = MigrationLifecycleState::PristineCompatibilityBootstrap;
        return false;
    }
    // The final platform implementation must bind this to its durable device
    // lifecycle, not infer Pristine from two absent NVS values alone.
    virtual bool attestPristineCompatibilityLifecycle(
        const uint8_t expected_board_id[16]
    ) = 0;
    // Fresh value-bearing preflight for a normal compatibility-image OTA
    // mutation.  The production latch/boot adapter must exact-match the
    // authority root, one-way lifecycle state, current boot session, action,
    // and physical logical-NONE journal observation.  Implementations may not
    // infer approval from absent lifecycle media.
    virtual bool attestLegacyMutationAdmission(
        const MigrationLifecycleRootIdentity &expected_root,
        MigrationLegacyMutationAction expected_action,
        uint64_t expected_boot_session_nonce,
        uint64_t expected_observation_sequence,
        const MigrationLegacyJournalIdentity &expected_journal
    ) = 0;

#if defined(RANGELINK_PHASE2_C2B_STANDALONE) || \
    defined(RANGELINK_PHASE2_C3_STANDALONE) || \
    defined(RANGELINK_NATIVE_TESTING)
protected:
    MigrationLifecycleVerifier() = default;
#else
private:
    MigrationLifecycleVerifier() = default;
    friend class AtomicMigrationLifecycleLatch;
#endif
};

// Durable two-step lifecycle side of the authority-owned compatibility
// bootstrap.  `stage` must be idempotent only for the same exact pending
// identity; it rejects copies/replays after completion and all mismatched
// board/source/image contexts.  `complete` atomically promotes that pending
// identity to LegacyPermitted after the exact generation-1 Legacy authority
// root and mirrored COMPLETED journal are durable.  A cut between the calls is
// recovered by calling AtomicMigrationAuthorityStore::bootstrapLegacy again.
class MigrationBootstrapCoordinator {
public:
    virtual ~MigrationBootstrapCoordinator() {}
    // Consumes the authority-side pristine admission.  For an Empty
    // authority this is the *only* allowed Empty->Pristine path: the concrete
    // platform coordinator must durably stage/re-read the exact full bridge
    // identity, action, first-write recovery tuple and current boot
    // observation.  Empty lifecycle media alone is never evidence.  For a
    // generation-1 Legacy retry, `existing_root` binds the exact already
    // committed authority root.  The operation is idempotent only for this
    // complete tuple.
    virtual bool consumePristineCompatibilityMutationAdmission(
        const LegacyOtaBridgeIdentity &identity,
        LegacyOtaBridgeAction action,
        MigrationPristineMutationPurpose purpose,
        LegacyOtaBridgeDurableStageStatus first_write_status,
        uint8_t torn_slot,
        uint64_t store_observation_serial,
        uint64_t boot_session_nonce,
        uint64_t observation_sequence,
        uint64_t bridge_action_issuer_serial,
        uint64_t authority_observation_serial,
        const MigrationLifecycleRootIdentity *existing_root
    ) = 0;
    virtual bool stagePristineCompatibilityBootstrap(
        const MigrationBootstrapIdentity &expected
    ) = 0;
    virtual bool completeCompatibilityBootstrap(
        const MigrationBootstrapIdentity &expected,
        const MigrationLifecycleRootIdentity &root
    ) = 0;
    // Called only after the exact authority root, mirrored COMPLETED commit
    // journal, and promoted lifecycle latch have all been read back.  It moves
    // the bridge/rollback provenance to a historical Consumed state.  A cut
    // before this succeeds is retried idempotently; Consumed can never mint a
    // new bootstrap or be revalidated against a later legitimate root.
    virtual bool consumeCompletedCompatibilityBootstrap(
        const MigrationBootstrapIdentity &expected,
        const MigrationLifecycleRootIdentity &root
    ) = 0;

#if defined(RANGELINK_PHASE2_C2B_STANDALONE) || \
    defined(RANGELINK_PHASE2_C3_STANDALONE) || \
    defined(RANGELINK_NATIVE_TESTING)
protected:
    MigrationBootstrapCoordinator() = default;
#else
private:
    MigrationBootstrapCoordinator() = default;
    friend class EspLegacyOtaBridgePlatform;
#endif
};

class MigrationLifecycleAttestation {
public:
    MigrationLifecycleAttestation();
    ~MigrationLifecycleAttestation();
    MigrationLifecycleAttestation(
        const MigrationLifecycleAttestation &
    ) = delete;
    MigrationLifecycleAttestation &operator=(
        const MigrationLifecycleAttestation &
    ) = delete;
    MigrationLifecycleAttestation(MigrationLifecycleAttestation &&) = delete;
    MigrationLifecycleAttestation &operator=(
        MigrationLifecycleAttestation &&
    ) = delete;
    bool valid() const;
    MigrationLifecycleState state() const;

private:
    void clear();

    bool valid_;
    class AtomicMigrationAuthorityStore *issuer_;
    MigrationLifecycleVerifier *verifier_;
    uint64_t observation_serial_;
    uint64_t record_generation_;
    uint8_t authority_image_sha256_[kV5DigestBytes];
    MigrationLifecycleState state_;

    friend class AtomicMigrationAuthorityStore;
};

class MigrationLegacyMutationPermit {
public:
    MigrationLegacyMutationPermit();
    ~MigrationLegacyMutationPermit();
    MigrationLegacyMutationPermit(
        const MigrationLegacyMutationPermit &
    ) = delete;
    MigrationLegacyMutationPermit &operator=(
        const MigrationLegacyMutationPermit &
    ) = delete;
    MigrationLegacyMutationPermit(MigrationLegacyMutationPermit &&) = delete;
    MigrationLegacyMutationPermit &operator=(
        MigrationLegacyMutationPermit &&
    ) = delete;
    bool valid() const;

private:
    void clear();
    bool valid_;
    class AtomicMigrationAuthorityStore *issuer_;
    uint64_t issuer_serial_;
    uint64_t observation_serial_;
    MigrationLifecycleVerifier *lifecycle_verifier_;
    AtomicOtaJournalStore *journal_issuer_;
    OtaJournalBlobStore *journal_store_;
    MigrationLegacyMutationAction action_;
    uint64_t boot_session_nonce_;
    uint64_t journal_observation_sequence_;
    MigrationLegacyJournalIdentity journal_identity_;
    MigrationLifecycleRootIdentity root_;

    friend class AtomicMigrationAuthorityStore;
};

class MigrationLifecycleForbidPermit {
public:
    MigrationLifecycleForbidPermit();
    ~MigrationLifecycleForbidPermit();
    MigrationLifecycleForbidPermit(
        const MigrationLifecycleForbidPermit &
    ) = delete;
    MigrationLifecycleForbidPermit &operator=(
        const MigrationLifecycleForbidPermit &
    ) = delete;
    MigrationLifecycleForbidPermit(
        MigrationLifecycleForbidPermit &&
    ) = delete;
    MigrationLifecycleForbidPermit &operator=(
        MigrationLifecycleForbidPermit &&
    ) = delete;
    bool valid() const;

private:
    void clear();
    bool valid_;
    class AtomicMigrationAuthorityStore *issuer_;
    uint64_t issuer_serial_;
    uint64_t observation_serial_;
    MigrationLifecycleRootIdentity root_;

    friend class AtomicMigrationAuthorityStore;
    friend class AtomicMigrationLifecycleLatch;
};

// One-shot authority for exactly one baseline journal-less compatibility
// mutation while the migration authority is still explicitly pristine.  It
// is never interchangeable with a Legacy-phase permit: the action proof,
// current boot observation, board/root/floor identity, pristine lifecycle,
// and exact Empty-or-idempotent-bootstrap authority view are all bound here.
class MigrationPristineCompatibilityBootstrapPermit {
public:
    MigrationPristineCompatibilityBootstrapPermit();
    ~MigrationPristineCompatibilityBootstrapPermit();
    MigrationPristineCompatibilityBootstrapPermit(
        const MigrationPristineCompatibilityBootstrapPermit &
    ) = delete;
    MigrationPristineCompatibilityBootstrapPermit &operator=(
        const MigrationPristineCompatibilityBootstrapPermit &
    ) = delete;
    MigrationPristineCompatibilityBootstrapPermit(
        MigrationPristineCompatibilityBootstrapPermit &&
    ) = delete;
    MigrationPristineCompatibilityBootstrapPermit &operator=(
        MigrationPristineCompatibilityBootstrapPermit &&
    ) = delete;
    bool valid() const;

private:
    void clear();

    bool valid_;
    class AtomicMigrationAuthorityStore *issuer_;
    uint64_t issuer_serial_;
    MigrationBootstrapCoordinator *coordinator_;
    uint64_t authority_observation_serial_;
    bool authority_root_present_;
    uint64_t authority_record_generation_;
    uint8_t authority_image_sha256_[kV5DigestBytes];
    MigrationPristineMutationPurpose purpose_;
    LegacyOtaBridgeAction action_;
    uint64_t bridge_action_issuer_serial_;
    LegacyOtaBridgeDurableStageStatus first_write_status_;
    uint8_t torn_slot_;
    uint64_t store_observation_serial_;
    uint64_t boot_session_nonce_;
    uint64_t observation_sequence_;
    uint64_t board_epoch_;
    uint8_t board_id_[16];
    uint64_t source_state_generation_;
    uint8_t source_state_digest_[kV5DigestBytes];
    uint64_t target_state_generation_;
    uint8_t target_state_digest_[kV5DigestBytes];
    uint64_t rollback_state_generation_;
    uint8_t rollback_state_digest_[kV5DigestBytes];
    uint32_t observed_hardware_secure_floor_;
    uint8_t bridge_identity_canonical_[
        kMigrationLegacyBridgeCanonicalBytes];
    uint8_t bridge_receipt_digest_[kV5DigestBytes];

    friend class AtomicMigrationAuthorityStore;
};

class MigrationRuntimeEvidence {
public:
    MigrationRuntimeEvidence();
    ~MigrationRuntimeEvidence();
    MigrationRuntimeEvidence(const MigrationRuntimeEvidence &) = delete;
    MigrationRuntimeEvidence &operator=(
        const MigrationRuntimeEvidence &
    ) = delete;
    MigrationRuntimeEvidence(MigrationRuntimeEvidence &&) = delete;
    MigrationRuntimeEvidence &operator=(MigrationRuntimeEvidence &&) = delete;
    bool valid() const;

private:
    void clear();

    bool valid_;
    class AtomicMigrationAuthorityStore *issuer_;
    MigrationEvidenceVerifier *verifier_;
    uint64_t observation_serial_;
    uint64_t record_generation_;
    uint8_t authority_image_sha256_[kV5DigestBytes];
    AtomicV5CapsuleStore *capsule_issuer_;
    V5CapsuleBlobStore *capsule_store_;
    V5CapsuleReference capsule_;
    MigrationRescueIdentity rescue_;

    friend class AtomicMigrationAuthorityStore;
};

// One-shot acknowledgement that an exact value-bearing OTA receipt is
// durably captured by the authority root and its mirrored COMPLETED commit
// record.  The OTA journal reset adapter must consume this object immediately
// before resetting the same exact receipt.  It is not a general approval bit.
class MigrationReceiptResetAcknowledgement {
public:
    MigrationReceiptResetAcknowledgement();
    ~MigrationReceiptResetAcknowledgement();
    MigrationReceiptResetAcknowledgement(
        const MigrationReceiptResetAcknowledgement &
    ) = delete;
    MigrationReceiptResetAcknowledgement &operator=(
        const MigrationReceiptResetAcknowledgement &
    ) = delete;
    MigrationReceiptResetAcknowledgement(
        MigrationReceiptResetAcknowledgement &&
    ) = delete;
    MigrationReceiptResetAcknowledgement &operator=(
        MigrationReceiptResetAcknowledgement &&
    ) = delete;
    bool valid() const;

private:
    void clear();

    bool valid_;
    class AtomicMigrationAuthorityStore *issuer_;
    uint64_t issuer_serial_;
    MigrationEvidenceVerifier *verifier_;
    uint64_t observation_serial_;
    uint64_t record_generation_;
    uint8_t authority_image_sha256_[kV5DigestBytes];
    MigrationReceiptKind receipt_kind_;
    MigrationOtaJournalIdentity receipt_;

    friend class AtomicMigrationAuthorityStore;
};

// One-shot authority to enter the already parked rescue in maintenance-only
// mode.  It is issued only from CUTOVER_ARMED after fresh capsule, authority,
// lifecycle, and inactive-rescue verification, and is consumed by the
// dedicated platform begin path.  Generic OTA begin paths must not accept it.
class MigrationRescueMaintenancePermit {
public:
    MigrationRescueMaintenancePermit();
    ~MigrationRescueMaintenancePermit();
    MigrationRescueMaintenancePermit(
        const MigrationRescueMaintenancePermit &
    ) = delete;
    MigrationRescueMaintenancePermit &operator=(
        const MigrationRescueMaintenancePermit &
    ) = delete;
    MigrationRescueMaintenancePermit(
        MigrationRescueMaintenancePermit &&
    ) = delete;
    MigrationRescueMaintenancePermit &operator=(
        MigrationRescueMaintenancePermit &&
    ) = delete;
    bool valid() const;

private:
    void clear();

    bool valid_;
    class AtomicMigrationAuthorityStore *issuer_;
    uint64_t issuer_serial_;
    MigrationEvidenceVerifier *evidence_verifier_;
    MigrationLifecycleVerifier *lifecycle_verifier_;
    uint64_t observation_serial_;
    uint64_t record_generation_;
    uint8_t authority_image_sha256_[kV5DigestBytes];
    MigrationOtaJournalIdentity parked_receipt_;
    MigrationRescueIdentity rescue_;
    MigrationMaintenanceIntentIdentity intent_;

    friend class AtomicMigrationAuthorityStore;
};

// Final one-shot authority for exactly one platform boot-selection handoff.
// It is minted only after the EnterParkedRescue transaction is physically
// read back at ImageVerified and a fresh MigrationRescueMaintenancePermit is
// issued and consumed.  It contains no public take method and is invalidated
// by any authority reload/reboot.
class MigrationRescueMaintenanceBootSelectionCapability final {
public:
    MigrationRescueMaintenanceBootSelectionCapability();
    ~MigrationRescueMaintenanceBootSelectionCapability();
    MigrationRescueMaintenanceBootSelectionCapability(
        const MigrationRescueMaintenanceBootSelectionCapability &) = delete;
    MigrationRescueMaintenanceBootSelectionCapability &operator=(
        const MigrationRescueMaintenanceBootSelectionCapability &) = delete;
    MigrationRescueMaintenanceBootSelectionCapability(
        MigrationRescueMaintenanceBootSelectionCapability &&) = delete;
    MigrationRescueMaintenanceBootSelectionCapability &operator=(
        MigrationRescueMaintenanceBootSelectionCapability &&) = delete;
    bool valid() const;

private:
    void clear();

    bool valid_;
    class AtomicMigrationAuthorityStore *issuer_;
    uint64_t issuer_serial_;
    uint64_t authority_observation_serial_;
    uint64_t authority_record_generation_;
    uint8_t authority_image_sha256_[kV5DigestBytes];
    class MigrationEvidenceVerifier *evidence_verifier_;
    class MigrationLifecycleVerifier *lifecycle_verifier_;
    uint64_t board_epoch_;
    uint8_t board_id_[16];
    OtaPartitionIdentity rescue_partition_;
    uint32_t rescue_image_length_;
    uint8_t rescue_image_sha256_[kV5DigestBytes];
    class AtomicOtaJournalStore *journal_issuer_;
    class OtaJournalBlobStore *journal_store_;
    uint64_t journal_observation_serial_;
    OtaJournalPhase ota_journal_phase_;
    uint64_t ota_journal_generation_;
    uint8_t ota_transaction_digest_[kV5DigestBytes];
    uint64_t maintenance_intent_generation_;
    uint8_t maintenance_intent_digest_[kV5DigestBytes];
    uint8_t *workspace_;
    size_t workspace_capacity_;

    friend class AtomicMigrationAuthorityStore;
    friend class Role1RescueMaintenanceBootSelector;
};

// One-shot authority for the rescue-running dedicated installer to write a
// v5 operational image into the primary slot.  It is available only after an
// exact RescueMaintenance terminal receipt has itself been committed to the
// authority root; generic OTA begin paths must reject this capability.
class MigrationOperationalInstallPermit {
public:
    MigrationOperationalInstallPermit();
    ~MigrationOperationalInstallPermit();
    MigrationOperationalInstallPermit(
        const MigrationOperationalInstallPermit &
    ) = delete;
    MigrationOperationalInstallPermit &operator=(
        const MigrationOperationalInstallPermit &
    ) = delete;
    MigrationOperationalInstallPermit(
        MigrationOperationalInstallPermit &&
    ) = delete;
    MigrationOperationalInstallPermit &operator=(
        MigrationOperationalInstallPermit &&
    ) = delete;
    bool valid() const;

private:
    void clear();

    bool valid_;
    class AtomicMigrationAuthorityStore *issuer_;
    uint64_t issuer_serial_;
    MigrationEvidenceVerifier *evidence_verifier_;
    MigrationLifecycleVerifier *lifecycle_verifier_;
    uint64_t observation_serial_;
    uint64_t record_generation_;
    uint8_t authority_image_sha256_[kV5DigestBytes];
    MigrationReceiptKind predecessor_kind_;
    MigrationOtaJournalIdentity maintenance_receipt_;
    MigrationRescueIdentity rescue_;
    MigrationRescueIdentity target_primary_partition_;
    MigrationMaintenanceIntentIdentity intent_;

    friend class AtomicMigrationAuthorityStore;
};

// Exact claims transferred from migration authority to the dedicated rescue
// OTA session.  These values are data, never authority by themselves; only a
// valid opaque MigrationRescueOtaSessionAdmission can authorize their use.
struct MigrationRescueOtaSessionClaims {
    uint64_t authority_observation_serial;
    uint64_t authority_record_generation;
    uint8_t authority_image_sha256[kV5DigestBytes];
    uint64_t board_epoch;
    uint8_t board_id[16];
    uint8_t product_id[16];
    MigrationReceiptKind predecessor_kind;
    MigrationOtaJournalIdentity predecessor_receipt;
    MigrationMaintenanceIntentIdentity maintenance_intent;
    V5LegacySourceIdentity frozen_legacy_source;
    MigrationRescueIdentity running_rescue;
    MigrationRescueIdentity primary_partition;
    MigrationOperationalTargetIdentity authorized_target;
    MigrationSecureFloorIdentity secure_floor;
    MigrationLifecycleState lifecycle_state;
    MigrationEvidenceVerifier::OperationalInstallFreshness freshness;
};

// Non-copyable, non-movable handoff consumed only inside
// ProductionRescueOtaInstaller::begin immediately before the exact journal
// begin and esp_ota_begin.  No caller-visible bool is a durable substitute.
class MigrationRescueOtaSessionAdmission {
public:
    MigrationRescueOtaSessionAdmission();
    ~MigrationRescueOtaSessionAdmission();
    MigrationRescueOtaSessionAdmission(
        const MigrationRescueOtaSessionAdmission &
    ) = delete;
    MigrationRescueOtaSessionAdmission &operator=(
        const MigrationRescueOtaSessionAdmission &
    ) = delete;
    MigrationRescueOtaSessionAdmission(
        MigrationRescueOtaSessionAdmission &&
    ) = delete;
    MigrationRescueOtaSessionAdmission &operator=(
        MigrationRescueOtaSessionAdmission &&
    ) = delete;
    bool valid() const;

#if defined(RANGELINK_PHASE2_C2B_STANDALONE) || \
    defined(RANGELINK_PHASE2_C3_STANDALONE) || \
    defined(RANGELINK_NATIVE_TESTING)
    const MigrationRescueOtaSessionClaims &claimsForTesting() const;
#endif

private:
    void clear();

    bool valid_;
    class AtomicMigrationAuthorityStore *issuer_;
    uint64_t issuer_serial_;
    MigrationEvidenceVerifier *evidence_verifier_;
    MigrationLifecycleVerifier *lifecycle_verifier_;
    MigrationRescueOtaSessionClaims claims_;

    friend class AtomicMigrationAuthorityStore;
    friend class ProductionRescueOtaInstaller;
};

MigrationAuthorityStatus encodeMigrationAuthority(
    const MigrationAuthorityRecord &record,
    uint8_t *output,
    size_t capacity,
    size_t &output_length
);

MigrationAuthorityStatus decodeMigrationAuthority(
    const uint8_t *input,
    size_t length,
    MigrationAuthorityRecord &record
);

MigrationAuthorityStatus encodeMigrationAuthorityCommit(
    const MigrationAuthorityCommitRecord &record,
    uint8_t *output,
    size_t capacity,
    size_t &output_length
);

MigrationAuthorityStatus decodeMigrationAuthorityCommit(
    const uint8_t *input,
    size_t length,
    MigrationAuthorityCommitRecord &record
);

MigrationAuthorityStatus validateMigrationTransition(
    const MigrationAuthorityRecord &current,
    const MigrationAuthorityRecord &next
);

MigrationAuthorityStatus calculateMigrationOperationalTargetAuthorization(
    const MigrationOperationalTargetIdentity &target,
    uint8_t output[kV5DigestBytes]
);

// Pure, deterministic mapping from a complete C2a terminal receipt to the
// only authority successor it is allowed to publish.  If the same complete
// receipt is already represented by `current`, `next` is an exact copy of
// `current`, making ambiguous-success recovery idempotent.  Callers never
// assemble a receipt-bearing authority root themselves.
MigrationAuthorityStatus buildMigrationAuthorityReceiptSuccessor(
    const MigrationAuthorityRecord &current,
    const OtaTerminalReceipt &receipt,
    MigrationAuthorityRecord &next
);

MigrationAuthorityStatus validateAuthorityCapsuleBinding(
    const MigrationAuthorityRecord &authority,
    const V5CapsuleMetadata &capsule,
    uint8_t capsule_slot
);

// Narrow Phase-2 role-2 root contract.  This is intentionally stricter than
// generic v5 capsule validity: before a v5 writer exists, the capsule payload
// must be the exact frozen schema-v4 source.  Only CUTOVER_ARMED plus the
// irreversible LegacyForbidden latch may ignore an absent/corrupt v4 store.
MigrationAuthorityStatus validatePhase2V5MaintenanceRoot(
    const MigrationAuthorityRecord &authority,
    MigrationLifecycleState lifecycle_state,
    const V5CapsuleMetadata &capsule,
    uint8_t capsule_slot,
    const PersistentState &decoded_state
);

bool migrationPhaseForbidsLegacyFallback(MigrationPhase phase);
// Return-to-source recovery is already rescue-running and therefore forbids
// legacy fallback even though its durable root is still RESCUE_VERIFIED.
bool migrationAuthorityForbidsLegacyFallback(
    const MigrationAuthorityRecord &authority
);

// The role-2 boot executable has two deliberately disjoint protected-root
// readers during Phase 2.  Pre-cutover verification/return recovery still
// observes the exact v4 A/B root, while an irreversible cutover observes only
// the authority-referenced v5 capsule.  Unavailable means that the supplied
// policy/authority/lifecycle tuple is not a production role-2 boot mode.
enum class Phase2Role2ProtectedRoot : uint8_t {
    Unavailable = 0,
    LegacyV4,
    V5CapsuleReadOnly,
};

Phase2Role2ProtectedRoot selectPhase2Role2ProtectedRoot(
    const MigrationAuthorityRecord &authority,
    MigrationLifecycleState lifecycle_state,
    const MigrationBootPolicy &policy,
    bool legacy_root_available
);

// Role-2 may observe a legacy v4 root only to complete deterministic OTA
// reconciliation.  Starting the rescue maintenance network is a separate,
// narrower privilege and requires the irreversible v5 protected root.
bool phase2Role2MayStartRescueService(
    Phase2Role2ProtectedRoot protected_root
);

#if defined(RANGELINK_NATIVE_TESTING)
struct MigrationAuthorityWorkingSetAllocationTestSnapshot {
    size_t allocation_attempts;
    size_t successful_allocations;
    size_t releases;
    size_t live_allocations;
    size_t last_allocation_size;
    size_t last_allocation_alignment;
    bool all_releases_zeroized;
};
#endif

class AtomicMigrationAuthorityStore {
public:
    AtomicMigrationAuthorityStore();
    ~AtomicMigrationAuthorityStore() = default;
    AtomicMigrationAuthorityStore(
        const AtomicMigrationAuthorityStore &) = delete;
    AtomicMigrationAuthorityStore &operator=(
        const AtomicMigrationAuthorityStore &) = delete;
    AtomicMigrationAuthorityStore(AtomicMigrationAuthorityStore &&) = delete;
    AtomicMigrationAuthorityStore &operator=(
        AtomicMigrationAuthorityStore &&) = delete;

#if defined(RANGELINK_PHASE2_C2B_STANDALONE) || \
    defined(RANGELINK_PHASE2_C3_STANDALONE) || \
    defined(RANGELINK_NATIVE_TESTING)
    static void setWorkingSetAllocationFailureForTesting(bool fail);
    static void setWorkingSetSecondAllocationFailureForTesting(bool fail);
    bool workingSetAvailableForTesting() const;
    bool acquireWorkingSetForTesting();
    void releaseWorkingSetForTesting();
    static size_t workingSetPoolCapacityForTesting();
    static size_t workingSetPoolLeasedForTesting();
    static size_t workingSetBytesForTesting();
    static size_t workingSetAlignmentForTesting();
    static bool workingSetPoolScrubbedForTesting();
    int workingSetSlotForTesting() const;
    void dirtyWorkingSetForTesting(uint8_t value);
    void resetForTesting();
#if defined(RANGELINK_NATIVE_TESTING)
    static void resetWorkingSetAllocationTesting();
    static MigrationAuthorityWorkingSetAllocationTestSnapshot
    workingSetAllocationSnapshotForTesting();
#endif
#endif

    MigrationAuthorityStatus load(
        MigrationAuthorityBlobStore &store,
        MigrationAuthorityCommitJournal &journal,
        uint8_t *workspace,
        size_t workspace_capacity,
        MigrationAuthorityRecord &record,
        MigrationAuthorityMetadata &metadata
    );

    // Read-only pre-mutation classification. This never completes a PREPARED
    // write-ahead record, repairs a journal peer, or changes this authority
    // object's observation/capability state. Ok requires two exact COMPLETED
    // journal peers and their exact selected authority root; every repairable
    // power-cut state is reported as RecoveryPending for an explicitly
    // authorized maintenance path to resolve before services are armed.
    MigrationAuthorityStatus inspectReadOnly(
        MigrationAuthorityBlobStore &store,
        MigrationAuthorityCommitJournal &journal,
        uint8_t *workspace,
        size_t workspace_capacity,
        MigrationAuthorityRecord &record,
        MigrationAuthorityMetadata &metadata
    );

    MigrationAuthorityStatus commit(
        MigrationAuthorityBlobStore &store,
        MigrationAuthorityCommitJournal &journal,
        const MigrationAuthorityRecord &next,
        V5LoadedCapsuleEvidence *bound_capsule,
        const uint8_t *cutover_legacy_image,
        size_t cutover_legacy_length,
        MigrationEvidenceVerifier *evidence_verifier,
        uint8_t *workspace,
        size_t workspace_capacity,
        MigrationAuthorityMetadata &metadata
    );

    MigrationAuthorityStatus bootstrapLegacy(
        MigrationAuthorityBlobStore &store,
        MigrationAuthorityCommitJournal &journal,
        const MigrationAuthorityRecord &legacy_root,
        const MigrationBootstrapIdentity &bootstrap_identity,
        MigrationBootstrapCoordinator &coordinator,
        MigrationPristineCompatibilityBootstrapPermit &permit,
        const LegacyOtaBridgeIdentity &bridge_identity,
        uint64_t boot_session_nonce,
        uint64_t observation_sequence,
        uint8_t *workspace,
        size_t workspace_capacity,
        MigrationAuthorityMetadata &metadata
    );

    bool loaded() const;
    bool quarantined() const;
    bool bothSlotsAtLeastArmed() const;
    uint8_t activeSlot() const;

    MigrationAuthorityStatus issueLifecycleAttestation(
        MigrationLifecycleVerifier &verifier,
        MigrationLifecycleAttestation &attestation
    );

    MigrationAuthorityStatus verifyRuntimeEvidence(
        MigrationEvidenceVerifier &verifier,
        V5LoadedCapsuleEvidence &bound_capsule,
        uint8_t *workspace,
        size_t workspace_capacity,
        MigrationRuntimeEvidence &evidence
    );

    MigrationAuthorityStatus issueLifecycleForbidPermit(
        MigrationRuntimeEvidence &runtime_evidence,
        uint8_t *workspace,
        size_t workspace_capacity,
        MigrationLifecycleForbidPermit &permit
    );

#if defined(RANGELINK_PHASE2_C2B_STANDALONE) || \
    defined(RANGELINK_PHASE2_C3_STANDALONE) || \
    defined(RANGELINK_NATIVE_TESTING)
    // Native-only probe. Production consumption is private to the typed
    // lifecycle latch so no caller-visible boolean can authorize a later
    // irreversible write.
    bool consumeLifecycleForbidPermitForTesting(
        MigrationLifecycleForbidPermit &permit
    );
#endif

    MigrationAuthorityStatus issueLegacyMutationPermit(
        MigrationLifecycleAttestation &lifecycle_attestation,
        AtomicOtaJournalStore &ota_journal,
        OtaJournalBlobStore &journal_store,
        const OtaJournalRecord &current_journal,
        MigrationLegacyMutationAction action,
        uint64_t boot_session_nonce,
        uint64_t journal_observation_sequence,
        uint8_t *workspace,
        size_t workspace_capacity,
        MigrationLegacyMutationPermit &permit
    );

#if defined(RANGELINK_PHASE2_C2B_STANDALONE) || \
    defined(RANGELINK_PHASE2_C3_STANDALONE) || \
    defined(RANGELINK_NATIVE_TESTING)
    bool consumeLegacyMutationPermitForTesting(
        MigrationLegacyMutationPermit &permit,
        AtomicOtaJournalStore &ota_journal,
        OtaJournalBlobStore &journal_store,
        const OtaJournalRecord &current_journal,
        MigrationLegacyMutationAction expected_action,
        uint64_t expected_boot_session_nonce,
        uint64_t expected_journal_observation_sequence,
        uint8_t *workspace,
        size_t workspace_capacity
    );
#endif

    MigrationAuthorityStatus issuePristineCompatibilityBootstrapPermit(
        MigrationBootstrapCoordinator &coordinator,
        VerifiedLegacyOtaBridgeAction &verified_action,
        LegacyOtaBridgeAction expected_action,
        MigrationPristineMutationPurpose purpose,
        uint8_t *workspace,
        size_t workspace_capacity,
        MigrationPristineCompatibilityBootstrapPermit &permit
    );

    bool consumePristineCompatibilityBootstrapPermitBinding(
        MigrationPristineCompatibilityBootstrapPermit &permit,
        LegacyOtaBridgeAction expected_action,
        MigrationPristineMutationPurpose expected_purpose,
        const LegacyOtaBridgeIdentity &expected_identity,
        uint64_t expected_boot_session_nonce,
        uint64_t expected_observation_sequence,
        LegacyOtaBridgeDurableStageStatus expected_first_write_status,
        uint8_t expected_torn_slot,
        uint64_t expected_store_observation_serial,
        uint8_t *workspace,
        size_t workspace_capacity
    );

    MigrationAuthorityStatus issueShadowWritePermit(
        MigrationLifecycleAttestation &lifecycle_attestation,
        V5LoadedCapsuleEvidence *bound_capsule,
        const V5ActivationId &activation_id,
        uint8_t *workspace,
        size_t workspace_capacity,
        V5ShadowWritePermit &permit
    );

    MigrationBootPolicy currentBootPolicy(
        V5LoadedCapsuleEvidence *bound_capsule,
        MigrationRuntimeEvidence *runtime_evidence,
        MigrationLifecycleAttestation *lifecycle_attestation,
        uint8_t *workspace,
        size_t workspace_capacity
    );

    MigrationAuthorityStatus issueActiveWritePermit(
        MigrationRuntimeEvidence &runtime_evidence,
        MigrationLifecycleAttestation &lifecycle_attestation,
        V5ActiveWritePermit &permit
    );

    MigrationAuthorityStatus issueReceiptResetAcknowledgement(
        MigrationReceiptKind receipt_kind,
        MigrationEvidenceVerifier &verifier,
        uint8_t *workspace,
        size_t workspace_capacity,
        MigrationReceiptResetAcknowledgement &acknowledgement
    );

    MigrationAuthorityStatus consumeReceiptResetAcknowledgement(
        MigrationReceiptResetAcknowledgement &acknowledgement,
        MigrationReceiptKind expected_kind,
        const MigrationOtaJournalIdentity &expected_receipt,
        uint8_t *workspace,
        size_t workspace_capacity
    );

    MigrationAuthorityStatus issueRescueMaintenancePermit(
        MigrationRuntimeEvidence &runtime_evidence,
        MigrationLifecycleAttestation &lifecycle_attestation,
        MigrationRescueMaintenancePermit &permit
    );

    MigrationAuthorityStatus consumeRescueMaintenancePermit(
        MigrationRescueMaintenancePermit &permit,
        const MigrationOtaJournalIdentity &expected_parked_receipt,
        const MigrationMaintenanceIntentIdentity &expected_intent,
        uint8_t *workspace,
        size_t workspace_capacity
    );

    MigrationAuthorityStatus issueOperationalInstallPermit(
        MigrationRuntimeEvidence &runtime_evidence,
        MigrationLifecycleAttestation &lifecycle_attestation,
        MigrationOperationalInstallPermit &permit
    );

    MigrationAuthorityStatus consumeOperationalInstallPermit(
        MigrationOperationalInstallPermit &permit,
        uint8_t *workspace,
        size_t workspace_capacity,
        MigrationRescueOtaSessionAdmission &admission
    );

    // Mints the only production RescueOtaSessionAdmission accepted by the
    // pre-TLS listener.  This consumes fresh authority/lifecycle evidence and
    // derives the public binding exclusively from a verifier-owned local
    // observation.  It is intentionally not interchangeable with
    // MigrationRescueOtaSessionAdmission used at installer time.
    MigrationAuthorityStatus issueRescueOtaPreTlsSessionAdmission(
        MigrationRuntimeEvidence &runtime_evidence,
        MigrationLifecycleAttestation &lifecycle_attestation,
        uint8_t *workspace,
        size_t workspace_capacity,
        RescueOtaSessionBinding &binding,
        RescueOtaSessionAdmission &admission
    );

#if defined(RANGELINK_PHASE2_C2B_STANDALONE) || \
    defined(RANGELINK_PHASE2_C3_STANDALONE) || \
    defined(RANGELINK_NATIVE_TESTING)
    bool consumeRescueOtaSessionAdmissionForTesting(
        MigrationRescueOtaSessionAdmission &admission,
        const MigrationRescueOtaSessionClaims &expected_claims,
        VerifiedOtaTransaction &verified_transaction,
        uint8_t *workspace,
        size_t workspace_capacity
    );
    MigrationAuthorityStatus issueRescueValidationBeginPermitForTesting(
        AtomicOtaJournalStore &journal_store,
        OtaJournalBlobStore &journal_blobs,
        const OtaJournalRecord &current_journal,
        const OtaTerminalReceipt &compatibility_receipt,
        uint8_t *workspace,
        size_t workspace_capacity,
        RescueValidationBeginPermit &permit
    );
    OtaJournalStatus beginRescueToOperationalJournalForTesting(
        MigrationRescueOtaSessionAdmission &admission,
        const MigrationRescueOtaSessionClaims &expected_claims,
        VerifiedOtaTransaction &verified_transaction,
        OtaDurableAuthorityAcceptance &acceptance,
        const OtaTerminalReceipt &maintenance_receipt,
        AtomicOtaJournalStore &journal_store,
        OtaJournalBlobStore &journal_blobs,
        OtaJournalRecord &journal,
        uint8_t *workspace,
        size_t workspace_capacity,
        OtaTargetWriteIntentPermit &permit
    );
    OtaJournalStatus resumeRescueToOperationalJournalForTesting(
        MigrationRescueOtaSessionAdmission &admission,
        const MigrationRescueOtaSessionClaims &expected_claims,
        VerifiedOtaTransaction &verified_transaction,
        AtomicOtaJournalStore &journal_store,
        OtaJournalBlobStore &journal_blobs,
        OtaJournalRecord &journal,
        uint8_t *workspace,
        size_t workspace_capacity,
        OtaTargetWriteIntentPermit &permit
    );
#endif

    // Consumes a clean, fresh C2a terminal proof on every attempt, computes
    // the unique receipt successor, persists/readbacks/mirrors it (or verifies
    // an idempotently completed root), then seals the purpose-specific token.
    MigrationAuthorityStatus issueOtaDurableAuthorityAcceptance(
        MigrationAuthorityBlobStore &store,
        MigrationAuthorityCommitJournal &journal,
        MigrationReceiptKind receipt_kind,
        OtaAuthorityAcceptancePurpose purpose,
        VerifiedOtaTerminalReceipt &verified_receipt,
        V5LoadedCapsuleEvidence *bound_capsule,
        const uint8_t *cutover_legacy_image,
        size_t cutover_legacy_length,
        uint8_t *workspace,
        size_t workspace_capacity,
        MigrationAuthorityMetadata &metadata,
        OtaDurableAuthorityAcceptance &acceptance
    );

    // Volatile single-use handshake called by C2a immediately before journal
    // or maintenance-lease mutation.  It clears both sides on every result;
    // a failed downstream mutation must obtain a fresh token from the durable
    // authority root.
    bool consumeOtaDurableAuthorityAcceptanceBinding(
        OtaDurableAuthorityAcceptance &acceptance,
        OtaAuthorityAcceptancePurpose expected_purpose,
        const OtaTerminalReceipt &expected_receipt
    );

private:
    // Constructors allocate nothing. The first public operation
    // transactionally reserves both bounded INTERNAL-heap working sets before
    // it can observe or mutate protected storage. A distinct nested authority
    // (lifecycle fresh-root verification) leases the already-reserved second
    // slot without allocating after the outer operation's durable write. The
    // last lease securely wipes and returns both slots; there is no SPIRAM or
    // unbounded fallback.
    class PrivateWorkingSetOwner final {
    public:
        class Lease final {
        public:
            explicit Lease(PrivateWorkingSetOwner &owner);
            ~Lease();
            Lease(const Lease &) = delete;
            Lease &operator=(const Lease &) = delete;
            void *get() const;

        private:
            PrivateWorkingSetOwner *owner_;
            void *allocation_;
        };

        PrivateWorkingSetOwner();
        ~PrivateWorkingSetOwner();
        PrivateWorkingSetOwner(const PrivateWorkingSetOwner &) = delete;
        PrivateWorkingSetOwner &operator=(
            const PrivateWorkingSetOwner &) = delete;
        void *acquire();
        void release();
        void *current() const;

    private:
        void *allocation_;
        alignas(uint32_t) uint32_t operation_active_;
    };

    MigrationAuthorityStatus commitWithWorkingSet(
        MigrationAuthorityBlobStore &store,
        MigrationAuthorityCommitJournal &journal,
        const MigrationAuthorityRecord &next,
        V5LoadedCapsuleEvidence *bound_capsule,
        const uint8_t *cutover_legacy_image,
        size_t cutover_legacy_length,
        MigrationEvidenceVerifier *evidence_verifier,
        uint8_t *workspace,
        size_t workspace_capacity,
        MigrationAuthorityMetadata &metadata,
        void *private_working_set
    );
    bool consumePristineCompatibilityBootstrapPermitWithWorkingSet(
        MigrationPristineCompatibilityBootstrapPermit &permit,
        LegacyOtaBridgeAction expected_action,
        MigrationPristineMutationPurpose expected_purpose,
        const LegacyOtaBridgeIdentity &expected_identity,
        uint64_t expected_boot_session_nonce,
        uint64_t expected_observation_sequence,
        LegacyOtaBridgeDurableStageStatus expected_first_write_status,
        uint8_t expected_torn_slot,
        uint64_t expected_store_observation_serial,
        uint8_t *workspace,
        size_t workspace_capacity,
        void *private_working_set
    );
    MigrationAuthorityStatus consumeRescueMaintenancePermitWithWorkingSet(
        MigrationRescueMaintenancePermit &permit,
        const MigrationOtaJournalIdentity &expected_parked_receipt,
        const MigrationMaintenanceIntentIdentity &expected_intent,
        uint8_t *workspace,
        size_t workspace_capacity,
        void *private_working_set
    );

    // Same-frame publication after commitActive consumed the one-shot write
    // permit and installed the private ActiveCapsulePublication reservation.
    // The reboot overload requires the stronger promotion-only proof.  Both
    // are private to the typed coordinator; no application receives a narrow
    // commit primitive that it can combine with an arbitrary blob store.
    MigrationAuthorityStatus publishActiveCapsuleSuccessor(
        MigrationAuthorityBlobStore &store,
        MigrationAuthorityCommitJournal &journal,
        V5LoadedCapsuleEvidence &successor_capsule,
        uint8_t *workspace,
        size_t workspace_capacity,
        MigrationAuthorityMetadata &metadata
    );
    MigrationAuthorityStatus publishActiveCapsuleSuccessorWithWorkingSet(
        MigrationAuthorityBlobStore &store,
        MigrationAuthorityCommitJournal &journal,
        V5LoadedCapsuleEvidence &successor_capsule,
        uint8_t *workspace,
        size_t workspace_capacity,
        MigrationAuthorityMetadata &metadata,
        void *private_working_set
    );
    MigrationAuthorityStatus recoverActiveCapsuleSuccessor(
        MigrationAuthorityBlobStore &store,
        MigrationAuthorityCommitJournal &journal,
        V5PromotionRequiredEvidence &successor,
        uint8_t *workspace,
        size_t workspace_capacity,
        MigrationAuthorityMetadata &metadata
    );

    enum class MutationReservation : uint8_t {
        None = 0,
        ShadowCapsulePublication,
        ActiveCapsulePublication,
        PristineBootstrapPromotion,
        RescueOtaPreTlsAdmissionPending,
        RescueOtaAdmissionPending,
        // Reserved only after the exact mirrored operational-intent permit
        // has been consumed.  The public commit API rejects the first
        // RescueVerified -> CutoverArmed transition without this reservation.
        OperationalIntentArmPending,
        // The first arm leaves its exact RescueVerified predecessor in the
        // other root slot.  Only the trusted role-1 coordinator may publish the
        // generation+1, otherwise-identical CutoverArmed successor that makes
        // both physical authority peers irreversible-latch eligible.
        OperationalIntentPeerReplicationPending,
        // Set only inside the private rescue installer continuation after the
        // exact operational admission, signed transaction and durable
        // BeginRescueToOperational acceptance have all been cross-checked.
        // C2a consumes the acceptance and publishes the journal before that
        // call frame returns; no other mutation family accepts this state.
        RescueOtaJournalContinuation,
        SideEffectConsumed,
        AuthorityPublication,
    };

    MigrationAuthorityStatus commitFirstCutoverArmed(
        MigrationAuthorityBlobStore &store,
        MigrationAuthorityCommitJournal &journal,
        const MigrationAuthorityRecord &next,
        V5LoadedCapsuleEvidence *bound_capsule,
        const uint8_t *cutover_legacy_image,
        size_t cutover_legacy_length,
        MigrationRuntimeEvidence &runtime_evidence,
        AtomicMigrationOperationalIntentStore &intent_authority,
        MigrationOperationalIntentBlobStore &intent_store,
        MigrationOperationalIntentStagePermit &intent_permit,
        uint8_t *workspace,
        size_t workspace_capacity,
        MigrationAuthorityMetadata &metadata
    );

    MigrationAuthorityStatus commitCutoverArmedPeerReplication(
        MigrationAuthorityBlobStore &store,
        MigrationAuthorityCommitJournal &journal,
        V5LoadedCapsuleEvidence &bound_capsule,
        const uint8_t *cutover_legacy_image,
        size_t cutover_legacy_length,
        MigrationRuntimeEvidence &runtime_evidence,
        AtomicMigrationOperationalIntentStore &intent_authority,
        MigrationOperationalIntentBlobStore &intent_store,
        uint8_t *workspace,
        size_t workspace_capacity,
        MigrationAuthorityMetadata &metadata
    );

    MigrationAuthorityStatus issueAcceptedParkedRescueContinuation(
        MigrationRuntimeEvidence &runtime_evidence,
        MigrationLifecycleAttestation &lifecycle_attestation,
        AtomicOtaJournalStore &ota_journal,
        OtaJournalBlobStore &ota_blobs,
        const OtaJournalRecord &current_none,
        uint8_t *workspace,
        size_t workspace_capacity,
        AcceptedParkedRescueContinuationPermit &permit,
        OtaDurableAuthorityAcceptance &acceptance
    );
    MigrationAuthorityStatus
    verifyAcceptedParkedRescueOperationalPredecessor(
        MigrationRuntimeEvidence &runtime_evidence,
        MigrationLifecycleAttestation &lifecycle_attestation,
        AtomicOtaJournalStore &ota_journal,
        OtaJournalBlobStore &ota_blobs,
        const OtaJournalRecord &current_none,
        uint8_t *workspace,
        size_t workspace_capacity,
        OtaReceiptLink &verified_maintenance_predecessor
    );
    MigrationAuthorityStatus consumeAcceptedParkedRescueContinuationBinding(
        AcceptedParkedRescueContinuationPermit &permit,
        OtaTerminalReceipt &parked_receipt,
        uint64_t &none_generation
    );
    MigrationAuthorityStatus consumeRescueMaintenancePermitForBootSelection(
        MigrationRescueMaintenancePermit &permit,
        const MigrationOtaJournalIdentity &expected_parked_receipt,
        const MigrationMaintenanceIntentIdentity &expected_intent,
        AtomicOtaJournalStore &ota_journal,
        OtaJournalBlobStore &ota_blobs,
        const OtaJournalRecord &image_verified,
        uint8_t *workspace,
        size_t workspace_capacity,
        MigrationRescueMaintenanceBootSelectionCapability &capability
    );
    bool consumeRescueMaintenanceBootSelectionBinding(
        MigrationRescueMaintenanceBootSelectionCapability &capability
    );

    MigrationAuthorityStatus issueRescueValidationBeginPermit(
        AtomicOtaJournalStore &journal_store,
        OtaJournalBlobStore &journal_blobs,
        const OtaJournalRecord &current_journal,
        const OtaTerminalReceipt &compatibility_receipt,
        uint8_t *workspace,
        size_t workspace_capacity,
        RescueValidationBeginPermit &permit
    );
    bool consumeRescueValidationBeginPermitBinding(
        RescueValidationBeginPermit &permit,
        AtomicOtaJournalStore &journal_store,
        OtaJournalBlobStore &journal_blobs,
        const OtaJournalRecord &current_journal,
        OtaTerminalReceipt &compatibility_receipt
    );

    MigrationAuthorityStatus consumeShadowWritePermit(
        V5ShadowWritePermit &permit,
        const V5CapsuleReference *current_capsule,
        uint8_t *workspace,
        size_t workspace_capacity
    );
    MigrationAuthorityStatus consumeActiveWritePermit(
        V5ActiveWritePermit &permit,
        const V5CapsuleReference &current_capsule,
        uint8_t *workspace,
        size_t workspace_capacity
    );
    bool consumeRescueOtaSessionAdmissionBinding(
        MigrationRescueOtaSessionAdmission &admission,
        const MigrationRescueOtaSessionClaims &expected_claims,
        VerifiedOtaTransaction &verified_transaction,
        uint8_t *workspace,
        size_t workspace_capacity
    );
    bool consumeRescueOtaSessionAdmissionWithWorkingSet(
        MigrationRescueOtaSessionAdmission &admission,
        const MigrationRescueOtaSessionClaims &expected_claims,
        VerifiedOtaTransaction &verified_transaction,
        uint8_t *workspace,
        size_t workspace_capacity,
        void *private_working_set
    );
    OtaJournalStatus beginRescueToOperationalJournal(
        MigrationRescueOtaSessionAdmission &admission,
        const MigrationRescueOtaSessionClaims &expected_claims,
        VerifiedOtaTransaction &verified_transaction,
        OtaDurableAuthorityAcceptance &acceptance,
        const OtaTerminalReceipt &maintenance_receipt,
        AtomicOtaJournalStore &journal_store,
        OtaJournalBlobStore &journal_blobs,
        OtaJournalRecord &journal,
        uint8_t *workspace,
        size_t workspace_capacity,
        OtaTargetWriteIntentPermit &permit
    );
    OtaJournalStatus resumeRescueToOperationalJournal(
        MigrationRescueOtaSessionAdmission &admission,
        const MigrationRescueOtaSessionClaims &expected_claims,
        VerifiedOtaTransaction &verified_transaction,
        AtomicOtaJournalStore &journal_store,
        OtaJournalBlobStore &journal_blobs,
        OtaJournalRecord &journal,
        uint8_t *workspace,
        size_t workspace_capacity,
        OtaTargetWriteIntentPermit &permit
    );
    static bool consumeRescueOtaPreTlsSessionAdmissionThunk(
        RescueOtaSessionAdmission &admission,
        RescueOtaSessionBinding &binding
    );
    bool consumeRescueOtaPreTlsSessionAdmissionBinding(
        RescueOtaSessionAdmission &admission,
        RescueOtaSessionBinding &binding
    );
    bool consumeLifecycleForbidPermitBinding(
        MigrationLifecycleForbidPermit &permit
    );
    MigrationAuthorityStatus observeLegacyLogicalNoneJournal(
        AtomicOtaJournalStore &ota_journal,
        OtaJournalBlobStore &journal_store,
        const OtaJournalRecord &current_journal,
        uint8_t *workspace,
        size_t workspace_capacity,
        MigrationLegacyJournalIdentity &identity
    );
    bool consumeLegacyMutationPermitBinding(
        MigrationLegacyMutationPermit &permit,
        AtomicOtaJournalStore &ota_journal,
        OtaJournalBlobStore &journal_store,
        const OtaJournalRecord &current_journal,
        MigrationLegacyMutationAction expected_action,
        uint64_t expected_boot_session_nonce,
        uint64_t expected_journal_observation_sequence,
        uint8_t *workspace,
        size_t workspace_capacity
    );

    PrivateWorkingSetOwner private_working_set_;
    bool observed_;
    bool loaded_;
    bool quarantined_;
    bool slot_valid_[2];
    MigrationPhase slot_phase_[2];
    uint8_t active_slot_;
    uint8_t current_image_sha256_[kV5DigestBytes];
    MigrationAuthorityRecord current_;
    MigrationAuthorityBlobStore *bound_store_;
    MigrationAuthorityCommitJournal *bound_journal_;
    uint64_t observation_serial_;
    MutationReservation mutation_reservation_;
    AtomicMigrationOperationalIntentStore *operational_intent_arm_issuer_;
    MigrationOperationalIntentBlobStore *operational_intent_arm_store_;
    uint64_t operational_intent_arm_issuer_serial_;
    uint64_t operational_intent_arm_slot_generation_[2];
    uint8_t operational_intent_arm_slot_sha256_[2][kV5DigestBytes];
    uint64_t operational_intent_arm_next_generation_;
    uint8_t operational_intent_arm_next_sha256_[kV5DigestBytes];
    bool operational_intent_arm_runtime_verified_;
    uint64_t operational_intent_peer_observation_serial_;
    uint64_t operational_intent_peer_stage_serial_;
    bool rescue_validation_begin_outstanding_;
    uint64_t rescue_validation_begin_serial_;
    bool journal_loaded_;
    uint8_t journal_active_slot_;
    uint64_t journal_generation_;
    bool bootstrap_commit_authorized_;
    bool ota_receipt_commit_authorized_;
    bool shadow_permit_outstanding_;
    uint64_t shadow_permit_serial_;
    bool active_permit_outstanding_;
    uint64_t active_permit_serial_;
    bool receipt_ack_outstanding_;
    uint64_t receipt_ack_serial_;
    bool rescue_maintenance_permit_outstanding_;
    uint64_t rescue_maintenance_permit_serial_;
    bool accepted_parked_continuation_outstanding_;
    uint64_t accepted_parked_continuation_serial_;
    bool rescue_maintenance_boot_selection_outstanding_;
    uint64_t rescue_maintenance_boot_selection_serial_;
    bool operational_install_permit_outstanding_;
    uint64_t operational_install_permit_serial_;
    bool operational_admission_outstanding_;
    uint64_t operational_admission_serial_;
    bool rescue_pre_tls_admission_outstanding_;
    uint64_t rescue_pre_tls_admission_serial_;
    uint64_t rescue_pre_tls_boot_session_nonce_;
    uint64_t rescue_pre_tls_observation_sequence_;
    RescueOtaSessionBinding rescue_pre_tls_binding_;
    uint64_t rescue_pre_tls_consumed_serial_;
    uint64_t rescue_pre_tls_consumed_record_generation_;
    uint8_t rescue_pre_tls_consumed_authority_sha256_[kV5DigestBytes];
    bool legacy_mutation_permit_outstanding_;
    uint64_t legacy_mutation_permit_serial_;
    bool lifecycle_forbid_permit_outstanding_;
    uint64_t lifecycle_forbid_permit_serial_;
    bool pristine_bootstrap_permit_outstanding_;
    uint64_t pristine_bootstrap_permit_serial_;
    bool ota_acceptance_outstanding_;
    uint64_t ota_acceptance_serial_;
    OtaAuthorityAcceptancePurpose ota_acceptance_purpose_;
    OtaTerminalReceipt ota_acceptance_receipt_;

    friend class AtomicV5CapsuleStore;
    friend class AtomicMigrationLifecycleLatch;
    friend class EspLegacyOtaBridgePlatform;
    friend class ProductionOtaInstaller;
    friend class ProductionRescueOtaInstaller;
    friend class RescueOtaSessionAdmission;
    friend class AtomicOtaJournalStore;
    friend class TrustedRole1MigrationPlanCoordinator;
    friend class Role1CutoverParkingOrchestrator;
    friend class Role1RescueMaintenanceBootSelector;
    friend class V5ActivePublicationCoordinator;
    friend OtaTransactionContractStatus
    makeVerifiedEnterParkedRescueTransaction(
        AcceptedParkedRescueContinuationPermit &,
        VerifiedOtaTransaction &);
};

} // namespace production
} // namespace rangelink
