#pragma once

#include <stddef.h>
#include <stdint.h>

#include "rangelink_production/ota_journal.h"
#include "rangelink_production/signed_ota.h"

namespace rangelink {
namespace production {

class AtomicMigrationAuthorityStore;

constexpr uint16_t kOtaTransactionContractSchemaVersion = 2;
constexpr size_t kOtaTransactionContractEncodedBytes = 384;
constexpr uint32_t kCanonicalOta0Address = UINT32_C(0x00030000);
constexpr uint32_t kCanonicalOta1Address = UINT32_C(0x00430000);
constexpr uint32_t kCanonicalOtaPartitionBytes = UINT32_C(0x00400000);

struct OtaImageContract {
    uint8_t product_id[16];
    OtaImageRole role;
    uint16_t reader_abi;
    uint16_t writer_schema;
    uint32_t readable_schema_mask;
    uint16_t journal_abi;
    uint16_t authority_abi;
    uint32_t feature_mask;
    OtaPartitionIdentity partition;
    uint32_t image_size;
    uint32_t verified_image_length;
    uint64_t software_version;
    uint32_t secure_version;
    uint8_t image_digest[32];
};

struct OtaTransactionContractInput {
    OtaTransactionKind kind;
    uint8_t flags;
    uint8_t board_id[16];
    VerifiedOtaManifestEvidence verified_manifest;
    OtaImageContract source;
    OtaImageContract target;
    uint32_t source_minimum_secure_version;
    uint64_t persistent_state_generation;
    uint64_t persistent_state_installed_software_version;
    uint8_t persistent_state_digest[32];
    uint8_t target_persistent_state_digest[32];
    OtaReceiptLink predecessor_receipt;
};

enum class OtaTransactionContractStatus : uint8_t {
    Ok = 0,
    InvalidArgument,
    InvalidPartition,
    InvalidImage,
    InvalidCapability,
    ResourceLimit,
    HashFailure,
    SignedDigestMismatch,
};

// Volatile, one-shot bridge from an authority-accepted RescueParked receipt
// to the exact logical-NONE successor that physically replaced it.  The
// receipt is intentionally private: callers cannot reconstruct an old
// journal record, retain a raw authorization, or carry this permit across an
// authority/journal reload.  AtomicMigrationAuthorityStore seals it only
// after fresh rescue/capsule/lifecycle evidence and exact NONE readback.
class AcceptedParkedRescueContinuationPermit final {
public:
    AcceptedParkedRescueContinuationPermit();
    ~AcceptedParkedRescueContinuationPermit();
    AcceptedParkedRescueContinuationPermit(
        const AcceptedParkedRescueContinuationPermit &) = delete;
    AcceptedParkedRescueContinuationPermit &operator=(
        const AcceptedParkedRescueContinuationPermit &) = delete;
    AcceptedParkedRescueContinuationPermit(
        AcceptedParkedRescueContinuationPermit &&) = delete;
    AcceptedParkedRescueContinuationPermit &operator=(
        AcceptedParkedRescueContinuationPermit &&) = delete;
    bool valid() const;

private:
    void clear();

    bool valid_;
    AtomicMigrationAuthorityStore *issuer_;
    uint64_t issuer_serial_;
    uint64_t authority_observation_serial_;
    class MigrationEvidenceVerifier *evidence_verifier_;
    class MigrationLifecycleVerifier *lifecycle_verifier_;
    class AtomicOtaJournalStore *journal_issuer_;
    class OtaJournalBlobStore *journal_store_;
    uint64_t journal_observation_serial_;
    uint64_t none_generation_;
    uint8_t *workspace_;
    size_t workspace_capacity_;
    OtaTerminalReceipt parked_receipt_;

    friend class AtomicMigrationAuthorityStore;
    friend OtaTransactionContractStatus
    makeVerifiedEnterParkedRescueTransaction(
        AcceptedParkedRescueContinuationPermit &,
        class VerifiedOtaTransaction &);
};

// One-shot authority to persist exactly one transaction whose target bytes
// were bound to verified signed-manifest evidence (or, for the explicit parked
// rescue path, freshly re-read exact existing-image evidence). Raw transaction
// aggregates are data only and can never authorize a journal start.
class VerifiedOtaTransaction {
public:
    VerifiedOtaTransaction();
    ~VerifiedOtaTransaction();
    VerifiedOtaTransaction(const VerifiedOtaTransaction &) = delete;
    VerifiedOtaTransaction &operator=(const VerifiedOtaTransaction &) = delete;
    VerifiedOtaTransaction(VerifiedOtaTransaction &&) = delete;
    VerifiedOtaTransaction &operator=(VerifiedOtaTransaction &&) = delete;
    bool valid() const;

#if defined(RANGELINK_OTA_C2A_STANDALONE) || \
    defined(RANGELINK_NATIVE_TESTING)
    static VerifiedOtaTransaction &sealForTesting(
        VerifiedOtaTransaction &verified,
        const OtaJournalTransaction &transaction
    );
#endif

private:
    void clear();
    void seal(const OtaJournalTransaction &transaction);
    bool take(OtaJournalTransaction &transaction);

    bool valid_;
    OtaJournalTransaction transaction_;

    friend OtaTransactionContractStatus makeVerifiedSignedV2OtaTransaction(
        const OtaManifestV2 &, const OtaTransactionContractInput &,
        VerifiedOtaTransaction &);
    friend OtaTransactionContractStatus makeVerifiedSignedV1OtaTransaction(
        const OtaManifest &, const OtaTransactionContractInput &,
        VerifiedOtaTransaction &);
    friend OtaTransactionContractStatus
    makeVerifiedEnterParkedRescueTransaction(
        const OtaJournalRecord &, const OtaBootObservation &,
        const OtaTerminalReceipt &, VerifiedOtaTransaction &);
    friend OtaTransactionContractStatus
    makeVerifiedEnterParkedRescueTransaction(
        AcceptedParkedRescueContinuationPermit &,
        VerifiedOtaTransaction &);
    friend class AtomicOtaJournalStore;
    friend class AtomicMigrationAuthorityStore;
};

bool canonicalOtaPartitionIdentity(
    OtaImageSlot slot,
    OtaPartitionIdentity &identity
);
bool isCanonicalOtaPartition(const OtaPartitionIdentity &identity);
bool otaImageCapabilityBindingValid(
    const OtaImageCapabilityBinding &binding
);
bool otaImageContractMatchesBinding(
    const OtaImageContract &contract,
    const OtaImageCapabilityBinding &binding
);

OtaTransactionContractStatus makeOtaImageContract(
    const OtaManifestV2 &manifest,
    OtaImageContract &output
);

// V1 is accepted only through this explicit compatibility projection. The
// caller supplies the capabilities measured from the exact installed binary;
// no absent v1 field is silently treated as a v2 guarantee.
OtaTransactionContractStatus makeLegacyCompatibilityImageContract(
    const OtaManifest &manifest,
    const OtaPartitionIdentity &partition,
    uint16_t measured_reader_abi,
    uint16_t measured_writer_schema,
    uint32_t measured_readable_schema_mask,
    uint16_t measured_journal_abi,
    uint16_t measured_authority_abi,
    uint32_t measured_feature_mask,
    OtaImageContract &output
);

OtaTransactionContractStatus encodeOtaTransactionContract(
    const OtaTransactionContractInput &input,
    uint8_t output[kOtaTransactionContractEncodedBytes]
);

// Computes the sole canonical, domain-separated transaction digest used by
// both sealed transactions and platform-side migration plan binding.  Raw
// callers receive data only; this function does not mint an authorization.
// On every failure a non-null output is cleared.
OtaTransactionContractStatus calculateOtaTransactionDigest(
    const OtaTransactionContractInput &input,
    uint8_t output[32]
);
OtaTransactionContractStatus makeVerifiedSignedV2OtaTransaction(
    const OtaManifestV2 &signed_manifest,
    const OtaTransactionContractInput &input,
    VerifiedOtaTransaction &output
);
OtaTransactionContractStatus makeVerifiedSignedV1OtaTransaction(
    const OtaManifest &signed_manifest,
    const OtaTransactionContractInput &input,
    VerifiedOtaTransaction &output
);
OtaTransactionContractStatus makeVerifiedEnterParkedRescueTransaction(
    const OtaJournalRecord &parked_journal,
    const OtaBootObservation &fresh_observation,
    const OtaTerminalReceipt &parked_receipt,
    VerifiedOtaTransaction &output
);
// Recovery-safe accepted-receipt path.  The permit is consumed on every
// result and derives the existing-image transaction entirely inside the
// trusted authority/contract boundary.  No raw historical journal or receipt
// is returned to the caller.
OtaTransactionContractStatus makeVerifiedEnterParkedRescueTransaction(
    AcceptedParkedRescueContinuationPermit &permit,
    VerifiedOtaTransaction &output
);
// Data-only deterministic prediction used inside migration authority before
// the irreversible lifecycle latch.  It authorizes no journal mutation.
OtaTransactionContractStatus calculateEnterParkedRescueReceiptLink(
    const OtaTerminalReceipt &accepted_parked_receipt,
    uint64_t exact_none_generation,
    OtaReceiptLink &output
);

// Computes the exact canonical v4 image that ApplyTargetPersistentState will
// commit. Only the handful of changed scalar/pending fields are saved; no
// second PersistentState is allocated. The caller-owned workspace is scrubbed.
OtaTransactionContractStatus calculateTargetPersistentStateDigest(
    PersistentState &state,
    uint64_t target_software_version,
    uint32_t target_secure_version,
    uint8_t *workspace,
    size_t workspace_capacity,
    uint8_t output[32]
);

} // namespace production
} // namespace rangelink
