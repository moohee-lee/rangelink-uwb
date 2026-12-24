#pragma once

#include <stddef.h>
#include <stdint.h>

#include "rangelink_production/persistent_state.h"

namespace rangelink {
namespace production {

class AtomicMigrationAuthorityStore;
class AtomicV5CapsuleStore;
class MigrationEvidenceVerifier;
class MigrationLifecycleVerifier;
class Role1ReplayFloorCatchUpPermit;
class V5CapsuleBlobStore;

constexpr uint16_t kV5CapsuleSchemaVersion = 5;
constexpr uint16_t kV5CapsulePayloadSchemaVersion =
    kPersistentSchemaVersionV4;
constexpr uint16_t kV5CapsuleHeaderBytes = 168;
constexpr size_t kV5CapsuleMaximumBytes = kPersistentImageMaximumBytes;
constexpr size_t kV5ActivationIdBytes = 16;
constexpr size_t kV5DigestBytes = 32;
constexpr uint32_t kV5Phase2FeatureMask = 0;

// Fixed schema tripwires.  A legacy codec change must not silently alter a v5
// migration source or the canonical payload nested in the capsule.
constexpr size_t kLegacyPersistentV3EncodedBytes = 12593;
constexpr size_t kLegacyPersistentV4EncodedBytes = 17785;
constexpr size_t kV5Phase2CapsuleEncodedBytes =
    kV5CapsuleHeaderBytes + kLegacyPersistentV4EncodedBytes;

struct V5ActivationId {
    uint8_t bytes[kV5ActivationIdBytes];
};

struct V5LegacySourceIdentity {
    uint16_t schema;
    uint64_t storage_generation;
    uint64_t board_epoch;
    uint32_t encoded_length;
    uint8_t image_sha256[kV5DigestBytes];
};

struct V5CapsuleMetadata {
    uint64_t capsule_generation;
    uint64_t board_epoch;
    uint8_t board_id[16];
    V5ActivationId activation_id;
    V5LegacySourceIdentity source;
    uint16_t payload_schema;
    uint32_t payload_length;
    uint64_t payload_storage_generation;
    uint32_t feature_mask;
    uint8_t payload_sha256[kV5DigestBytes];
    uint32_t encoded_length;
    uint8_t image_sha256[kV5DigestBytes];
};

struct V5CapsuleReference {
    uint8_t slot;
    uint64_t capsule_generation;
    uint64_t payload_storage_generation;
    uint32_t encoded_length;
    V5ActivationId activation_id;
    uint8_t image_sha256[kV5DigestBytes];
};

// Opaque proof that a specific capsule image was selected by an atomic store
// and freshly read back from its typed storage.  Raw V5CapsuleMetadata remains
// useful for codec inspection, but no authority/feature sink accepts it as
// proof of storage by itself.
class V5LoadedCapsuleEvidence {
public:
    V5LoadedCapsuleEvidence();
    ~V5LoadedCapsuleEvidence();
    V5LoadedCapsuleEvidence(const V5LoadedCapsuleEvidence &) = delete;
    V5LoadedCapsuleEvidence &operator=(
        const V5LoadedCapsuleEvidence &
    ) = delete;
    V5LoadedCapsuleEvidence(V5LoadedCapsuleEvidence &&) = delete;
    V5LoadedCapsuleEvidence &operator=(V5LoadedCapsuleEvidence &&) = delete;
    bool valid() const;

private:
    void clear();

    bool valid_;
    AtomicV5CapsuleStore *issuer_;
    V5CapsuleBlobStore *store_;
    uint64_t observation_serial_;
    uint8_t slot_;
    V5CapsuleMetadata metadata_;

    friend class AtomicV5CapsuleStore;
    friend class AtomicMigrationAuthorityStore;
};

// Opaque, one-shot proof that loadReferenced() freshly observed both the
// authority-referenced predecessor and its unique adjacent generation+1
// successor.  Unlike V5LoadedCapsuleEvidence this cannot be issued after
// loadLatest(), so recovery cannot promote an application-selected capsule.
class V5PromotionRequiredEvidence {
public:
    V5PromotionRequiredEvidence();
    ~V5PromotionRequiredEvidence();
    V5PromotionRequiredEvidence(
        const V5PromotionRequiredEvidence &) = delete;
    V5PromotionRequiredEvidence &operator=(
        const V5PromotionRequiredEvidence &) = delete;
    V5PromotionRequiredEvidence(V5PromotionRequiredEvidence &&) = delete;
    V5PromotionRequiredEvidence &operator=(
        V5PromotionRequiredEvidence &&) = delete;
    bool valid() const;

private:
    void clear();

    bool valid_;
    AtomicV5CapsuleStore *issuer_;
    V5CapsuleBlobStore *store_;
    uint64_t issuer_serial_;
    uint64_t observation_serial_;
    V5CapsuleReference predecessor_;
    uint8_t successor_slot_;
    V5CapsuleMetadata successor_;

    friend class AtomicV5CapsuleStore;
    friend class AtomicMigrationAuthorityStore;
};

// Opaque, single-use capabilities issued by a live migration-authority store.
// They are deliberately non-copyable and non-movable.  Every capsule commit
// attempt consumes and zeroes its permit before any durable write.
class V5ShadowWritePermit {
public:
    V5ShadowWritePermit();
    ~V5ShadowWritePermit();
    V5ShadowWritePermit(const V5ShadowWritePermit &) = delete;
    V5ShadowWritePermit &operator=(const V5ShadowWritePermit &) = delete;
    V5ShadowWritePermit(V5ShadowWritePermit &&) = delete;
    V5ShadowWritePermit &operator=(V5ShadowWritePermit &&) = delete;
    bool valid() const;

private:
    void clear();

    bool valid_;
    AtomicMigrationAuthorityStore *issuer_;
    uint64_t issuer_serial_;
    MigrationLifecycleVerifier *lifecycle_verifier_;
    uint64_t authority_observation_serial_;
    uint64_t authority_record_generation_;
    uint8_t authority_image_sha256_[kV5DigestBytes];
    uint64_t board_epoch_;
    uint8_t board_id_[16];
    V5ActivationId activation_id_;
    V5LegacySourceIdentity source_;
    V5CapsuleReference capsule_;

    friend class AtomicMigrationAuthorityStore;
    friend class AtomicV5CapsuleStore;
};

class V5ActiveWritePermit {
public:
    V5ActiveWritePermit();
    ~V5ActiveWritePermit();
    V5ActiveWritePermit(const V5ActiveWritePermit &) = delete;
    V5ActiveWritePermit &operator=(const V5ActiveWritePermit &) = delete;
    V5ActiveWritePermit(V5ActiveWritePermit &&) = delete;
    V5ActiveWritePermit &operator=(V5ActiveWritePermit &&) = delete;
    bool valid() const;

private:
    void clear();

    bool valid_;
    AtomicMigrationAuthorityStore *issuer_;
    uint64_t issuer_serial_;
    MigrationEvidenceVerifier *evidence_verifier_;
    MigrationLifecycleVerifier *lifecycle_verifier_;
    AtomicV5CapsuleStore *capsule_issuer_;
    V5CapsuleBlobStore *capsule_store_;
    uint64_t authority_observation_serial_;
    uint64_t authority_record_generation_;
    uint8_t authority_image_sha256_[kV5DigestBytes];
    uint64_t board_epoch_;
    uint8_t board_id_[16];
    V5ActivationId activation_id_;
    V5LegacySourceIdentity source_;
    V5CapsuleReference capsule_;

    friend class AtomicMigrationAuthorityStore;
    friend class AtomicV5CapsuleStore;
};

enum class V5CapsuleStatus : uint8_t {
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
    RootMismatch,
    PromotionRequired,
    NotLoaded,
    Quarantined,
};

// The platform adapter fixes the namespace and keys.  Migration code receives
// this typed pair and cannot choose arbitrary NVS names.
class V5CapsuleBlobStore {
public:
    virtual ~V5CapsuleBlobStore() {}
    virtual bool readCapsuleSlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) = 0;
    virtual bool writeCapsuleSlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) = 0;
};

bool v5ActivationIdEqual(
    const V5ActivationId &left,
    const V5ActivationId &right
);
bool v5ActivationIdIsZero(const V5ActivationId &value);

// Decode a complete raw v3/v4 image and calculate its exact source identity.
// The caller may then reuse the same PersistentState sequentially to encode the
// canonical v4 payload; no second state object is owned or allocated here.
V5CapsuleStatus inspectLegacySourceForV5(
    const uint8_t *input,
    size_t length,
    PersistentState &decoded,
    V5LegacySourceIdentity &identity
);

// Re-read cutover check that preserves the caller's live PersistentState.  A
// match proves byte-for-byte identity with the already decoded and validated
// legacy source captured in the capsule.
V5CapsuleStatus verifyLegacySourceImageForV5(
    const uint8_t *input,
    size_t length,
    const V5LegacySourceIdentity &expected
);

// One-shot shadow creation prevents a caller from decoding one legacy image,
// mutating the state, and then retaining the old raw source identity.  The
// input may alias output: the complete source is decoded and hashed before the
// output buffer is touched.
V5CapsuleStatus encodeV5CapsuleFromLegacy(
    const uint8_t *legacy_input,
    size_t legacy_length,
    PersistentState &state_scratch,
    const V5ActivationId &activation_id,
    uint64_t capsule_generation,
    uint32_t feature_mask,
    uint8_t *output,
    size_t capacity,
    size_t &output_length,
    V5CapsuleMetadata &metadata
);

V5CapsuleStatus decodeV5Capsule(
    const uint8_t *input,
    size_t length,
    PersistentState &decoded,
    V5CapsuleMetadata &metadata
);

class AtomicV5CapsuleStore {
public:
    AtomicV5CapsuleStore();

    V5CapsuleStatus loadLatest(
        V5CapsuleBlobStore &store,
        uint8_t *workspace,
        size_t workspace_capacity,
        PersistentState &decoded,
        V5CapsuleMetadata &metadata
    );

    V5CapsuleStatus loadReferenced(
        V5CapsuleBlobStore &store,
        const V5CapsuleReference &reference,
        uint8_t *workspace,
        size_t workspace_capacity,
        PersistentState &decoded,
        V5CapsuleMetadata &metadata
    );

    V5CapsuleStatus issueLoadedEvidence(
        V5CapsuleBlobStore &store,
        uint8_t *workspace,
        size_t workspace_capacity,
        V5LoadedCapsuleEvidence &evidence
    );

    // Available only immediately after this same store instance returned
    // PromotionRequired from loadReferenced().  It freshly re-reads and
    // hashes both physical images and binds the exact predecessor reference.
    V5CapsuleStatus issuePromotionRequiredEvidence(
        V5CapsuleBlobStore &store,
        uint8_t *workspace,
        size_t workspace_capacity,
        V5PromotionRequiredEvidence &evidence
    );

    // The raw source may alias workspace.  The opaque permit is consumed on
    // every attempt and proves that the live authority is still Legacy or
    // ShadowValidated.  Readback never decodes into state_scratch.
    V5CapsuleStatus commitShadow(
        V5CapsuleBlobStore &store,
        V5ShadowWritePermit &permit,
        const uint8_t *legacy_input,
        size_t legacy_length,
        PersistentState &state_scratch,
        uint8_t *workspace,
        size_t workspace_capacity,
        V5CapsuleMetadata &metadata
    );

    // Recovery-only first publication.  The live authority must still be
    // Legacy and the one-shot permit is consumed before any write.  Empty or
    // CRC/length-torn slot 0 may be overwritten with the locally recomputed
    // generation-1 capsule.  After inspecting capsule media it re-reads the
    // exact authority-bound legacy slot into the single workspace, preventing
    // input/output aliasing from using bytes overwritten during inspection.
    // A fully written generation-1 image is accepted only after exact
    // byte/digest comparison. Any valid unexpected image, second-slot image,
    // or divergent pair quarantines instead of being erased.
    V5CapsuleStatus recoverOrCommitFirstShadow(
        V5CapsuleBlobStore &store,
        V5ShadowWritePermit &permit,
        StateBlobStore &legacy_store,
        uint8_t legacy_slot,
        PersistentState &state_scratch,
        uint8_t *workspace,
        size_t workspace_capacity,
        V5CapsuleMetadata &metadata
    );

    // Recovery-idempotent RescueVerified-only source catch-up.  The opaque
    // permit fixes both the authority-referenced predecessor and the unique
    // generation+1 capsule produced from the exact merged v4 slot.  A torn
    // target may be rewritten; a different complete successor quarantines.
    V5CapsuleStatus recoverOrCommitRescueVerifiedCatchUp(
        V5CapsuleBlobStore &store,
        Role1ReplayFloorCatchUpPermit &permit,
        StateBlobStore &legacy_store,
        uint8_t merged_legacy_slot,
        PersistentState &state_scratch,
        uint8_t *workspace,
        size_t workspace_capacity,
        V5CapsuleMetadata &metadata
    );

    // ACTIVE updates retain the migration source/activation identity loaded
    // from the current capsule.  Both the capsule and payload generations must
    // advance exactly once; readback never decodes into state_in_out.
    V5CapsuleStatus commitActive(
        V5CapsuleBlobStore &store,
        V5ActiveWritePermit &permit,
        PersistentState &state_in_out,
        uint8_t *workspace,
        size_t workspace_capacity,
        V5CapsuleMetadata &metadata
    );

    bool loaded() const;
    bool quarantined() const;
    uint8_t activeSlot() const;

#if defined(RANGELINK_NATIVE_TESTING)
    V5CapsuleStatus consumePromotionRequiredEvidenceForTesting(
        V5PromotionRequiredEvidence &evidence,
        const V5CapsuleReference &expected_predecessor,
        uint8_t *workspace,
        size_t workspace_capacity
    );
#endif

private:
    V5CapsuleStatus consumeLoadedEvidence(
        V5LoadedCapsuleEvidence &evidence,
        const V5CapsuleMetadata &expected,
        uint8_t expected_slot,
        uint8_t *workspace,
        size_t workspace_capacity
    );
    V5CapsuleStatus consumePromotionRequiredEvidence(
        V5PromotionRequiredEvidence &evidence,
        const V5CapsuleReference &expected_predecessor,
        uint8_t *workspace,
        size_t workspace_capacity
    );

    bool observed_;
    bool loaded_;
    bool quarantined_;
    uint8_t active_slot_;
    uint64_t active_generation_;
    uint64_t active_payload_generation_;
    uint32_t active_encoded_length_;
    uint64_t active_board_epoch_;
    uint8_t active_board_id_[16];
    uint8_t active_image_sha256_[kV5DigestBytes];
    V5ActivationId active_activation_id_;
    V5LegacySourceIdentity active_source_;
    V5CapsuleBlobStore *bound_store_;
    uint64_t observation_serial_;
    V5CapsuleMetadata current_metadata_;
    bool promotion_required_;
    V5CapsuleReference promotion_predecessor_;
    bool promotion_evidence_outstanding_;
    uint64_t promotion_evidence_serial_;

    friend class AtomicMigrationAuthorityStore;
};

} // namespace production
} // namespace rangelink
