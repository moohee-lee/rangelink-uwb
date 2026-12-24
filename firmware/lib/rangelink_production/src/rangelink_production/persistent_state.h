#pragma once

#include <stddef.h>
#include <stdint.h>
#include <atomic>

#include "rangelink_core/alias.h"
#include "rangelink_core/fixed_types.h"

namespace rangelink {
namespace production {

// Keep the legacy wire versions explicit.  Future readers must not infer field
// presence from whichever version happens to be current: v4 added the deleted
// tombstone flag and the persistent LAN-operation cache, while v3 has neither.
constexpr uint16_t kPersistentSchemaVersionV3 = 3;
constexpr uint16_t kPersistentSchemaVersionV4 = 4;
constexpr uint16_t kPersistentSchemaVersion = kPersistentSchemaVersionV4;
constexpr uint16_t kPersistentPreviousSchemaVersion =
    kPersistentSchemaVersionV3;
constexpr size_t kPersistentRegistrationCapacity = 8;
constexpr size_t kPersistentRequestCacheCapacity = 16;
constexpr size_t kPersistentLanOperationCacheCapacity = 64;
constexpr size_t kPersistentLanReplayCacheCapacity = 64;
constexpr size_t kPersistentTlsCertificateMaximumBytes = 2048;
constexpr size_t kPersistentTlsPrivateKeyMaximumBytes = 512;
constexpr size_t kPersistentWifiSsidMaximumBytes = 32;
constexpr size_t kPersistentWifiPskMaximumBytes = 64;
constexpr size_t kPersistentWifiSecurity2SaltBytes = 16;
constexpr size_t kPersistentWifiSecurity2VerifierBytes = 384;
constexpr size_t kPersistentImageMaximumBytes = 20480;

enum class PersistentRegistrationState : uint8_t {
    Unregistered = 0,
    Pending = 1,
    Approved = 2,
    Rejected = 3,
    Expired = 4,
    Revoked = 5,
};

struct PersistentRegistration {
    bool occupied;
    bool tombstone;
    // A deleted record remains as a privacy-scrubbed authorization tombstone.
    // This bit distinguishes an acknowledged Edge deletion from a revoke while
    // preserving the registration/device identity needed to prevent replay.
    bool deleted;
    PersistentRegistrationState state;
    core::DeviceId device_id;
    core::RequestId active_request_id;
    core::FixedBytes<16> registration_id;
    core::PublicKeyFingerprint identity_fingerprint;
    uint8_t identity_public_key[65];
    core::Alias alias;
    uint64_t status_generation;
    uint32_t credential_generation;
    uint32_t policy_revision;
    uint32_t threshold_mm;
    // SHA-256 of the canonical Android capability document accepted when this
    // registration was created.  Session negotiation must match this digest;
    // a newly connected client cannot silently broaden an approved record.
    uint8_t capability_digest[32];
    uint64_t updated_at_ms;
    uint64_t pending_expires_at_ms;
    // Runtime sampling never commits this field on every measurement.  It is
    // only checkpointed by an explicit, rate-limited maintenance transaction.
    uint64_t last_seen_ms;
};

enum class PersistentLanOperationKind : uint8_t {
    RegistrationDecision = 1,
    ThresholdSet = 2,
};

// Stable Edge operation IDs are independent from transport message IDs. This
// bounded cache makes a newly sequenced retry idempotent across TLS reconnects
// and board restarts, while a changed body under the same ID fails closed.
struct PersistentLanOperationResult {
    bool occupied;
    PersistentLanOperationKind kind;
    core::RequestId operation_id;
    uint8_t operation_hash[32];
    uint8_t record_index;
    PersistentRegistrationState resulting_state;
    bool resulting_deleted;
    uint64_t status_generation;
    uint32_t credential_generation;
    uint64_t board_revision;
    uint32_t policy_revision;
    uint32_t threshold_mm;
};

struct PersistentRequestResult {
    bool occupied;
    core::RequestId request_id;
    uint8_t body_hash[32];
    uint16_t result_code;
    uint64_t result_generation;
    uint8_t record_index;
    // A compact, non-secret status snapshot keeps application idempotency
    // deterministic even after a rejected/expired slot is reused by a newer
    // logical registration.  Current records still take precedence for status
    // queries so approve/revoke transitions are observed immediately.
    core::DeviceId device_id;
    core::FixedBytes<16> registration_id;
    PersistentRegistrationState state;
    uint64_t status_generation;
    uint32_t credential_generation;
    uint64_t updated_at_ms;
    uint64_t expires_at_ms;
};

// Token-bearing pairing.claim.result records are deliberately never inserted.
// A normal authenticated duplicate can be reconstructed from this compact
// descriptor without persisting an entire (up to 64 KiB) JSON response.
struct PersistentLanResult {
    bool occupied;
    uint64_t epoch;
    uint64_t sequence;
    core::RequestId message_id;
    uint8_t canonical_payload_hash[32];
    uint16_t response_kind;
    uint64_t result_generation;
};

struct PersistentPairing {
    bool claim_code_provisioned;
    bool claim_consumed;
    bool pairing_provisioned;
    uint8_t claim_code_verifier[32];
    uint64_t claim_generation;
    core::FixedBytes<16> claim_credential_id;
    core::FixedBytes<16> credential_id;
    uint8_t token_verifier[32];
    uint32_t key_id;
    uint64_t epoch;
    uint64_t credential_generation;
    uint64_t next_receive_sequence;
    uint64_t next_transmit_sequence;
};

struct PersistentProvisioning {
    bool board_identity_provisioned;
    bool tls_identity_provisioned;
    bool ota_key_provisioned;
    bool wifi_provisioned;
    bool wifi_security2_provisioned;
    core::FixedBytes<16> board_id;
    uint8_t board_identity_private_key[32];
    uint8_t board_identity_public_key[65];
    uint8_t board_identity_fingerprint[32];
    uint16_t tls_certificate_length;
    uint16_t tls_private_key_length;
    uint8_t tls_certificate_der[kPersistentTlsCertificateMaximumBytes];
    uint8_t tls_private_key_der[kPersistentTlsPrivateKeyMaximumBytes];
    uint8_t ota_public_key[65];
    uint32_t minimum_secure_version;
    uint64_t installed_software_version;
    bool ota_pending_confirmation;
    uint8_t ota_pending_partition;
    uint32_t ota_pending_secure_version;
    uint64_t ota_pending_software_version;
    uint8_t ota_pending_image_digest[32];
    uint8_t wifi_ssid_length;
    uint8_t wifi_psk_length;
    uint8_t wifi_security2_salt_length;
    uint16_t wifi_security2_verifier_length;
    uint8_t wifi_ssid[kPersistentWifiSsidMaximumBytes];
    uint8_t wifi_psk[kPersistentWifiPskMaximumBytes];
    uint8_t wifi_security2_salt[kPersistentWifiSecurity2SaltBytes];
    uint8_t wifi_security2_verifier[kPersistentWifiSecurity2VerifierBytes];
};

struct PersistentState {
    uint64_t storage_generation;
    uint64_t board_epoch;
    uint64_t board_revision;
    PersistentRegistration registrations[kPersistentRegistrationCapacity];
    PersistentRequestResult request_results[kPersistentRequestCacheCapacity];
    PersistentLanOperationResult
        lan_operation_results[kPersistentLanOperationCacheCapacity];
    PersistentLanResult lan_results[kPersistentLanReplayCacheCapacity];
    PersistentPairing pairing;
    PersistentProvisioning provisioning;
};

enum class StateCodecStatus : uint8_t {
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
    Quarantined,
};

uint32_t crc32(const uint8_t *bytes, size_t length);
void initializeEmptyState(PersistentState &state, uint64_t board_epoch);
void clearPersistentState(PersistentState &state);
StateCodecStatus encodePersistentState(
    const PersistentState &state,
    uint8_t *output,
    size_t capacity,
    size_t &output_length
);
StateCodecStatus decodePersistentState(
    const uint8_t *input,
    size_t length,
    PersistentState &output
);

class StateBlobStore {
public:
    virtual ~StateBlobStore() {}
    virtual bool readSlot(uint8_t slot, uint8_t *output, size_t capacity, size_t &length) = 0;
    virtual bool writeSlot(uint8_t slot, const uint8_t *input, size_t length) = 0;
};

enum class PersistentScratchBackingReleaseStatus : uint8_t {
    Released = 0,
    AlreadyReleased,
    Busy,
    InvalidState,
};

class AtomicPersistentStore {
public:
    // A single external caller may borrow the store's lazily allocated image
    // scratch for sequential OTA/migration work. On ESP32 the backing arena is
    // allocated only from internal 8-bit-capable RAM; external PSRAM is never
    // accepted. The lease cannot be copied and scrubs the whole
    // buffer when it is released. While leased,
    // ordinary load/commit fail closed; an owner must explicitly pass this
    // exact lease to the overload that is allowed to destroy workspace bytes.
    // The store owns the backing storage and must outlive every lease it issues;
    // destroying/replacing a store while a lease exists is invalid usage.
    class ScratchLease {
    public:
        ScratchLease();
        ~ScratchLease();
        ScratchLease(ScratchLease &&other) noexcept;
        ScratchLease &operator=(ScratchLease &&other) noexcept;
        ScratchLease(const ScratchLease &) = delete;
        ScratchLease &operator=(const ScratchLease &) = delete;

        bool valid() const;
        uint8_t *data() const;
        size_t capacity() const;
        void release();

    private:
        friend class AtomicPersistentStore;
        explicit ScratchLease(AtomicPersistentStore *owner);
        std::atomic<AtomicPersistentStore *> owner_;
    };

    AtomicPersistentStore();
    ~AtomicPersistentStore();
    AtomicPersistentStore(const AtomicPersistentStore &) = delete;
    AtomicPersistentStore &operator=(const AtomicPersistentStore &) = delete;
    AtomicPersistentStore(AtomicPersistentStore &&) = delete;
    AtomicPersistentStore &operator=(AtomicPersistentStore &&) = delete;

    StateCodecStatus load(StateBlobStore &store, PersistentState &output);
    StateCodecStatus load(
        StateBlobStore &store,
        PersistentState &output,
        ScratchLease &lease
    );
    StateCodecStatus commit(StateBlobStore &store, PersistentState &state);
    StateCodecStatus commit(
        StateBlobStore &store,
        PersistentState &state,
        ScratchLease &lease
    );
    ScratchLease acquireScratchLease();
    // Reserve INTERNAL backing without borrowing or wiping it. Uses the same
    // exclusion as a store operation; a live lease/operation returns false.
    // Actual plaintext users must still acquire and release a ScratchLease.
    bool reserveScratchBackingForRuntime();
    // Narrow boot-only memory gap for an offline hardware probe. The caller
    // must first release every ScratchLease. This method atomically owns the
    // Idle state, wipes and actually frees the INTERNAL backing, and never
    // changes the selected persistent root. A concurrent lease/store/reentry
    // is rejected as Busy. Before any later store mutation, guard, listener or
    // network action, the caller must reacquire an ordinary ScratchLease.
    PersistentScratchBackingReleaseStatus
    releaseIdleScratchBackingForOfflineProbe();
    // AP setup may release the idle INTERNAL backing. Normal runtime reserves
    // it again before BLE connections can fragment the heap; plaintext is
    // still wiped after each bounded store operation or lease.
    PersistentScratchBackingReleaseStatus
    releaseIdleScratchBackingForRuntime();
    bool loaded() const;
    uint8_t activeSlot() const;
    bool quarantined() const;

#if defined(RANGELINK_PHASE2_C3_STANDALONE) || \
    defined(RANGELINK_NATIVE_TESTING)
    // Deterministic fail-closed coverage for the next allocation while the
    // backing is absent. Has no effect while the arena remains allocated.
    void forceScratchAllocationFailureForTesting(bool enabled);
    bool scratchBackingAllocatedForTesting() const;
    uint64_t scratchAllocationCountForTesting() const;
    uint64_t scratchFreeCountForTesting() const;
    bool lastScratchFreeWasZeroForTesting() const;
    bool fillIdleScratchBackingForTesting(uint8_t value);
#endif

private:
    bool loaded_;
    bool quarantined_;
    enum class ScratchState : uint8_t {
        Idle = 0,
        LeaseOwned,
        StoreOperation,
        LeaseStoreOperation,
        LeaseReleasePending,
        BackingReleaseOperation,
    };
    std::atomic<uint8_t> scratch_state_;
    uint8_t active_slot_;
    uint8_t *scratch_;
#if defined(RANGELINK_PHASE2_C3_STANDALONE) || \
    defined(RANGELINK_NATIVE_TESTING)
    bool force_scratch_allocation_failure_for_testing_;
    uint64_t scratch_allocation_count_for_testing_;
    uint64_t scratch_free_count_for_testing_;
    bool last_scratch_free_was_zero_for_testing_;
#endif

    StateCodecStatus inspectSlot(
        StateBlobStore &store,
        uint8_t slot,
        uint64_t &generation,
        size_t &length,
        uint8_t image_digest[32],
        bool &valid,
        PersistentState &verification_scratch
    );
    StateCodecStatus loadImpl(StateBlobStore &store, PersistentState &output);
    StateCodecStatus commitImpl(StateBlobStore &store, PersistentState &state);
    bool ensureScratchAllocated();
    void destroyScratch();
    bool ownsScratchLease(const ScratchLease &lease) const;
    void releaseScratchLease();
    void completeLeaseStoreOperation();

    friend class EspOtaCoordinatorPlatform;
    friend class ProductionOtaInstaller;
    friend class ProductionOtaBootGuard;
    friend class ProductionMigrationBootGuard;
};

} // namespace production
} // namespace rangelink
