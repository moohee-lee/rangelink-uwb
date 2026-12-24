#include "rangelink_production/platform_rescue_service.h"

#if defined(ARDUINO_ARCH_ESP32) && RANGELINK_OTA_IMAGE_ROLE == 2

#include <new>
#include <string.h>
#include <utility>

#include <esp_heap_caps.h>

#include "rangelink_production/byte_order.h"
#include "rangelink_production/crypto_provider.h"

namespace rangelink {
namespace production {

namespace {

constexpr uint8_t kPreparedIdentityDomain[] =
    "RangeLink-v2/rescue-prepared-identity-v1\0";

template <typename T>
class InPlace final {
public:
    InPlace() : value_(nullptr) {
        CryptoProvider::secureZero(storage_, sizeof(storage_));
    }

    ~InPlace() { reset(); }

    InPlace(const InPlace &) = delete;
    InPlace &operator=(const InPlace &) = delete;

    template <typename... Args>
    T *emplace(Args &&...args) {
        if (value_ != nullptr) return nullptr;
        value_ = new (static_cast<void *>(storage_))
            T(std::forward<Args>(args)...);
        return value_;
    }

    void reset() {
        if (value_ != nullptr) value_->~T();
        CryptoProvider::secureZero(storage_, sizeof(storage_));
        value_ = nullptr;
    }

    T *get() { return value_; }
    const T *get() const { return value_; }

private:
    alignas(T) uint8_t storage_[sizeof(T)];
    T *value_;
};

bool bytesNonzero(const uint8_t *bytes, size_t length) {
    if (bytes == nullptr || length == 0) return false;
    uint8_t aggregate = 0;
    for (size_t index = 0; index < length; ++index) {
        aggregate = static_cast<uint8_t>(aggregate | bytes[index]);
    }
    return aggregate != 0;
}

bool calculatePreparedIdentityDigest(
    const PersistentProvisioning &provisioning,
    uint8_t output[32]
) {
    CryptoProvider::secureZero(output, 32);
    if (!provisioning.board_identity_provisioned ||
        !provisioning.tls_identity_provisioned ||
        !provisioning.ota_key_provisioned ||
        provisioning.tls_certificate_length == 0 ||
        provisioning.tls_certificate_length >
            sizeof(provisioning.tls_certificate_der) ||
        provisioning.tls_private_key_length == 0 ||
        provisioning.tls_private_key_length >
            sizeof(provisioning.tls_private_key_der) ||
        !bytesNonzero(provisioning.board_id.bytes,
                      sizeof(provisioning.board_id.bytes)) ||
        provisioning.ota_public_key[0] != 0x04U ||
        !bytesNonzero(provisioning.ota_public_key + 1,
                      sizeof(provisioning.ota_public_key) - 1U)) {
        return false;
    }
    uint8_t lengths[4] = {};
    writeBe16(lengths, provisioning.tls_certificate_length);
    writeBe16(lengths + 2, provisioning.tls_private_key_length);
    const ByteSpan spans[] = {
        {kPreparedIdentityDomain, sizeof(kPreparedIdentityDomain) - 1U},
        {lengths, sizeof(lengths)},
        {provisioning.board_id.bytes,
         sizeof(provisioning.board_id.bytes)},
        {provisioning.tls_certificate_der,
         provisioning.tls_certificate_length},
        {provisioning.tls_private_key_der,
         provisioning.tls_private_key_length},
        {provisioning.ota_public_key,
         sizeof(provisioning.ota_public_key)},
    };
    const CryptoStatus status = CryptoProvider::sha256(
        spans, sizeof(spans) / sizeof(spans[0]), output);
    CryptoProvider::secureZero(lengths, sizeof(lengths));
    if (status != CryptoStatus::Ok) {
        CryptoProvider::secureZero(output, 32);
        return false;
    }
    return true;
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
        CryptoProvider::constantTimeEqual(
            left.image_sha256, right.image_sha256,
            sizeof(left.image_sha256));
}

bool capabilityEqual(
    const OtaImageCapabilityBinding &left,
    const OtaImageCapabilityBinding &right
) {
    return left.role == right.role &&
        left.reader_abi == right.reader_abi &&
        left.writer_schema == right.writer_schema &&
        left.readable_schema_mask == right.readable_schema_mask &&
        left.journal_abi == right.journal_abi &&
        left.authority_abi == right.authority_abi &&
        left.feature_mask == right.feature_mask &&
        left.verified_image_length == right.verified_image_length &&
        CryptoProvider::constantTimeEqual(
            left.product_id, right.product_id,
            sizeof(left.product_id));
}

bool runtimeObservationSuccessor(
    const RescueOtaRuntimeObservation &prior,
    const RescueOtaRuntimeObservation &next
) {
    return next.board_epoch == prior.board_epoch &&
        next.boot_session_nonce == prior.boot_session_nonce &&
        next.session_observation_sequence >
            prior.session_observation_sequence &&
        next.hardware_observation_sequence >
            prior.hardware_observation_sequence &&
        next.hardware_hardening_flags ==
            kMigrationRequiredHardwareHardeningFlags &&
        next.running_from_rescue &&
        next.stored_sta_profile_present &&
        next.stored_sta_associated &&
        next.active_normal_services == 0 &&
        CryptoProvider::constantTimeEqual(
            next.board_id, prior.board_id, sizeof(next.board_id)) &&
        CryptoProvider::constantTimeEqual(
            next.hardware_identity_sha256,
            prior.hardware_identity_sha256,
            sizeof(next.hardware_identity_sha256)) &&
        rescueIdentityEqual(next.running_rescue, prior.running_rescue) &&
        capabilityEqual(next.running_rescue_capability,
                        prior.running_rescue_capability) &&
        rescueIdentityEqual(next.primary_partition,
                            prior.primary_partition);
}

bool makeVerificationContext(
    const uint8_t ota_public_key[65],
    const RescueOtaSessionBinding &binding,
    OtaV2VerificationContext &output
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    if (ota_public_key == nullptr ||
        binding.intended_target_role != OtaImageRole::V5Operational ||
        binding.intended_reader_abi != kRangeLinkOtaReaderAbi ||
        binding.intended_journal_abi != kRangeLinkOtaJournalAbi ||
        binding.intended_authority_abi !=
            kRangeLinkMigrationAuthorityAbi ||
        binding.intended_feature_mask != 0 ||
        binding.rescue_software_version == 0 ||
        binding.exact_secure_version == 0 ||
        binding.target_partition_address == 0 ||
        binding.target_partition_size == 0) {
        return false;
    }
    memcpy(output.base.board_id.bytes, binding.board_id,
           sizeof(output.base.board_id.bytes));
    memcpy(output.base.product_id.bytes, binding.product_id,
           sizeof(output.base.product_id.bytes));
    memcpy(output.base.ota_public_key, ota_public_key,
           sizeof(output.base.ota_public_key));
    output.base.installed_software_version =
        binding.rescue_software_version;
    output.base.minimum_secure_version = binding.exact_secure_version;
    output.base.inactive_partition = binding.target_partition;
    output.base.ota_key_provisioned = true;
    output.inactive_partition_address =
        binding.target_partition_address;
    output.inactive_partition_size = binding.target_partition_size;
    output.allowed_image_role_mask =
        otaImageRoleMask(OtaImageRole::V5Operational);
    output.minimum_reader_abi = kRangeLinkOtaReaderAbi;
    output.required_journal_abi = kRangeLinkOtaJournalAbi;
    output.required_authority_abi = kRangeLinkMigrationAuthorityAbi;
    output.allowed_feature_mask = 0;
    return true;
}

} // namespace

struct ProductionRescueMaintenanceService::Impl {
    ProductionRescueMaintenanceService &owner;
    InPlace<EspRescueTransportRuntime> runtime_storage;
    InPlace<EspRescueOtaPlatformOps> platform_storage;
    InPlace<ProductionRescueOtaInstaller> installer_storage;
    InPlace<ProductionRescueOtaAuthenticator> authenticator_storage;
    InPlace<ProductionRescueOtaCoordinator> coordinator_storage;
    InPlace<ProductionRescueTransportCoordinatorPort> port_storage;
    InPlace<ProductionRescueTransport> transport_storage;
    EspRescueTransportRuntime *runtime;
    EspRescueOtaPlatformOps *platform;
    ProductionRescueOtaInstaller *installer;
    ProductionRescueOtaAuthenticator *authenticator;
    ProductionRescueOtaCoordinator *coordinator;
    ProductionRescueTransportCoordinatorPort *port;
    ProductionRescueTransport *transport;
    RescueMaintenanceAuthorityContinuation *authority;
    AtomicPersistentStore::ScratchLease scratch;
    RescueOtaSessionBinding binding;
    RescueOtaRuntimeObservation runtime_observation;
    OtaV2VerificationContext verification_context;
    uint8_t prepared_identity_sha256[32];
    uint8_t ota_public_key[65];
    uint8_t board_id[16];
    bool prepared;
    bool active;
    bool completed_released;

    Impl(
        ProductionRescueMaintenanceService &service,
        const PersistentProvisioning &provisioning
    ) : owner(service), runtime_storage{}, platform_storage{},
        installer_storage{}, authenticator_storage{}, coordinator_storage{},
        port_storage{}, transport_storage{}, runtime(nullptr), platform(nullptr),
        installer(nullptr), authenticator(nullptr), coordinator(nullptr),
        port(nullptr), transport(nullptr), authority(nullptr), scratch(),
        binding{}, runtime_observation{}, verification_context{},
        prepared_identity_sha256{}, ota_public_key{}, board_id{},
        prepared(false), active(false), completed_released(false) {
        const bool identity_valid = calculatePreparedIdentityDigest(
            provisioning, prepared_identity_sha256);
        if (!identity_valid) return;
        memcpy(ota_public_key, provisioning.ota_public_key,
               sizeof(ota_public_key));
        memcpy(board_id, provisioning.board_id.bytes, sizeof(board_id));
        // The complete object graph has fixed storage inside this INTERNAL
        // process-lifetime owner. The two platform pimpls are also constructed
        // now, before setup may start stored-STA association; consume/start
        // performs only placement construction and no heap allocation.
        runtime = runtime_storage.emplace(provisioning);
        if (runtime != nullptr && runtime->resourcesReady()) {
            platform = platform_storage.emplace(owner);
        }
        prepared = runtime != nullptr && runtime->resourcesReady() &&
            platform != nullptr && platform->resourcesReady();
        if (!prepared) clearPreparedIdentity();
    }

    ~Impl() {
        transport_storage.reset();
        transport = nullptr;
        port_storage.reset();
        port = nullptr;
        coordinator_storage.reset();
        coordinator = nullptr;
        authenticator_storage.reset();
        authenticator = nullptr;
        installer_storage.reset();
        installer = nullptr;
        platform_storage.reset();
        platform = nullptr;
        runtime_storage.reset();
        runtime = nullptr;
        scratch.release();
        clearPreparedIdentity();
    }

    void clearPreparedIdentity() {
        CryptoProvider::secureZero(
            prepared_identity_sha256, sizeof(prepared_identity_sha256));
        CryptoProvider::secureZero(ota_public_key,
                                   sizeof(ota_public_key));
        CryptoProvider::secureZero(board_id, sizeof(board_id));
        CryptoProvider::secureZero(&binding, sizeof(binding));
        CryptoProvider::secureZero(&runtime_observation,
                                   sizeof(runtime_observation));
        CryptoProvider::secureZero(&verification_context,
                                   sizeof(verification_context));
        prepared = false;
        active = false;
        completed_released = false;
        authority = nullptr;
    }
};

ProductionRescueMaintenanceService::ProductionRescueMaintenanceService()
    : impl_(nullptr) {}

ProductionRescueMaintenanceService::~ProductionRescueMaintenanceService() {
    shutdown();
}

bool ProductionRescueMaintenanceService::prepareIdentity(
    const PersistentProvisioning &provisioning
) {
    if (impl_ != nullptr) return false;
    static_assert(sizeof(Impl) == 14840U,
                  "Role-2 rescue service owner size changed");
    static_assert(alignof(Impl) == 8U,
                  "Role-2 rescue service owner alignment changed");
    void *const storage = heap_caps_aligned_alloc(
        alignof(Impl),
        sizeof(Impl), MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    if (storage == nullptr) return false;
    CryptoProvider::secureZero(storage, sizeof(Impl));
    Impl *const candidate = new (storage) Impl(*this, provisioning);
    if (!candidate->prepared) {
        candidate->~Impl();
        CryptoProvider::secureZero(storage, sizeof(Impl));
        heap_caps_free(storage);
        return false;
    }
    impl_ = candidate;
    return true;
}

bool ProductionRescueMaintenanceService::consumeAdmissionAndStart(
    RescueOtaSessionAdmission &admission,
    const RescueOtaSessionBinding &binding,
    const RescueOtaRuntimeObservation &runtime_observation,
    const PersistentProvisioning &provisioning,
    AtomicPersistentStore::ScratchLease &&scratch_lease,
    RescueMaintenanceAuthorityContinuation &authority_continuation,
    uint64_t now_ms
) {
    uint8_t current_identity_sha256[32] = {};
    uint8_t ota_key_sha256[32] = {};
    const ByteSpan ota_key_span = {
        impl_ == nullptr ? nullptr : impl_->ota_public_key,
        impl_ == nullptr ? 0U : sizeof(impl_->ota_public_key),
    };
    const bool identity_current = impl_ != nullptr && impl_->prepared &&
        !impl_->active && impl_->runtime != nullptr &&
        impl_->runtime->resourcesReady() && impl_->platform != nullptr &&
        impl_->platform->resourcesReady() && impl_->installer == nullptr &&
        impl_->authenticator == nullptr && impl_->coordinator == nullptr &&
        impl_->port == nullptr && impl_->transport == nullptr &&
        scratch_lease.valid() && scratch_lease.data() != nullptr &&
        now_ms != 0 &&
        calculatePreparedIdentityDigest(
            provisioning, current_identity_sha256) &&
        CryptoProvider::constantTimeEqual(
            current_identity_sha256, impl_->prepared_identity_sha256,
            sizeof(current_identity_sha256)) &&
        CryptoProvider::constantTimeEqual(
            binding.board_id, impl_->board_id, sizeof(impl_->board_id)) &&
        CryptoProvider::sha256(&ota_key_span, 1, ota_key_sha256) ==
            CryptoStatus::Ok &&
        CryptoProvider::constantTimeEqual(
            ota_key_sha256, binding.ota_public_key_digest,
            sizeof(ota_key_sha256)) &&
        runtime_observation.boot_session_nonce ==
            binding.boot_session_nonce &&
        runtime_observation.board_epoch == binding.board_epoch &&
        runtime_observation.running_from_rescue &&
        runtime_observation.stored_sta_profile_present &&
        runtime_observation.stored_sta_associated &&
        runtime_observation.active_normal_services == 0 &&
        CryptoProvider::constantTimeEqual(
            runtime_observation.board_id, binding.board_id,
            sizeof(binding.board_id));
    CryptoProvider::secureZero(current_identity_sha256,
                               sizeof(current_identity_sha256));
    CryptoProvider::secureZero(ota_key_sha256, sizeof(ota_key_sha256));
    if (!identity_current ||
        !makeVerificationContext(
            impl_->ota_public_key, binding,
            impl_->verification_context)) {
        scratch_lease.release();
        shutdown();
        return false;
    }

    // Storage for the whole graph was reserved inside the INTERNAL Impl before
    // Wi-Fi startup. These placement constructions cannot allocate.
    if (impl_->platform != nullptr) {
        impl_->installer = impl_->installer_storage.emplace(*impl_->platform);
    }
    if (impl_->installer != nullptr &&
        impl_->installer->resourcesReady()) {
        impl_->authenticator = impl_->authenticator_storage.emplace();
    }
    if (impl_->authenticator != nullptr) {
        impl_->coordinator = impl_->coordinator_storage.emplace(
            *impl_->authenticator, *impl_->installer, *impl_->platform);
    }
    if (impl_->coordinator != nullptr) {
        impl_->port = impl_->port_storage.emplace(
            *impl_->coordinator, impl_->verification_context, *this);
    }
    if (impl_->port != nullptr) {
        impl_->transport = impl_->transport_storage.emplace(
            *impl_->port, *impl_->runtime);
    }
    if (impl_->transport == nullptr) {
        scratch_lease.release();
        shutdown();
        return false;
    }

    impl_->binding = binding;
    impl_->runtime_observation = runtime_observation;
    impl_->authority = &authority_continuation;
    impl_->scratch = std::move(scratch_lease);
    impl_->active = true;
    impl_->completed_released = false;

    const RescueOtaRole2ServicePolicy policy =
        RescueOtaRole2ServicePolicy::secureDefaults(true);
    const RescueOtaSessionConfig session_config =
        RescueOtaSessionConfig::secureDefaults();
    if (impl_->port->arm(
            admission, binding, policy, session_config, now_ms) !=
            PlatformRescueOtaStatus::Ok) {
        shutdown();
        return false;
    }
    RescueTransportPrerequisites prerequisites = {};
    prerequisites.boot_mode = MigrationBootMode::V5Maintenance;
    prerequisites.stored_sta_profile_present = true;
    prerequisites.stored_sta_association_only = true;
    prerequisites.stored_sta_associated = true;
    prerequisites.provisioning_active = false;
    prerequisites.ap_active = false;
    prerequisites.rescue_tls_listener_enabled = true;
    prerequisites.rescue_discovery_enabled = true;
    prerequisites.durable_maintenance_receipt_accepted = true;
    prerequisites.active_normal_services = 0;
    prerequisites.expected_protocol_version =
        kRescueTransportProtocolVersion;
    prerequisites.maintenance_intent_generation =
        binding.maintenance_intent_generation;
    memcpy(prerequisites.expected_discovery_scope_hash,
           binding.discovery_scope_hash,
           sizeof(prerequisites.expected_discovery_scope_hash));
    const RescueTransportStatus started = impl_->transport->begin(
        prerequisites, binding, RescueTransportConfig::secureDefaults(),
        now_ms);
    CryptoProvider::secureZero(&prerequisites, sizeof(prerequisites));
    if (started != RescueTransportStatus::Ok) {
        shutdown();
        return false;
    }
    return true;
}

bool ProductionRescueMaintenanceService::readyForAuthenticatedInstall()
    const {
    return impl_ != nullptr && impl_->prepared && impl_->active &&
        !impl_->completed_released && impl_->authority != nullptr &&
        impl_->scratch.valid() &&
        impl_->authority->readyForAuthenticatedInstall();
}

RescueOtaSessionStatus
ProductionRescueMaintenanceService::beginVerifiedInstall(
    ProductionRescueOtaCoordinator &coordinator,
    uint64_t client_id,
    RescueOtaManifestAuthorization &authorization,
    const RescueTransportAuthenticatedInstallContext &transport_context,
    uint64_t now_ms
) {
    if (!readyForAuthenticatedInstall() ||
        impl_->coordinator != &coordinator) {
        authorization.invalidate();
        return RescueOtaSessionStatus::AdmissionRejected;
    }
    return impl_->authority->beginAuthenticatedInstall(
        coordinator, client_id, authorization, transport_context,
        *this, impl_->scratch, now_ms);
}

bool ProductionRescueMaintenanceService::releaseCompletedInstall() {
    if (impl_ == nullptr || !impl_->active || impl_->completed_released ||
        impl_->authority == nullptr || !impl_->scratch.valid() ||
        impl_->coordinator == nullptr ||
        impl_->coordinator->state() != RescueOtaSessionState::Completed) {
        return false;
    }
    impl_->scratch.release();
    impl_->authority->abortAuthenticatedInstall();
    impl_->authority = nullptr;
    impl_->completed_released = true;
    impl_->active = false;
    CryptoProvider::secureZero(&impl_->runtime_observation,
                               sizeof(impl_->runtime_observation));
    CryptoProvider::secureZero(&impl_->binding, sizeof(impl_->binding));
    CryptoProvider::secureZero(&impl_->verification_context,
                               sizeof(impl_->verification_context));
    return true;
}

void ProductionRescueMaintenanceService::abortAndRelease() {
    if (impl_ == nullptr) return;
    if (impl_->authority != nullptr) {
        impl_->authority->abortAuthenticatedInstall();
        impl_->authority = nullptr;
    }
    impl_->scratch.release();
    impl_->active = false;
    CryptoProvider::secureZero(&impl_->runtime_observation,
                               sizeof(impl_->runtime_observation));
    CryptoProvider::secureZero(&impl_->binding, sizeof(impl_->binding));
    CryptoProvider::secureZero(&impl_->verification_context,
                               sizeof(impl_->verification_context));
}

bool ProductionRescueMaintenanceService::readRuntimeIdentity(
    RescueOtaRuntimeObservation &output
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    if (impl_ == nullptr || !impl_->active || impl_->completed_released) {
        return false;
    }
    output = impl_->runtime_observation;
    return true;
}

bool ProductionRescueMaintenanceService::replaceForAuthenticatedInstall(
    const RescueOtaRuntimeObservation &observation
) {
    if (impl_ == nullptr || !impl_->active || impl_->completed_released ||
        !runtimeObservationSuccessor(
            impl_->runtime_observation, observation)) {
        return false;
    }
    impl_->runtime_observation = observation;
    return true;
}

RescueTransportStatus ProductionRescueMaintenanceService::poll(
    uint64_t now_ms
) {
    if (impl_ == nullptr || !impl_->active || impl_->transport == nullptr ||
        impl_->runtime == nullptr) {
        return RescueTransportStatus::AlreadyTerminal;
    }
    return impl_->runtime->poll(*impl_->transport, now_ms);
}

void ProductionRescueMaintenanceService::shutdown() {
    if (impl_ == nullptr) return;
    if (impl_->transport != nullptr) impl_->transport->shutdown();
    abortAndRelease();
    Impl *const prior = impl_;
    impl_ = nullptr;
    prior->~Impl();
    CryptoProvider::secureZero(prior, sizeof(*prior));
    heap_caps_free(prior);
}

bool ProductionRescueMaintenanceService::active() const {
    return impl_ != nullptr && impl_->active &&
        !impl_->completed_released;
}

} // namespace production
} // namespace rangelink

#endif
