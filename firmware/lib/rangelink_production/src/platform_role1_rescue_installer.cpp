#include "rangelink_production/platform_role1_rescue_installer.h"

#include <string.h>

#include "rangelink_production/crypto_provider.h"

namespace rangelink {
namespace production {
namespace {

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

bool partitionEqual(
    const OtaPartitionIdentity &left,
    const OtaPartitionIdentity &right
) {
    return left.slot == right.slot && left.address == right.address &&
        left.size == right.size;
}

bool role1ContextExact(
    const OtaV2VerificationContext &context,
    const OtaImageContract &source,
    const OtaManifestV2 &manifest
) {
    return context.base.ota_key_provisioned &&
        !bytesZero(context.base.board_id.bytes,
                   sizeof(context.base.board_id.bytes)) &&
        bytesEqual(context.base.product_id.bytes, kRangeLinkOtaProductId,
                   sizeof(kRangeLinkOtaProductId)) &&
        bytesEqual(manifest.product_id.bytes, kRangeLinkOtaProductId,
                   sizeof(kRangeLinkOtaProductId)) &&
        context.base.installed_software_version == source.software_version &&
        context.base.minimum_secure_version == source.secure_version &&
        context.base.inactive_partition == manifest.target_partition &&
        context.inactive_partition_address ==
            manifest.target_partition_address &&
        context.inactive_partition_size == manifest.target_partition_size &&
        context.allowed_image_role_mask ==
            otaImageRoleMask(OtaImageRole::V5RescueMigrator) &&
        context.minimum_reader_abi == kRangeLinkOtaReaderAbi &&
        context.required_journal_abi == kRangeLinkOtaJournalAbi &&
        context.required_authority_abi == kRangeLinkMigrationAuthorityAbi &&
        context.allowed_feature_mask == 0;
}

OtaImageCapabilityBinding capabilityFromContract(
    const OtaImageContract &image
) {
    OtaImageCapabilityBinding binding = {};
    memcpy(binding.product_id, image.product_id, sizeof(binding.product_id));
    binding.role = image.role;
    binding.reader_abi = image.reader_abi;
    binding.writer_schema = image.writer_schema;
    binding.readable_schema_mask = image.readable_schema_mask;
    binding.journal_abi = image.journal_abi;
    binding.authority_abi = image.authority_abi;
    binding.feature_mask = image.feature_mask;
    binding.verified_image_length = image.verified_image_length;
    return binding;
}

PlatformRole1RescueInstallerStatus mapContractStatus(
    OtaInstallerContractStatus status
) {
    switch (status) {
    case OtaInstallerContractStatus::Ok:
        return PlatformRole1RescueInstallerStatus::Ok;
    case OtaInstallerContractStatus::ExtraBytes:
        return PlatformRole1RescueInstallerStatus::ExtraBytes;
    case OtaInstallerContractStatus::ShortImage:
        return PlatformRole1RescueInstallerStatus::ShortImage;
    case OtaInstallerContractStatus::DigestMismatch:
        return PlatformRole1RescueInstallerStatus::DigestMismatch;
    case OtaInstallerContractStatus::DescriptorMismatch:
        return PlatformRole1RescueInstallerStatus::DescriptorMismatch;
    case OtaInstallerContractStatus::ReadbackMismatch:
        return PlatformRole1RescueInstallerStatus::ReadbackFailure;
    case OtaInstallerContractStatus::FlashFailure:
        return PlatformRole1RescueInstallerStatus::FlashFailure;
    case OtaInstallerContractStatus::InvalidArgument:
        return PlatformRole1RescueInstallerStatus::InvalidArgument;
    default:
        return PlatformRole1RescueInstallerStatus::InvalidState;
    }
}

bool role1RescueInvalidateOutcomeAccepted(
    int32_t result,
    int32_t success_result,
    int32_t already_invalid_result,
    bool source_still_exact,
    bool target_not_selectable
) {
    return source_still_exact && target_not_selectable &&
        (result == success_result || result == already_invalid_result);
}

} // namespace

bool role1RescuePreWriteTargetIsDisposable(
    Role1RescuePreWriteTargetState state
) {
    return state == Role1RescuePreWriteTargetState::NotFound ||
        state == Role1RescuePreWriteTargetState::Undefined ||
        state == Role1RescuePreWriteTargetState::Valid ||
        state == Role1RescuePreWriteTargetState::Invalid ||
        state == Role1RescuePreWriteTargetState::Aborted;
}

#if defined(RANGELINK_NATIVE_TESTING) || \
    defined(RANGELINK_PHASE2_C3_STANDALONE) || \
    defined(RANGELINK_ROLE1_PLAN_STANDALONE)
bool role1RescueInvalidateOutcomeAcceptedForTesting(
    int32_t result,
    int32_t success_result,
    int32_t already_invalid_result,
    bool source_still_exact,
    bool target_not_selectable
) {
    return role1RescueInvalidateOutcomeAccepted(
        result, success_result, already_invalid_result,
        source_still_exact, target_not_selectable);
}
#endif

VerifiedRole1RescueInstall::VerifiedRole1RescueInstall()
    : valid_(false), issuer_(nullptr), issuer_serial_(0),
      transaction_digest_{} {}

VerifiedRole1RescueInstall::~VerifiedRole1RescueInstall() { clear(); }

bool VerifiedRole1RescueInstall::valid() const { return valid_; }

void VerifiedRole1RescueInstall::clear() {
    valid_ = false;
    issuer_ = nullptr;
    issuer_serial_ = 0;
    CryptoProvider::secureZero(
        transaction_digest_, sizeof(transaction_digest_));
}

ProductionRole1RescueInstaller::ProductionRole1RescueInstaller(
    Role1RescueInstallerPlatformOps &platform
) : platform_(platform), plan_{}, transaction_input_{},
    pending_transaction_(), target_write_permit_(), intent_journal_(nullptr),
    intent_store_(nullptr), intent_record_(nullptr), gate_(), evidence_serial_(0),
    outstanding_evidence_serial_(0), streamed_length_(0),
    status_(PlatformRole1RescueInstallerStatus::Idle),
    flash_active_(false), flash_reserved_(false), plan_ready_(false),
    intent_bound_(false),
    reboot_retry_(false), recovery_restart_required_(false)
#if defined(RANGELINK_NATIVE_TESTING) || \
    defined(RANGELINK_ROLE1_PLAN_STANDALONE)
    , test_target_write_intent_(false)
#endif
    {}

ProductionRole1RescueInstaller::~ProductionRole1RescueInstaller() {
    reset(true);
}

PlatformRole1RescueInstallerStatus
ProductionRole1RescueInstaller::snapshotPlan(
    const Role1RescueInstallPlan &plan
) {
    if (outstanding_evidence_serial_ != 0) {
        return PlatformRole1RescueInstallerStatus::InvalidState;
    }
    // The owner must serialize the entry copy itself.  After that single
    // snapshot, every verification and derived transaction uses only the
    // installer-owned bytes, so a transport buffer cannot be substituted
    // between authorization and flash mutation.
    plan_ = plan;
    const Role1RescueInstallPlan &snapshot = plan_;
    OtaImageContract target = {};
    VerifiedOtaManifestEvidence evidence;
    if (snapshot.signed_manifest.image_role !=
            OtaImageRole::V5RescueMigrator ||
        !snapshot.signed_manifest.production_profile ||
        snapshot.compatibility_source.role !=
            OtaImageRole::CompatibilityOperational ||
        !isCanonicalOtaPartition(snapshot.compatibility_source.partition) ||
        snapshot.compatibility_source.partition.slot ==
            static_cast<OtaImageSlot>(
                snapshot.signed_manifest.target_partition) ||
        snapshot.source_minimum_secure_version == 0 ||
        snapshot.source_minimum_secure_version !=
            snapshot.compatibility_source.secure_version ||
        snapshot.persistent_state_generation == 0 ||
        snapshot.persistent_state_generation == UINT64_MAX ||
        snapshot.persistent_state_installed_software_version !=
            snapshot.compatibility_source.software_version ||
        bytesZero(snapshot.persistent_state_digest,
                  sizeof(snapshot.persistent_state_digest)) ||
        !role1ContextExact(
            snapshot.verification_context, snapshot.compatibility_source,
            snapshot.signed_manifest)) {
        return PlatformRole1RescueInstallerStatus::PolicyRejected;
    }
    if (makeVerifiedOtaManifestV2Evidence(
            snapshot.signed_manifest, snapshot.verification_context,
            evidence) !=
            OtaStatus::Ok ||
        makeOtaImageContract(snapshot.signed_manifest, target) !=
            OtaTransactionContractStatus::Ok ||
        target.role != OtaImageRole::V5RescueMigrator ||
        target.secure_version !=
            snapshot.compatibility_source.secure_version) {
        CryptoProvider::secureZero(&target, sizeof(target));
        return PlatformRole1RescueInstallerStatus::ManifestRejected;
    }

    OtaTransactionContractInput input = {};
    input.kind = OtaTransactionKind::RescueValidation;
    memcpy(input.board_id,
           snapshot.verification_context.base.board_id.bytes,
           sizeof(input.board_id));
    input.verified_manifest = evidence;
    input.source = snapshot.compatibility_source;
    input.target = target;
    input.source_minimum_secure_version =
        snapshot.source_minimum_secure_version;
    input.persistent_state_generation =
        snapshot.persistent_state_generation;
    input.persistent_state_installed_software_version =
        snapshot.persistent_state_installed_software_version;
    memcpy(input.persistent_state_digest,
           snapshot.persistent_state_digest,
           sizeof(input.persistent_state_digest));
    memcpy(input.target_persistent_state_digest,
           snapshot.persistent_state_digest,
           sizeof(input.target_persistent_state_digest));

    uint8_t digest[32] = {};
    const OtaTransactionContractStatus digest_status =
        calculateOtaTransactionDigest(input, digest);
    const OtaTransactionContractStatus transaction_status =
        digest_status == OtaTransactionContractStatus::Ok
        ? makeVerifiedSignedV2OtaTransaction(
              snapshot.signed_manifest, input, pending_transaction_)
        : digest_status;
    CryptoProvider::secureZero(digest, sizeof(digest));
    CryptoProvider::secureZero(&target, sizeof(target));
    if (transaction_status != OtaTransactionContractStatus::Ok) {
        CryptoProvider::secureZero(&input, sizeof(input));
        return transaction_status ==
                OtaTransactionContractStatus::ResourceLimit
            ? PlatformRole1RescueInstallerStatus::ResourceLimit
            : PlatformRole1RescueInstallerStatus::TransactionRejected;
    }
    transaction_input_ = input;
    CryptoProvider::secureZero(&input, sizeof(input));
    plan_ready_ = true;
    streamed_length_ = 0;
    return PlatformRole1RescueInstallerStatus::Ok;
}

PlatformRole1RescueInstallerStatus ProductionRole1RescueInstaller::prepare(
    const Role1RescueInstallPlan &plan
) {
    if (!platform_.resourcesReady()) {
        return fail(
            PlatformRole1RescueInstallerStatus::ResourceLimit, false);
    }
    if (flash_active_ || plan_ready_ || intent_bound_ ||
        recovery_restart_required_ || target_write_permit_.valid() ||
        outstanding_evidence_serial_ != 0) {
        return fail(
            PlatformRole1RescueInstallerStatus::InvalidState, true);
    }
    reset(false);
    PlatformRole1RescueInstallerStatus result = snapshotPlan(plan);
    if (result != PlatformRole1RescueInstallerStatus::Ok) {
        return fail(result, false);
    }
    OtaPartitionIdentity running = {};
    if (!platform_.observeRunningPartition(running) ||
        !partitionEqual(running, plan_.compatibility_source.partition)) {
        CryptoProvider::secureZero(&running, sizeof(running));
        return fail(
            PlatformRole1RescueInstallerStatus::PolicyRejected, false);
    }
    CryptoProvider::secureZero(&running, sizeof(running));
    if (gate_.begin(
            plan_.signed_manifest.image_size,
            plan_.signed_manifest.image_digest) !=
            OtaInstallerContractStatus::Ok) {
        return fail(
            PlatformRole1RescueInstallerStatus::InvalidArgument, false);
    }
    if (!platform_.reserveFlash(
            transaction_input_.target.partition,
            plan_.signed_manifest.image_size)) {
        return fail(
            PlatformRole1RescueInstallerStatus::ResourceLimit, false);
    }
    flash_reserved_ = true;
    status_ = PlatformRole1RescueInstallerStatus::Ok;
    return status_;
}

PlatformRole1RescueInstallerStatus
ProductionRole1RescueInstaller::beginPreparedFlash() {
    if (!plan_ready_ || !flash_reserved_ || flash_active_ || !intent_bound_ ||
        streamed_length_ != 0 || !targetWriteIntentExact()) {
        return fail(
            PlatformRole1RescueInstallerStatus::InvalidState, true);
    }
    if (!platform_.beginFlash(
            transaction_input_.target.partition,
            plan_.signed_manifest.image_size)) {
        requireRecoveryRestart(true);
        return PlatformRole1RescueInstallerStatus::FlashFailure;
    }
    flash_active_ = true;
    // The Role-1 continuation has already frozen normal writers and completed
    // its durable pre-write boundary before it calls this method. prepare()
    // reserved the plan-specific allocation-only SDK handle before phase 12;
    // arming here is therefore the first durable platform mutation.
    if (!platform_.armFlashMutation(
            plan_.compatibility_source.partition)) {
        requireRecoveryRestart(true);
        return PlatformRole1RescueInstallerStatus::FlashFailure;
    }
    status_ = PlatformRole1RescueInstallerStatus::Ok;
    return status_;
}

PlatformRole1RescueInstallerStatus ProductionRole1RescueInstaller::write(
    uint32_t offset,
    const uint8_t *bytes,
    size_t length
) {
    if (!flash_active_ || !plan_ready_ || !intent_bound_ ||
        !targetWriteIntentExact() || bytes == nullptr || length == 0 ||
        offset != streamed_length_) {
        return fail(
            PlatformRole1RescueInstallerStatus::InvalidState, true);
    }
    const OtaInstallerContractStatus accepted = gate_.acceptChunk(length);
    if (accepted != OtaInstallerContractStatus::Ok) {
        return fail(mapContractStatus(accepted), true);
    }
    if (!platform_.writeFlash(offset, bytes, length)) {
        gate_.recordFlashFailure();
        return fail(
            PlatformRole1RescueInstallerStatus::FlashFailure, true);
    }
    streamed_length_ += static_cast<uint32_t>(length);
    status_ = PlatformRole1RescueInstallerStatus::Ok;
    return status_;
}

PlatformRole1RescueInstallerStatus
ProductionRole1RescueInstaller::sealEvidence(
    VerifiedRole1RescueInstall &output
) {
    output.clear();
    if (!plan_ready_ || flash_active_ ||
        gate_.phase() != OtaInstallerContractPhase::ReadyToJournal ||
        outstanding_evidence_serial_ != 0 || evidence_serial_ == UINT64_MAX) {
        return PlatformRole1RescueInstallerStatus::InvalidState;
    }
    uint8_t digest[32] = {};
    const OtaTransactionContractStatus digest_status =
        calculateOtaTransactionDigest(transaction_input_, digest);
    if (digest_status != OtaTransactionContractStatus::Ok) {
        CryptoProvider::secureZero(digest, sizeof(digest));
        return digest_status ==
                OtaTransactionContractStatus::ResourceLimit
            ? PlatformRole1RescueInstallerStatus::ResourceLimit
            : PlatformRole1RescueInstallerStatus::TransactionRejected;
    }
    ++evidence_serial_;
    outstanding_evidence_serial_ = evidence_serial_;
    output.valid_ = true;
    output.issuer_ = this;
    output.issuer_serial_ = evidence_serial_;
    memcpy(output.transaction_digest_, digest,
           sizeof(output.transaction_digest_));
    CryptoProvider::secureZero(digest, sizeof(digest));
    status_ = PlatformRole1RescueInstallerStatus::Ok;
    return status_;
}

PlatformRole1RescueInstallerStatus
ProductionRole1RescueInstaller::readAndValidateFullReadback(
    const uint8_t *streaming_digest,
    Role1RescueFullReadbackEvidence &readback
) {
    CryptoProvider::secureZero(&readback, sizeof(readback));
    if (!platform_.fullReadback(
            transaction_input_.target.partition,
            plan_.signed_manifest.image_size, readback)) {
        CryptoProvider::secureZero(&readback, sizeof(readback));
        return PlatformRole1RescueInstallerStatus::ReadbackFailure;
    }
    const bool descriptor_matches =
        otaImageDescriptorMatchesManifest(
            readback.descriptor, plan_.signed_manifest);
    const bool exact = partitionEqual(
            readback.partition, transaction_input_.target.partition) &&
        readback.image_length == plan_.signed_manifest.image_size &&
        bytesEqual(readback.image_sha256,
                   plan_.signed_manifest.image_digest,
                   sizeof(readback.image_sha256)) &&
        (streaming_digest == nullptr ||
         bytesEqual(readback.image_sha256, streaming_digest,
                    sizeof(readback.image_sha256)));
    PlatformRole1RescueInstallerStatus result =
        PlatformRole1RescueInstallerStatus::Ok;
    if (!exact) {
        result = PlatformRole1RescueInstallerStatus::DigestMismatch;
    } else if (readback.valid_descriptor_count != 1 ||
               !descriptor_matches) {
        result = PlatformRole1RescueInstallerStatus::DescriptorMismatch;
    }
    return result;
}

bool ProductionRole1RescueInstaller::bindTargetWriteIntent(
    AtomicOtaJournalStore &journal,
    OtaJournalBlobStore &store,
    OtaJournalRecord &record,
    bool reboot_retry
) {
    if (!plan_ready_ || intent_bound_ || recovery_restart_required_ ||
        !target_write_permit_.valid()) {
        return false;
    }
    intent_journal_ = &journal;
    intent_store_ = &store;
    intent_record_ = &record;
    intent_bound_ = true;
    reboot_retry_ = reboot_retry;
    if (!targetWriteIntentExact()) {
        // A failed bind must not leave the journal's volatile mutation lease
        // outstanding until reboot.  Revocation never advances phase 12 and
        // always zeroizes the presented permit.
        (void)journal.revokeTargetWriteIntentPermit(
            target_write_permit_);
        intent_bound_ = false;
        intent_journal_ = nullptr;
        intent_store_ = nullptr;
        intent_record_ = nullptr;
        reboot_retry_ = false;
        return false;
    }
    return true;
}

bool ProductionRole1RescueInstaller::targetWriteIntentExact() const {
#if defined(RANGELINK_NATIVE_TESTING) || \
    defined(RANGELINK_ROLE1_PLAN_STANDALONE)
    if (test_target_write_intent_) {
        return plan_ready_ && intent_bound_ &&
            !recovery_restart_required_;
    }
#endif
    if (!intent_bound_ || intent_journal_ == nullptr ||
        intent_store_ == nullptr || intent_record_ == nullptr ||
        !intent_journal_->targetWriteIntentPermitMatches(
            target_write_permit_, *intent_store_, *intent_record_) ||
        intent_record_->phase !=
            OtaJournalPhase::RescueValidationTargetWriteIntent ||
        intent_record_->transaction.kind !=
            OtaTransactionKind::RescueValidation) {
        return false;
    }
    uint8_t digest[32] = {};
    const bool exact = calculateOtaTransactionDigest(
            transaction_input_, digest) == OtaTransactionContractStatus::Ok &&
        bytesEqual(digest,
                   intent_record_->transaction.transaction_digest, 32) &&
        otaPartitionIdentityEqual(
            transaction_input_.source.partition,
            intent_record_->transaction.source_partition) &&
        otaPartitionIdentityEqual(
            transaction_input_.target.partition,
            intent_record_->transaction.target_partition) &&
        transaction_input_.target.image_size ==
            intent_record_->transaction.target_image_size &&
        bytesEqual(transaction_input_.target.image_digest,
                   intent_record_->transaction.target_image_digest, 32);
    CryptoProvider::secureZero(digest, sizeof(digest));
    return exact;
}

PlatformRole1RescueInstallerStatus
ProductionRole1RescueInstaller::completeTargetWriteIntent(
    const Role1RescueFullReadbackEvidence &readback
) {
    if (!targetWriteIntentExact()) {
        requireRecoveryRestart(false);
        return PlatformRole1RescueInstallerStatus::InvalidState;
    }
#if defined(RANGELINK_NATIVE_TESTING) || \
    defined(RANGELINK_ROLE1_PLAN_STANDALONE)
    if (test_target_write_intent_) {
        test_target_write_intent_ = false;
        intent_bound_ = false;
        reboot_retry_ = false;
        return PlatformRole1RescueInstallerStatus::Ok;
    }
#endif
    OtaTargetWriteReadbackEvidence intent_readback = {};
    intent_readback.partition = readback.partition;
    intent_readback.image_length = readback.image_length;
    memcpy(intent_readback.image_sha256, readback.image_sha256,
           sizeof(intent_readback.image_sha256));
    intent_readback.software_version = transaction_input_.target.software_version;
    intent_readback.secure_version = transaction_input_.target.secure_version;
    intent_readback.capability = capabilityFromContract(
        transaction_input_.target);
    const OtaJournalStatus completed = intent_journal_->completeTargetWriteIntent(
        *intent_store_, *intent_record_, target_write_permit_, intent_readback);
    CryptoProvider::secureZero(&intent_readback, sizeof(intent_readback));
    intent_bound_ = false;
    intent_journal_ = nullptr;
    intent_store_ = nullptr;
    intent_record_ = nullptr;
    reboot_retry_ = false;
    if (completed != OtaJournalStatus::Ok) {
        requireRecoveryRestart(false);
        return completed == OtaJournalStatus::ResourceLimit
            ? PlatformRole1RescueInstallerStatus::ResourceLimit
            : PlatformRole1RescueInstallerStatus::TransactionRejected;
    }
    return PlatformRole1RescueInstallerStatus::Ok;
}

PlatformRole1RescueInstallerStatus
ProductionRole1RescueInstaller::finishAndReadback(
    VerifiedRole1RescueInstall &output
) {
    output.clear();
    if (!flash_active_ || !plan_ready_) {
        return fail(
            PlatformRole1RescueInstallerStatus::InvalidState, true);
    }
    if (streamed_length_ != plan_.signed_manifest.image_size) {
        (void)gate_.finishStream(plan_.signed_manifest.image_digest);
        return fail(
            PlatformRole1RescueInstallerStatus::ShortImage, true);
    }
    uint8_t streaming_digest[32] = {};
    if (!platform_.finishFlash(streaming_digest)) {
        flash_reserved_ = false;
        CryptoProvider::secureZero(
            streaming_digest, sizeof(streaming_digest));
        gate_.recordFlashFailure();
        return fail(
            PlatformRole1RescueInstallerStatus::FlashFailure, true);
    }
    flash_active_ = false;
    flash_reserved_ = false;
    OtaInstallerContractStatus gate_status =
        gate_.finishStream(streaming_digest);
    if (gate_status == OtaInstallerContractStatus::Ok) {
        gate_status = gate_.completeFlash(true);
    }
    if (gate_status != OtaInstallerContractStatus::Ok) {
        CryptoProvider::secureZero(
            streaming_digest, sizeof(streaming_digest));
        platform_.abortFlash();
        return fail(mapContractStatus(gate_status), false);
    }
    Role1RescueFullReadbackEvidence readback = {};
    PlatformRole1RescueInstallerStatus result =
        readAndValidateFullReadback(streaming_digest, readback);
    // esp_ota_end() already consumed a live writer handle. Clear retained
    // ownership/hash state before any journal result; a failed completion is
    // reboot-only and must not retain an SDK entry.
    platform_.abortFlash();
    flash_reserved_ = false;
    if (result == PlatformRole1RescueInstallerStatus::Ok) {
        const OtaInstallerContractStatus verified = gate_.verifyReadback(
            readback.image_length, readback.image_sha256,
            readback.valid_descriptor_count, true);
        result = verified == OtaInstallerContractStatus::Ok
            ? completeTargetWriteIntent(readback)
            : mapContractStatus(verified);
    }
    if (result == PlatformRole1RescueInstallerStatus::Ok) {
        result = sealEvidence(output);
    }
    CryptoProvider::secureZero(&readback, sizeof(readback));
    CryptoProvider::secureZero(streaming_digest, sizeof(streaming_digest));
    return result == PlatformRole1RescueInstallerStatus::Ok
        ? result : fail(result, false);
}

PlatformRole1RescueInstallerStatus
ProductionRole1RescueInstaller::recoverPreparedFromFullReadback(
    VerifiedRole1RescueInstall &output
) {
    output.clear();
    if (flash_active_ || !plan_ready_ || !intent_bound_ || reboot_retry_ ||
        outstanding_evidence_serial_ != 0 || !targetWriteIntentExact()) {
        return PlatformRole1RescueInstallerStatus::InvalidState;
    }
    Role1RescueFullReadbackEvidence readback = {};
    PlatformRole1RescueInstallerStatus result =
        readAndValidateFullReadback(nullptr, readback);
    if (result != PlatformRole1RescueInstallerStatus::Ok) {
        CryptoProvider::secureZero(&readback, sizeof(readback));
        status_ = result;
        return result;
    }
    // The exact pre-existing target needs no mutation. Explicitly release the
    // unused offset-zero SDK reservation before consuming the journal permit.
    platform_.abortFlash();
    flash_reserved_ = false;
    OtaInstallerContractStatus gate_status = gate_.acceptChunk(
        plan_.signed_manifest.image_size);
    if (gate_status == OtaInstallerContractStatus::Ok) {
        gate_status = gate_.finishStream(plan_.signed_manifest.image_digest);
    }
    if (gate_status == OtaInstallerContractStatus::Ok) {
        gate_status = gate_.completeFlash(true);
    }
    if (gate_status != OtaInstallerContractStatus::Ok) {
        CryptoProvider::secureZero(&readback, sizeof(readback));
        return fail(mapContractStatus(gate_status), false);
    }
    gate_status = gate_.verifyReadback(
        readback.image_length, readback.image_sha256,
        readback.valid_descriptor_count, true);
    result = gate_status == OtaInstallerContractStatus::Ok
        ? completeTargetWriteIntent(readback)
        : mapContractStatus(gate_status);
    if (result == PlatformRole1RescueInstallerStatus::Ok) {
        result = sealEvidence(output);
    }
    CryptoProvider::secureZero(&readback, sizeof(readback));
    return result == PlatformRole1RescueInstallerStatus::Ok
        ? result : fail(result, false);
}

void ProductionRole1RescueInstaller::completeJournalConsumption(
    VerifiedRole1RescueInstall &evidence,
    bool success
) {
    const bool exact = evidence.valid_ && evidence.issuer_ == this &&
        evidence.issuer_serial_ != 0 &&
        evidence.issuer_serial_ == outstanding_evidence_serial_;
    if (exact) outstanding_evidence_serial_ = 0;
    evidence.clear();
    if (!exact) {
        reset(true);
        status_ = PlatformRole1RescueInstallerStatus::InvalidState;
        return;
    }
    (void)gate_.completeJournal(success);
    reset(false);
    status_ = success ? PlatformRole1RescueInstallerStatus::Completed
                      : PlatformRole1RescueInstallerStatus::Idle;
}

void ProductionRole1RescueInstaller::abort() {
    outstanding_evidence_serial_ = 0;
    if (intent_bound_ || target_write_permit_.valid()) {
        requireRecoveryRestart(true);
        status_ = PlatformRole1RescueInstallerStatus::InvalidState;
    } else {
        reset(true);
        status_ = PlatformRole1RescueInstallerStatus::Idle;
    }
}

bool ProductionRole1RescueInstaller::active() const {
    return flash_active_ || flash_reserved_ || plan_ready_ || intent_bound_ ||
        target_write_permit_.valid() || recovery_restart_required_ ||
        outstanding_evidence_serial_ != 0;
}

bool ProductionRole1RescueInstaller::resourcesReady() const {
    return platform_.resourcesReady();
}

#if defined(RANGELINK_NATIVE_TESTING) || \
    defined(RANGELINK_ROLE1_PLAN_STANDALONE)
bool ProductionRole1RescueInstaller::bindTargetWriteIntentForTesting(
    bool reboot_retry
) {
    if (!plan_ready_ || intent_bound_ || recovery_restart_required_) {
        return false;
    }
    test_target_write_intent_ = true;
    intent_bound_ = true;
    reboot_retry_ = reboot_retry;
    return true;
}
#endif

bool ProductionRole1RescueInstaller::targetWriteIntentReady() const {
    return targetWriteIntentExact();
}

bool ProductionRole1RescueInstaller::requiresOffsetZeroRewrite() const {
    return plan_ready_ && intent_bound_ && reboot_retry_ &&
        targetWriteIntentExact();
}

bool ProductionRole1RescueInstaller::recoveryRestartRequired() const {
    return recovery_restart_required_;
}

PlatformRole1RescueInstallerStatus
ProductionRole1RescueInstaller::status() const { return status_; }

void ProductionRole1RescueInstaller::reset(bool abort_flash) {
    if (abort_flash && (flash_active_ || flash_reserved_)) {
        platform_.abortFlash();
    }
    if (target_write_permit_.valid() && intent_journal_ != nullptr) {
        (void)intent_journal_->revokeTargetWriteIntentPermit(
            target_write_permit_);
    }
    CryptoProvider::secureZero(&plan_, sizeof(plan_));
    CryptoProvider::secureZero(
        &transaction_input_, sizeof(transaction_input_));
    gate_.reset();
    streamed_length_ = 0;
    flash_active_ = false;
    flash_reserved_ = false;
    plan_ready_ = false;
    intent_bound_ = false;
    intent_journal_ = nullptr;
    intent_store_ = nullptr;
    intent_record_ = nullptr;
    reboot_retry_ = false;
#if defined(RANGELINK_NATIVE_TESTING) || \
    defined(RANGELINK_ROLE1_PLAN_STANDALONE)
    test_target_write_intent_ = false;
#endif
    if (outstanding_evidence_serial_ == 0) {
        status_ = PlatformRole1RescueInstallerStatus::Idle;
    }
}

void ProductionRole1RescueInstaller::requireRecoveryRestart(
    bool abort_flash
) {
    if (abort_flash) platform_.abortFlash();
    if (target_write_permit_.valid() && intent_journal_ != nullptr) {
        (void)intent_journal_->revokeTargetWriteIntentPermit(
            target_write_permit_);
    }
    CryptoProvider::secureZero(&plan_, sizeof(plan_));
    CryptoProvider::secureZero(
        &transaction_input_, sizeof(transaction_input_));
    gate_.reset();
    streamed_length_ = 0;
    flash_active_ = false;
    flash_reserved_ = false;
    plan_ready_ = false;
    intent_bound_ = false;
    intent_journal_ = nullptr;
    intent_store_ = nullptr;
    intent_record_ = nullptr;
    reboot_retry_ = false;
#if defined(RANGELINK_NATIVE_TESTING) || \
    defined(RANGELINK_ROLE1_PLAN_STANDALONE)
    test_target_write_intent_ = false;
#endif
    recovery_restart_required_ = true;
}

PlatformRole1RescueInstallerStatus
ProductionRole1RescueInstaller::fail(
    PlatformRole1RescueInstallerStatus status,
    bool abort_flash
) {
    outstanding_evidence_serial_ = 0;
    if (intent_bound_ || target_write_permit_.valid()) {
        requireRecoveryRestart(abort_flash);
    } else {
        reset(abort_flash);
    }
    status_ = status;
    return status_;
}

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

constexpr size_t kRole1ReadChunkBytes = 2048;
constexpr size_t kRole1DescriptorOverlapBytes =
    kOtaImageDescriptorBytes - 1U;
constexpr size_t kRole1ReadWorkingSetBytes =
    kRole1ReadChunkBytes + kRole1DescriptorOverlapBytes;
constexpr size_t kRole1ReadYieldIntervalBytes = 64U * 1024U;

bool espRole1HashStarts(mbedtls_sha256_context &context) {
    mbedtls_sha256_init(&context);
    if (mbedtls_sha256_starts(&context, 0) == 0) return true;
    mbedtls_sha256_free(&context);
    return false;
}

const esp_partition_t *espRole1CanonicalPartition(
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

bool espRole1PartitionIdentity(
    const esp_partition_t *partition,
    OtaPartitionIdentity &identity
) {
    if (partition == nullptr ||
        partition->type != ESP_PARTITION_TYPE_APP) {
        return false;
    }
    if (partition->subtype == ESP_PARTITION_SUBTYPE_APP_OTA_0) {
        identity.slot = OtaImageSlot::Ota0;
    } else if (partition->subtype == ESP_PARTITION_SUBTYPE_APP_OTA_1) {
        identity.slot = OtaImageSlot::Ota1;
    } else {
        return false;
    }
    identity.address = partition->address;
    identity.size = partition->size;
    return isCanonicalOtaPartition(identity);
}

bool readEspRole1Image(
    const OtaPartitionIdentity &identity,
    uint32_t exact_length,
    Role1RescueFullReadbackEvidence &output,
    uint8_t *buffer,
    size_t buffer_capacity
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    if (buffer == nullptr || buffer_capacity < kRole1ReadWorkingSetBytes) {
        return false;
    }
    CryptoProvider::secureZero(buffer, kRole1ReadWorkingSetBytes);
    struct ScopedReadWorkingSetWipe final {
        uint8_t *bytes;
        ~ScopedReadWorkingSetWipe() {
            CryptoProvider::secureZero(bytes, kRole1ReadWorkingSetBytes);
        }
    } wipe{buffer};
    const esp_partition_t *partition = espRole1CanonicalPartition(identity);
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
    mbedtls_sha256_context hash;
    bool ok = espRole1HashStarts(hash);
    size_t offset = 0;
    size_t carry = 0;
    size_t descriptor_count = 0;
    OtaImageDescriptor selected = {};
    while (ok && offset < exact_length) {
        const size_t remaining = exact_length - offset;
        const size_t count = remaining < kRole1ReadChunkBytes
            ? remaining : kRole1ReadChunkBytes;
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
        carry = available < kRole1DescriptorOverlapBytes
            ? available : kRole1DescriptorOverlapBytes;
        memmove(buffer, buffer + available - carry, carry);
        offset += count;
        if (offset % kRole1ReadYieldIntervalBytes == 0) {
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

} // namespace

struct EspRole1RescueInstallerPlatformOps::Impl {
    StaticSemaphore_t mutex_storage;
    SemaphoreHandle_t mutex;
    const esp_partition_t *source;
    const esp_partition_t *target;
    esp_ota_handle_t handle;
    mbedtls_sha256_context hash;
    alignas(max_align_t) uint8_t read_workspace[kRole1ReadWorkingSetBytes];
    uint32_t expected_length;
    uint32_t written;
    bool hash_initialized;
    bool reservation_ready;
    bool active;
    bool mutation_armed;
    TaskHandle_t owner_task;

    class Guard {
    public:
        explicit Guard(Impl &owner)
            : owner_(owner), locked_(owner_.mutex != nullptr &&
                  xSemaphoreTake(owner_.mutex, portMAX_DELAY) == pdTRUE) {}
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

    Impl() : mutex_storage{}, mutex(nullptr), source(nullptr), target(nullptr),
        handle(0), hash{}, read_workspace{}, expected_length(0), written(0),
        hash_initialized(false), reservation_ready(false), active(false),
        mutation_armed(false), owner_task(nullptr) {
        mutex = xSemaphoreCreateMutexStatic(&mutex_storage);
    }

    bool calledByOwner() const {
        return owner_task != nullptr &&
            owner_task == xTaskGetCurrentTaskHandle();
    }

    void clear(bool abort_flash) {
        if (abort_flash && handle != 0) (void)esp_ota_abort(handle);
        if (hash_initialized) mbedtls_sha256_free(&hash);
        source = nullptr;
        target = nullptr;
        handle = 0;
        CryptoProvider::secureZero(
            read_workspace, sizeof(read_workspace));
        expected_length = 0;
        written = 0;
        hash_initialized = false;
        reservation_ready = false;
        active = false;
        mutation_armed = false;
        owner_task = nullptr;
    }
};

EspRole1RescueInstallerPlatformOps::EspRole1RescueInstallerPlatformOps()
    : impl_(nullptr) {
    static_assert(sizeof(Impl) == 2344U,
                  "Role-1 rescue installer owner size changed");
    static_assert(alignof(Impl) == 8U,
                  "Role-1 rescue installer owner alignment changed");
    void *const storage = heap_caps_aligned_alloc(
        alignof(Impl),
        sizeof(Impl), MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    if (storage == nullptr) return;
    CryptoProvider::secureZero(storage, sizeof(Impl));
    impl_ = new (storage) Impl();
    if (impl_->mutex == nullptr) {
        impl_->~Impl();
        CryptoProvider::secureZero(storage, sizeof(Impl));
        heap_caps_free(storage);
        impl_ = nullptr;
    }
}

EspRole1RescueInstallerPlatformOps::~EspRole1RescueInstallerPlatformOps() {
    if (impl_ != nullptr) {
        Impl *const owned = impl_;
        owned->clear(true);
        if (owned->mutex != nullptr) {
            vSemaphoreDelete(owned->mutex);
            owned->mutex = nullptr;
        }
        owned->~Impl();
        CryptoProvider::secureZero(owned, sizeof(*owned));
        heap_caps_free(owned);
    }
    impl_ = nullptr;
}

bool EspRole1RescueInstallerPlatformOps::resourcesReady() const {
    if (impl_ == nullptr) return false;
    Impl::Guard guard(*impl_);
    return guard.locked() && impl_->mutex != nullptr && !impl_->active;
}

bool EspRole1RescueInstallerPlatformOps::observeRunningPartition(
    OtaPartitionIdentity &output
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    if (impl_ == nullptr) return false;
    Impl::Guard guard(*impl_);
    const esp_partition_t *const running = esp_ota_get_running_partition();
    const esp_partition_t *const boot = esp_ota_get_boot_partition();
    esp_ota_img_states_t state = ESP_OTA_IMG_UNDEFINED;
    return guard.locked() && !impl_->active && running != nullptr &&
        boot != nullptr && running->address == boot->address &&
        esp_ota_get_state_partition(running, &state) == ESP_OK &&
        state == ESP_OTA_IMG_VALID &&
        espRole1PartitionIdentity(running, output);
}

bool EspRole1RescueInstallerPlatformOps::reserveFlash(
    const OtaPartitionIdentity &target,
    uint32_t exact_image_length
) {
    if (impl_ == nullptr) return false;
    Impl::Guard guard(*impl_);
    if (!guard.locked() || impl_->active || impl_->reservation_ready ||
        impl_->source != nullptr || impl_->target != nullptr ||
        impl_->handle != 0 || impl_->hash_initialized ||
        exact_image_length == 0 || exact_image_length > target.size) {
        return false;
    }
    const esp_partition_t *const selected =
        espRole1CanonicalPartition(target);
    const esp_partition_t *const running = esp_ota_get_running_partition();
    const esp_partition_t *const boot = esp_ota_get_boot_partition();
    OtaPartitionIdentity running_identity = {};
    esp_ota_img_states_t source_state = ESP_OTA_IMG_UNDEFINED;
    const bool source_exact = selected != nullptr && running != nullptr &&
        boot != nullptr && running->address == boot->address &&
        running->address != selected->address &&
        esp_ota_get_state_partition(running, &source_state) == ESP_OK &&
        source_state == ESP_OTA_IMG_VALID &&
        espRole1PartitionIdentity(running, running_identity) &&
        running_identity.slot != target.slot;
    CryptoProvider::secureZero(&running_identity, sizeof(running_identity));
    if (!source_exact ||
        esp_ota_resume(selected, OTA_WITH_SEQUENTIAL_WRITES, 0,
                       &impl_->handle) != ESP_OK ||
        !espRole1HashStarts(impl_->hash)) {
        impl_->clear(true);
        return false;
    }
    impl_->source = running;
    impl_->target = selected;
    impl_->expected_length = exact_image_length;
    impl_->hash_initialized = true;
    impl_->reservation_ready = true;
    return true;
}

bool EspRole1RescueInstallerPlatformOps::beginFlash(
    const OtaPartitionIdentity &target,
    uint32_t exact_image_length
) {
    if (impl_ == nullptr) return false;
    Impl::Guard guard(*impl_);
    if (!guard.locked() || impl_->active || !impl_->reservation_ready ||
        impl_->target == nullptr || impl_->source == nullptr ||
        impl_->owner_task != nullptr || impl_->handle == 0 ||
        !impl_->hash_initialized || exact_image_length == 0 ||
        exact_image_length > target.size) {
        return false;
    }
    const esp_partition_t *partition = espRole1CanonicalPartition(target);
    if (partition == nullptr || partition->address != impl_->target->address ||
        partition->address == impl_->source->address) {
        return false;
    }
    if (impl_->expected_length != exact_image_length) return false;
    impl_->active = true;
    impl_->mutation_armed = false;
    impl_->owner_task = xTaskGetCurrentTaskHandle();
    return true;
}

bool EspRole1RescueInstallerPlatformOps::armFlashMutation(
    const OtaPartitionIdentity &source
) {
    if (impl_ == nullptr) return false;
    Impl::Guard guard(*impl_);
    const esp_partition_t *const expected_source =
        espRole1CanonicalPartition(source);
    if (!guard.locked() || !impl_->calledByOwner() || !impl_->active ||
        impl_->mutation_armed || !impl_->reservation_ready ||
        impl_->handle == 0 || impl_->source == nullptr ||
        impl_->target == nullptr || expected_source == nullptr ||
        expected_source->address != impl_->source->address) {
        return false;
    }
    const esp_partition_t *const running = esp_ota_get_running_partition();
    const esp_partition_t *const boot = esp_ota_get_boot_partition();
    esp_ota_img_states_t source_state = ESP_OTA_IMG_UNDEFINED;
    const bool source_exact = running != nullptr && boot != nullptr &&
        running->address == impl_->source->address &&
        boot->address == impl_->source->address &&
        esp_ota_get_state_partition(running, &source_state) == ESP_OK &&
        source_state == ESP_OTA_IMG_VALID;
    if (!source_exact) {
        impl_->clear(true);
        return false;
    }
    const esp_err_t invalidated =
        esp_ota_invalidate_inactive_ota_data_slot();
    const esp_partition_t *const running_after =
        esp_ota_get_running_partition();
    const esp_partition_t *const boot_after = esp_ota_get_boot_partition();
    esp_ota_img_states_t source_state_after = ESP_OTA_IMG_UNDEFINED;
    esp_ota_img_states_t target_state = ESP_OTA_IMG_UNDEFINED;
    const esp_err_t target_state_status =
        esp_ota_get_state_partition(impl_->target, &target_state);
    Role1RescuePreWriteTargetState target_class =
        Role1RescuePreWriteTargetState::IoFailure;
    if (target_state_status == ESP_ERR_NOT_FOUND) {
        // ESP-IDF returns NOT_FOUND when this OTA partition has no selected
        // otadata entry.  It is an identity-free overwrite target, not proof
        // of an installed image.
        target_class = Role1RescuePreWriteTargetState::NotFound;
    } else if (target_state_status == ESP_OK) {
        switch (target_state) {
            case ESP_OTA_IMG_UNDEFINED:
                target_class = Role1RescuePreWriteTargetState::Undefined;
                break;
            case ESP_OTA_IMG_VALID:
                target_class = Role1RescuePreWriteTargetState::Valid;
                break;
            case ESP_OTA_IMG_INVALID:
                target_class = Role1RescuePreWriteTargetState::Invalid;
                break;
            case ESP_OTA_IMG_ABORTED:
                target_class = Role1RescuePreWriteTargetState::Aborted;
                break;
            case ESP_OTA_IMG_NEW:
                target_class = Role1RescuePreWriteTargetState::New;
                break;
            case ESP_OTA_IMG_PENDING_VERIFY:
                target_class =
                    Role1RescuePreWriteTargetState::PendingVerify;
                break;
            default:
                target_class = Role1RescuePreWriteTargetState::Unknown;
                break;
        }
    }
    const bool target_disposable =
        role1RescuePreWriteTargetIsDisposable(target_class);
    const bool source_still_exact = running_after != nullptr &&
        boot_after != nullptr &&
        running_after->address == impl_->source->address &&
        boot_after->address == impl_->source->address &&
        esp_ota_get_state_partition(
            running_after, &source_state_after) == ESP_OK &&
        source_state_after == ESP_OTA_IMG_VALID;
    if (!role1RescueInvalidateOutcomeAccepted(
            invalidated, ESP_OK, ESP_FAIL,
            source_still_exact, target_disposable)) {
        impl_->clear(true);
        return false;
    }
    impl_->mutation_armed = true;
    return true;
}

bool EspRole1RescueInstallerPlatformOps::writeFlash(
    uint32_t offset,
    const uint8_t *bytes,
    size_t length
) {
    if (impl_ == nullptr) return false;
    Impl::Guard guard(*impl_);
    if (!guard.locked() || !impl_->calledByOwner() || !impl_->active ||
        !impl_->mutation_armed || !impl_->reservation_ready ||
        impl_->handle == 0 || bytes == nullptr || length == 0 ||
        offset != impl_->written ||
        length > static_cast<size_t>(
            impl_->expected_length - impl_->written)) {
        return false;
    }
    if (esp_ota_write(impl_->handle, bytes, length) != ESP_OK ||
        mbedtls_sha256_update(&impl_->hash, bytes, length) != 0) {
        return false;
    }
    impl_->written += static_cast<uint32_t>(length);
    return true;
}

bool EspRole1RescueInstallerPlatformOps::finishFlash(
    uint8_t streaming_sha256[32]
) {
    if (streaming_sha256 != nullptr) {
        CryptoProvider::secureZero(streaming_sha256, 32);
    }
    if (impl_ == nullptr || streaming_sha256 == nullptr) return false;
    Impl::Guard guard(*impl_);
    if (!guard.locked() || !impl_->calledByOwner() || !impl_->active ||
        impl_->handle == 0 || !impl_->hash_initialized ||
        impl_->written != impl_->expected_length) {
        return false;
    }
    const bool hashed = mbedtls_sha256_finish(
        &impl_->hash, streaming_sha256) == 0;
    mbedtls_sha256_free(&impl_->hash);
    impl_->hash_initialized = false;
    const esp_ota_handle_t completed = impl_->handle;
    impl_->handle = 0;
    impl_->reservation_ready = false;
    const bool ended = esp_ota_end(completed) == ESP_OK;
    impl_->active = false;
    if (!hashed || !ended) {
        CryptoProvider::secureZero(streaming_sha256, 32);
        impl_->clear(false);
        return false;
    }
    return true;
}

void EspRole1RescueInstallerPlatformOps::abortFlash() {
    if (impl_ == nullptr) return;
    Impl::Guard guard(*impl_);
    if (guard.locked()) impl_->clear(true);
}

bool EspRole1RescueInstallerPlatformOps::fullReadback(
    const OtaPartitionIdentity &target,
    uint32_t exact_image_length,
    Role1RescueFullReadbackEvidence &output
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    if (impl_ == nullptr) return false;
    Impl::Guard guard(*impl_);
    if (!guard.locked() || impl_->active) return false;
    const esp_partition_t *running = esp_ota_get_running_partition();
    const esp_partition_t *selected = espRole1CanonicalPartition(target);
    if (running == nullptr || selected == nullptr ||
        running->address == selected->address) {
        return false;
    }
    if (impl_->target == nullptr || impl_->target->address != target.address ||
        (impl_->owner_task != nullptr &&
         (!impl_->calledByOwner() ||
          impl_->expected_length != exact_image_length))) {
        return false;
    }
    const bool read = readEspRole1Image(
        target, exact_image_length, output,
        impl_->read_workspace, sizeof(impl_->read_workspace));
    // A completed live writer retains only same-task ownership until its
    // mandatory readback.  Reboot recovery has no retained target/owner and
    // is therefore allowed from any single coordinator task.
    return read;
}

} // namespace production
} // namespace rangelink

#endif
