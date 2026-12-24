#include "rangelink_production/ota_installer_contract.h"

#include <string.h>

#include "rangelink_production/crypto_provider.h"

namespace rangelink {
namespace production {
namespace {

bool nonzero(const uint8_t *bytes, size_t length) {
    if (bytes == nullptr) return false;
    uint8_t aggregate = 0;
    for (size_t index = 0; index < length; ++index) {
        aggregate = static_cast<uint8_t>(aggregate | bytes[index]);
    }
    return aggregate != 0;
}

} // namespace

bool otaCompatibilityInstallerSourceRoleAllowed(OtaImageRole role) {
    return role == OtaImageRole::CompatibilityOperational;
}

OtaInstallerContractGate::OtaInstallerContractGate()
    : expected_image_size_(0), expected_image_digest_{}, received_(0),
      phase_(OtaInstallerContractPhase::Idle),
      status_(OtaInstallerContractStatus::Idle) {}

OtaInstallerContractStatus OtaInstallerContractGate::begin(
    uint32_t expected_image_size,
    const uint8_t expected_image_digest[32]
) {
    reset();
    if (expected_image_size == 0 ||
        !nonzero(expected_image_digest, sizeof(expected_image_digest_))) {
        phase_ = OtaInstallerContractPhase::Failed;
        status_ = OtaInstallerContractStatus::InvalidArgument;
        return status_;
    }
    expected_image_size_ = expected_image_size;
    memcpy(expected_image_digest_, expected_image_digest,
           sizeof(expected_image_digest_));
    phase_ = OtaInstallerContractPhase::Streaming;
    status_ = OtaInstallerContractStatus::Ok;
    return status_;
}

OtaInstallerContractStatus OtaInstallerContractGate::acceptChunk(
    size_t length
) {
    if (phase_ != OtaInstallerContractPhase::Streaming) {
        status_ = OtaInstallerContractStatus::InvalidState;
        return status_;
    }
    if (received_ > expected_image_size_ ||
        length > expected_image_size_ - received_) {
        phase_ = OtaInstallerContractPhase::Failed;
        status_ = OtaInstallerContractStatus::ExtraBytes;
        return status_;
    }
    received_ += length;
    status_ = OtaInstallerContractStatus::Ok;
    return status_;
}

OtaInstallerContractStatus OtaInstallerContractGate::finishStream(
    const uint8_t streamed_digest[32]
) {
    if (phase_ != OtaInstallerContractPhase::Streaming ||
        streamed_digest == nullptr) {
        status_ = OtaInstallerContractStatus::InvalidState;
        return status_;
    }
    if (received_ != expected_image_size_) {
        phase_ = OtaInstallerContractPhase::Failed;
        status_ = OtaInstallerContractStatus::ShortImage;
        return status_;
    }
    if (!CryptoProvider::constantTimeEqual(
            expected_image_digest_, streamed_digest,
            sizeof(expected_image_digest_))) {
        phase_ = OtaInstallerContractPhase::Failed;
        status_ = OtaInstallerContractStatus::DigestMismatch;
        return status_;
    }
    phase_ = OtaInstallerContractPhase::StreamVerified;
    status_ = OtaInstallerContractStatus::Ok;
    return status_;
}

OtaInstallerContractStatus OtaInstallerContractGate::completeFlash(
    bool success
) {
    if (phase_ != OtaInstallerContractPhase::StreamVerified) {
        status_ = OtaInstallerContractStatus::InvalidState;
        return status_;
    }
    if (!success) {
        phase_ = OtaInstallerContractPhase::Failed;
        status_ = OtaInstallerContractStatus::FlashFailure;
        return status_;
    }
    phase_ = OtaInstallerContractPhase::AwaitingReadback;
    status_ = OtaInstallerContractStatus::Ok;
    return status_;
}

OtaInstallerContractStatus OtaInstallerContractGate::verifyReadback(
    uint32_t image_size,
    const uint8_t image_digest[32],
    size_t valid_descriptor_count,
    bool descriptor_matches
) {
    if (phase_ != OtaInstallerContractPhase::AwaitingReadback ||
        image_digest == nullptr) {
        status_ = OtaInstallerContractStatus::InvalidState;
        return status_;
    }
    if (image_size != expected_image_size_ ||
        !CryptoProvider::constantTimeEqual(
            expected_image_digest_, image_digest,
            sizeof(expected_image_digest_))) {
        phase_ = OtaInstallerContractPhase::Failed;
        status_ = OtaInstallerContractStatus::ReadbackMismatch;
        return status_;
    }
    if (valid_descriptor_count != 1 || !descriptor_matches) {
        phase_ = OtaInstallerContractPhase::Failed;
        status_ = OtaInstallerContractStatus::DescriptorMismatch;
        return status_;
    }
    phase_ = OtaInstallerContractPhase::ReadyToJournal;
    status_ = OtaInstallerContractStatus::Ok;
    return status_;
}

OtaInstallerContractStatus OtaInstallerContractGate::completeJournal(
    bool success
) {
    if (phase_ != OtaInstallerContractPhase::ReadyToJournal) {
        status_ = OtaInstallerContractStatus::InvalidState;
        return status_;
    }
    if (!success) {
        phase_ = OtaInstallerContractPhase::Failed;
        status_ = OtaInstallerContractStatus::JournalFailure;
        return status_;
    }
    phase_ = OtaInstallerContractPhase::Complete;
    status_ = OtaInstallerContractStatus::Ok;
    return status_;
}

void OtaInstallerContractGate::recordFlashFailure() {
    if (phase_ == OtaInstallerContractPhase::Streaming ||
        phase_ == OtaInstallerContractPhase::StreamVerified) {
        phase_ = OtaInstallerContractPhase::Failed;
        status_ = OtaInstallerContractStatus::FlashFailure;
    }
}

void OtaInstallerContractGate::abort() {
    CryptoProvider::secureZero(expected_image_digest_,
                               sizeof(expected_image_digest_));
    expected_image_size_ = 0;
    received_ = 0;
    phase_ = OtaInstallerContractPhase::Aborted;
    status_ = OtaInstallerContractStatus::Aborted;
}

void OtaInstallerContractGate::reset() {
    CryptoProvider::secureZero(expected_image_digest_,
                               sizeof(expected_image_digest_));
    expected_image_size_ = 0;
    received_ = 0;
    phase_ = OtaInstallerContractPhase::Idle;
    status_ = OtaInstallerContractStatus::Idle;
}

OtaInstallerContractPhase OtaInstallerContractGate::phase() const {
    return phase_;
}

OtaInstallerContractStatus OtaInstallerContractGate::status() const {
    return status_;
}

size_t OtaInstallerContractGate::received() const { return received_; }

bool OtaInstallerContractGate::journalReady() const {
    return phase_ == OtaInstallerContractPhase::Complete;
}

} // namespace production
} // namespace rangelink
