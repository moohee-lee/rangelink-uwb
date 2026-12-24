#pragma once

#include <stddef.h>
#include <stdint.h>

#include "rangelink_production/signed_ota.h"

namespace rangelink {
namespace production {

enum class OtaInstallerContractStatus : uint8_t {
    Ok = 0,
    Idle,
    InvalidArgument,
    InvalidState,
    ExtraBytes,
    ShortImage,
    DigestMismatch,
    FlashFailure,
    ReadbackMismatch,
    DescriptorMismatch,
    JournalFailure,
    Aborted,
};

enum class OtaInstallerContractPhase : uint8_t {
    Idle = 0,
    Streaming,
    StreamVerified,
    AwaitingReadback,
    ReadyToJournal,
    Complete,
    Failed,
    Aborted,
};

// Role separation is checked before the first flash mutation.  The generic
// compatibility installer is not a downgrade path from V5 operational or a
// substitute for the rescue-only installer.
bool otaCompatibilityInstallerSourceRoleAllowed(OtaImageRole role);

// Transport-independent transaction gate used by the ESP installer and native
// fault tests. It owns no flash/boot primitive and therefore can authorize only
// a durably journaled image, never setBoot/restart/markValid.
class OtaInstallerContractGate {
public:
    OtaInstallerContractGate();

    OtaInstallerContractStatus begin(
        uint32_t expected_image_size,
        const uint8_t expected_image_digest[32]
    );
    OtaInstallerContractStatus acceptChunk(size_t length);
    OtaInstallerContractStatus finishStream(
        const uint8_t streamed_digest[32]
    );
    OtaInstallerContractStatus completeFlash(bool success);
    OtaInstallerContractStatus verifyReadback(
        uint32_t image_size,
        const uint8_t image_digest[32],
        size_t valid_descriptor_count,
        bool descriptor_matches
    );
    OtaInstallerContractStatus completeJournal(bool success);
    void recordFlashFailure();
    void abort();
    void reset();

    OtaInstallerContractPhase phase() const;
    OtaInstallerContractStatus status() const;
    size_t received() const;
    bool journalReady() const;

private:
    uint32_t expected_image_size_;
    uint8_t expected_image_digest_[32];
    size_t received_;
    OtaInstallerContractPhase phase_;
    OtaInstallerContractStatus status_;
};

} // namespace production
} // namespace rangelink
