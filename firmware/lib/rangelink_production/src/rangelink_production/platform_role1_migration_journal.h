#pragma once

#if defined(ARDUINO_ARCH_ESP32)

#include <stddef.h>
#include <stdint.h>

#include "rangelink_production/role1_migration_transport_journal.h"

namespace rangelink {
namespace production {

class EspProtectedNvsStore;

// Fixed-key adapter for the role-1 migration transport WAL.  It reuses the
// encrypted `rangelink/state5` namespace only after the primary protected
// store has passed its hardware-security gate.  No caller-controlled
// namespace/key, erase, resize, or plaintext fallback is exposed.
class EspRole1MigrationTransportJournalBlobStore final
    : public Role1MigrationTransportJournalBlobStore {
public:
    explicit EspRole1MigrationTransportJournalBlobStore(
        EspProtectedNvsStore &protected_store
    );
    ~EspRole1MigrationTransportJournalBlobStore() override;
    EspRole1MigrationTransportJournalBlobStore(
        const EspRole1MigrationTransportJournalBlobStore &) = delete;
    EspRole1MigrationTransportJournalBlobStore &operator=(
        const EspRole1MigrationTransportJournalBlobStore &) = delete;

    bool begin();
    void end();
    bool ready() const;
    bool readRole1MigrationTransportSlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override;
    bool writeRole1MigrationTransportSlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) override;

private:
    EspProtectedNvsStore &protected_store_;
    uint32_t handle_;
};

} // namespace production
} // namespace rangelink

#endif
