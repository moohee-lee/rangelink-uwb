#pragma once
#include <string.h>
#include "rangelink_production/registration_access.h"

class MemoryRegistrationAccessStore final : public rangelink::production::RegistrationAccessStore {
public:
    uint8_t slots[2][rangelink::production::kRegistrationAccessRecordBytes] = {};
    bool present[2] = {};
    bool fail_write = false;
    bool fail_read = false;
    unsigned writes = 0;
    rangelink::production::RegistrationAccessStorageStatus readRegistrationAccess(
        uint8_t slot, uint8_t *output, size_t capacity, size_t &length) override {
        using rangelink::production::RegistrationAccessStorageStatus;
        length = 0;
        if (fail_read || slot > 1 || capacity < sizeof(slots[0])) return RegistrationAccessStorageStatus::Error;
        if (!present[slot]) return RegistrationAccessStorageStatus::Empty;
        memcpy(output, slots[slot], sizeof(slots[slot]));
        length = sizeof(slots[slot]);
        return RegistrationAccessStorageStatus::Ok;
    }
    bool writeRegistrationAccess(uint8_t slot, const uint8_t *input, size_t length) override {
        if (fail_write || slot > 1 || length != sizeof(slots[0])) return false;
        memcpy(slots[slot], input, length);
        present[slot] = true;
        ++writes;
        return true;
    }
};
