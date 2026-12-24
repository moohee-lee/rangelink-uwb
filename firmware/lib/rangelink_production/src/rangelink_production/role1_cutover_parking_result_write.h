#pragma once

#include <stddef.h>
#include <stdint.h>

namespace rangelink {
namespace production {

enum class Role1CutoverParkingResultWriteStatus : uint8_t {
    Inactive = 0,
    Pending,
    WouldBlock,
    ExactFullWrite,
    Uncertain,
};

// Allocation-free tracker shared by the production TLS loop and its host
// regression. Queueing never completes cutover; only an exact positive-write
// sum equal to the complete length-prefixed result does.
class Role1CutoverParkingResultWriteTracker final {
public:
    Role1CutoverParkingResultWriteTracker()
        : total_(0), written_(0), active_(false), terminal_(false) {}

    bool begin(size_t framed_bytes) {
        reset();
        if (framed_bytes == 0) return false;
        total_ = framed_bytes;
        active_ = true;
        return true;
    }

    Role1CutoverParkingResultWriteStatus observe(
        int64_t write_result,
        bool is_want_io
    ) {
        if (!active_ || terminal_) {
            return Role1CutoverParkingResultWriteStatus::Inactive;
        }
        if (write_result > 0) {
            const uint64_t positive = static_cast<uint64_t>(write_result);
            const size_t remaining = total_ - written_;
            if (positive > static_cast<uint64_t>(remaining)) {
                terminal_ = true;
                return Role1CutoverParkingResultWriteStatus::Uncertain;
            }
            written_ += static_cast<size_t>(positive);
            if (written_ == total_) {
                terminal_ = true;
                return Role1CutoverParkingResultWriteStatus::ExactFullWrite;
            }
            return Role1CutoverParkingResultWriteStatus::Pending;
        }
        if (write_result < 0 && is_want_io) {
            return Role1CutoverParkingResultWriteStatus::WouldBlock;
        }
        terminal_ = true;
        return Role1CutoverParkingResultWriteStatus::Uncertain;
    }

    void reset() {
        total_ = 0;
        written_ = 0;
        active_ = false;
        terminal_ = false;
    }

    bool active() const { return active_ && !terminal_; }
    size_t total() const { return total_; }
    size_t written() const { return written_; }

private:
    size_t total_;
    size_t written_;
    bool active_;
    bool terminal_;
};

} // namespace production
} // namespace rangelink
