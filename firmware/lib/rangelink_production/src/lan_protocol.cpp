#include "rangelink_production/lan_protocol.h"

#include <string.h>

#include "rangelink_core/fixed_types.h"
#include "rangelink_production/byte_order.h"
#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/private_sensitive_stack_bytes.h"

namespace rangelink {
namespace production {
namespace {

constexpr size_t kMaximumJsonDepth = 8;
constexpr size_t kMaximumJsonItems =
    rangelink::protocol::kLanJsonMaxNodesMinor1;
static_assert(kMaximumJsonItems == 320,
              "LAN 2.1 JSON node budget drifted");

bool isWhitespace(uint8_t value) {
    return value == ' ' || value == '\t' || value == '\r' || value == '\n';
}

bool isContinuation(uint8_t value) { return (value & 0xC0U) == 0x80U; }

bool validRawUtf8Scalar(const uint8_t *input, size_t remaining, size_t &consumed) {
    consumed = 0;
    if (remaining == 0) return false;
    const uint8_t first = input[0];
    if (first < 0x80U) {
        consumed = 1;
        return true;
    }
    if (first >= 0xC2U && first <= 0xDFU) {
        if (remaining < 2 || !isContinuation(input[1])) return false;
        consumed = 2;
        return true;
    }
    if (first >= 0xE0U && first <= 0xEFU) {
        if (remaining < 3 || !isContinuation(input[1]) || !isContinuation(input[2])) return false;
        if ((first == 0xE0U && input[1] < 0xA0U) ||
            (first == 0xEDU && input[1] >= 0xA0U)) return false;
        consumed = 3;
        return true;
    }
    if (first >= 0xF0U && first <= 0xF4U) {
        if (remaining < 4 || !isContinuation(input[1]) ||
            !isContinuation(input[2]) || !isContinuation(input[3])) return false;
        if ((first == 0xF0U && input[1] < 0x90U) ||
            (first == 0xF4U && input[1] > 0x8FU)) return false;
        consumed = 4;
        return true;
    }
    return false;
}

int hexDigit(uint8_t value) {
    if (value >= '0' && value <= '9') return value - '0';
    if (value >= 'a' && value <= 'f') return value - 'a' + 10;
    if (value >= 'A' && value <= 'F') return value - 'A' + 10;
    return -1;
}

class JsonCursor {
public:
    JsonCursor(
        const uint8_t *input,
        size_t length,
        size_t maximum_items = kMaximumJsonItems
    ) : input_(input), length_(length), position_(0), items_(0),
        maximum_items_(maximum_items), status_(LanStatus::Ok) {}

    void whitespace() {
        while (position_ < length_ && isWhitespace(input_[position_])) ++position_;
    }

    bool consume(uint8_t expected) {
        whitespace();
        if (position_ >= length_ || input_[position_] != expected) {
            fail(LanStatus::MalformedJson);
            return false;
        }
        ++position_;
        return true;
    }

    bool consumeLiteral(const char *literal) {
        whitespace();
        const size_t count = strlen(literal);
        if (count > length_ - position_ ||
            memcmp(input_ + position_, literal, count) != 0) {
            fail(LanStatus::MalformedJson);
            return false;
        }
        position_ += count;
        return true;
    }

    LanStatus string(uint8_t *output, size_t capacity, size_t &output_length) {
        output_length = 0;
        whitespace();
        if (position_ >= length_ || input_[position_++] != '"') {
            return fail(LanStatus::MalformedJson);
        }
        while (position_ < length_) {
            uint8_t value = input_[position_++];
            if (value == '"') return status_;
            if (value < 0x20U) return fail(LanStatus::MalformedJson);
            if (value == '\\') {
                if (position_ >= length_) return fail(LanStatus::MalformedJson);
                const uint8_t escaped = input_[position_++];
                if (escaped == '"' || escaped == '\\' || escaped == '/') value = escaped;
                else if (escaped == 'b') value = '\b';
                else if (escaped == 'f') value = '\f';
                else if (escaped == 'n') value = '\n';
                else if (escaped == 'r') value = '\r';
                else if (escaped == 't') value = '\t';
                else if (escaped == 'u') {
                    uint32_t scalar = 0;
                    if (!unicodeEscape(scalar)) return status_;
                    if (scalar >= 0xD800U && scalar <= 0xDBFFU) {
                        if (position_ + 2U > length_ || input_[position_] != '\\' ||
                            input_[position_ + 1U] != 'u') {
                            return fail(LanStatus::InvalidUtf8);
                        }
                        position_ += 2U;
                        uint32_t low = 0;
                        if (!unicodeEscape(low) || low < 0xDC00U || low > 0xDFFFU) {
                            return fail(LanStatus::InvalidUtf8);
                        }
                        scalar = 0x10000U + ((scalar - 0xD800U) << 10U) + (low - 0xDC00U);
                    } else if (scalar >= 0xDC00U && scalar <= 0xDFFFU) {
                        return fail(LanStatus::InvalidUtf8);
                    }
                    if (!appendScalar(output, capacity, output_length, scalar)) return status_;
                    continue;
                } else {
                    return fail(LanStatus::MalformedJson);
                }
            } else if (value >= 0x80U) {
                --position_;
                size_t consumed = 0;
                if (!validRawUtf8Scalar(input_ + position_, length_ - position_, consumed)) {
                    return fail(LanStatus::InvalidUtf8);
                }
                if (output != nullptr) {
                    if (consumed > capacity - output_length) return fail(LanStatus::ResourceLimit);
                    memcpy(output + output_length, input_ + position_, consumed);
                }
                output_length += consumed;
                position_ += consumed;
                continue;
            }
            if (output != nullptr) {
                if (output_length == capacity) return fail(LanStatus::ResourceLimit);
                output[output_length] = value;
            }
            ++output_length;
        }
        return fail(LanStatus::MalformedJson);
    }

    LanStatus unsignedNumber(uint64_t &output) {
        output = 0;
        whitespace();
        const size_t start = position_;
        if (position_ >= length_ || input_[position_] < '0' || input_[position_] > '9') {
            return fail(LanStatus::MalformedJson);
        }
        if (input_[position_] == '0') {
            ++position_;
            if (position_ < length_ && input_[position_] >= '0' && input_[position_] <= '9') {
                return fail(LanStatus::MalformedJson);
            }
            return status_;
        }
        while (position_ < length_ && input_[position_] >= '0' && input_[position_] <= '9') {
            const uint8_t digit = static_cast<uint8_t>(input_[position_] - '0');
            if (output > (UINT64_MAX - digit) / 10U) return fail(LanStatus::IntegerOverflow);
            output = output * 10U + digit;
            ++position_;
        }
        return position_ == start ? fail(LanStatus::MalformedJson) : status_;
    }

    LanStatus decimalString(uint64_t &output, size_t maximum_digits) {
        uint8_t encoded[21] = {};
        size_t length = 0;
        LanStatus result = string(encoded, sizeof(encoded), length);
        if (result != LanStatus::Ok) return result;
        if (length == 0 || length > maximum_digits ||
            (length > 1 && encoded[0] == '0')) return fail(LanStatus::InvalidField);
        output = 0;
        for (size_t index = 0; index < length; ++index) {
            if (encoded[index] < '0' || encoded[index] > '9') return fail(LanStatus::InvalidField);
            const uint8_t digit = static_cast<uint8_t>(encoded[index] - '0');
            if (output > (UINT64_MAX - digit) / 10U) return fail(LanStatus::IntegerOverflow);
            output = output * 10U + digit;
        }
        return status_;
    }

    // Iterative container walk.  The recursive form made the worst-case frame
    // input-dependent, which the production stack gate rejects outright because
    // no static bound can be proven for a reachable recursion.  The accepted
    // grammar, the depth and item limits, the order of checks and every status
    // code are unchanged; only the nesting state moved into a fixed array sized
    // at compile time from `kMaximumJsonDepth`.
    LanStatus skipValue(size_t depth = 0) {
        // A container may be opened while `depth == kMaximumJsonDepth`; its
        // members are then rejected by the depth check, so one slot per
        // admissible depth plus that container is exact.
        bool object_frame[kMaximumJsonDepth + 1U] = {};
        size_t open_count = 0;
        size_t current_depth = depth;
        bool value_pending = true;

        while (true) {
            if (value_pending) {
                whitespace();
                if (current_depth > kMaximumJsonDepth ||
                    ++items_ > maximum_items_) {
                    return fail(LanStatus::ResourceLimit);
                }
                if (position_ >= length_) return fail(LanStatus::MalformedJson);
                const uint8_t value = input_[position_];
                value_pending = false;

                if (value == '"') {
                    size_t ignored = 0;
                    if (string(nullptr, SIZE_MAX, ignored) != LanStatus::Ok) {
                        return status_;
                    }
                    continue;
                }
                if (value == '{' || value == '[') {
                    const bool is_object = value == '{';
                    const uint8_t closer = is_object
                        ? static_cast<uint8_t>('}')
                        : static_cast<uint8_t>(']');
                    ++position_;
                    whitespace();
                    if (position_ < length_ && input_[position_] == closer) {
                        ++position_;
                        continue;
                    }
                    if (open_count >= kMaximumJsonDepth + 1U) {
                        return fail(LanStatus::ResourceLimit);
                    }
                    object_frame[open_count] = is_object;
                    ++open_count;
                    ++current_depth;
                    if (is_object) {
                        size_t ignored = 0;
                        if (string(nullptr, SIZE_MAX, ignored) != LanStatus::Ok ||
                            !consume(':')) {
                            return status_;
                        }
                    }
                    value_pending = true;
                    continue;
                }
                if (value == 't') {
                    consumeLiteral("true");
                    if (status_ != LanStatus::Ok) return status_;
                    continue;
                }
                if (value == 'f') {
                    consumeLiteral("false");
                    if (status_ != LanStatus::Ok) return status_;
                    continue;
                }
                if (value == 'n') {
                    consumeLiteral("null");
                    if (status_ != LanStatus::Ok) return status_;
                    continue;
                }
                if (skipNumber() != LanStatus::Ok) return status_;
                continue;
            }

            if (open_count == 0) return status_;
            if (status_ != LanStatus::Ok) return status_;
            const bool is_object = object_frame[open_count - 1U];
            const uint8_t closer = is_object
                ? static_cast<uint8_t>('}')
                : static_cast<uint8_t>(']');
            whitespace();
            if (position_ < length_ && input_[position_] == closer) {
                ++position_;
                --open_count;
                --current_depth;
                continue;
            }
            if (!consume(',')) return status_;
            if (is_object) {
                size_t ignored = 0;
                if (string(nullptr, SIZE_MAX, ignored) != LanStatus::Ok ||
                    !consume(':')) {
                    return status_;
                }
            }
            value_pending = true;
        }
    }

    JsonSlice captureValue() {
        whitespace();
        const size_t start = position_;
        if (skipValue() != LanStatus::Ok) return {nullptr, 0};
        return {input_ + start, position_ - start};
    }

    bool finished() {
        whitespace();
        return status_ == LanStatus::Ok && position_ == length_;
    }

    size_t position() const { return position_; }
    LanStatus status() const { return status_; }
    bool nextIs(uint8_t expected) {
        whitespace();
        return position_ < length_ && input_[position_] == expected;
    }

private:
    LanStatus fail(LanStatus status) {
        if (status_ == LanStatus::Ok) status_ = status;
        return status_;
    }

    bool unicodeEscape(uint32_t &scalar) {
        if (position_ + 4U > length_) {
            fail(LanStatus::MalformedJson);
            return false;
        }
        scalar = 0;
        for (size_t index = 0; index < 4; ++index) {
            const int digit = hexDigit(input_[position_++]);
            if (digit < 0) {
                fail(LanStatus::MalformedJson);
                return false;
            }
            scalar = (scalar << 4U) | static_cast<uint32_t>(digit);
        }
        return true;
    }

    bool appendScalar(uint8_t *output, size_t capacity, size_t &length, uint32_t scalar) {
        uint8_t encoded[4] = {};
        size_t count = 0;
        if (scalar <= 0x7FU) {
            encoded[0] = static_cast<uint8_t>(scalar);
            count = 1;
        } else if (scalar <= 0x7FFU) {
            encoded[0] = static_cast<uint8_t>(0xC0U | (scalar >> 6U));
            encoded[1] = static_cast<uint8_t>(0x80U | (scalar & 0x3FU));
            count = 2;
        } else if (scalar <= 0xFFFFU) {
            encoded[0] = static_cast<uint8_t>(0xE0U | (scalar >> 12U));
            encoded[1] = static_cast<uint8_t>(0x80U | ((scalar >> 6U) & 0x3FU));
            encoded[2] = static_cast<uint8_t>(0x80U | (scalar & 0x3FU));
            count = 3;
        } else if (scalar <= 0x10FFFFU) {
            encoded[0] = static_cast<uint8_t>(0xF0U | (scalar >> 18U));
            encoded[1] = static_cast<uint8_t>(0x80U | ((scalar >> 12U) & 0x3FU));
            encoded[2] = static_cast<uint8_t>(0x80U | ((scalar >> 6U) & 0x3FU));
            encoded[3] = static_cast<uint8_t>(0x80U | (scalar & 0x3FU));
            count = 4;
        } else {
            fail(LanStatus::InvalidUtf8);
            return false;
        }
        if (output != nullptr) {
            if (count > capacity - length) {
                fail(LanStatus::ResourceLimit);
                return false;
            }
            memcpy(output + length, encoded, count);
        }
        length += count;
        return true;
    }

    LanStatus skipNumber() {
        whitespace();
        if (position_ >= length_) return fail(LanStatus::MalformedJson);
        if (input_[position_] == '-') ++position_;
        if (position_ >= length_) return fail(LanStatus::MalformedJson);
        if (input_[position_] == '0') {
            ++position_;
            if (position_ < length_ && input_[position_] >= '0' && input_[position_] <= '9') {
                return fail(LanStatus::MalformedJson);
            }
        } else if (input_[position_] >= '1' && input_[position_] <= '9') {
            while (position_ < length_ && input_[position_] >= '0' && input_[position_] <= '9') {
                ++position_;
            }
        } else {
            return fail(LanStatus::MalformedJson);
        }
        if (position_ < length_ && input_[position_] == '.') {
            ++position_;
            const size_t start = position_;
            while (position_ < length_ && input_[position_] >= '0' && input_[position_] <= '9') {
                ++position_;
            }
            if (position_ == start) return fail(LanStatus::MalformedJson);
        }
        if (position_ < length_ && (input_[position_] == 'e' || input_[position_] == 'E')) {
            ++position_;
            if (position_ < length_ && (input_[position_] == '+' || input_[position_] == '-')) {
                ++position_;
            }
            const size_t start = position_;
            while (position_ < length_ && input_[position_] >= '0' && input_[position_] <= '9') {
                ++position_;
            }
            if (position_ == start) return fail(LanStatus::MalformedJson);
        }
        return status_;
    }

    const uint8_t *input_;
    size_t length_;
    size_t position_;
    size_t items_;
    size_t maximum_items_;
    LanStatus status_;
};

bool keyEquals(const uint8_t *key, size_t length, const char *expected) {
    const size_t expected_length = strlen(expected);
    return length == expected_length && memcmp(key, expected, length) == 0;
}

bool nonzeroBytes(const uint8_t *bytes, size_t length) {
    uint8_t aggregate = 0;
    for (size_t index = 0; index < length; ++index) {
        aggregate = static_cast<uint8_t>(aggregate | bytes[index]);
    }
    return aggregate != 0;
}

LanStatus parseProtocol(JsonSlice slice, uint8_t &major, uint8_t &minor) {
    JsonCursor cursor(slice.data, slice.length);
    if (!cursor.consume('{')) return cursor.status();
    uint8_t fields = 0;
    while (true) {
        cursor.whitespace();
        if (cursor.position() < slice.length && slice.data[cursor.position()] == '}') {
            cursor.consume('}');
            break;
        }
        uint8_t key[16] = {};
        size_t key_length = 0;
        if (cursor.string(key, sizeof(key), key_length) != LanStatus::Ok ||
            !cursor.consume(':')) return cursor.status();
        uint64_t value = 0;
        uint8_t bit = 0;
        if (keyEquals(key, key_length, "major")) bit = 1U;
        else if (keyEquals(key, key_length, "minor")) bit = 2U;
        if (bit != 0) {
            if ((fields & bit) != 0) return LanStatus::DuplicateField;
            if (cursor.unsignedNumber(value) != LanStatus::Ok || value > UINT8_MAX) {
                return LanStatus::InvalidField;
            }
            if (bit == 1U) major = static_cast<uint8_t>(value);
            else minor = static_cast<uint8_t>(value);
            fields |= bit;
        } else return LanStatus::InvalidField;
        cursor.whitespace();
        const uint8_t *base = slice.data;
        if (cursor.position() < slice.length && base[cursor.position()] == '}') {
            cursor.consume('}');
            break;
        }
        if (!cursor.consume(',')) return cursor.status();
    }
    if (!cursor.finished()) return LanStatus::MalformedJson;
    if (fields != 3U) return LanStatus::MissingField;
    return major == rangelink::protocol::kLanMajor &&
            (minor == rangelink::protocol::kLanBaselineMinor ||
             minor == rangelink::protocol::kLanCurrentMinor)
        ? LanStatus::Ok : LanStatus::UnsupportedVersion;
}

LanStatus messageType(const uint8_t *text, size_t length, LanMessageType &output) {
    struct Entry { const char *text; LanMessageType type; };
    static const Entry entries[] = {
        {"pairing.claim.request", LanMessageType::PairingClaimRequest},
        {"pairing.button.request", LanMessageType::PairingButtonRequest},
        {"pairing.claim.result", LanMessageType::PairingClaimResult},
        {"hello.request", LanMessageType::HelloRequest},
        {"hello.result", LanMessageType::HelloResult},
        {"snapshot", LanMessageType::Snapshot},
        {"registration.pending", LanMessageType::RegistrationPending},
        {"registration.decision", LanMessageType::RegistrationDecision},
        {"registration.result", LanMessageType::RegistrationResult},
        {"threshold.set", LanMessageType::ThresholdSet},
        {"threshold.result", LanMessageType::ThresholdResult},
        {"ranging.sample", LanMessageType::RangingSample},
        {"ranging.batch", LanMessageType::RangingBatch},
        {"presence.changed", LanMessageType::PresenceChanged},
        {"heartbeat", LanMessageType::Heartbeat},
        {"ack", LanMessageType::Ack},
        {"error", LanMessageType::Error},
        {"controller.rotate.prepare", LanMessageType::ControllerRotatePrepare},
        {"controller.rotate.prepare.result",
         LanMessageType::ControllerRotatePrepareResult},
        {"controller.rotate.prove", LanMessageType::ControllerRotateProve},
        {"controller.rotate.prove.result",
         LanMessageType::ControllerRotateProveResult},
        {"controller.rotate.commit", LanMessageType::ControllerRotateCommit},
        {"controller.rotate.commit.result",
         LanMessageType::ControllerRotateCommitResult},
        {"owner.recovery.challenge", LanMessageType::OwnerRecoveryChallenge},
        {"owner.recovery.challenge.result",
         LanMessageType::OwnerRecoveryChallengeResult},
        {"owner.recovery.authorize", LanMessageType::OwnerRecoveryAuthorize},
        {"owner.recovery.authorize.result",
         LanMessageType::OwnerRecoveryAuthorizeResult},
        {"tls.rotate.stage", LanMessageType::TlsRotateStage},
        {"tls.rotate.stage.result", LanMessageType::TlsRotateStageResult},
        {"tls.rotate.probe", LanMessageType::TlsRotateProbe},
        {"tls.rotate.probe.result", LanMessageType::TlsRotateProbeResult},
        {"tls.rotate.activate", LanMessageType::TlsRotateActivate},
        {"tls.rotate.activate.result", LanMessageType::TlsRotateActivateResult},
        {"tls.rotate.finalize", LanMessageType::TlsRotateFinalize},
        {"tls.rotate.finalize.result", LanMessageType::TlsRotateFinalizeResult},
        {"migration.resume", LanMessageType::MigrationResume},
        {"migration.open", LanMessageType::MigrationOpen},
        {"migration.ready", LanMessageType::MigrationReady},
        {"migration.result", LanMessageType::MigrationResult},
        {"migration.cutover", LanMessageType::MigrationCutover},
        {"migration.cutover.result", LanMessageType::MigrationCutoverResult},
    };
    for (size_t index = 0; index < sizeof(entries) / sizeof(entries[0]); ++index) {
        if (keyEquals(text, length, entries[index].text)) {
            output = entries[index].type;
            return LanStatus::Ok;
        }
    }
    return LanStatus::UnsupportedMessage;
}

template <size_t Size>
LanStatus parseBase64Field(JsonCursor &cursor, core::FixedBytes<Size> &output) {
    char encoded[88] = {};
    size_t length = 0;
    LanStatus status = cursor.string(reinterpret_cast<uint8_t *>(encoded), sizeof(encoded), length);
    if (status != LanStatus::Ok) return status;
    return decodeBase64UrlExact(encoded, length, output.bytes, Size);
}

template <size_t Size>
LanStatus parseBase64Raw(JsonCursor &cursor, uint8_t (&output)[Size]) {
    char encoded[88] = {};
    size_t length = 0;
    const LanStatus status = cursor.string(
        reinterpret_cast<uint8_t *>(encoded), sizeof(encoded), length);
    if (status != LanStatus::Ok) return status;
    return decodeBase64UrlExact(encoded, length, output, Size);
}

LanStatus parseBase64Bounded(
    JsonCursor &cursor,
    uint8_t *output,
    size_t capacity,
    size_t &output_length
) {
    const JsonSlice slice = cursor.captureValue();
    if (cursor.status() != LanStatus::Ok || slice.data == nullptr ||
        slice.length < 3 || slice.data[0] != '"' ||
        slice.data[slice.length - 1U] != '"') {
        return cursor.status() == LanStatus::Ok
            ? LanStatus::InvalidBase64Url : cursor.status();
    }
    return decodeBase64UrlBounded(
        reinterpret_cast<const char *>(slice.data + 1U),
        slice.length - 2U, output, capacity, output_length);
}

LanStatus parseUuidField(JsonCursor &cursor, core::RequestId &output) {
    char encoded[36] = {};
    size_t length = 0;
    LanStatus status = cursor.string(reinterpret_cast<uint8_t *>(encoded), sizeof(encoded), length);
    if (status != LanStatus::Ok) return status;
    return decodeLowercaseUuid(encoded, length, output);
}

LanStatus parseHashField(JsonCursor &cursor, uint8_t output[32]) {
    char encoded[44] = {};
    size_t length = 0;
    const LanStatus status = cursor.string(
        reinterpret_cast<uint8_t *>(encoded), sizeof(encoded), length);
    return status == LanStatus::Ok
        ? decodeBase64UrlExact(encoded, length, output, 32)
        : status;
}

LanStatus parseControllerProof(
    JsonCursor &cursor,
    uint8_t output[32],
    JsonSlice &proof_value
) {
    proof_value = {nullptr, 0};
    JsonSlice encoded = cursor.captureValue();
    if (cursor.status() != LanStatus::Ok) return cursor.status();
    constexpr size_t kEncodedProofBytes = 43U;
    if (encoded.data == nullptr ||
        encoded.length != kEncodedProofBytes + 2U ||
        encoded.data[0] != '"' ||
        encoded.data[encoded.length - 1U] != '"') {
        return LanStatus::InvalidBase64Url;
    }
    const LanStatus decoded = decodeBase64UrlExact(
        reinterpret_cast<const char *>(encoded.data + 1U),
        kEncodedProofBytes, output, 32U);
    if (decoded != LanStatus::Ok) {
        CryptoProvider::secureZero(output, 32U);
        return decoded;
    }
    proof_value = {encoded.data + 1U, kEncodedProofBytes};
    return LanStatus::Ok;
}

LanStatus parseSupportedProtocol(
    JsonCursor &cursor,
    LanSupportedProtocol &output
) {
    memset(&output, 0, sizeof(output));
    JsonSlice slice = cursor.captureValue();
    if (cursor.status() != LanStatus::Ok) return cursor.status();
    JsonCursor value(slice.data, slice.length);
    if (!value.consume('{')) return value.status();
    uint8_t fields = 0;
    bool first = true;
    uint8_t legacy_minor = 0;
    while (true) {
        value.whitespace();
        if (value.position() < slice.length &&
            slice.data[value.position()] == '}') {
            value.consume('}');
            break;
        }
        if (!first && !value.consume(',')) return value.status();
        first = false;
        uint8_t key[24] = {};
        size_t key_length = 0;
        if (value.string(key, sizeof(key), key_length) != LanStatus::Ok ||
            !value.consume(':')) return value.status();
        uint8_t bit = 0;
        uint64_t number = 0;
        if (keyEquals(key, key_length, "major")) bit = 1U;
        else if (keyEquals(key, key_length, "minor")) bit = 2U;
        else if (keyEquals(key, key_length, "baselineMinor")) bit = 4U;
        else if (keyEquals(key, key_length, "maxMinor")) bit = 8U;
        else return LanStatus::InvalidField;
        if ((fields & bit) != 0) return LanStatus::DuplicateField;
        if (value.unsignedNumber(number) != LanStatus::Ok ||
            number > UINT8_MAX) return LanStatus::InvalidField;
        if (bit == 1U) output.major = static_cast<uint8_t>(number);
        else if (bit == 2U) legacy_minor = static_cast<uint8_t>(number);
        else if (bit == 4U) {
            output.baseline_minor = static_cast<uint8_t>(number);
        } else output.maximum_minor = static_cast<uint8_t>(number);
        fields = static_cast<uint8_t>(fields | bit);
    }
    if (!value.finished()) return LanStatus::MalformedJson;
    if (fields == 3U) {
        output.range_form = false;
        output.baseline_minor = legacy_minor;
        output.maximum_minor = legacy_minor;
    } else if (fields == 13U) {
        output.range_form = true;
    } else {
        return LanStatus::MissingField;
    }
    if (output.major != rangelink::protocol::kLanMajor ||
        output.baseline_minor != rangelink::protocol::kLanBaselineMinor ||
        output.maximum_minor < output.baseline_minor ||
        output.maximum_minor > rangelink::protocol::kLanCurrentMinor) {
        return LanStatus::UnsupportedVersion;
    }
    return LanStatus::Ok;
}

LanStatus parseReconcileOperation(
    JsonCursor &cursor,
    LanReconcileOperationType &output
) {
    uint8_t encoded[24] = {};
    size_t length = 0;
    const LanStatus status = cursor.string(encoded, sizeof(encoded), length);
    if (status != LanStatus::Ok) return status;
    if (keyEquals(encoded, length, "registration.decision")) {
        output = LanReconcileOperationType::RegistrationDecision;
        return LanStatus::Ok;
    }
    if (keyEquals(encoded, length, "threshold.set")) {
        output = LanReconcileOperationType::ThresholdSet;
        return LanStatus::Ok;
    }
    return LanStatus::InvalidField;
}

LanStatus parseReconcileIntent(
    JsonSlice slice,
    LanReconcileIntent &output
) {
    memset(&output, 0, sizeof(output));
    JsonCursor cursor(slice.data, slice.length);
    if (!cursor.consume('{')) return cursor.status();
    uint8_t fields = 0;
    bool first = true;
    while (true) {
        cursor.whitespace();
        if (cursor.position() < slice.length &&
            slice.data[cursor.position()] == '}') {
            cursor.consume('}');
            break;
        }
        if (!first && !cursor.consume(',')) return cursor.status();
        first = false;
        uint8_t key[24] = {};
        size_t key_length = 0;
        if (cursor.string(key, sizeof(key), key_length) != LanStatus::Ok ||
            !cursor.consume(':')) return cursor.status();
        uint8_t bit = 0;
        LanStatus status = LanStatus::Ok;
        if (keyEquals(key, key_length, "operationType")) {
            bit = 1U;
            status = parseReconcileOperation(cursor, output.operation_type);
        } else if (keyEquals(key, key_length, "operationId")) {
            bit = 2U;
            status = parseUuidField(cursor, output.operation_id);
        } else if (keyEquals(key, key_length, "operationHash")) {
            bit = 4U;
            char encoded[44] = {};
            size_t length = 0;
            status = cursor.string(
                reinterpret_cast<uint8_t *>(encoded),
                sizeof(encoded), length);
            if (status == LanStatus::Ok) {
                status = decodeBase64UrlExact(
                    encoded, length, output.operation_hash,
                    sizeof(output.operation_hash));
            }
        } else return LanStatus::InvalidField;
        if (status != LanStatus::Ok) return status;
        if ((fields & bit) != 0) return LanStatus::DuplicateField;
        fields = static_cast<uint8_t>(fields | bit);
    }
    if (!cursor.finished()) return LanStatus::MalformedJson;
    return fields == 7U ? LanStatus::Ok : LanStatus::MissingField;
}

LanStatus parseReconcileIntents(
    JsonCursor &cursor,
    HelloRequest &output
) {
    if (!cursor.consume('[')) return cursor.status();
    uint8_t count = 0;
    if (cursor.nextIs(']')) {
        cursor.consume(']');
        output.reconcile_intent_count = 0;
        return LanStatus::Ok;
    }
    while (true) {
        if (count >= kProductionLanMaximumReconcileIntents) {
            return LanStatus::ResourceLimit;
        }
        JsonSlice candidate = cursor.captureValue();
        if (cursor.status() != LanStatus::Ok) return cursor.status();
        const LanStatus status = parseReconcileIntent(
            candidate, output.reconcile_intents[count]);
        if (status != LanStatus::Ok) return status;
        ++count;
        if (cursor.nextIs(']')) {
            cursor.consume(']');
            break;
        }
        if (!cursor.consume(',') || cursor.nextIs(']')) {
            return LanStatus::MalformedJson;
        }
    }
    output.reconcile_intent_count = count;
    return LanStatus::Ok;
}

LanStatus parseLegacySupportedProtocol(JsonCursor &cursor) {
    LanSupportedProtocol supported = {};
    const LanStatus status = parseSupportedProtocol(cursor, supported);
    return status == LanStatus::Ok && !supported.range_form &&
            supported.major == rangelink::protocol::kLanMajor &&
            supported.maximum_minor ==
                rangelink::protocol::kLanBaselineMinor
        ? LanStatus::Ok
        : status == LanStatus::Ok ? LanStatus::UnsupportedVersion : status;
}

template <typename Payload, typename FieldParser>
LanStatus parsePayloadObject(
    JsonSlice slice,
    Payload &output,
    uint32_t required_mask,
    FieldParser parser
) {
    memset(&output, 0, sizeof(output));
    JsonCursor cursor(slice.data, slice.length);
    if (!cursor.consume('{')) return cursor.status();
    uint32_t fields = 0;
    bool first = true;
    while (true) {
        cursor.whitespace();
        if (cursor.position() < slice.length && slice.data[cursor.position()] == '}') {
            cursor.consume('}');
            break;
        }
        if (!first && !cursor.consume(',')) return cursor.status();
        first = false;
        uint8_t key[64] = {};
        size_t key_length = 0;
        if (cursor.string(key, sizeof(key), key_length) != LanStatus::Ok ||
            !cursor.consume(':')) return cursor.status();
        uint32_t bit = 0;
        LanStatus parsed = parser(cursor, key, key_length, output, bit);
        if (parsed != LanStatus::Ok) return parsed;
        if (bit != 0) {
            if ((fields & bit) != 0) return LanStatus::DuplicateField;
            fields |= bit;
        }
    }
    if (!cursor.finished()) return LanStatus::MalformedJson;
    return fields == required_mask ? LanStatus::Ok : LanStatus::MissingField;
}

LanStatus claimFieldParser(
    JsonCursor &cursor,
    const uint8_t *key,
    size_t key_length,
    PairingClaimRequest &output,
    uint32_t &bit
) {
    if (keyEquals(key, key_length, "pairingCredentialId")) {
        bit = 1U;
        return parseBase64Field(cursor, output.pairing_credential_id);
    }
    if (keyEquals(key, key_length, "claimCode")) {
        bit = 2U;
        SensitiveStackBytes<24> encoded;
        size_t length = 0;
        LanStatus status = cursor.string(encoded.data(), encoded.size(), length);
        if (status != LanStatus::Ok) return status;
        return decodeBase64UrlExact(
            reinterpret_cast<const char *>(encoded.data()), length,
            output.claim_code, sizeof(output.claim_code));
    }
    if (keyEquals(key, key_length, "challengeNonce")) {
        bit = 4U;
        return parseBase64Field(cursor, output.challenge_nonce);
    }
    if (keyEquals(key, key_length, "supportedProtocol")) {
        bit = 8U;
        return parseLegacySupportedProtocol(cursor);
    }
    return LanStatus::InvalidField;
}

LanStatus helloFieldParser(
    JsonCursor &cursor,
    const uint8_t *key,
    size_t key_length,
    HelloRequest &output,
    uint32_t &bit
) {
    if (keyEquals(key, key_length, "pairingCredentialId")) {
        bit = 1U;
        return parseBase64Field(cursor, output.pairing_credential_id);
    }
    if (keyEquals(key, key_length, "controllerProof")) {
        bit = 2U;
        return parseControllerProof(
            cursor, output.controller_proof,
            output.controller_proof_value);
    }
    if (keyEquals(key, key_length, "challengeNonce")) {
        bit = 4U;
        return parseBase64Field(cursor, output.challenge_nonce);
    }
    if (keyEquals(key, key_length, "supportedProtocol")) {
        bit = 8U;
        return parseSupportedProtocol(cursor, output.supported_protocol);
    }
    if (keyEquals(key, key_length, "receiptEpoch")) {
        bit = 16U;
        return cursor.decimalString(output.receipt_epoch, 20);
    }
    if (keyEquals(key, key_length,
                  "acknowledgedReceiptGeneration")) {
        bit = 32U;
        return cursor.decimalString(
            output.acknowledged_receipt_generation, 20);
    }
    if (keyEquals(key, key_length, "reconcileIntents")) {
        bit = 64U;
        return parseReconcileIntents(cursor, output);
    }
    if (keyEquals(key, key_length, "transitionId")) {
        bit = 128U;
        return parseUuidField(cursor, output.transition_id);
    }
    if (keyEquals(key, key_length, "transitionHash")) {
        bit = 256U;
        return parseHashField(cursor, output.transition_hash);
    }
    if (keyEquals(key, key_length, "controllerEpoch")) {
        bit = 512U;
        return cursor.decimalString(output.controller_epoch, 20);
    }
    if (keyEquals(key, key_length, "controllerGeneration")) {
        bit = 1024U;
        return cursor.decimalString(output.controller_generation, 20);
    }
    if (keyEquals(key, key_length, "credentialGeneration")) {
        bit = 2048U;
        uint64_t value = 0;
        const LanStatus status = cursor.decimalString(value, 10);
        if (status != LanStatus::Ok) return status;
        if (value > UINT32_MAX) return LanStatus::IntegerOverflow;
        output.credential_generation = static_cast<uint32_t>(value);
        return LanStatus::Ok;
    }
    return LanStatus::InvalidField;
}

LanStatus controllerRotationFieldParser(
    JsonCursor &cursor,
    const uint8_t *key,
    size_t key_length,
    LanControllerRotationRequest &output,
    uint32_t &bit
) {
    if (keyEquals(key, key_length, "proofCredentialId")) {
        bit = 1U << 0U;
        return parseBase64Field(cursor, output.proof_credential_id);
    }
    if (keyEquals(key, key_length, "controllerProof")) {
        bit = 1U << 1U;
        return parseControllerProof(
            cursor, output.controller_proof,
            output.controller_proof_value);
    }
    if (keyEquals(key, key_length, "challengeNonce")) {
        bit = 1U << 2U;
        return parseBase64Field(cursor, output.challenge_nonce);
    }
    if (keyEquals(key, key_length, "rotationId")) {
        bit = 1U << 3U;
        return parseUuidField(cursor, output.rotation_id);
    }
    if (keyEquals(key, key_length, "rotationHash")) {
        bit = 1U << 4U;
        return parseHashField(cursor, output.rotation_hash);
    }
    if (keyEquals(key, key_length, "candidateCredentialId")) {
        bit = 1U << 5U;
        return parseBase64Field(cursor, output.candidate_credential_id);
    }
    if (keyEquals(key, key_length, "candidateKeyId")) {
        bit = 1U << 6U;
        uint64_t value = 0;
        const LanStatus status = cursor.decimalString(value, 10);
        if (status != LanStatus::Ok) return status;
        if (value == 0 || value > UINT32_MAX) {
            return LanStatus::IntegerOverflow;
        }
        output.candidate_key_id = static_cast<uint32_t>(value);
        return LanStatus::Ok;
    }
    if (keyEquals(key, key_length, "candidateGeneration")) {
        bit = 1U << 7U;
        return cursor.decimalString(output.candidate_generation, 20);
    }
    return LanStatus::InvalidField;
}

LanStatus ownerRecoveryChallengeFieldParser(
    JsonCursor &cursor,
    const uint8_t *key,
    size_t key_length,
    LanOwnerRecoveryChallengeRequest &output,
    uint32_t &bit
) {
    if (!keyEquals(key, key_length, "challengeRequestNonce")) {
        return LanStatus::InvalidField;
    }
    bit = 1U;
    return parseBase64Field(cursor, output.challenge_request_nonce);
}

LanStatus ownerRecoveryAuthorizeFieldParser(
    JsonCursor &cursor,
    const uint8_t *key,
    size_t key_length,
    LanOwnerRecoveryAuthorizeRequest &output,
    uint32_t &bit
) {
    OwnerRecoveryRequest &request = output.request;
    if (keyEquals(key, key_length, "windowGeneration")) {
        bit = 1U << 0U;
        return cursor.decimalString(request.window_generation, 20);
    }
    if (keyEquals(key, key_length, "challengeNonce")) {
        bit = 1U << 1U;
        return parseBase64Raw(cursor, request.challenge_nonce);
    }
    if (keyEquals(key, key_length, "priorBoardEpoch")) {
        bit = 1U << 2U;
        return cursor.decimalString(request.prior_board_epoch, 20);
    }
    if (keyEquals(key, key_length, "nextBoardEpoch")) {
        bit = 1U << 3U;
        return cursor.decimalString(request.next_board_epoch, 20);
    }
    if (keyEquals(key, key_length, "priorControllerEpoch")) {
        bit = 1U << 4U;
        return cursor.decimalString(request.prior_controller_epoch, 20);
    }
    if (keyEquals(key, key_length, "nextControllerEpoch")) {
        bit = 1U << 5U;
        return cursor.decimalString(request.next_controller_epoch, 20);
    }
    if (keyEquals(key, key_length, "candidateCredentialId")) {
        bit = 1U << 6U;
        return parseBase64Raw(cursor, request.candidate.credential_id);
    }
    if (keyEquals(key, key_length, "candidateKeyId")) {
        bit = 1U << 7U;
        uint64_t value = 0;
        const LanStatus status = cursor.decimalString(value, 10);
        if (status != LanStatus::Ok) return status;
        if (value == 0 || value > UINT32_MAX) {
            return LanStatus::IntegerOverflow;
        }
        request.candidate.key_id = static_cast<uint32_t>(value);
        return LanStatus::Ok;
    }
    if (keyEquals(key, key_length, "candidateGeneration")) {
        bit = 1U << 8U;
        return cursor.decimalString(request.candidate.generation, 20);
    }
    if (keyEquals(key, key_length, "candidateProofKey")) {
        bit = 1U << 9U;
        return parseBase64Raw(cursor, request.candidate.proof_key);
    }
    if (keyEquals(key, key_length, "recoveryPublicKey")) {
        bit = 1U << 10U;
        return parseBase64Raw(cursor, request.recovery_public_key);
    }
    if (keyEquals(key, key_length, "ownerSignature")) {
        bit = 1U << 11U;
        return parseBase64Raw(cursor, request.signature);
    }
    return LanStatus::InvalidField;
}

LanStatus tlsIdentityRotationFieldParser(
    JsonCursor &cursor,
    const uint8_t *key,
    size_t key_length,
    LanTlsIdentityRotationRequest &output,
    uint32_t &bit
) {
    TlsIdentityRotationManifest &manifest = output.wrapped.manifest;
    if (keyEquals(key, key_length, "proofCredentialId")) {
        bit = 1U << 0U;
        return parseBase64Field(cursor, output.proof_credential_id);
    }
    if (keyEquals(key, key_length, "controllerProof")) {
        bit = 1U << 1U;
        return parseControllerProof(
            cursor, output.controller_proof,
            output.controller_proof_value);
    }
    if (keyEquals(key, key_length, "challengeNonce")) {
        bit = 1U << 2U;
        return parseBase64Field(cursor, output.challenge_nonce);
    }
    if (keyEquals(key, key_length, "rotationId")) {
        bit = 1U << 3U;
        core::RequestId value = {};
        const LanStatus status = parseUuidField(cursor, value);
        memcpy(manifest.rotation_id, value.bytes, sizeof(manifest.rotation_id));
        return status;
    }
    if (keyEquals(key, key_length, "rotationHash")) {
        bit = 1U << 4U;
        return parseHashField(cursor, manifest.rotation_hash);
    }
    if (keyEquals(key, key_length, "fromGeneration")) {
        bit = 1U << 5U;
        return cursor.decimalString(manifest.from_generation, 20);
    }
    if (keyEquals(key, key_length, "candidateGeneration")) {
        bit = 1U << 6U;
        return cursor.decimalString(manifest.candidate.generation, 20);
    }
    if (keyEquals(key, key_length, "candidateCertificateSha256")) {
        bit = 1U << 7U;
        return parseBase64Raw(cursor, manifest.candidate.certificate_sha256);
    }
    if (keyEquals(key, key_length, "candidateSpkiSha256")) {
        bit = 1U << 8U;
        return parseBase64Raw(cursor, manifest.candidate.spki_sha256);
    }
    if (keyEquals(key, key_length, "candidatePrivateKeySha256")) {
        bit = 1U << 9U;
        return parseBase64Raw(cursor, manifest.candidate.private_key_sha256);
    }
    if (keyEquals(key, key_length, "candidateNotBeforeEpochMs")) {
        bit = 1U << 10U;
        return cursor.decimalString(
            manifest.candidate.not_before_epoch_ms, 20);
    }
    if (keyEquals(key, key_length, "candidateNotAfterEpochMs")) {
        bit = 1U << 11U;
        return cursor.decimalString(
            manifest.candidate.not_after_epoch_ms, 20);
    }
    if (keyEquals(key, key_length, "activationNotBeforeEpochMs")) {
        bit = 1U << 12U;
        return cursor.decimalString(
            manifest.activation_not_before_epoch_ms, 20);
    }
    if (keyEquals(key, key_length, "activationNotAfterEpochMs")) {
        bit = 1U << 13U;
        return cursor.decimalString(
            manifest.activation_not_after_epoch_ms, 20);
    }
    if (keyEquals(key, key_length, "vendorSignature")) {
        bit = 1U << 14U;
        return parseBase64Raw(cursor, manifest.vendor_signature);
    }
    if (keyEquals(key, key_length, "certificateDer")) {
        bit = 1U << 15U;
        size_t length = 0;
        const LanStatus status = parseBase64Bounded(
            cursor, output.wrapped.certificate_der, 1024, length);
        if (status == LanStatus::Ok) {
            output.wrapped.certificate_length =
                static_cast<uint16_t>(length);
        }
        return status;
    }
    if (keyEquals(key, key_length, "senderEphemeralPublicKey")) {
        bit = 1U << 16U;
        return parseBase64Raw(
            cursor, output.wrapped.sender_ephemeral_public_key);
    }
    if (keyEquals(key, key_length, "wrapNonce")) {
        bit = 1U << 17U;
        return parseBase64Raw(cursor, output.wrapped.nonce);
    }
    if (keyEquals(key, key_length, "encryptedPrivateKey")) {
        bit = 1U << 18U;
        size_t length = 0;
        const LanStatus status = parseBase64Bounded(
            cursor, output.wrapped.encrypted_private_key,
            sizeof(output.wrapped.encrypted_private_key), length);
        if (status == LanStatus::Ok) {
            output.wrapped.encrypted_private_key_length =
                static_cast<uint16_t>(length);
        }
        return status;
    }
    if (keyEquals(key, key_length, "authenticationTag")) {
        bit = 1U << 19U;
        return parseBase64Raw(cursor, output.wrapped.authentication_tag);
    }
    if (keyEquals(key, key_length, "probeDeadlineEpochMs")) {
        bit = 1U << 20U;
        return cursor.decimalString(output.deadline_epoch_ms, 20);
    }
    if (keyEquals(key, key_length, "graceDeadlineEpochMs")) {
        bit = 1U << 21U;
        return cursor.decimalString(output.deadline_epoch_ms, 20);
    }
    return LanStatus::InvalidField;
}

LanStatus parseRegistrationAction(
    JsonCursor &cursor,
    LanRegistrationAction &output
) {
    uint8_t encoded[16] = {};
    size_t length = 0;
    LanStatus status = cursor.string(encoded, sizeof(encoded), length);
    if (status != LanStatus::Ok) return status;
    if (keyEquals(encoded, length, "approve")) {
        output = LanRegistrationAction::Approve;
    } else if (keyEquals(encoded, length, "reject")) {
        output = LanRegistrationAction::Reject;
    } else if (keyEquals(encoded, length, "revoke")) {
        output = LanRegistrationAction::Revoke;
    } else if (keyEquals(encoded, length, "delete")) {
        output = LanRegistrationAction::Delete;
    } else {
        return LanStatus::InvalidField;
    }
    return LanStatus::Ok;
}

LanStatus registrationDecisionFieldParser(
    JsonCursor &cursor,
    const uint8_t *key,
    size_t key_length,
    LanRegistrationDecisionRequest &output,
    uint32_t &bit
) {
    if (keyEquals(key, key_length, "recordId")) {
        bit = 1U << 0U;
        return parseUuidField(cursor, output.record_id);
    }
    if (keyEquals(key, key_length, "decisionId")) {
        bit = 1U << 1U;
        return parseUuidField(cursor, output.decision_id);
    }
    if (keyEquals(key, key_length, "registrationId")) {
        bit = 1U << 2U;
        return parseBase64Field(cursor, output.registration_id);
    }
    if (keyEquals(key, key_length, "deviceId")) {
        bit = 1U << 3U;
        return parseBase64Field(cursor, output.device_id);
    }
    if (keyEquals(key, key_length, "action")) {
        bit = 1U << 4U;
        return parseRegistrationAction(cursor, output.action);
    }
    if (keyEquals(key, key_length, "expectedStatusGeneration")) {
        bit = 1U << 5U;
        return cursor.decimalString(output.expected_status_generation, 20);
    }
    if (keyEquals(key, key_length, "policyRevision")) {
        bit = 1U << 6U;
        return cursor.decimalString(output.policy_revision, 20);
    }
    return LanStatus::InvalidField;
}

LanStatus thresholdSetFieldParser(
    JsonCursor &cursor,
    const uint8_t *key,
    size_t key_length,
    LanThresholdSetRequest &output,
    uint32_t &bit
) {
    if (keyEquals(key, key_length, "recordId")) {
        bit = 1U << 0U;
        return parseUuidField(cursor, output.record_id);
    }
    if (keyEquals(key, key_length, "requestId")) {
        bit = 1U << 1U;
        return parseUuidField(cursor, output.request_id);
    }
    if (keyEquals(key, key_length, "registrationId")) {
        bit = 1U << 2U;
        return parseBase64Field(cursor, output.registration_id);
    }
    if (keyEquals(key, key_length, "deviceId")) {
        bit = 1U << 3U;
        return parseBase64Field(cursor, output.device_id);
    }
    if (keyEquals(key, key_length, "thresholdMm")) {
        bit = 1U << 4U;
        uint64_t value = 0;
        LanStatus status = cursor.unsignedNumber(value);
        if (status == LanStatus::Ok && value > UINT32_MAX) {
            return LanStatus::IntegerOverflow;
        }
        output.threshold_mm = static_cast<uint32_t>(value);
        return status;
    }
    if (keyEquals(key, key_length, "expectedStatusGeneration")) {
        bit = 1U << 5U;
        return cursor.decimalString(output.expected_status_generation, 20);
    }
    if (keyEquals(key, key_length, "policyRevision")) {
        bit = 1U << 6U;
        return cursor.decimalString(output.policy_revision, 20);
    }
    return LanStatus::InvalidField;
}

LanStatus migrationOpenFieldParser(
    JsonCursor &cursor,
    const uint8_t *key,
    size_t key_length,
    LanMigrationOpenRequest &output,
    uint32_t &bit
) {
    if (keyEquals(key, key_length, "pairingCredentialId")) {
        bit = 1U << 0U;
        return parseBase64Field(cursor, output.pairing_credential_id);
    }
    if (keyEquals(key, key_length, "controllerProof")) {
        bit = 1U << 1U;
        return parseControllerProof(
            cursor, output.controller_proof,
            output.controller_proof_value);
    }
    if (keyEquals(key, key_length, "challengeNonce")) {
        bit = 1U << 2U;
        return parseBase64Field(cursor, output.challenge_nonce);
    }
    if (keyEquals(key, key_length, "supportedProtocol")) {
        bit = 1U << 3U;
        return parseLegacySupportedProtocol(cursor);
    }
    if (keyEquals(key, key_length, "credentialGeneration")) {
        bit = 1U << 4U;
        uint64_t generation = 0;
        const LanStatus status = cursor.decimalString(generation, 10);
        if (status != LanStatus::Ok) return status;
        if (generation == 0 || generation > UINT32_MAX) {
            return LanStatus::IntegerOverflow;
        }
        output.credential_generation = static_cast<uint32_t>(generation);
        return LanStatus::Ok;
    }
    if (keyEquals(key, key_length, "campaignOperationId")) {
        bit = 1U << 5U;
        return parseUuidField(cursor, output.campaign_operation_id);
    }
    if (keyEquals(key, key_length, "attemptOperationId")) {
        bit = 1U << 6U;
        return parseUuidField(cursor, output.attempt_operation_id);
    }
    if (keyEquals(key, key_length, "signedManifest")) {
        bit = 1U << 7U;
        constexpr size_t kEncodedManifestBytes =
            (kOtaManifestV2Bytes * 8U + 5U) / 6U;
        char encoded[kEncodedManifestBytes + 1U] = {};
        size_t encoded_length = 0;
        const LanStatus parsed = cursor.string(
            reinterpret_cast<uint8_t *>(encoded),
            kEncodedManifestBytes, encoded_length);
        if (parsed != LanStatus::Ok) return parsed;
        return decodeBase64UrlExact(
            encoded, encoded_length, output.signed_manifest,
            sizeof(output.signed_manifest));
    }
    return LanStatus::InvalidField;
}

LanStatus migrationResumeFieldParser(
    JsonCursor &cursor,
    const uint8_t *key,
    size_t key_length,
    LanMigrationResumeRequest &output,
    uint32_t &bit
) {
    if (keyEquals(key, key_length, "pairingCredentialId")) {
        bit = 1U << 0U;
        return parseBase64Field(cursor, output.pairing_credential_id);
    }
    if (keyEquals(key, key_length, "controllerProof")) {
        bit = 1U << 1U;
        return parseControllerProof(
            cursor, output.controller_proof,
            output.controller_proof_value);
    }
    if (keyEquals(key, key_length, "challengeNonce")) {
        bit = 1U << 2U;
        return parseBase64Field(cursor, output.challenge_nonce);
    }
    if (keyEquals(key, key_length, "supportedProtocol")) {
        bit = 1U << 3U;
        return parseLegacySupportedProtocol(cursor);
    }
    if (keyEquals(key, key_length, "credentialGeneration")) {
        bit = 1U << 4U;
        uint64_t generation = 0;
        const LanStatus status = cursor.decimalString(generation, 10);
        if (status != LanStatus::Ok) return status;
        if (generation == 0 || generation > UINT32_MAX) {
            return LanStatus::IntegerOverflow;
        }
        output.credential_generation = static_cast<uint32_t>(generation);
        return LanStatus::Ok;
    }
    if (keyEquals(key, key_length, "campaignOperationId")) {
        bit = 1U << 5U;
        return parseUuidField(cursor, output.campaign_operation_id);
    }
    if (keyEquals(key, key_length, "attemptOperationId")) {
        bit = 1U << 6U;
        return parseUuidField(cursor, output.attempt_operation_id);
    }
    if (keyEquals(key, key_length, "signedManifest")) {
        bit = 1U << 7U;
        constexpr size_t kEncodedManifestBytes =
            (kOtaManifestV2Bytes * 8U + 5U) / 6U;
        char encoded[kEncodedManifestBytes + 1U] = {};
        size_t encoded_length = 0;
        const LanStatus parsed = cursor.string(
            reinterpret_cast<uint8_t *>(encoded),
            kEncodedManifestBytes, encoded_length);
        if (parsed != LanStatus::Ok) return parsed;
        return decodeBase64UrlExact(
            encoded, encoded_length, output.signed_manifest,
            sizeof(output.signed_manifest));
    }
    return LanStatus::InvalidField;
}

LanStatus migrationCutoverFieldParser(
    JsonCursor &cursor,
    const uint8_t *key,
    size_t key_length,
    LanMigrationCutoverRequest &output,
    uint32_t &bit
) {
    if (keyEquals(key, key_length, "pairingCredentialId")) {
        bit = 1U << 0U;
        return parseBase64Field(cursor, output.pairing_credential_id);
    }
    if (keyEquals(key, key_length, "controllerProof")) {
        bit = 1U << 1U;
        return parseControllerProof(
            cursor, output.controller_proof,
            output.controller_proof_value);
    }
    if (keyEquals(key, key_length, "challengeNonce")) {
        bit = 1U << 2U;
        return parseBase64Field(cursor, output.challenge_nonce);
    }
    if (keyEquals(key, key_length, "supportedProtocol")) {
        bit = 1U << 3U;
        return parseLegacySupportedProtocol(cursor);
    }
    if (keyEquals(key, key_length, "credentialGeneration")) {
        bit = 1U << 4U;
        uint64_t generation = 0;
        const LanStatus status = cursor.decimalString(generation, 10);
        if (status != LanStatus::Ok) return status;
        if (generation == 0 || generation > UINT32_MAX) {
            return LanStatus::IntegerOverflow;
        }
        output.credential_generation = static_cast<uint32_t>(generation);
        return LanStatus::Ok;
    }
    if (keyEquals(key, key_length, "campaignOperationId")) {
        bit = 1U << 5U;
        return parseUuidField(cursor, output.campaign_operation_id);
    }
    if (keyEquals(key, key_length, "attemptOperationId")) {
        bit = 1U << 6U;
        return parseUuidField(cursor, output.attempt_operation_id);
    }
    if (keyEquals(key, key_length, "signedOperationalManifest")) {
        bit = 1U << 7U;
        constexpr size_t kEncodedManifestBytes =
            (kOtaManifestV2Bytes * 8U + 5U) / 6U;
        char encoded[kEncodedManifestBytes + 1U] = {};
        size_t encoded_length = 0;
        const LanStatus parsed = cursor.string(
            reinterpret_cast<uint8_t *>(encoded),
            kEncodedManifestBytes, encoded_length);
        if (parsed != LanStatus::Ok) return parsed;
        return decodeBase64UrlExact(
            encoded, encoded_length, output.signed_operational_manifest,
            sizeof(output.signed_operational_manifest));
    }
    return LanStatus::InvalidField;
}

bool canonicalManifestBytes(const uint8_t input[kOtaManifestV2Bytes]) {
    if (input == nullptr) return false;
    OtaManifestV2 manifest = {};
    uint8_t canonical[kOtaManifestV2Bytes] = {};
    const bool valid = decodeOtaManifestV2(
                           input, kOtaManifestV2Bytes, manifest) ==
            OtaStatus::Ok &&
        encodeOtaManifestV2(manifest, canonical) == OtaStatus::Ok &&
        CryptoProvider::constantTimeEqual(
            canonical, input, sizeof(canonical));
    CryptoProvider::secureZero(&manifest, sizeof(manifest));
    CryptoProvider::secureZero(canonical, sizeof(canonical));
    return valid;
}

} // namespace

ProductionLanInboundFrame::Lease::Lease()
    : owner_(nullptr), data_(nullptr), size_(0) {}

ProductionLanInboundFrame::Lease::Lease(
    ProductionLanInboundFrame *owner,
    const uint8_t *data,
    size_t size
) : owner_(owner), data_(data), size_(size) {}

ProductionLanInboundFrame::Lease::~Lease() { reset(); }

ProductionLanInboundFrame::Lease::Lease(Lease &&other) noexcept
    : owner_(other.owner_), data_(other.data_), size_(other.size_) {
    other.owner_ = nullptr;
    other.data_ = nullptr;
    other.size_ = 0;
}

ProductionLanInboundFrame::Lease &
ProductionLanInboundFrame::Lease::operator=(Lease &&other) noexcept {
    if (this == &other) return *this;
    reset();
    owner_ = other.owner_;
    data_ = other.data_;
    size_ = other.size_;
    other.owner_ = nullptr;
    other.data_ = nullptr;
    other.size_ = 0;
    return *this;
}

bool ProductionLanInboundFrame::Lease::valid() const {
    return owner_ != nullptr && data_ != nullptr && size_ != 0;
}

const uint8_t *ProductionLanInboundFrame::Lease::data() const {
    return data_;
}

size_t ProductionLanInboundFrame::Lease::size() const { return size_; }

void ProductionLanInboundFrame::Lease::reset() {
    if (owner_ != nullptr) owner_->release(data_);
    owner_ = nullptr;
    data_ = nullptr;
    size_ = 0;
}

ProductionLanInboundFrame::ProductionLanInboundFrame()
    : header_read_(0), body_expected_(0), body_read_(0),
      state_(State::Header), clear_requested_(false) {
    CryptoProvider::secureZero(header_, sizeof(header_));
    CryptoProvider::secureZero(body_, sizeof(body_));
}

ProductionLanInboundFrame::~ProductionLanInboundFrame() {
    CryptoProvider::secureZero(header_, sizeof(header_));
    CryptoProvider::secureZero(body_, sizeof(body_));
    header_read_ = 0;
    body_expected_ = 0;
    body_read_ = 0;
    state_ = State::Header;
    clear_requested_ = false;
}

ProductionLanInboundFrame::WritableRegion
ProductionLanInboundFrame::writable() {
    if (state_ == State::Header) {
        return {header_ + header_read_, sizeof(header_) - header_read_};
    }
    if (state_ == State::Body) {
        return {body_ + body_read_, body_expected_ - body_read_};
    }
    return {nullptr, 0};
}

ProductionLanInboundStatus ProductionLanInboundFrame::commit(size_t count) {
    const WritableRegion region = writable();
    if (!region.valid() || count == 0 || count > region.capacity) {
        return ProductionLanInboundStatus::InvalidState;
    }
    if (state_ == State::Header) {
        header_read_ += count;
        if (header_read_ != sizeof(header_)) {
            return ProductionLanInboundStatus::NeedMore;
        }
        body_expected_ = readBe32(header_);
        if (body_expected_ < 2U ||
            body_expected_ > kProductionLanInboundFrameBytes) {
            scrubAndReset();
            return ProductionLanInboundStatus::InvalidLength;
        }
        state_ = State::Body;
        return ProductionLanInboundStatus::NeedMore;
    }
    body_read_ += count;
    if (body_read_ != body_expected_) {
        return ProductionLanInboundStatus::NeedMore;
    }
    state_ = State::Ready;
    return ProductionLanInboundStatus::FrameReady;
}

ProductionLanInboundFrame::Lease ProductionLanInboundFrame::acquire() {
    if (state_ != State::Ready || body_expected_ == 0 ||
        body_read_ != body_expected_) {
        return Lease();
    }
    state_ = State::Processing;
    clear_requested_ = false;
    return Lease(this, body_, body_expected_);
}

void ProductionLanInboundFrame::clear() {
    if (state_ == State::Processing) {
        // The synchronous parser owns the sole body alias.  Defer the scrub to
        // Lease release so close()/stop() cannot invalidate that alias midway
        // through an authenticated callback.
        clear_requested_ = true;
        return;
    }
    scrubAndReset();
}

bool ProductionLanInboundFrame::receiving() const {
    return (state_ == State::Header && header_read_ != 0) ||
        state_ == State::Body || state_ == State::Ready;
}

bool ProductionLanInboundFrame::processing() const {
    return state_ == State::Processing;
}

bool ProductionLanInboundFrame::idle() const {
    return state_ == State::Header && header_read_ == 0 &&
        body_expected_ == 0 && body_read_ == 0 && !clear_requested_;
}

void ProductionLanInboundFrame::release(const uint8_t *expected) {
    if (state_ != State::Processing || expected != body_) return;
    scrubAndReset();
}

void ProductionLanInboundFrame::scrubAndReset() {
    CryptoProvider::secureZero(header_, sizeof(header_));
    CryptoProvider::secureZero(body_, sizeof(body_));
    header_read_ = 0;
    body_expected_ = 0;
    body_read_ = 0;
    state_ = State::Header;
    clear_requested_ = false;
}

LanStatus decodeBase64UrlExact(
    const char *encoded,
    size_t encoded_length,
    uint8_t *output,
    size_t output_length
) {
    if (encoded == nullptr || output == nullptr) return LanStatus::InvalidArgument;
    const size_t expected_length = (output_length * 8U + 5U) / 6U;
    if (encoded_length != expected_length) return LanStatus::InvalidBase64Url;
    uint32_t accumulator = 0;
    uint8_t bits = 0;
    size_t written = 0;
    for (size_t index = 0; index < encoded_length; ++index) {
        const uint8_t value = static_cast<uint8_t>(encoded[index]);
        uint8_t decoded = 0;
        if (value >= 'A' && value <= 'Z') decoded = static_cast<uint8_t>(value - 'A');
        else if (value >= 'a' && value <= 'z') decoded = static_cast<uint8_t>(value - 'a' + 26U);
        else if (value >= '0' && value <= '9') decoded = static_cast<uint8_t>(value - '0' + 52U);
        else if (value == '-') decoded = 62U;
        else if (value == '_') decoded = 63U;
        else return LanStatus::InvalidBase64Url;
        accumulator = (accumulator << 6U) | decoded;
        bits = static_cast<uint8_t>(bits + 6U);
        if (bits >= 8U) {
            bits = static_cast<uint8_t>(bits - 8U);
            if (written >= output_length) return LanStatus::InvalidBase64Url;
            output[written++] = static_cast<uint8_t>(accumulator >> bits);
            accumulator &= bits == 0 ? 0U : ((UINT32_C(1) << bits) - 1U);
        }
    }
    if (written != output_length || accumulator != 0) {
        CryptoProvider::secureZero(output, output_length);
        return LanStatus::InvalidBase64Url;
    }
    return LanStatus::Ok;
}

LanStatus decodeBase64UrlBounded(
    const char *encoded,
    size_t encoded_length,
    uint8_t *output,
    size_t output_capacity,
    size_t &output_length
) {
    output_length = 0;
    if (encoded == nullptr || output == nullptr || encoded_length == 0) {
        return LanStatus::InvalidArgument;
    }
    const size_t decoded_length = encoded_length * 6U / 8U;
    if (decoded_length == 0 || decoded_length > output_capacity ||
        (decoded_length * 8U + 5U) / 6U != encoded_length) {
        return LanStatus::InvalidBase64Url;
    }
    const LanStatus status = decodeBase64UrlExact(
        encoded, encoded_length, output, decoded_length);
    if (status == LanStatus::Ok) output_length = decoded_length;
    return status;
}

LanStatus decodeLowercaseUuid(const char *text, size_t length, core::RequestId &output) {
    core::clearFixedBytes(output);
    if (text == nullptr || length != 36) return LanStatus::InvalidUuid;
    size_t output_index = 0;
    int high = -1;
    for (size_t index = 0; index < length; ++index) {
        if (index == 8 || index == 13 || index == 18 || index == 23) {
            if (text[index] != '-') return LanStatus::InvalidUuid;
            continue;
        }
        const char value = text[index];
        int digit = -1;
        if (value >= '0' && value <= '9') digit = value - '0';
        else if (value >= 'a' && value <= 'f') digit = value - 'a' + 10;
        else return LanStatus::InvalidUuid;
        if (high < 0) high = digit;
        else {
            if (output_index >= sizeof(output.bytes)) return LanStatus::InvalidUuid;
            output.bytes[output_index++] = static_cast<uint8_t>((high << 4) | digit);
            high = -1;
        }
    }
    return output_index == sizeof(output.bytes) && high < 0
        ? LanStatus::Ok : LanStatus::InvalidUuid;
}

LanStatus encodeBase64UrlExact(
    const uint8_t *input,
    size_t input_length,
    char *output,
    size_t output_capacity,
    size_t &output_length
) {
    output_length = 0;
    if ((input == nullptr && input_length != 0) || output == nullptr) {
        return LanStatus::InvalidArgument;
    }
    static const char alphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    const size_t required = (input_length * 8U + 5U) / 6U;
    if (required + 1U > output_capacity) return LanStatus::ResourceLimit;
    uint32_t accumulator = 0;
    uint8_t bits = 0;
    for (size_t index = 0; index < input_length; ++index) {
        accumulator = (accumulator << 8U) | input[index];
        bits = static_cast<uint8_t>(bits + 8U);
        while (bits >= 6U) {
            bits = static_cast<uint8_t>(bits - 6U);
            output[output_length++] =
                alphabet[(accumulator >> bits) & 0x3FU];
            accumulator &= bits == 0 ? 0U
                : ((UINT32_C(1) << bits) - 1U);
        }
    }
    if (bits != 0) {
        output[output_length++] =
            alphabet[(accumulator << (6U - bits)) & 0x3FU];
    }
    output[output_length] = '\0';
    return output_length == required ? LanStatus::Ok
                                     : LanStatus::InvalidBase64Url;
}

LanStatus formatLowercaseUuid(
    const core::RequestId &value,
    char output[37]
) {
    if (output == nullptr || core::fixedBytesAreZero(value)) {
        return LanStatus::InvalidArgument;
    }
    static const char digits[] = "0123456789abcdef";
    size_t written = 0;
    for (size_t index = 0; index < sizeof(value.bytes); ++index) {
        if (index == 4U || index == 6U || index == 8U || index == 10U) {
            output[written++] = '-';
        }
        output[written++] = digits[value.bytes[index] >> 4U];
        output[written++] = digits[value.bytes[index] & 0x0FU];
    }
    output[written] = '\0';
    return written == 36U ? LanStatus::Ok : LanStatus::InvalidUuid;
}

LanStatus parseLanEnvelope(const uint8_t *json, size_t length, LanEnvelope &output) {
    memset(&output, 0, sizeof(output));
    if (json == nullptr) return LanStatus::InvalidArgument;
    if (length == 0 || length > kProductionLanInboundFrameBytes) {
        return LanStatus::ResourceLimit;
    }
    JsonCursor cursor(json, length);
    if (!cursor.consume('{')) return cursor.status();
    uint32_t fields = 0;
    bool first = true;
    while (true) {
        cursor.whitespace();
        if (cursor.position() < length && json[cursor.position()] == '}') {
            cursor.consume('}');
            break;
        }
        if (!first && !cursor.consume(',')) return cursor.status();
        first = false;
        uint8_t key[64] = {};
        size_t key_length = 0;
        if (cursor.string(key, sizeof(key), key_length) != LanStatus::Ok ||
            !cursor.consume(':')) return cursor.status();
        uint32_t bit = 0;
        LanStatus status = LanStatus::Ok;
        if (keyEquals(key, key_length, "protocol")) {
            bit = 1U << 0U;
            JsonSlice value = cursor.captureValue();
            status = cursor.status() == LanStatus::Ok
                ? parseProtocol(value, output.protocol_major, output.protocol_minor)
                : cursor.status();
        } else if (keyEquals(key, key_length, "type")) {
            bit = 1U << 1U;
            uint8_t value[32] = {};
            size_t value_length = 0;
            status = cursor.string(value, sizeof(value), value_length);
            if (status == LanStatus::Ok) status = messageType(value, value_length, output.type);
        } else if (keyEquals(key, key_length, "messageId")) {
            bit = 1U << 2U;
            status = parseUuidField(cursor, output.message_id);
        } else if (keyEquals(key, key_length, "correlationId")) {
            bit = 1U << 3U;
            cursor.whitespace();
            if (cursor.position() < length && json[cursor.position()] == 'n') {
                output.has_correlation_id = false;
                if (!cursor.consumeLiteral("null")) status = cursor.status();
            } else {
                output.has_correlation_id = true;
                status = parseUuidField(cursor, output.correlation_id);
            }
        } else if (keyEquals(key, key_length, "boardId")) {
            bit = 1U << 4U;
            status = parseBase64Field(cursor, output.board_id);
        } else if (keyEquals(key, key_length, "pairingCredentialId")) {
            bit = 1U << 5U;
            status = parseBase64Field(cursor, output.pairing_credential_id);
        } else if (keyEquals(key, key_length, "keyId")) {
            bit = 1U << 6U;
            uint64_t value = 0;
            status = cursor.decimalString(value, 10);
            if (status == LanStatus::Ok && value > UINT32_MAX) status = LanStatus::IntegerOverflow;
            output.key_id = static_cast<uint32_t>(value);
        } else if (keyEquals(key, key_length, "epoch")) {
            bit = 1U << 7U;
            status = cursor.decimalString(output.epoch, 20);
        } else if (keyEquals(key, key_length, "sequence")) {
            bit = 1U << 8U;
            status = cursor.decimalString(output.sequence, 20);
        } else if (keyEquals(key, key_length, "sessionNonce")) {
            bit = 1U << 9U;
            status = parseBase64Field(cursor, output.session_nonce);
        } else if (keyEquals(key, key_length, "sentAtMs")) {
            bit = 1U << 10U;
            status = cursor.decimalString(output.sent_at_ms, 20);
        } else if (keyEquals(key, key_length, "expiresAtMs")) {
            bit = 1U << 11U;
            status = cursor.decimalString(output.expires_at_ms, 20);
        } else if (keyEquals(key, key_length, "payload")) {
            bit = 1U << 12U;
            output.payload = cursor.captureValue();
            status = cursor.status();
        } else return LanStatus::InvalidField;
        if (status != LanStatus::Ok) return status;
        if (bit != 0) {
            if ((fields & bit) != 0) return LanStatus::DuplicateField;
            fields |= bit;
        }
    }
    if (!cursor.finished()) return LanStatus::MalformedJson;
    if (fields != ((UINT32_C(1) << 13U) - 1U)) return LanStatus::MissingField;
    const size_t maximum_nodes = output.protocol_minor ==
            rangelink::protocol::kLanBaselineMinor
        ? rangelink::protocol::kLanJsonMaxNodesMinor0
        : rangelink::protocol::kLanJsonMaxNodesMinor1;
    JsonCursor node_audit(json, length, maximum_nodes);
    if (node_audit.skipValue() != LanStatus::Ok ||
        !node_audit.finished()) {
        return node_audit.status() == LanStatus::Ok
            ? LanStatus::MalformedJson : node_audit.status();
    }
    return LanStatus::Ok;
}

LanStatus validateLanSecretFieldPlacement(const LanEnvelope &envelope) {
    JsonCursor cursor(envelope.payload.data, envelope.payload.length);
    if (!cursor.consume('{')) return cursor.status();
    bool first = true;
    while (true) {
        cursor.whitespace();
        if (cursor.position() < envelope.payload.length &&
            envelope.payload.data[cursor.position()] == '}') {
            cursor.consume('}');
            break;
        }
        if (!first && !cursor.consume(',')) return cursor.status();
        first = false;
        uint8_t key[64] = {};
        size_t key_length = 0;
        if (cursor.string(key, sizeof(key), key_length) != LanStatus::Ok ||
            !cursor.consume(':')) return cursor.status();
        if (keyEquals(key, key_length, "pairingToken") &&
            envelope.type != LanMessageType::PairingClaimResult) {
            return LanStatus::ForbiddenSecretField;
        }
        if (keyEquals(key, key_length, "controllerProof") &&
            envelope.type != LanMessageType::HelloRequest &&
            envelope.type != LanMessageType::ControllerRotatePrepare &&
            envelope.type != LanMessageType::ControllerRotateProve &&
            envelope.type != LanMessageType::ControllerRotateCommit &&
            envelope.type != LanMessageType::TlsRotateStage &&
            envelope.type != LanMessageType::TlsRotateProbe &&
            envelope.type != LanMessageType::TlsRotateActivate &&
            envelope.type != LanMessageType::TlsRotateFinalize &&
            envelope.type != LanMessageType::MigrationResume &&
            envelope.type != LanMessageType::MigrationOpen &&
            envelope.type != LanMessageType::MigrationCutover) {
            return LanStatus::ForbiddenSecretField;
        }
        if (keyEquals(key, key_length, "claimCode") &&
            envelope.type != LanMessageType::PairingClaimRequest) {
            return LanStatus::ForbiddenSecretField;
        }
        if ((keyEquals(key, key_length, "candidateProofKey") ||
             keyEquals(key, key_length, "recoveryPublicKey") ||
             keyEquals(key, key_length, "ownerSignature")) &&
            envelope.type != LanMessageType::OwnerRecoveryAuthorize) {
            return LanStatus::ForbiddenSecretField;
        }
        if (cursor.skipValue() != LanStatus::Ok) return cursor.status();
    }
    return cursor.finished() ? LanStatus::Ok : LanStatus::MalformedJson;
}

LanStatus validateLanFreshness(
    const LanEnvelope &envelope,
    uint64_t now_ms,
    uint64_t maximum_clock_skew_ms
) {
    if (envelope.expires_at_ms < envelope.sent_at_ms || now_ms > envelope.expires_at_ms) {
        return LanStatus::Expired;
    }
    const uint64_t latest = core::saturatingAddMilliseconds(now_ms, maximum_clock_skew_ms);
    return envelope.sent_at_ms > latest ? LanStatus::ClockSkew : LanStatus::Ok;
}

LanStatus parsePairingClaimRequest(
    const LanEnvelope &envelope,
    PairingClaimRequest &output
) {
    if (envelope.protocol_major != rangelink::protocol::kLanMajor ||
        envelope.protocol_minor != rangelink::protocol::kLanBaselineMinor ||
        (envelope.type != LanMessageType::PairingClaimRequest &&
         envelope.type != LanMessageType::PairingButtonRequest) || envelope.key_id != 0 ||
        envelope.epoch != 0 || envelope.sequence != 0 || envelope.has_correlation_id) {
        return LanStatus::InvalidField;
    }
    CryptoProvider::secureZero(&output, sizeof(output));
    const bool physical_button = envelope.type == LanMessageType::PairingButtonRequest;
    LanStatus status = parsePayloadObject(
        envelope.payload, output, physical_button ? 0x0DU : 0x0FU, claimFieldParser
    );
    output.physical_button = physical_button;
    if (status != LanStatus::Ok) {
        CryptoProvider::secureZero(
            output.claim_code, sizeof(output.claim_code));
        return status;
    }
    if (!core::fixedBytesEqual(output.pairing_credential_id,
                               envelope.pairing_credential_id) ||
        !core::fixedBytesEqual(output.challenge_nonce, envelope.session_nonce)) {
        CryptoProvider::secureZero(output.claim_code, sizeof(output.claim_code));
        return LanStatus::InvalidField;
    }
    return LanStatus::Ok;
}

LanStatus parseHelloRequest(const LanEnvelope &envelope, HelloRequest &output) {
    if (envelope.protocol_major != rangelink::protocol::kLanMajor ||
        envelope.type != LanMessageType::HelloRequest || envelope.key_id == 0 ||
        envelope.epoch == 0 || envelope.has_correlation_id) {
        return LanStatus::InvalidField;
    }
    if (envelope.protocol_minor != rangelink::protocol::kLanBaselineMinor &&
        envelope.protocol_minor != rangelink::protocol::kLanCurrentMinor) {
        return LanStatus::UnsupportedVersion;
    }
    const bool transition_control =
        envelope.sequence == rangelink::protocol::kLanControlSequence;
    const uint32_t transition_fields = 0xF80U;
    const uint32_t required = transition_control
        ? (envelope.protocol_minor == rangelink::protocol::kLanCurrentMinor
              ? 0x7FU | transition_fields
              : 0x0FU | transition_fields)
        : (envelope.protocol_minor == rangelink::protocol::kLanCurrentMinor
              ? 0x7FU : 0x0FU);
    LanStatus status = parsePayloadObject(
        envelope.payload, output, required, helloFieldParser);
    if (status != LanStatus::Ok) {
        CryptoProvider::secureZero(
            output.controller_proof, sizeof(output.controller_proof));
        return status;
    }
    if (!core::fixedBytesEqual(output.pairing_credential_id,
                               envelope.pairing_credential_id) ||
        !core::fixedBytesEqual(output.challenge_nonce, envelope.session_nonce)) {
        CryptoProvider::secureZero(
            output.controller_proof, sizeof(output.controller_proof));
        return LanStatus::InvalidField;
    }
    output.has_upgrade_transition = transition_control;
    if (transition_control &&
        (!output.supported_protocol.range_form ||
         output.supported_protocol.major != rangelink::protocol::kLanMajor ||
         output.supported_protocol.baseline_minor !=
             rangelink::protocol::kLanBaselineMinor ||
         output.supported_protocol.maximum_minor !=
             rangelink::protocol::kLanCurrentMinor ||
         core::fixedBytesAreZero(output.transition_id) ||
         !nonzeroBytes(output.transition_hash,
                       sizeof(output.transition_hash)) ||
         output.controller_epoch == 0 ||
         output.controller_generation == 0 ||
        output.credential_generation == 0)) {
        CryptoProvider::secureZero(
            output.controller_proof, sizeof(output.controller_proof));
        return LanStatus::InvalidField;
    }
    if (!transition_control && envelope.protocol_minor ==
            rangelink::protocol::kLanBaselineMinor &&
        output.supported_protocol.range_form) {
        CryptoProvider::secureZero(
            output.controller_proof, sizeof(output.controller_proof));
        return LanStatus::InvalidField;
    }
    if (envelope.protocol_minor == rangelink::protocol::kLanCurrentMinor) {
        output.has_receipt_reconciliation = true;
        if (!output.supported_protocol.range_form ||
            output.supported_protocol.maximum_minor !=
                rangelink::protocol::kLanCurrentMinor ||
            output.receipt_epoch == 0 ||
            output.receipt_epoch != envelope.epoch) {
            CryptoProvider::secureZero(
                output.controller_proof, sizeof(output.controller_proof));
            return LanStatus::InvalidField;
        }
        if (transition_control &&
            (output.acknowledged_receipt_generation != 0 ||
             output.reconcile_intent_count != 0)) {
            CryptoProvider::secureZero(
                output.controller_proof, sizeof(output.controller_proof));
            return LanStatus::InvalidField;
        }
        for (size_t index = 0;
             index < output.reconcile_intent_count; ++index) {
            if (!nonzeroBytes(
                output.reconcile_intents[index].operation_hash,
                    sizeof(output.reconcile_intents[index].operation_hash))) {
                CryptoProvider::secureZero(
                    output.controller_proof, sizeof(output.controller_proof));
                return LanStatus::InvalidField;
            }
            for (size_t prior = 0; prior < index; ++prior) {
                if (core::fixedBytesEqual(
                        output.reconcile_intents[prior].operation_id,
                        output.reconcile_intents[index].operation_id)) {
                    CryptoProvider::secureZero(
                        output.controller_proof, sizeof(output.controller_proof));
                    return LanStatus::IdempotencyConflict;
                }
            }
        }
    } else {
        output.has_receipt_reconciliation = false;
    }
    return LanStatus::Ok;
}

LanStatus parseControllerRotationRequest(
    const LanEnvelope &envelope,
    LanControllerRotationRequest &output
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    const bool prepare =
        envelope.type == LanMessageType::ControllerRotatePrepare;
    const bool prove =
        envelope.type == LanMessageType::ControllerRotateProve;
    const bool commit =
        envelope.type == LanMessageType::ControllerRotateCommit;
    if (envelope.protocol_major != rangelink::protocol::kLanMajor ||
        envelope.protocol_minor != rangelink::protocol::kLanCurrentMinor ||
        (!prepare && !prove && !commit) || envelope.key_id == 0 ||
        envelope.epoch == 0 || envelope.sequence == 0 ||
        envelope.has_correlation_id) {
        return LanStatus::InvalidField;
    }
    const LanStatus status = parsePayloadObject(
        envelope.payload, output, prepare ? 0xFFU : 0x1FU,
        controllerRotationFieldParser);
    if (status != LanStatus::Ok ||
        core::fixedBytesAreZero(output.proof_credential_id) ||
        !core::fixedBytesEqual(output.challenge_nonce,
                               envelope.session_nonce) ||
        core::fixedBytesAreZero(output.rotation_id) ||
        !nonzeroBytes(output.rotation_hash, sizeof(output.rotation_hash)) ||
        (prepare &&
         (core::fixedBytesAreZero(output.candidate_credential_id) ||
          output.candidate_key_id == 0 ||
          output.candidate_generation == 0))) {
        CryptoProvider::secureZero(
            output.controller_proof, sizeof(output.controller_proof));
        return status == LanStatus::Ok ? LanStatus::InvalidField : status;
    }
    output.has_candidate = prepare;
    return LanStatus::Ok;
}

LanStatus parseOwnerRecoveryChallengeRequest(
    const LanEnvelope &envelope,
    LanOwnerRecoveryChallengeRequest &output
) {
    if (envelope.protocol_major != rangelink::protocol::kLanMajor ||
        envelope.protocol_minor != rangelink::protocol::kLanCurrentMinor ||
        envelope.type != LanMessageType::OwnerRecoveryChallenge ||
        envelope.key_id != 0 || envelope.epoch != 0 ||
        envelope.sequence != 0 || envelope.has_correlation_id ||
        !core::fixedBytesEqual(envelope.pairing_credential_id,
                               envelope.board_id)) {
        return LanStatus::InvalidField;
    }
    const LanStatus status = parsePayloadObject(
        envelope.payload, output, 1U, ownerRecoveryChallengeFieldParser);
    if (status != LanStatus::Ok ||
        core::fixedBytesAreZero(output.challenge_request_nonce) ||
        !core::fixedBytesEqual(
            output.challenge_request_nonce, envelope.session_nonce)) {
        return status == LanStatus::Ok ? LanStatus::InvalidField : status;
    }
    return LanStatus::Ok;
}

LanStatus parseOwnerRecoveryAuthorizeRequest(
    const LanEnvelope &envelope,
    LanOwnerRecoveryAuthorizeRequest &output
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    if (envelope.protocol_major != rangelink::protocol::kLanMajor ||
        envelope.protocol_minor != rangelink::protocol::kLanCurrentMinor ||
        envelope.type != LanMessageType::OwnerRecoveryAuthorize ||
        envelope.key_id == 0 || envelope.epoch == 0 ||
        envelope.sequence != 0 || envelope.has_correlation_id) {
        return LanStatus::InvalidField;
    }
    const LanStatus status = parsePayloadObject(
        envelope.payload, output, (1U << 12U) - 1U,
        ownerRecoveryAuthorizeFieldParser);
    OwnerRecoveryRequest &request = output.request;
    memcpy(request.request_id, envelope.message_id.bytes,
           sizeof(request.request_id));
    const bool exact_envelope = status == LanStatus::Ok &&
        request.window_generation != 0 &&
        request.candidate.key_id == envelope.key_id &&
        request.next_board_epoch == envelope.epoch &&
        request.candidate.generation != 0 &&
        CryptoProvider::constantTimeEqual(
            request.candidate.credential_id,
            envelope.pairing_credential_id.bytes,
            sizeof(request.candidate.credential_id)) &&
        CryptoProvider::constantTimeEqual(
            request.challenge_nonce, envelope.session_nonce.bytes,
            sizeof(request.challenge_nonce));
    if (!exact_envelope) {
        CryptoProvider::secureZero(&output, sizeof(output));
        return status == LanStatus::Ok ? LanStatus::InvalidField : status;
    }
    return LanStatus::Ok;
}

LanStatus parseTlsIdentityRotationRequest(
    const LanEnvelope &envelope,
    LanTlsIdentityRotationRequest &output
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    const bool stage = envelope.type == LanMessageType::TlsRotateStage;
    const bool probe = envelope.type == LanMessageType::TlsRotateProbe;
    const bool activate = envelope.type == LanMessageType::TlsRotateActivate;
    const bool finalize = envelope.type == LanMessageType::TlsRotateFinalize;
    if (envelope.protocol_major != rangelink::protocol::kLanMajor ||
        envelope.protocol_minor != rangelink::protocol::kLanCurrentMinor ||
        (!stage && !probe && !activate && !finalize) ||
        envelope.key_id == 0 || envelope.epoch == 0 ||
        envelope.sequence == 0 || envelope.has_correlation_id) {
        return LanStatus::InvalidField;
    }
    const uint32_t required = stage ? ((1U << 20U) - 1U)
        : probe ? ((1U << 20U) | 0x1FU)
        : activate ? ((1U << 21U) | 0x1FU)
        : 0x1FU;
    const LanStatus status = parsePayloadObject(
        envelope.payload, output, required,
        tlsIdentityRotationFieldParser);
    memcpy(output.wrapped.manifest.board_id, envelope.board_id.bytes,
           sizeof(output.wrapped.manifest.board_id));
    const bool common_valid = status == LanStatus::Ok &&
        !core::fixedBytesAreZero(output.proof_credential_id) &&
        core::fixedBytesEqual(
            output.challenge_nonce, envelope.session_nonce) &&
        nonzeroBytes(output.wrapped.manifest.rotation_id,
                     sizeof(output.wrapped.manifest.rotation_id)) &&
        nonzeroBytes(output.wrapped.manifest.rotation_hash,
                     sizeof(output.wrapped.manifest.rotation_hash));
    const bool stage_valid = !stage ||
        (output.wrapped.manifest.from_generation != 0 &&
         output.wrapped.manifest.candidate.generation != 0 &&
         output.wrapped.certificate_length != 0 &&
         output.wrapped.encrypted_private_key_length != 0 &&
         tlsIdentityDescriptorValid(
             output.wrapped.manifest.candidate) &&
         output.wrapped.manifest.activation_not_before_epoch_ms != 0 &&
         output.wrapped.manifest.activation_not_after_epoch_ms >
             output.wrapped.manifest.activation_not_before_epoch_ms &&
         nonzeroBytes(output.wrapped.manifest.vendor_signature,
                      sizeof(output.wrapped.manifest.vendor_signature)) &&
         nonzeroBytes(output.wrapped.sender_ephemeral_public_key,
                      sizeof(output.wrapped.sender_ephemeral_public_key)) &&
         nonzeroBytes(output.wrapped.nonce,
                      sizeof(output.wrapped.nonce)) &&
         nonzeroBytes(output.wrapped.authentication_tag,
                      sizeof(output.wrapped.authentication_tag)));
    const bool deadline_valid = (!probe && !activate) ||
        output.deadline_epoch_ms != 0;
    if (!common_valid || !stage_valid || !deadline_valid) {
        CryptoProvider::secureZero(&output, sizeof(output));
        return status == LanStatus::Ok ? LanStatus::InvalidField : status;
    }
    return LanStatus::Ok;
}

LanStatus parseRegistrationDecisionRequest(
    const LanEnvelope &envelope,
    LanRegistrationDecisionRequest &output
) {
    if (envelope.protocol_major != rangelink::protocol::kLanMajor ||
        envelope.protocol_minor > rangelink::protocol::kLanCurrentMinor ||
        envelope.type != LanMessageType::RegistrationDecision ||
        envelope.key_id == 0 || envelope.epoch == 0 || envelope.sequence == 0 ||
        envelope.has_correlation_id) {
        return LanStatus::InvalidField;
    }
    return parsePayloadObject(
        envelope.payload, output, 0x7FU, registrationDecisionFieldParser);
}

LanStatus parseThresholdSetRequest(
    const LanEnvelope &envelope,
    LanThresholdSetRequest &output
) {
    if (envelope.protocol_major != rangelink::protocol::kLanMajor ||
        envelope.protocol_minor > rangelink::protocol::kLanCurrentMinor ||
        envelope.type != LanMessageType::ThresholdSet || envelope.key_id == 0 ||
        envelope.epoch == 0 || envelope.sequence == 0 ||
        envelope.has_correlation_id) {
        return LanStatus::InvalidField;
    }
    return parsePayloadObject(
        envelope.payload, output, 0x7FU, thresholdSetFieldParser);
}

LanStatus parseMigrationOpenRequest(
    const LanEnvelope &envelope,
    LanMigrationOpenRequest &output
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    if (envelope.protocol_major != rangelink::protocol::kLanMajor ||
        envelope.protocol_minor != rangelink::protocol::kLanBaselineMinor ||
        envelope.type != LanMessageType::MigrationOpen ||
        envelope.key_id == 0 || envelope.epoch == 0 ||
        envelope.sequence == 0 || envelope.has_correlation_id) {
        return LanStatus::InvalidField;
    }
    const LanStatus status = parsePayloadObject(
        envelope.payload, output, 0xFFU, migrationOpenFieldParser);
    if (status != LanStatus::Ok ||
        !core::fixedBytesEqual(
            output.pairing_credential_id,
            envelope.pairing_credential_id) ||
        !core::fixedBytesEqual(
            output.challenge_nonce, envelope.session_nonce) ||
        output.credential_generation == 0 ||
        core::fixedBytesAreZero(output.campaign_operation_id) ||
        core::fixedBytesAreZero(output.attempt_operation_id) ||
        !core::fixedBytesEqual(
            output.attempt_operation_id, envelope.message_id) ||
        core::fixedBytesEqual(
            output.campaign_operation_id,
            output.attempt_operation_id)) {
        CryptoProvider::secureZero(&output, sizeof(output));
        return status == LanStatus::Ok ? LanStatus::InvalidField : status;
    }
    if (!canonicalManifestBytes(output.signed_manifest)) {
        CryptoProvider::secureZero(&output, sizeof(output));
        return LanStatus::InvalidField;
    }
    return LanStatus::Ok;
}

LanStatus parseMigrationResumeRequest(
    const LanEnvelope &envelope,
    LanMigrationResumeRequest &output
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    if (envelope.protocol_major != rangelink::protocol::kLanMajor ||
        envelope.protocol_minor != rangelink::protocol::kLanBaselineMinor ||
        envelope.type != LanMessageType::MigrationResume ||
        envelope.key_id == 0 || envelope.epoch == 0 ||
        envelope.sequence == 0 || envelope.has_correlation_id) {
        return LanStatus::InvalidField;
    }
    const LanStatus status = parsePayloadObject(
        envelope.payload, output, 0xFFU, migrationResumeFieldParser);
    if (status != LanStatus::Ok ||
        !core::fixedBytesEqual(
            output.pairing_credential_id,
            envelope.pairing_credential_id) ||
        !core::fixedBytesEqual(
            output.challenge_nonce, envelope.session_nonce) ||
        output.credential_generation == 0 ||
        core::fixedBytesAreZero(output.campaign_operation_id) ||
        core::fixedBytesAreZero(output.attempt_operation_id) ||
        core::fixedBytesEqual(
            output.campaign_operation_id,
            output.attempt_operation_id) ||
        !canonicalManifestBytes(output.signed_manifest)) {
        CryptoProvider::secureZero(&output, sizeof(output));
        return status == LanStatus::Ok ? LanStatus::InvalidField : status;
    }
    return LanStatus::Ok;
}

LanStatus parseMigrationCutoverRequest(
    const LanEnvelope &envelope,
    LanMigrationCutoverRequest &output
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    if (envelope.protocol_major != rangelink::protocol::kLanMajor ||
        envelope.protocol_minor != rangelink::protocol::kLanBaselineMinor ||
        envelope.type != LanMessageType::MigrationCutover ||
        envelope.key_id == 0 || envelope.epoch == 0 ||
        envelope.sequence == 0 || envelope.has_correlation_id) {
        return LanStatus::InvalidField;
    }
    const LanStatus status = parsePayloadObject(
        envelope.payload, output, 0xFFU, migrationCutoverFieldParser);
    OtaManifestV2 decoded = {};
    const bool valid = status == LanStatus::Ok &&
        core::fixedBytesEqual(
            output.pairing_credential_id,
            envelope.pairing_credential_id) &&
        core::fixedBytesEqual(
            output.challenge_nonce, envelope.session_nonce) &&
        output.credential_generation != 0 &&
        !core::fixedBytesAreZero(output.campaign_operation_id) &&
        !core::fixedBytesAreZero(output.attempt_operation_id) &&
        core::fixedBytesEqual(
            output.attempt_operation_id, envelope.message_id) &&
        !core::fixedBytesEqual(
            output.campaign_operation_id,
            output.attempt_operation_id) &&
        canonicalManifestBytes(output.signed_operational_manifest) &&
        decodeOtaManifestV2(
            output.signed_operational_manifest,
            sizeof(output.signed_operational_manifest), decoded) ==
            OtaStatus::Ok &&
        decoded.image_role == OtaImageRole::V5Operational;
    CryptoProvider::secureZero(&decoded, sizeof(decoded));
    if (!valid) {
        CryptoProvider::secureZero(&output, sizeof(output));
        return status == LanStatus::Ok ? LanStatus::InvalidField : status;
    }
    return LanStatus::Ok;
}

LanStatus hashHelloPayloadCanonical(
    const HelloRequest &request,
    uint8_t output[32]
) {
    if (output == nullptr ||
        request.reconcile_intent_count >
            kProductionLanMaximumReconcileIntents) {
        return LanStatus::InvalidArgument;
    }
    static const uint8_t domain[] = "RangeLink-v2/lan-hello-payload";
    const uint8_t advertisement[4] = {
        static_cast<uint8_t>(
            request.supported_protocol.range_form ? 1U : 0U),
        request.supported_protocol.major,
        request.supported_protocol.baseline_minor,
        request.supported_protocol.maximum_minor,
    };
    uint8_t receipt_metadata[17] = {};
    if (request.has_receipt_reconciliation) {
        writeBe64(receipt_metadata, request.receipt_epoch);
        writeBe64(receipt_metadata + 8,
                  request.acknowledged_receipt_generation);
        receipt_metadata[16] = request.reconcile_intent_count;
    }
    uint8_t intents[kProductionLanMaximumReconcileIntents][49] = {};
    for (size_t index = 0; index < request.reconcile_intent_count; ++index) {
        intents[index][0] = static_cast<uint8_t>(
            request.reconcile_intents[index].operation_type);
        memcpy(intents[index] + 1,
               request.reconcile_intents[index].operation_id.bytes, 16);
        memcpy(intents[index] + 17,
               request.reconcile_intents[index].operation_hash, 32);
    }
    uint8_t transition_metadata[69] = {};
    if (request.has_upgrade_transition) {
        memcpy(transition_metadata, request.transition_id.bytes,
               sizeof(request.transition_id.bytes));
        memcpy(transition_metadata + 16, request.transition_hash,
               sizeof(request.transition_hash));
        writeBe64(transition_metadata + 48, request.controller_epoch);
        writeBe64(transition_metadata + 56,
                  request.controller_generation);
        writeBe32(transition_metadata + 64,
                  request.credential_generation);
        transition_metadata[68] = 1U;
    }
    const size_t transition_length = request.has_upgrade_transition ? 1U : 0U;
    const ByteSpan parts[] = {
        {domain, sizeof(domain) - 1U},
        {request.pairing_credential_id.bytes, sizeof(request.pairing_credential_id.bytes)},
        {request.challenge_nonce.bytes, sizeof(request.challenge_nonce.bytes)},
        {advertisement, sizeof(advertisement)},
        {receipt_metadata, sizeof(receipt_metadata)},
        {&intents[0][0],
         static_cast<size_t>(request.reconcile_intent_count) *
             sizeof(intents[0])},
        {transition_metadata,
         transition_length * sizeof(transition_metadata)},
    };
    const CryptoStatus status = CryptoProvider::sha256(
        parts, sizeof(parts) / sizeof(parts[0]), output);
    CryptoProvider::secureZero(receipt_metadata,
                               sizeof(receipt_metadata));
    CryptoProvider::secureZero(intents, sizeof(intents));
    CryptoProvider::secureZero(transition_metadata,
                               sizeof(transition_metadata));
    return status == CryptoStatus::Ok ? LanStatus::Ok
                                      : LanStatus::AuthenticationFailure;
}

LanStatus hashLanUpgradeTransitionCanonical(
    const LanEnvelope &envelope,
    const HelloRequest &request,
    uint8_t output[32]
) {
    if (output == nullptr || !request.has_upgrade_transition ||
        envelope.sequence != rangelink::protocol::kLanControlSequence ||
        core::fixedBytesAreZero(request.transition_id) ||
        request.controller_epoch == 0 ||
        request.controller_generation == 0 ||
        envelope.epoch == 0 || envelope.key_id == 0 ||
        request.credential_generation == 0) {
        return LanStatus::InvalidArgument;
    }
    const uint8_t *const domain = reinterpret_cast<const uint8_t *>(
        rangelink::protocol::kLanUpgradeTransitionHashDomain);
    uint8_t numeric[34] = {};
    writeBe64(numeric, request.controller_epoch);
    writeBe64(numeric + 8, request.controller_generation);
    writeBe64(numeric + 16, envelope.epoch);
    writeBe32(numeric + 24, envelope.key_id);
    writeBe32(numeric + 28, request.credential_generation);
    numeric[32] = rangelink::protocol::kLanBaselineMinor;
    numeric[33] = rangelink::protocol::kLanCurrentMinor;
    const ByteSpan parts[] = {
        {domain, strlen(rangelink::protocol::kLanUpgradeTransitionHashDomain)},
        {request.transition_id.bytes,
         sizeof(request.transition_id.bytes)},
        {envelope.pairing_credential_id.bytes,
         sizeof(envelope.pairing_credential_id.bytes)},
        {envelope.board_id.bytes, sizeof(envelope.board_id.bytes)},
        {numeric, sizeof(numeric)},
    };
    const CryptoStatus status = CryptoProvider::sha256(
        parts, sizeof(parts) / sizeof(parts[0]), output);
    CryptoProvider::secureZero(numeric, sizeof(numeric));
    return status == CryptoStatus::Ok ? LanStatus::Ok
                                      : LanStatus::AuthenticationFailure;
}

LanStatus hashRegistrationDecisionPayloadCanonical(
    const LanRegistrationDecisionRequest &request,
    uint8_t output[32]
) {
    if (output == nullptr) return LanStatus::InvalidArgument;
    const uint8_t *const domain = reinterpret_cast<const uint8_t *>(
        rangelink::protocol::kLanDecisionOperationHashDomain);
    uint8_t numeric[17] = {};
    numeric[0] = static_cast<uint8_t>(request.action);
    writeBe64(numeric + 1, request.expected_status_generation);
    writeBe64(numeric + 9, request.policy_revision);
    const ByteSpan parts[] = {
        {domain, strlen(rangelink::protocol::kLanDecisionOperationHashDomain)},
        {request.record_id.bytes, sizeof(request.record_id.bytes)},
        {request.decision_id.bytes, sizeof(request.decision_id.bytes)},
        {request.registration_id.bytes, sizeof(request.registration_id.bytes)},
        {request.device_id.bytes, sizeof(request.device_id.bytes)},
        {numeric, sizeof(numeric)},
    };
    return CryptoProvider::sha256(parts, sizeof(parts) / sizeof(parts[0]), output) ==
        CryptoStatus::Ok ? LanStatus::Ok : LanStatus::AuthenticationFailure;
}

LanStatus hashThresholdSetPayloadCanonical(
    const LanThresholdSetRequest &request,
    uint8_t output[32]
) {
    if (output == nullptr) return LanStatus::InvalidArgument;
    const uint8_t *const domain = reinterpret_cast<const uint8_t *>(
        rangelink::protocol::kLanThresholdOperationHashDomain);
    uint8_t numeric[20] = {};
    writeBe32(numeric, request.threshold_mm);
    writeBe64(numeric + 4, request.expected_status_generation);
    writeBe64(numeric + 12, request.policy_revision);
    const ByteSpan parts[] = {
        {domain, strlen(rangelink::protocol::kLanThresholdOperationHashDomain)},
        {request.record_id.bytes, sizeof(request.record_id.bytes)},
        {request.request_id.bytes, sizeof(request.request_id.bytes)},
        {request.registration_id.bytes, sizeof(request.registration_id.bytes)},
        {request.device_id.bytes, sizeof(request.device_id.bytes)},
        {numeric, sizeof(numeric)},
    };
    return CryptoProvider::sha256(parts, sizeof(parts) / sizeof(parts[0]), output) ==
        CryptoStatus::Ok ? LanStatus::Ok : LanStatus::AuthenticationFailure;
}

namespace {

LanStatus hashAuthenticatedMaintenanceRequest(
    const char *domain,
    const LanEnvelope &envelope,
    const core::FixedBytes<16> &pairing_credential_id,
    const core::FixedBytes<16> &challenge_nonce,
    uint32_t credential_generation_value,
    const core::RequestId &campaign_operation_id,
    const core::RequestId &attempt_operation_id,
    const uint8_t *artifact_bytes,
    size_t artifact_length,
    bool require_attempt_equals_message_id,
    uint8_t output[32]
) {
    if (output == nullptr ||
        domain == nullptr || artifact_bytes == nullptr ||
        artifact_length == 0 ||
        envelope.protocol_major != rangelink::protocol::kLanMajor ||
        envelope.protocol_minor != rangelink::protocol::kLanBaselineMinor ||
        envelope.sequence == 0 || envelope.key_id == 0 ||
        envelope.epoch == 0 ||
        !core::fixedBytesEqual(
            envelope.pairing_credential_id,
            pairing_credential_id) ||
        !core::fixedBytesEqual(
            envelope.session_nonce, challenge_nonce) ||
        (require_attempt_equals_message_id &&
         !core::fixedBytesEqual(
             envelope.message_id, attempt_operation_id)) ||
        credential_generation_value == 0 ||
        core::fixedBytesAreZero(campaign_operation_id) ||
        core::fixedBytesAreZero(attempt_operation_id) ||
        core::fixedBytesEqual(
            campaign_operation_id, attempt_operation_id)) {
        return LanStatus::InvalidArgument;
    }
    uint8_t artifact_digest[32] = {};
    const ByteSpan artifact = {artifact_bytes, artifact_length};
    if (CryptoProvider::sha256(
            &artifact, 1, artifact_digest) != CryptoStatus::Ok) {
        CryptoProvider::secureZero(
            artifact_digest, sizeof(artifact_digest));
        return LanStatus::AuthenticationFailure;
    }
    uint8_t binding[138] = {};
    size_t offset = 0;
    binding[offset++] = rangelink::protocol::kLanMajor;
    binding[offset++] = rangelink::protocol::kLanBaselineMinor;
    memcpy(binding + offset, envelope.board_id.bytes,
           sizeof(envelope.board_id.bytes));
    offset += sizeof(envelope.board_id.bytes);
    memcpy(binding + offset, pairing_credential_id.bytes,
           sizeof(pairing_credential_id.bytes));
    offset += sizeof(pairing_credential_id.bytes);
    writeBe32(binding + offset, envelope.key_id);
    offset += sizeof(uint32_t);
    writeBe64(binding + offset, envelope.epoch);
    offset += sizeof(uint64_t);
    writeBe64(binding + offset, envelope.sequence);
    offset += sizeof(uint64_t);
    memcpy(binding + offset, envelope.session_nonce.bytes,
           sizeof(envelope.session_nonce.bytes));
    offset += sizeof(envelope.session_nonce.bytes);
    writeBe32(binding + offset, credential_generation_value);
    offset += sizeof(uint32_t);
    memcpy(binding + offset, campaign_operation_id.bytes,
           sizeof(campaign_operation_id.bytes));
    offset += sizeof(campaign_operation_id.bytes);
    memcpy(binding + offset, attempt_operation_id.bytes,
           sizeof(attempt_operation_id.bytes));
    offset += sizeof(attempt_operation_id.bytes);
    memcpy(binding + offset, artifact_digest, sizeof(artifact_digest));
    offset += sizeof(artifact_digest);
    if (offset != sizeof(binding)) {
        CryptoProvider::secureZero(binding, sizeof(binding));
        CryptoProvider::secureZero(
            artifact_digest, sizeof(artifact_digest));
        return LanStatus::InvalidState;
    }
    const ByteSpan parts[] = {
        {reinterpret_cast<const uint8_t *>(domain), strlen(domain)},
        {binding, sizeof(binding)},
    };
    const CryptoStatus hashed = CryptoProvider::sha256(
        parts, sizeof(parts) / sizeof(parts[0]), output);
    CryptoProvider::secureZero(
        artifact_digest, sizeof(artifact_digest));
    CryptoProvider::secureZero(binding, sizeof(binding));
    return hashed == CryptoStatus::Ok ? LanStatus::Ok
                                      : LanStatus::AuthenticationFailure;
}

} // namespace

LanStatus hashMigrationOpenPayloadCanonical(
    const LanEnvelope &envelope,
    const LanMigrationOpenRequest &request,
    uint8_t output[32]
) {
    return hashAuthenticatedMaintenanceRequest(
        rangelink::protocol::kLanMigrationOpenAuthenticationHashDomain,
        envelope, request.pairing_credential_id,
        request.challenge_nonce, request.credential_generation,
        request.campaign_operation_id, request.attempt_operation_id,
        request.signed_manifest, sizeof(request.signed_manifest), true,
        output);
}

LanStatus hashMigrationResumePayloadCanonical(
    const LanEnvelope &envelope,
    const LanMigrationResumeRequest &request,
    uint8_t output[32]
) {
    return hashAuthenticatedMaintenanceRequest(
        rangelink::protocol::kLanMigrationResumeAuthenticationHashDomain,
        envelope, request.pairing_credential_id,
        request.challenge_nonce, request.credential_generation,
        request.campaign_operation_id, request.attempt_operation_id,
        request.signed_manifest, sizeof(request.signed_manifest), false,
        output);
}

LanStatus hashMigrationCutoverPayloadCanonical(
    const LanEnvelope &envelope,
    const LanMigrationCutoverRequest &request,
    uint8_t output[32]
) {
    return hashAuthenticatedMaintenanceRequest(
        rangelink::protocol::kLanMigrationCutoverAuthenticationHashDomain,
        envelope, request.pairing_credential_id,
        request.challenge_nonce, request.credential_generation,
        request.campaign_operation_id, request.attempt_operation_id,
        request.signed_operational_manifest,
        sizeof(request.signed_operational_manifest), true, output);
}

LanStatus makeLanReplayFingerprint(
    const LanEnvelope &envelope,
    const uint8_t canonical_payload_hash[32],
    core::MessageFingerprint &output
) {
    if (canonical_payload_hash == nullptr) return LanStatus::InvalidArgument;
    static const uint8_t domain[] = "RangeLink-v2/lan-replay-fingerprint";
    uint8_t numeric[16] = {};
    writeBe64(numeric, envelope.epoch);
    writeBe64(numeric + 8, envelope.sequence);
    const ByteSpan parts[] = {
        {domain, sizeof(domain) - 1U},
        {numeric, sizeof(numeric)},
        {envelope.message_id.bytes, sizeof(envelope.message_id.bytes)},
        {canonical_payload_hash, 32},
    };
    return CryptoProvider::sha256(parts, sizeof(parts) / sizeof(parts[0]), output.bytes) ==
        CryptoStatus::Ok ? LanStatus::Ok : LanStatus::AuthenticationFailure;
}

} // namespace production
} // namespace rangelink
