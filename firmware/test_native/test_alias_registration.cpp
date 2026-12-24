#include "test_support.h"

using namespace rangelink::core;
using namespace test_support;

namespace {

AliasStatus validateBytes(const uint8_t *bytes, size_t length, bool nfc = true) {
    Alias alias = {};
    return assignAlias(alias, bytes, length, nfc);
}

size_t encodeScalar(uint32_t scalar, uint8_t output[4]) {
    if (scalar <= 0x7FU) {
        output[0] = static_cast<uint8_t>(scalar);
        return 1;
    }
    if (scalar <= 0x7FFU) {
        output[0] = static_cast<uint8_t>(0xC0U | (scalar >> 6));
        output[1] = static_cast<uint8_t>(0x80U | (scalar & 0x3FU));
        return 2;
    }
    if (scalar <= 0xFFFFU) {
        output[0] = static_cast<uint8_t>(0xE0U | (scalar >> 12));
        output[1] = static_cast<uint8_t>(0x80U | ((scalar >> 6) & 0x3FU));
        output[2] = static_cast<uint8_t>(0x80U | (scalar & 0x3FU));
        return 3;
    }
    output[0] = static_cast<uint8_t>(0xF0U | (scalar >> 18));
    output[1] = static_cast<uint8_t>(0x80U | ((scalar >> 12) & 0x3FU));
    output[2] = static_cast<uint8_t>(0x80U | ((scalar >> 6) & 0x3FU));
    output[3] = static_cast<uint8_t>(0x80U | (scalar & 0x3FU));
    return 4;
}

} // namespace

bool testAliasAcceptsPolicyBoundaries() {
    Alias alias = {};
    const uint8_t korean[] = {0xED, 0x98, 0x84, 0xEA, 0xB4, 0x80}; // "현관"
    RL_CHECK_EQ(assignAlias(alias, korean, sizeof(korean), true), AliasStatus::Valid);
    RL_CHECK_EQ(alias.scalar_count, 2);
    RL_CHECK_EQ(validateAlias(alias), AliasStatus::Valid);

    uint8_t thirty_two_two_byte_scalars[64] = {};
    for (size_t index = 0; index < 32; ++index) {
        thirty_two_two_byte_scalars[index * 2] = 0xC3;
        thirty_two_two_byte_scalars[index * 2 + 1] = 0xA9; // precomposed U+00E9
    }
    RL_CHECK_EQ(
        assignAlias(alias, thirty_two_two_byte_scalars, sizeof(thirty_two_two_byte_scalars), true),
        AliasStatus::Valid
    );
    RL_CHECK_EQ(alias.byte_length, 64);
    RL_CHECK_EQ(alias.scalar_count, 32);

    const uint8_t emoji[] = {0xF0, 0x9F, 0x94, 0x91};
    RL_CHECK_EQ(validateBytes(emoji, sizeof(emoji)), AliasStatus::Valid);
    RL_CHECK_EQ(validateBytes(reinterpret_cast<const uint8_t *>("A"), 1, false),
                AliasStatus::MissingNfcAssertion);
    RL_CHECK_EQ(validateBytes(nullptr, 0), AliasStatus::Empty);

    uint8_t too_many_bytes[65] = {};
    memset(too_many_bytes, 'a', sizeof(too_many_bytes));
    RL_CHECK_EQ(validateBytes(too_many_bytes, sizeof(too_many_bytes)), AliasStatus::TooManyBytes);

    uint8_t too_many_scalars[33] = {};
    memset(too_many_scalars, 'a', sizeof(too_many_scalars));
    RL_CHECK_EQ(validateBytes(too_many_scalars, sizeof(too_many_scalars)), AliasStatus::TooManyScalars);
    return true;
}

bool testAliasRejectsMalformedUtf8() {
    const uint8_t overlong_two[] = {0xC0, 0xAF};
    const uint8_t overlong_three[] = {0xE0, 0x80, 0xAF};
    const uint8_t surrogate[] = {0xED, 0xA0, 0x80};
    const uint8_t above_unicode[] = {0xF4, 0x90, 0x80, 0x80};
    const uint8_t stray_continuation[] = {0x80};
    const uint8_t truncated_three[] = {0xE2, 0x82};
    const uint8_t five_byte_lead[] = {0xF8, 0x88, 0x80, 0x80, 0x80};

    RL_CHECK_EQ(validateBytes(overlong_two, sizeof(overlong_two)), AliasStatus::InvalidUtf8);
    RL_CHECK_EQ(validateBytes(overlong_three, sizeof(overlong_three)), AliasStatus::InvalidUtf8);
    RL_CHECK_EQ(validateBytes(surrogate, sizeof(surrogate)), AliasStatus::InvalidUtf8);
    RL_CHECK_EQ(validateBytes(above_unicode, sizeof(above_unicode)), AliasStatus::InvalidUtf8);
    RL_CHECK_EQ(validateBytes(stray_continuation, sizeof(stray_continuation)), AliasStatus::InvalidUtf8);
    RL_CHECK_EQ(validateBytes(truncated_three, sizeof(truncated_three)), AliasStatus::InvalidUtf8);
    RL_CHECK_EQ(validateBytes(five_byte_lead, sizeof(five_byte_lead)), AliasStatus::InvalidUtf8);

    Alias tampered = validAlias("front");
    ++tampered.scalar_count;
    RL_CHECK_EQ(validateAlias(tampered), AliasStatus::InvalidUtf8);
    return true;
}

bool testAliasRejectsForbiddenScalars() {
    const uint8_t nul[] = {'a', 0x00, 'b'};
    const uint8_t c0_control[] = {'a', 0x1F};
    const uint8_t del[] = {'a', 0x7F};
    const uint8_t c1_control[] = {0xC2, 0x85};
    const uint8_t arabic_letter_mark[] = {0xD8, 0x9C};
    const uint8_t left_to_right_mark[] = {0xE2, 0x80, 0x8E};
    const uint8_t bidi_override[] = {0xE2, 0x80, 0xAE};
    const uint8_t bidi_isolate[] = {0xE2, 0x81, 0xA6};
    const uint8_t line_separator[] = {0xE2, 0x80, 0xA8};
    const uint8_t paragraph_separator[] = {0xE2, 0x80, 0xA9};

    RL_CHECK_EQ(validateBytes(nul, sizeof(nul)), AliasStatus::ForbiddenScalar);
    RL_CHECK_EQ(validateBytes(c0_control, sizeof(c0_control)), AliasStatus::ForbiddenScalar);
    RL_CHECK_EQ(validateBytes(del, sizeof(del)), AliasStatus::ForbiddenScalar);
    RL_CHECK_EQ(validateBytes(c1_control, sizeof(c1_control)), AliasStatus::ForbiddenScalar);
    RL_CHECK_EQ(validateBytes(arabic_letter_mark, sizeof(arabic_letter_mark)), AliasStatus::ForbiddenScalar);
    RL_CHECK_EQ(validateBytes(left_to_right_mark, sizeof(left_to_right_mark)), AliasStatus::ForbiddenScalar);
    RL_CHECK_EQ(validateBytes(bidi_override, sizeof(bidi_override)), AliasStatus::ForbiddenScalar);
    RL_CHECK_EQ(validateBytes(bidi_isolate, sizeof(bidi_isolate)), AliasStatus::ForbiddenScalar);
    RL_CHECK_EQ(validateBytes(line_separator, sizeof(line_separator)), AliasStatus::ForbiddenScalar);
    RL_CHECK_EQ(validateBytes(paragraph_separator, sizeof(paragraph_separator)), AliasStatus::ForbiddenScalar);
    return true;
}

bool testAliasRejectsEdgeWhitespaceAndNoncharacters() {
    // Every non-control member of Unicode White_Space is rejected at either
    // edge. Internal whitespace remains byte-for-byte intact.
    const uint32_t edge_whitespace[] = {
        0x0020U, 0x00A0U, 0x1680U,
        0x2000U, 0x2001U, 0x2002U, 0x2003U, 0x2004U, 0x2005U,
        0x2006U, 0x2007U, 0x2008U, 0x2009U, 0x200AU,
        0x202FU, 0x205FU, 0x3000U,
    };
    for (size_t index = 0; index < sizeof(edge_whitespace) / sizeof(edge_whitespace[0]); ++index) {
        uint8_t encoded[4] = {};
        const size_t length = encodeScalar(edge_whitespace[index], encoded);
        uint8_t leading[5] = {};
        memcpy(leading, encoded, length);
        leading[length] = 'x';
        RL_CHECK_EQ(validateBytes(leading, length + 1U), AliasStatus::EdgeWhitespace);

        uint8_t trailing[5] = {'x', 0, 0, 0, 0};
        memcpy(trailing + 1, encoded, length);
        RL_CHECK_EQ(validateBytes(trailing, length + 1U), AliasStatus::EdgeWhitespace);
    }

    const uint8_t internal_nbsp[] = {'a', 0xC2, 0xA0, 'b'};
    const uint8_t internal_ideographic_space[] = {'a', 0xE3, 0x80, 0x80, 'b'};
    RL_CHECK_EQ(validateBytes(internal_nbsp, sizeof(internal_nbsp)), AliasStatus::Valid);
    RL_CHECK_EQ(
        validateBytes(internal_ideographic_space, sizeof(internal_ideographic_space)),
        AliasStatus::Valid
    );

    // Cover U+FDD0..U+FDEF and the FFFE/FFFF pair in every Unicode plane.
    for (uint32_t scalar = 0xFDD0U; scalar <= 0xFDEFU; ++scalar) {
        uint8_t encoded[4] = {};
        const size_t length = encodeScalar(scalar, encoded);
        RL_CHECK_EQ(validateBytes(encoded, length), AliasStatus::ForbiddenScalar);
    }
    for (uint32_t plane = 0; plane <= 0x10U; ++plane) {
        for (uint32_t ending = 0xFFFEU; ending <= 0xFFFFU; ++ending) {
            const uint32_t scalar = (plane << 16) | ending;
            uint8_t encoded[4] = {};
            const size_t length = encodeScalar(scalar, encoded);
            RL_CHECK_EQ(validateBytes(encoded, length), AliasStatus::ForbiddenScalar);
        }
    }

    uint8_t highest_character[4] = {};
    const size_t highest_length = encodeScalar(0x10FFFDU, highest_character);
    RL_CHECK_EQ(validateBytes(highest_character, highest_length), AliasStatus::Valid);
    return true;
}

bool testRegistryCapacityAndDuplicateAliases() {
    RegistrationRegistry registry;
    const Alias shared_alias = validAlias("Front Door");
    for (uint8_t index = 0; index < kRegistrationCapacity; ++index) {
        const RegistrationRequest request = registrationRequest(
            static_cast<uint8_t>(10U + index),
            static_cast<uint8_t>(40U + index),
            shared_alias,
            1
        );
        const RegistryResult result = registry.submitRequest(request);
        RL_CHECK_EQ(result.status, RegistryStatus::Applied);
        RL_CHECK_EQ(result.state, RegistrationState::Pending);
    }
    RL_CHECK_EQ(registry.recordCount(), kRegistrationCapacity);

    const RegistrationRequest overflow = registrationRequest(99, 99, shared_alias, 1);
    RL_CHECK_EQ(registry.submitRequest(overflow).status, RegistryStatus::RecordCapacityFull);
    RL_CHECK_EQ(registry.recordCount(), kRegistrationCapacity);
    return true;
}

bool testRegistryRequestIdempotencyAndConflict() {
    RegistrationRegistry registry;
    const RegistrationRequest original = registrationRequest(1, 2, validAlias("Alice"), 7);
    const RegistryResult applied = registry.submitRequest(original);
    RL_CHECK_EQ(applied.status, RegistryStatus::Applied);

    const RegistryResult duplicate = registry.submitRequest(original);
    RL_CHECK_EQ(duplicate.status, RegistryStatus::DuplicateRequest);
    RL_CHECK_EQ(duplicate.original_status, RegistryStatus::Applied);
    RL_CHECK_EQ(duplicate.state, RegistrationState::Pending);
    RL_CHECK_EQ(registry.recordCount(), 1U);
    RL_CHECK_EQ(registry.requestCacheSize(), 1U);

    RegistrationRequest conflict = original;
    conflict.alias = validAlias("Mallory");
    RL_CHECK_EQ(registry.submitRequest(conflict).status, RegistryStatus::RequestIdConflict);

    conflict = original;
    conflict.device_id = fixedValue<DeviceId>(88);
    RL_CHECK_EQ(registry.submitRequest(conflict).status, RegistryStatus::RequestIdConflict);

    RegistrationRequest bad = registrationRequest(3, 4, validAlias("bad"), 0);
    RL_CHECK_EQ(registry.submitRequest(bad).status, RegistryStatus::InvalidEpoch);
    bad.epoch = 1;
    bad.alias.nfc_asserted = false;
    RL_CHECK_EQ(registry.submitRequest(bad).status, RegistryStatus::InvalidAlias);
    RL_CHECK_EQ(registry.recordCount(), 1U);
    return true;
}

bool testRegistryTransitionsAndEpochs() {
    RegistrationRegistry registry;
    RegistrationRequest request = registrationRequest(11, 21, validAlias("Device"), 3);
    RL_CHECK_EQ(registry.submitRequest(request).status, RegistryStatus::Applied);

    const RequestId wrong_request = fixedValue<RequestId>(77);
    RL_CHECK_EQ(
        registry.applyDecision(request.device_id, wrong_request, RegistrationDecision::Approve, 3).status,
        RegistryStatus::RequestMismatch
    );
    RL_CHECK_EQ(
        registry.applyDecision(request.device_id, request.request_id, RegistrationDecision::Approve, 2).status,
        RegistryStatus::StaleEpoch
    );
    RL_CHECK_EQ(
        registry.applyDecision(request.device_id, request.request_id, RegistrationDecision::Approve, 4).status,
        RegistryStatus::EpochMismatch
    );
    RL_CHECK_EQ(
        registry.applyDecision(request.device_id, request.request_id, RegistrationDecision::Approve, 3).status,
        RegistryStatus::Applied
    );
    RL_CHECK_EQ(
        registry.applyDecision(request.device_id, request.request_id, RegistrationDecision::Approve, 3).status,
        RegistryStatus::DuplicateOperation
    );
    RL_CHECK_EQ(
        registry.applyDecision(request.device_id, request.request_id, RegistrationDecision::Reject, 3).status,
        RegistryStatus::InvalidTransition
    );

    RegistrationRequest approved_reregistration = registrationRequest(11, 22, validAlias("Device 2"), 4);
    RL_CHECK_EQ(registry.submitRequest(approved_reregistration).status, RegistryStatus::AlreadyApproved);

    RegistrationRegistry retry_registry;
    request = registrationRequest(12, 31, validAlias("Retry"), 5);
    RL_CHECK_EQ(retry_registry.submitRequest(request).status, RegistryStatus::Applied);
    RL_CHECK_EQ(
        retry_registry.applyDecision(request.device_id, request.request_id, RegistrationDecision::Reject, 5).status,
        RegistryStatus::Applied
    );
    RegistrationRequest stale_retry = registrationRequest(12, 32, validAlias("Retry"), 5);
    RL_CHECK_EQ(retry_registry.submitRequest(stale_retry).status, RegistryStatus::StaleEpoch);
    RegistrationRequest fresh_retry = registrationRequest(12, 33, validAlias("Retry"), 6);
    RL_CHECK_EQ(retry_registry.submitRequest(fresh_retry).status, RegistryStatus::Applied);
    RL_CHECK_EQ(
        retry_registry.applyDecision(
            fresh_retry.device_id,
            fresh_retry.request_id,
            RegistrationDecision::Expire,
            6
        ).status,
        RegistryStatus::Applied
    );
    return true;
}

bool testRegistryRevokeTombstonePrecedence() {
    RegistrationRegistry registry;
    RegistrationRequest request = registrationRequest(7, 8, validAlias("Owner"), 10);
    RL_CHECK_EQ(registry.submitRequest(request).status, RegistryStatus::Applied);

    const RegistryResult revoked = registry.revoke(request.device_id, 10);
    RL_CHECK_EQ(revoked.status, RegistryStatus::Applied);
    RL_CHECK_EQ(revoked.state, RegistrationState::Revoked);
    const RegistrationRecord *record = registry.find(request.device_id);
    RL_CHECK(record != nullptr);
    RL_CHECK(record->tombstone);
    RL_CHECK(fixedBytesEqual(record->device_id, request.device_id));
    RL_CHECK_EQ(record->epoch, 10U);
    RL_CHECK(fixedBytesAreZero(record->active_request_id));
    RL_CHECK_EQ(record->alias.byte_length, 0);
    RL_CHECK(fixedBytesAreZero(record->public_key_fingerprint));

    RL_CHECK_EQ(
        registry.applyDecision(request.device_id, request.request_id, RegistrationDecision::Approve, 10).status,
        RegistryStatus::RevokedDominates
    );
    RegistrationRequest stale = registrationRequest(7, 9, validAlias("Owner"), 10);
    RL_CHECK_EQ(registry.submitRequest(stale).status, RegistryStatus::RevokedDominates);
    RL_CHECK_EQ(registry.revoke(request.device_id, 9).status, RegistryStatus::StaleEpoch);
    RL_CHECK_EQ(registry.revoke(request.device_id, 10).status, RegistryStatus::DuplicateOperation);
    RL_CHECK_EQ(registry.revoke(request.device_id, 12).status, RegistryStatus::Applied);
    record = registry.find(request.device_id);
    RL_CHECK(record != nullptr);
    RL_CHECK(record->tombstone);
    RL_CHECK(fixedBytesEqual(record->device_id, request.device_id));
    RL_CHECK_EQ(record->epoch, 12U);

    RegistrationRequest reenroll = registrationRequest(7, 10, validAlias("Owner Again"), 13);
    RL_CHECK_EQ(registry.submitRequest(reenroll).status, RegistryStatus::Applied);
    RL_CHECK_EQ(registry.find(request.device_id)->state, RegistrationState::Pending);

    RegistrationRegistry tombstones;
    const DeviceId unknown = fixedValue<DeviceId>(201);
    RL_CHECK_EQ(tombstones.revoke(unknown, 4).status, RegistryStatus::Applied);
    RegistrationRequest old_unknown = registrationRequest(201, 202, validAlias("Unknown"), 3);
    RL_CHECK_EQ(tombstones.submitRequest(old_unknown).status, RegistryStatus::StaleEpoch);
    return true;
}

bool testRegistryRequestCacheBound() {
    RegistrationRegistry registry;
    const Alias alias = validAlias("Cache");
    const RegistrationRequest oldest = registrationRequest(1, 1, alias, 1);
    RegistrationRequest current = oldest;
    RL_CHECK_EQ(registry.submitRequest(oldest).status, RegistryStatus::Applied);

    // More than one full cache lifetime remains usable. Historical entries are
    // evicted only after their request stops owning the live record.
    for (uint8_t generation = 2; generation <= 40U; ++generation) {
        RL_CHECK_EQ(registry.revoke(current.device_id, generation).status, RegistryStatus::Applied);
        current = registrationRequest(
            1,
            static_cast<uint8_t>(generation + 1U),
            alias,
            generation + 1U
        );
        RL_CHECK_EQ(registry.submitRequest(current).status, RegistryStatus::Applied);
    }
    RL_CHECK_EQ(registry.requestCacheSize(), kRegistrationRequestCacheCapacity);
    const RegistrationRecord *record = registry.find(current.device_id);
    RL_CHECK(record != nullptr);
    RL_CHECK_EQ(record->state, RegistrationState::Pending);
    RL_CHECK_EQ(record->epoch, 41U);

    // The current request remains exactly idempotent even after cache rotation.
    RL_CHECK_EQ(registry.submitRequest(current).status, RegistryStatus::DuplicateRequest);
    // An evicted historical retry still fails closed on its stale generation.
    RL_CHECK_EQ(registry.submitRequest(oldest).status, RegistryStatus::StaleEpoch);
    RL_CHECK_EQ(registry.find(current.device_id)->epoch, 41U);
    return true;
}
