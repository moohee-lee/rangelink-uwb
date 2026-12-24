#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <string>

#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/factory_runtime_receipt_producer.h"

using namespace rangelink::production;

#define CHECK(expression)                                                        \
    do {                                                                         \
        if (!(expression)) {                                                     \
            fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__,           \
                    __LINE__, #expression);                                      \
            return false;                                                        \
        }                                                                        \
    } while (false)

namespace {

void fill(uint8_t *value, size_t length, uint8_t byte) {
    memset(value, byte, length);
}

struct Fixture {
    AuthenticatedFactoryReceiptChallenge challenge = {};
    FactoryBoardRuntimeObservation observation = {};
};

Fixture fixture() {
    Fixture value = {};
    fill(value.challenge.ceremony_id, 32, 0x10);
    fill(value.challenge.challenge_nonce, 32, 0x11);
    fill(value.challenge.ceremony_plan_sha256, 32, 0x12);
    fill(value.challenge.challenge_authority_spki_sha256, 32, 0x13);
    fill(value.challenge.expected_board_id, 16, 0x14);
    fill(value.challenge.expected_efuse_mac, 6, 0x15);
    fill(value.challenge.release_json_sha256, 32, 0x16);
    fill(value.challenge.build_evidence_sha256, 32, 0x17);
    fill(value.challenge.expected_running_image_sha256, 32, 0x18);
    value.challenge.expected_installed_software_version = 7;
    value.challenge.expected_secure_version = 3;
    value.challenge.authority_serial = 9;

    fill(value.observation.board_id, 16, 0x14);
    fill(value.observation.efuse_mac, 6, 0x15);
    fill(value.observation.running_image_sha256, 32, 0x18);
    fill(value.observation.boot_session_nonce,
         sizeof(value.observation.boot_session_nonce), 0x19);
    fill(value.observation.authority_readback_sha256, 32, 0x1A);
    fill(value.observation.lifecycle_readback_sha256, 32, 0x1B);
    fill(value.observation.commit_readback_sha256, 32, 0x1C);
    fill(value.observation.runtime_transcript_sha256, 32, 0x1D);
    memcpy(value.observation.observed_at_utc, "2026-08-27T12:34:56Z", 21);
    value.observation.installed_software_version = 7;
    value.observation.boot_counter = 8;
    value.observation.running_secure_version = 3;
    value.observation.persistent_minimum_secure_version = 3;
    value.observation.observed_efuse_floor = 3;
    value.observation.running_partition_address = kFactoryOta0Address;
    value.observation.running_partition_size = kFactoryOtaPartitionBytes;
    value.observation.hardware_lock_flags = kFactoryRuntimeAllSecurityFlags;
    value.observation.running_ota_state = FactoryRuntimeOtaState::Valid;
    value.observation.running_partition = FactoryRunningPartition::Ota0;
    value.observation.running_image_full_readback_verified = true;
    value.observation.offline_health_passed = true;
    return value;
}

class ChallengeSource final : public AuthenticatedFactoryReceiptChallengeSource {
public:
    explicit ChallengeSource(const AuthenticatedFactoryReceiptChallenge &value)
        : value_(value), calls(0), available(true) {}
    FactoryReceiptProducerStatus consumeAuthenticatedOneShotChallenge(
        AuthenticatedFactoryReceiptChallenge &output
    ) override {
        ++calls;
        if (!available || calls != 1) {
            return FactoryReceiptProducerStatus::ChallengeUnavailable;
        }
        output = value_;
        return FactoryReceiptProducerStatus::Ok;
    }
    AuthenticatedFactoryReceiptChallenge value_;
    size_t calls;
    bool available;
};

class ObservationSource final : public FactoryBoardRuntimeObservationSource {
public:
    explicit ObservationSource(const FactoryBoardRuntimeObservation &value)
        : value_(value), calls(0), available(true) {}
    FactoryReceiptProducerStatus observeBoardRuntimeDirectly(
        FactoryBoardRuntimeObservation &output
    ) override {
        ++calls;
        if (!available) {
            return FactoryReceiptProducerStatus::ObservationUnavailable;
        }
        output = value_;
        return FactoryReceiptProducerStatus::Ok;
    }
    FactoryBoardRuntimeObservation value_;
    size_t calls;
    bool available;
};

class BoardSigner final : public FactoryBoardIdentitySigner {
public:
    BoardSigner() : calls(0), fail(false) {
        memset(private_key, 0, sizeof(private_key));
        memset(public_key, 0, sizeof(public_key));
    }
    ~BoardSigner() override {
        CryptoProvider::secureZero(private_key, sizeof(private_key));
    }
    bool initialize() {
        return CryptoProvider::generateP256KeyPair(private_key, public_key) ==
               CryptoStatus::Ok;
    }
    FactoryReceiptProducerStatus signWithBoardIdentity(
        const uint8_t *domain,
        size_t domain_length,
        const uint8_t *canonical_tbs,
        size_t canonical_tbs_length,
        uint8_t signature[kFactoryRuntimeReceiptSignatureBytes]
    ) override {
        ++calls;
        if (fail) {
            return FactoryReceiptProducerStatus::SigningFailure;
        }
        const ByteSpan spans[] = {
            {domain, domain_length}, {canonical_tbs, canonical_tbs_length}};
        return CryptoProvider::p256SignRawLowS(
                   private_key, spans, 2, signature) == CryptoStatus::Ok
                   ? FactoryReceiptProducerStatus::Ok
                   : FactoryReceiptProducerStatus::SigningFailure;
    }
    uint8_t private_key[32];
    uint8_t public_key[65];
    size_t calls;
    bool fail;
};

bool goldenProducerAndSignature() {
    Fixture value = fixture();
    ChallengeSource challenge(value.challenge);
    ObservationSource observation(value.observation);
    BoardSigner signer;
    CHECK(signer.initialize());
    FactoryRuntimeReceiptProducer producer;
    uint8_t frame[kFactoryRuntimeReceiptFrameMaximumBytes] = {};
    size_t frame_length = 0;
    CHECK(producer.produce(challenge, observation, signer, frame,
                           sizeof(frame), frame_length) ==
          FactoryReceiptProducerStatus::Ok);
    CHECK(challenge.calls == 1 && observation.calls == 1 && signer.calls == 1);
    CHECK(frame_length > 8 + kFactoryRuntimeReceiptSignatureBytes);
    CHECK(memcmp(frame, "RFR1\x00\x01", 6) == 0);
    const size_t tbs_length =
        static_cast<size_t>(frame[6]) << 8U | static_cast<size_t>(frame[7]);
    CHECK(frame_length == 8 + tbs_length + kFactoryRuntimeReceiptSignatureBytes);
    CHECK(frame[8 + tbs_length - 1] == '\n');
    const ByteSpan signature_parts[] = {
        {reinterpret_cast<const uint8_t *>(
             kFactoryRuntimeReceiptSignatureDomain),
         sizeof(kFactoryRuntimeReceiptSignatureDomain) - 1U},
        {frame + 8, tbs_length},
    };
    CHECK(CryptoProvider::p256VerifyRawLowS(
              signer.public_key,
              signature_parts,
              2,
              frame + 8 + tbs_length) == CryptoStatus::Ok);
    uint8_t tbs_digest[32] = {};
    const ByteSpan tbs_span = {frame + 8, tbs_length};
    CHECK(CryptoProvider::sha256(&tbs_span, 1, tbs_digest) == CryptoStatus::Ok);
    const uint8_t expected_digest[32] = {
        0xf2, 0x13, 0xb9, 0xbe, 0x41, 0xbb, 0x7c, 0x01,
        0x60, 0xa7, 0x6e, 0x7e, 0xcd, 0x34, 0x9b, 0xdf,
        0x39, 0xac, 0x22, 0x5f, 0x24, 0xb1, 0xf1, 0xcd,
        0x0f, 0xe9, 0x8e, 0xa3, 0xd2, 0x1c, 0xef, 0x67,
    };
    CHECK(memcmp(tbs_digest, expected_digest, sizeof(tbs_digest)) == 0);
    const std::string tbs(reinterpret_cast<const char *>(frame + 8), tbs_length);
    CHECK(tbs.find("\"runningOtaState\":\"VALID\"") != std::string::npos);
    CHECK(tbs.find("\"persistentMinimumSecureVersion\":3") != std::string::npos);
    CHECK(tbs.find("credential") == std::string::npos);
    CHECK(tbs.find("privateKey") == std::string::npos);
    CHECK(producer.produce(challenge, observation, signer, frame,
                           sizeof(frame), frame_length) ==
          FactoryReceiptProducerStatus::AlreadyConsumed);
    return true;
}

bool crossBindingAndObservedStateFailClosed() {
    for (size_t variant = 0; variant < 7; ++variant) {
        Fixture value = fixture();
        if (variant == 0) {
            value.observation.board_id[0] ^= 1U;
        } else if (variant == 1) {
            value.observation.running_ota_state = FactoryRuntimeOtaState::Invalid;
        } else if (variant == 2) {
            value.observation.persistent_minimum_secure_version = 2;
        } else if (variant == 3) {
            value.observation.hardware_lock_flags &=
                ~FactoryRuntimeUartRomDownloadDisabled;
        } else if (variant == 4) {
            value.observation.running_image_full_readback_verified = false;
        } else if (variant == 5) {
            value.observation.boot_counter = 0;
        } else {
            memcpy(value.observation.observed_at_utc,
                   "2026-02-30T12:34:56Z", 21);
        }
        ChallengeSource challenge(value.challenge);
        ObservationSource observation(value.observation);
        BoardSigner signer;
        CHECK(signer.initialize());
        FactoryRuntimeReceiptProducer producer;
        uint8_t frame[kFactoryRuntimeReceiptFrameMaximumBytes] = {};
        size_t frame_length = 0;
        const FactoryReceiptProducerStatus status = producer.produce(
            challenge, observation, signer, frame, sizeof(frame), frame_length);
        CHECK(status == FactoryReceiptProducerStatus::CrossBindingMismatch ||
              status == FactoryReceiptProducerStatus::InvalidObservation);
        CHECK(frame_length == 0 && signer.calls == 0);
        CHECK(producer.produce(challenge, observation, signer, frame,
                               sizeof(frame), frame_length) ==
              FactoryReceiptProducerStatus::AlreadyConsumed);
    }
    return true;
}

bool unavailableOrSigningFailureNeverYieldsFrame() {
    Fixture value = fixture();
    ChallengeSource challenge(value.challenge);
    challenge.available = false;
    ObservationSource observation(value.observation);
    BoardSigner signer;
    CHECK(signer.initialize());
    FactoryRuntimeReceiptProducer producer;
    uint8_t frame[kFactoryRuntimeReceiptFrameMaximumBytes] = {};
    size_t frame_length = 0;
    CHECK(producer.produce(challenge, observation, signer, frame,
                           sizeof(frame), frame_length) ==
          FactoryReceiptProducerStatus::ChallengeUnavailable);
    CHECK(frame_length == 0 && observation.calls == 0 && signer.calls == 0);

    ChallengeSource challenge2(value.challenge);
    ObservationSource observation2(value.observation);
    BoardSigner signer2;
    CHECK(signer2.initialize());
    signer2.fail = true;
    FactoryRuntimeReceiptProducer producer2;
    CHECK(producer2.produce(challenge2, observation2, signer2, frame,
                            sizeof(frame), frame_length) ==
          FactoryReceiptProducerStatus::SigningFailure);
    CHECK(frame_length == 0 && signer2.calls == 1);
    CHECK(producer2.produce(challenge2, observation2, signer2, frame,
                            sizeof(frame), frame_length) ==
          FactoryReceiptProducerStatus::AlreadyConsumed);
    return true;
}

} // namespace

int main() {
    size_t passed = 0;
    for (const auto test : {goldenProducerAndSignature,
                            crossBindingAndObservedStateFailClosed,
                            unavailableOrSigningFailureNeverYieldsFrame}) {
        if (!test()) {
            return 1;
        }
        ++passed;
    }
    printf("Factory runtime receipt producer: PASS (%zu tests)\n", passed);
    return 0;
}
