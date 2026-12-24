#include "rangelink_production/crypto_provider.h"

#include <string.h>

#if defined(ARDUINO_ARCH_ESP32)
#include <esp_random.h>
#include <esp_system.h>
#include <mbedtls/aes.h>
#include <mbedtls/ecdh.h>
#include <mbedtls/ecdsa.h>
#include <mbedtls/ecp.h>
#include <mbedtls/ccm.h>
#include <mbedtls/cmac.h>
#include <mbedtls/gcm.h>
#include <mbedtls/md.h>
#include <mbedtls/pk.h>
#include <esp_attr.h>
#include <mbedtls/sha256.h>
#include <mbedtls/version.h>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>
#if defined(CONFIG_IDF_TARGET_ESP32) && defined(CONFIG_MBEDTLS_HARDWARE_SHA)
#include <sha/sha_parallel_engine.h>
#include <hal/sha_hal.h>
#include <hal/sha_ll.h>
#define RANGELINK_PASSWORD_SHA_ENGINE 1
#endif
#if defined(RANGELINK_INTEGRATION)
#include <esp_timer.h>
#include <stdio.h>
#endif
#else
#include <openssl/bn.h>
#include <openssl/cmac.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/obj_mac.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <openssl/x509.h>
#endif

#if defined(ARDUINO_ARCH_ESP32)
#define RANGELINK_CRYPTO_FAST_CODE IRAM_ATTR
#else
#define RANGELINK_CRYPTO_FAST_CODE
#endif

namespace rangelink {
namespace production {
namespace {
// Hash primitives stay in the platform library. Only the PBKDF2/HMAC prefix
// reuse is shared here, so native tests exercise the same iteration loop.
class PasswordSha256 final {
public:
    PasswordSha256() : state_{} {
#if defined(ARDUINO_ARCH_ESP32)
        mbedtls_sha256_init(&state_);
#endif
    }
    ~PasswordSha256() { release(); }
    PasswordSha256(const PasswordSha256 &) = delete;
    PasswordSha256 &operator=(const PasswordSha256 &) = delete;
    void release() {
#if defined(ARDUINO_ARCH_ESP32)
        mbedtls_sha256_free(&state_);
        mbedtls_sha256_init(&state_);
#else
        CryptoProvider::secureZero(&state_, sizeof(state_));
#endif
    }
    bool begin() {
#if defined(ARDUINO_ARCH_ESP32)
#if MBEDTLS_VERSION_MAJOR >= 3
        return mbedtls_sha256_starts(&state_, 0) == 0;
#else
        return mbedtls_sha256_starts_ret(&state_, 0) == 0;
#endif
#else
        return SHA256_Init(&state_) == 1;
#endif
    }
    bool update(const uint8_t *bytes, size_t length) {
#if defined(ARDUINO_ARCH_ESP32)
#if MBEDTLS_VERSION_MAJOR >= 3
        return mbedtls_sha256_update(&state_, bytes, length) == 0;
#else
        return mbedtls_sha256_update_ret(&state_, bytes, length) == 0;
#endif
#else
        return SHA256_Update(&state_, bytes, length) == 1;
#endif
    }
    bool finish(uint8_t output[kSha256Bytes]) {
#if defined(ARDUINO_ARCH_ESP32)
#if MBEDTLS_VERSION_MAJOR >= 3
        return mbedtls_sha256_finish(&state_, output) == 0;
#else
        return mbedtls_sha256_finish_ret(&state_, output) == 0;
#endif
#else
        return SHA256_Final(output, &state_) == 1;
#endif
    }
    void copyFrom(const PasswordSha256 &source) {
#if defined(ARDUINO_ARCH_ESP32)
        // ESP32's supported clone copies a hardware prefix into software state.
        // The source is freed before the loop; no SHA engine is held on yield.
        mbedtls_sha256_clone(&state_, &source.state_);
#else
        state_ = source.state_;
#endif
    }
private:
#if defined(ARDUINO_ARCH_ESP32)
    mbedtls_sha256_context state_;
#else
    SHA256_CTX state_;
#endif
};

bool passwordHmac(PasswordSha256 &work, const PasswordSha256 &inner,
                  const PasswordSha256 &outer, const ByteSpan *parts, size_t count,
                  uint8_t output[kSha256Bytes]) {
    uint8_t digest[kSha256Bytes] = {};
    work.copyFrom(inner);
    bool ok = true;
    for (size_t i = 0; ok && i < count; ++i) ok = work.update(parts[i].data, parts[i].length);
    if (ok) ok = work.finish(digest);
    if (ok) {
        work.copyFrom(outer);
        ok = work.update(digest, sizeof(digest)) && work.finish(output);
    }
    CryptoProvider::secureZero(digest, sizeof(digest));
    return ok;
}

#if defined(RANGELINK_PASSWORD_SHA_ENGINE)
// ESP32 cannot restore a saved SHA prefix into hardware. Rehashing both pads
// can still be faster when the engine is acquired once per bounded batch.
class PasswordHardwareHmac final {
public:
    PasswordHardwareHmac(const uint8_t *password, size_t length)
        : locked_(false) {
        uint8_t pad[64];
        memset(pad, 0x36, sizeof(pad));
        for (size_t i = 0; i < length; ++i) pad[i] ^= password[i];
        for (size_t i = 0; i < 16; ++i) {
            inner_[i] = loadBigEndian(pad + i * 4);
            outer_[i] = inner_[i] ^ 0x6a6a6a6aU;
        }
        CryptoProvider::secureZero(pad, sizeof(pad));
    }
    ~PasswordHardwareHmac() {
        release();
        CryptoProvider::secureZero(inner_, sizeof(inner_));
        CryptoProvider::secureZero(outer_, sizeof(outer_));
    }
    PasswordHardwareHmac(const PasswordHardwareHmac &) = delete;
    PasswordHardwareHmac &operator=(const PasswordHardwareHmac &) = delete;
    bool acquire() {
        if (!locked_) locked_ = esp_sha_try_lock_engine(SHA2_256);
        return locked_;
    }
    void release() {
        if (locked_) {
            esp_sha_unlock_engine(SHA2_256);
            locked_ = false;
        }
    }
    bool advance(uint8_t previous[kSha256Bytes], uint8_t derived[kSha256Bytes], uint32_t rounds) {
        if (!locked_) return false;
        uint32_t value[8], accumulated[8];
        for (size_t i = 0; i < 8; ++i) {
            value[i] = loadBigEndian(previous + i * 4);
            accumulated[i] = loadBigEndian(derived + i * 4);
        }
        bool ok = true;
        for (uint32_t round = 0; ok && round < rounds; ++round) {
            // Only one HMAC (four SHA blocks) holds the shared memory lock.
            // Each result stays in word order for the next HMAC and XOR.
            esp_sha_lock_memory_block();
            sha_hal_wait_idle();
            ok = hash32(inner_, value) && hash32(outer_, value);
            esp_sha_unlock_memory_block();
            for (size_t i = 0; i < 8; ++i) accumulated[i] ^= value[i];
        }
        if (ok) {
            for (size_t i = 0; i < 8; ++i) {
                storeBigEndian(value[i], previous + i * 4);
                storeBigEndian(accumulated[i], derived + i * 4);
            }
        }
        CryptoProvider::secureZero(value, sizeof(value));
        CryptoProvider::secureZero(accumulated, sizeof(accumulated));
        return ok;
    }
private:
    static uint32_t loadBigEndian(const uint8_t *bytes) {
        uint32_t word;
        memcpy(&word, bytes, sizeof(word));
        return __builtin_bswap32(word);
    }
    static void storeBigEndian(uint32_t word, uint8_t *bytes) {
        word = __builtin_bswap32(word);
        memcpy(bytes, &word, sizeof(word));
    }
    static void waitActiveEngine() {
        // The shared memory lock prevents another algorithm from starting.
        // The SDK sequence accessor requires interrupt level 5; the memory
        // lock alone masks only level 3. Raise it only for this short read loop.
        DPORT_INTERRUPT_DISABLE();
        while (DPORT_SEQUENCE_REG_READ(SHA_256_BUSY_REG) != 0) {}
        DPORT_INTERRUPT_RESTORE();
    }
    static bool hash32(const uint32_t pad[16], uint32_t value[8]) {
        // U2 and later hash exactly 64 prefix bytes plus a 32-byte digest.
        // The initial salt-dependent U1 uses the library-backed HMAC path.
        waitActiveEngine();
        for (size_t i = 0; i < 16; ++i) DPORT_REG_WRITE(SHA_TEXT_BASE + i * 4, pad[i]);
        sha_ll_start_block(SHA2_256);
        waitActiveEngine();
        for (size_t i = 0; i < 8; ++i) DPORT_REG_WRITE(SHA_TEXT_BASE + i * 4, value[i]);
        DPORT_REG_WRITE(SHA_TEXT_BASE + 8 * 4, 0x80000000U);
        for (size_t i = 9; i < 15; ++i) DPORT_REG_WRITE(SHA_TEXT_BASE + i * 4, 0);
        DPORT_REG_WRITE(SHA_TEXT_BASE + 15 * 4, 96 * 8);
        sha_ll_continue_block(SHA2_256);
        waitActiveEngine();
        sha_ll_load(SHA2_256);
        waitActiveEngine();
        sha_ll_read_digest(SHA2_256, value, 8);
        uint32_t nonzero = 0;
        for (size_t i = 0; i < 8; ++i) nonzero |= value[i];
        if (nonzero == 0) return false; // Preserve the SDK's all-zero fault check.
        return true;
    }
    uint32_t inner_[16];
    uint32_t outer_[16];
    bool locked_;
};
#endif
} // namespace

CryptoStatus CryptoProvider::pbkdf2Sha256(
    const uint8_t *password, size_t password_length,
    const uint8_t *salt, size_t salt_length,
    uint32_t iterations, uint8_t output[kSha256Bytes]
) {
    if (password == nullptr || salt == nullptr || output == nullptr ||
        password_length == 0 || password_length > 64 || salt_length == 0 ||
        salt_length > 64 || iterations == 0 || iterations > 1000000) {
        return CryptoStatus::InvalidArgument;
    }
#if defined(ARDUINO_ARCH_ESP32) && defined(RANGELINK_INTEGRATION)
    const int64_t started = esp_timer_get_time();
    uint32_t hardware_rounds = 0;
    int64_t maximum_hardware_batch_us = 0;
#endif
    PasswordSha256 inner, outer, work;
    uint8_t pad[64];
    uint8_t previous[kSha256Bytes] = {};
    uint8_t derived[kSha256Bytes] = {};
    memset(pad, 0x36, sizeof(pad));
    for (size_t i = 0; i < password_length; ++i) pad[i] ^= password[i];
    bool ok = work.begin() && work.update(pad, sizeof(pad));
    if (ok) inner.copyFrom(work);
    work.release();
    for (uint8_t &byte : pad) byte ^= 0x36 ^ 0x5c;
    if (ok) ok = work.begin() && work.update(pad, sizeof(pad));
    if (ok) outer.copyFrom(work);
    work.release();
    secureZero(pad, sizeof(pad));

    // This API derives exactly one SHA-256-sized block: INT_32_BE(1).
    const uint8_t block_index[4] = {0, 0, 0, 1};
    const ByteSpan first[] = {{salt, salt_length}, {block_index, sizeof(block_index)}};
    if (ok) ok = passwordHmac(work, inner, outer, first, 2, previous);
    memcpy(derived, previous, sizeof(derived));
    const ByteSpan next = {previous, sizeof(previous)};
#if defined(RANGELINK_PASSWORD_SHA_ENGINE)
    PasswordHardwareHmac hardware(password, password_length);
#endif
    for (uint32_t round = 1; ok && round < iterations;) {
        const uint32_t remaining = iterations - round;
        // Bound engine ownership and software work before returning to the RTOS.
        constexpr uint32_t kBatchRounds = 1024;
        const uint32_t batch = remaining < kBatchRounds ? remaining : kBatchRounds;
#if defined(RANGELINK_PASSWORD_SHA_ENGINE)
        if (hardware.acquire()) {
#if defined(RANGELINK_INTEGRATION)
            const int64_t batch_started = esp_timer_get_time();
#endif
            ok = hardware.advance(previous, derived, batch);
            hardware.release();
#if defined(RANGELINK_INTEGRATION)
            hardware_rounds += batch;
            const int64_t batch_us = esp_timer_get_time() - batch_started;
            if (batch_us > maximum_hardware_batch_us) maximum_hardware_batch_us = batch_us;
#endif
        } else
#endif
        {
            for (uint32_t offset = 0; ok && offset < batch; ++offset) {
                ok = passwordHmac(work, inner, outer, &next, 1, previous);
                for (size_t i = 0; i < sizeof(derived); ++i) derived[i] ^= previous[i];
            }
        }
        round += batch;
#if defined(ARDUINO_ARCH_ESP32)
        // Let idle/watchdog and radio tasks run without changing the work factor.
        // The normal runtime remains the sole registration-state owner.
        if (round < iterations) vTaskDelay(1);
#endif
    }
#if defined(RANGELINK_PASSWORD_SHA_ENGINE)
    hardware.release();
#endif
    if (ok) memcpy(output, derived, sizeof(derived));
    else secureZero(output, kSha256Bytes);
    secureZero(previous, sizeof(previous));
    secureZero(derived, sizeof(derived));
#if defined(ARDUINO_ARCH_ESP32) && defined(RANGELINK_INTEGRATION)
    printf("[RANGELINK][INTEGRATION] KDF rounds=%lu duration_us=%lld ok=%u hw_rounds=%lu hw_max_batch_us=%lld\n",
        static_cast<unsigned long>(iterations),
        static_cast<long long>(esp_timer_get_time() - started), ok ? 1U : 0U,
        static_cast<unsigned long>(hardware_rounds),
        static_cast<long long>(maximum_hardware_batch_us));
#endif
    return ok ? CryptoStatus::Ok : CryptoStatus::HashFailure;
}

namespace {

bool spansValid(const ByteSpan *parts, size_t count) {
    if (count > kMaximumCryptoSpans || (parts == nullptr && count != 0)) return false;
    for (size_t index = 0; index < count; ++index) {
        if (parts[index].data == nullptr && parts[index].length != 0) return false;
    }
    return true;
}

#if defined(ARDUINO_ARCH_ESP32)
int platformRandom(void *, unsigned char *output, size_t length) {
    if (output == nullptr && length != 0) return -1;
    esp_fill_random(output, length);
    return 0;
}

bool loadP256Public(
    mbedtls_ecp_group &group,
    mbedtls_ecp_point &point,
    const uint8_t public_key[kP256PublicKeyBytes]
) {
    if (public_key == nullptr || public_key[0] != 0x04U) return false;
    return mbedtls_ecp_point_read_binary(
        &group,
        &point,
        public_key,
        kP256PublicKeyBytes
    ) == 0 && mbedtls_ecp_check_pubkey(&group, &point) == 0;
}
#else
EC_KEY *newP256Key() {
    return EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
}

bool loadHostPrivate(EC_KEY *key, const uint8_t private_key[kP256PrivateKeyBytes]) {
    BIGNUM *private_value = BN_bin2bn(private_key, kP256PrivateKeyBytes, nullptr);
    if (private_value == nullptr) return false;
    const bool ok = !BN_is_zero(private_value) && EC_KEY_set_private_key(key, private_value) == 1;
    BN_clear_free(private_value);
    return ok;
}

bool loadHostPublic(EC_KEY *key, const uint8_t public_key[kP256PublicKeyBytes]) {
    if (public_key == nullptr || public_key[0] != 0x04U) return false;
    const unsigned char *cursor = public_key;
    if (o2i_ECPublicKey(&key, &cursor, kP256PublicKeyBytes) == nullptr) return false;
    return cursor == public_key + kP256PublicKeyBytes && EC_KEY_check_key(key) == 1;
}

bool hostSignatureIsLowS(const EC_GROUP *group, const BIGNUM *s) {
    BN_CTX *context = BN_CTX_new();
    BIGNUM *order = BN_new();
    BIGNUM *half = BN_new();
    bool result = false;
    if (context != nullptr && order != nullptr && half != nullptr &&
        EC_GROUP_get_order(group, order, context) == 1 &&
        BN_rshift1(half, order) == 1) {
        result = BN_cmp(s, half) <= 0;
    }
    BN_free(half);
    BN_free(order);
    BN_CTX_free(context);
    return result;
}
#endif

} // namespace

void CryptoProvider::secureZero(void *value, size_t length) {
    volatile uint8_t *cursor = static_cast<volatile uint8_t *>(value);
    for (size_t index = 0; index < length; ++index) cursor[index] = 0;
}

bool CryptoProvider::constantTimeEqual(
    const uint8_t *left,
    const uint8_t *right,
    size_t length
) {
    if ((left == nullptr || right == nullptr) && length != 0) return false;
    uint8_t difference = 0;
    for (size_t index = 0; index < length; ++index) {
        difference = static_cast<uint8_t>(difference | (left[index] ^ right[index]));
    }
    return difference == 0;
}

CryptoStatus CryptoProvider::randomBytes(uint8_t *output, size_t length) {
    if (output == nullptr && length != 0) return CryptoStatus::InvalidArgument;
#if defined(ARDUINO_ARCH_ESP32)
    if (length != 0) esp_fill_random(output, length);
    return CryptoStatus::Ok;
#else
    return length == 0 || RAND_bytes(output, static_cast<int>(length)) == 1
        ? CryptoStatus::Ok
        : CryptoStatus::RandomFailure;
#endif
}

CryptoStatus CryptoProvider::sha256(
    const ByteSpan *parts,
    size_t part_count,
    uint8_t output[kSha256Bytes]
) {
    if (output == nullptr || !spansValid(parts, part_count)) {
        return CryptoStatus::InvalidArgument;
    }
#if defined(ARDUINO_ARCH_ESP32)
    mbedtls_sha256_context context;
    mbedtls_sha256_init(&context);
#if MBEDTLS_VERSION_MAJOR >= 3
    int result = mbedtls_sha256_starts(&context, 0);
    for (size_t index = 0; result == 0 && index < part_count; ++index) {
        result = mbedtls_sha256_update(
            &context,
            parts[index].data,
            parts[index].length
        );
    }
    if (result == 0) result = mbedtls_sha256_finish(&context, output);
#else
    int result = mbedtls_sha256_starts_ret(&context, 0);
    for (size_t index = 0; result == 0 && index < part_count; ++index) {
        result = mbedtls_sha256_update_ret(
            &context,
            parts[index].data,
            parts[index].length
        );
    }
    if (result == 0) result = mbedtls_sha256_finish_ret(&context, output);
#endif
    mbedtls_sha256_free(&context);
    return result == 0 ? CryptoStatus::Ok : CryptoStatus::HashFailure;
#else
    EVP_MD_CTX *context = EVP_MD_CTX_new();
    if (context == nullptr) return CryptoStatus::HashFailure;
    int result = EVP_DigestInit_ex(context, EVP_sha256(), nullptr);
    for (size_t index = 0; result == 1 && index < part_count; ++index) {
        result = EVP_DigestUpdate(context, parts[index].data, parts[index].length);
    }
    unsigned int output_length = 0;
    if (result == 1) result = EVP_DigestFinal_ex(context, output, &output_length);
    EVP_MD_CTX_free(context);
    return result == 1 && output_length == kSha256Bytes
        ? CryptoStatus::Ok
        : CryptoStatus::HashFailure;
#endif
}

CryptoStatus CryptoProvider::hmacSha256(
    const uint8_t *key,
    size_t key_length,
    const ByteSpan *parts,
    size_t part_count,
    uint8_t output[kSha256Bytes]
) {
    if ((key == nullptr && key_length != 0) || output == nullptr ||
        !spansValid(parts, part_count)) {
        return CryptoStatus::InvalidArgument;
    }
#if defined(ARDUINO_ARCH_ESP32)
    const mbedtls_md_info_t *info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (info == nullptr) return CryptoStatus::HashFailure;
    mbedtls_md_context_t context;
    mbedtls_md_init(&context);
    int result = mbedtls_md_setup(&context, info, 1);
    if (result == 0) result = mbedtls_md_hmac_starts(&context, key, key_length);
    for (size_t index = 0; result == 0 && index < part_count; ++index) {
        result = mbedtls_md_hmac_update(&context, parts[index].data, parts[index].length);
    }
    if (result == 0) result = mbedtls_md_hmac_finish(&context, output);
    mbedtls_md_free(&context);
    return result == 0 ? CryptoStatus::Ok : CryptoStatus::HashFailure;
#else
    HMAC_CTX *context = HMAC_CTX_new();
    if (context == nullptr) return CryptoStatus::HashFailure;
    int result = HMAC_Init_ex(
        context,
        key,
        static_cast<int>(key_length),
        EVP_sha256(),
        nullptr
    );
    for (size_t index = 0; result == 1 && index < part_count; ++index) {
        result = HMAC_Update(context, parts[index].data, parts[index].length);
    }
    unsigned int output_length = 0;
    if (result == 1) result = HMAC_Final(context, output, &output_length);
    HMAC_CTX_free(context);
    return result == 1 && output_length == kSha256Bytes
        ? CryptoStatus::Ok
        : CryptoStatus::HashFailure;
#endif
}

CryptoStatus CryptoProvider::hkdfSha256(
    const uint8_t *salt,
    size_t salt_length,
    const uint8_t *ikm,
    size_t ikm_length,
    const ByteSpan *info,
    size_t info_count,
    uint8_t *output,
    size_t output_length
) {
    if ((salt == nullptr && salt_length != 0) || (ikm == nullptr && ikm_length != 0) ||
        (output == nullptr && output_length != 0) || output_length > kSha256Bytes ||
        !spansValid(info, info_count)) {
        return CryptoStatus::InvalidArgument;
    }
    uint8_t zero_salt[kSha256Bytes] = {};
    const uint8_t *effective_salt = salt_length == 0 ? zero_salt : salt;
    const size_t effective_salt_length = salt_length == 0 ? sizeof(zero_salt) : salt_length;
    uint8_t prk[kSha256Bytes] = {};
    const ByteSpan ikm_span = {ikm, ikm_length};
    CryptoStatus status = hmacSha256(
        effective_salt,
        effective_salt_length,
        &ikm_span,
        1,
        prk
    );
    if (status != CryptoStatus::Ok) {
        secureZero(prk, sizeof(prk));
        return status;
    }
    ByteSpan expand_parts[kMaximumCryptoSpans] = {};
    if (info_count + 1U > kMaximumCryptoSpans) {
        secureZero(prk, sizeof(prk));
        return CryptoStatus::ResourceLimit;
    }
    for (size_t index = 0; index < info_count; ++index) expand_parts[index] = info[index];
    const uint8_t counter = 1;
    expand_parts[info_count].data = &counter;
    expand_parts[info_count].length = 1;
    uint8_t block[kSha256Bytes] = {};
    status = hmacSha256(prk, sizeof(prk), expand_parts, info_count + 1U, block);
    if (status == CryptoStatus::Ok && output_length != 0) memcpy(output, block, output_length);
    secureZero(block, sizeof(block));
    secureZero(prk, sizeof(prk));
    secureZero(zero_salt, sizeof(zero_salt));
    return status;
}

CryptoStatus CryptoProvider::aes256GcmEncrypt(
    const uint8_t key[kAes256KeyBytes],
    const uint8_t nonce[kGcmNonceBytes],
    const uint8_t *aad,
    size_t aad_length,
    const uint8_t *plaintext,
    size_t plaintext_length,
    uint8_t *ciphertext,
    uint8_t tag[kGcmTagBytes]
) {
    if (key == nullptr || nonce == nullptr || tag == nullptr ||
        (aad == nullptr && aad_length != 0) ||
        (plaintext == nullptr && plaintext_length != 0) ||
        (ciphertext == nullptr && plaintext_length != 0)) {
        return CryptoStatus::InvalidArgument;
    }
#if defined(ARDUINO_ARCH_ESP32)
    mbedtls_gcm_context context;
    mbedtls_gcm_init(&context);
    int result = mbedtls_gcm_setkey(&context, MBEDTLS_CIPHER_ID_AES, key, 256);
    if (result == 0) {
        result = mbedtls_gcm_crypt_and_tag(
            &context,
            MBEDTLS_GCM_ENCRYPT,
            plaintext_length,
            nonce,
            kGcmNonceBytes,
            aad,
            aad_length,
            plaintext,
            ciphertext,
            kGcmTagBytes,
            tag
        );
    }
    mbedtls_gcm_free(&context);
    return result == 0 ? CryptoStatus::Ok : CryptoStatus::AuthenticationFailure;
#else
    EVP_CIPHER_CTX *context = EVP_CIPHER_CTX_new();
    if (context == nullptr) return CryptoStatus::KeyFailure;
    int result = EVP_EncryptInit_ex(context, EVP_aes_256_gcm(), nullptr, nullptr, nullptr);
    int produced = 0;
    if (result == 1) result = EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_GCM_SET_IVLEN, kGcmNonceBytes, nullptr);
    if (result == 1) result = EVP_EncryptInit_ex(context, nullptr, nullptr, key, nonce);
    if (result == 1 && aad_length != 0) {
        result = EVP_EncryptUpdate(context, nullptr, &produced, aad, static_cast<int>(aad_length));
    }
    if (result == 1 && plaintext_length != 0) {
        result = EVP_EncryptUpdate(
            context,
            ciphertext,
            &produced,
            plaintext,
            static_cast<int>(plaintext_length)
        );
    }
    int final_length = 0;
    if (result == 1) result = EVP_EncryptFinal_ex(context, ciphertext + produced, &final_length);
    if (result == 1) result = EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_GCM_GET_TAG, kGcmTagBytes, tag);
    EVP_CIPHER_CTX_free(context);
    return result == 1 ? CryptoStatus::Ok : CryptoStatus::AuthenticationFailure;
#endif
}

CryptoStatus CryptoProvider::aes256GcmDecrypt(
    const uint8_t key[kAes256KeyBytes],
    const uint8_t nonce[kGcmNonceBytes],
    const uint8_t *aad,
    size_t aad_length,
    const uint8_t *ciphertext,
    size_t ciphertext_length,
    const uint8_t tag[kGcmTagBytes],
    uint8_t *plaintext
) {
    if (key == nullptr || nonce == nullptr || tag == nullptr ||
        (aad == nullptr && aad_length != 0) ||
        (ciphertext == nullptr && ciphertext_length != 0) ||
        (plaintext == nullptr && ciphertext_length != 0)) {
        return CryptoStatus::InvalidArgument;
    }
#if defined(ARDUINO_ARCH_ESP32)
    mbedtls_gcm_context context;
    mbedtls_gcm_init(&context);
    int result = mbedtls_gcm_setkey(&context, MBEDTLS_CIPHER_ID_AES, key, 256);
    if (result == 0) {
        result = mbedtls_gcm_auth_decrypt(
            &context,
            ciphertext_length,
            nonce,
            kGcmNonceBytes,
            aad,
            aad_length,
            tag,
            kGcmTagBytes,
            ciphertext,
            plaintext
        );
    }
    mbedtls_gcm_free(&context);
    if (result != 0 && plaintext != nullptr) secureZero(plaintext, ciphertext_length);
    return result == 0 ? CryptoStatus::Ok : CryptoStatus::AuthenticationFailure;
#else
    EVP_CIPHER_CTX *context = EVP_CIPHER_CTX_new();
    if (context == nullptr) return CryptoStatus::KeyFailure;
    int result = EVP_DecryptInit_ex(context, EVP_aes_256_gcm(), nullptr, nullptr, nullptr);
    int produced = 0;
    if (result == 1) result = EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_GCM_SET_IVLEN, kGcmNonceBytes, nullptr);
    if (result == 1) result = EVP_DecryptInit_ex(context, nullptr, nullptr, key, nonce);
    if (result == 1 && aad_length != 0) {
        result = EVP_DecryptUpdate(context, nullptr, &produced, aad, static_cast<int>(aad_length));
    }
    if (result == 1 && ciphertext_length != 0) {
        result = EVP_DecryptUpdate(
            context,
            plaintext,
            &produced,
            ciphertext,
            static_cast<int>(ciphertext_length)
        );
    }
    if (result == 1) {
        result = EVP_CIPHER_CTX_ctrl(
            context,
            EVP_CTRL_GCM_SET_TAG,
            kGcmTagBytes,
            const_cast<uint8_t *>(tag)
        );
    }
    int final_length = 0;
    if (result == 1) result = EVP_DecryptFinal_ex(context, plaintext + produced, &final_length);
    EVP_CIPHER_CTX_free(context);
    if (result != 1 && plaintext != nullptr) secureZero(plaintext, ciphertext_length);
    return result == 1 ? CryptoStatus::Ok : CryptoStatus::AuthenticationFailure;
#endif
}

CryptoStatus CryptoProvider::aes128Cmac(
    const uint8_t key[kAes128KeyBytes],
    const uint8_t *input,
    size_t input_length,
    uint8_t output[16]
) {
    if (key == nullptr || output == nullptr || (input == nullptr && input_length != 0)) {
        return CryptoStatus::InvalidArgument;
    }
    // Reuse the RFC 4493 block construction already exercised by the
    // hardware-verified FiraCrypto::cmac. One AES context avoids allocating
    // a generic cipher/CMAC context for each of the three per-block KDFs.
#if defined(ARDUINO_ARCH_ESP32)
    mbedtls_aes_context context;
    mbedtls_aes_init(&context);
    bool valid = mbedtls_aes_setkey_enc(&context, key, 128) == 0;
    const auto encrypt_block = [&](const uint8_t *in, uint8_t *out) {
        return mbedtls_aes_crypt_ecb(&context, MBEDTLS_AES_ENCRYPT, in, out) == 0;
    };
#else
    EVP_CIPHER_CTX *context = EVP_CIPHER_CTX_new();
    bool valid = context != nullptr &&
        EVP_EncryptInit_ex(context, EVP_aes_128_ecb(), nullptr, key, nullptr) == 1 &&
        EVP_CIPHER_CTX_set_padding(context, 0) == 1;
    const auto encrypt_block = [&](const uint8_t *in, uint8_t *out) {
        int produced = 0;
        return EVP_EncryptUpdate(context, out, &produced, in, 16) == 1 && produced == 16;
    };
#endif
    uint8_t zero[16] = {};
    uint8_t subkey[16] = {};
    uint8_t state[16] = {};
    uint8_t block[16] = {};
    if (valid) valid = encrypt_block(zero, subkey);
    const auto double_block = [&]() {
        uint8_t carry = 0;
        for (size_t index = 16; index != 0; --index) {
            const uint8_t next = static_cast<uint8_t>(subkey[index - 1U] >> 7U);
            subkey[index - 1U] = static_cast<uint8_t>((subkey[index - 1U] << 1U) | carry);
            carry = next;
        }
        subkey[15] ^= static_cast<uint8_t>(0x87U & static_cast<uint8_t>(0U - carry));
    };
    double_block();
    const size_t blocks = input_length == 0 ? 1 : (input_length - 1U) / 16U + 1U;
    const bool complete = input_length != 0 && input_length % 16U == 0;
    if (!complete) double_block();
    for (size_t index = 0; valid && index + 1U < blocks; ++index) {
        for (size_t byte = 0; byte < 16; ++byte) {
            block[byte] = state[byte] ^ input[index * 16U + byte];
        }
        valid = encrypt_block(block, state);
    }
    memset(block, 0, sizeof(block));
    if (valid) {
        const size_t final_length = complete ? 16U : input_length % 16U;
        if (final_length != 0) memcpy(block, input + (blocks - 1U) * 16U, final_length);
        if (!complete) block[final_length] = 0x80U;
        for (size_t byte = 0; byte < 16; ++byte) block[byte] ^= state[byte] ^ subkey[byte];
        valid = encrypt_block(block, output);
    }
#if defined(ARDUINO_ARCH_ESP32)
    mbedtls_aes_free(&context);
#else
    EVP_CIPHER_CTX_free(context);
#endif
    secureZero(subkey, sizeof(subkey));
    secureZero(state, sizeof(state));
    secureZero(block, sizeof(block));
    if (!valid) secureZero(output, 16);
    return valid ? CryptoStatus::Ok : CryptoStatus::HashFailure;
}

CryptoStatus CryptoProvider::aes128EcbEncrypt(
    const uint8_t key[kAes128KeyBytes],
    const uint8_t input[16],
    uint8_t output[16]
) {
    if (key == nullptr || input == nullptr || output == nullptr) {
        return CryptoStatus::InvalidArgument;
    }
#if defined(ARDUINO_ARCH_ESP32)
    mbedtls_aes_context context;
    mbedtls_aes_init(&context);
    int result = mbedtls_aes_setkey_enc(&context, key, 128);
    if (result == 0) {
        result = mbedtls_aes_crypt_ecb(
            &context, MBEDTLS_AES_ENCRYPT, input, output);
    }
    mbedtls_aes_free(&context);
    return result == 0 ? CryptoStatus::Ok : CryptoStatus::KeyFailure;
#else
    EVP_CIPHER_CTX *context = EVP_CIPHER_CTX_new();
    if (context == nullptr) return CryptoStatus::KeyFailure;
    int result = EVP_EncryptInit_ex(context, EVP_aes_128_ecb(), nullptr, key, nullptr);
    if (result == 1) result = EVP_CIPHER_CTX_set_padding(context, 0);
    int produced = 0;
    if (result == 1) result = EVP_EncryptUpdate(context, output, &produced, input, 16);
    int final_length = 0;
    if (result == 1) {
        result = EVP_EncryptFinal_ex(context, output + produced, &final_length);
    }
    EVP_CIPHER_CTX_free(context);
    return result == 1 && produced + final_length == 16
        ? CryptoStatus::Ok : CryptoStatus::KeyFailure;
#endif
}

CryptoStatus RANGELINK_CRYPTO_FAST_CODE CryptoProvider::aes128EcbDecrypt(
    const uint8_t key[kAes128KeyBytes],
    const uint8_t input[16],
    uint8_t output[16]
) {
    if (key == nullptr || input == nullptr || output == nullptr) {
        return CryptoStatus::InvalidArgument;
    }
#if defined(ARDUINO_ARCH_ESP32)
    mbedtls_aes_context context;
    mbedtls_aes_init(&context);
    int result = mbedtls_aes_setkey_dec(&context, key, 128);
    if (result == 0) {
        result = mbedtls_aes_crypt_ecb(
            &context, MBEDTLS_AES_DECRYPT, input, output);
    }
    mbedtls_aes_free(&context);
    return result == 0 ? CryptoStatus::Ok : CryptoStatus::KeyFailure;
#else
    EVP_CIPHER_CTX *context = EVP_CIPHER_CTX_new();
    if (context == nullptr) return CryptoStatus::KeyFailure;
    int result = EVP_DecryptInit_ex(context, EVP_aes_128_ecb(), nullptr, key, nullptr);
    if (result == 1) result = EVP_CIPHER_CTX_set_padding(context, 0);
    int produced = 0;
    if (result == 1) result = EVP_DecryptUpdate(context, output, &produced, input, 16);
    int final_length = 0;
    if (result == 1) {
        result = EVP_DecryptFinal_ex(context, output + produced, &final_length);
    }
    EVP_CIPHER_CTX_free(context);
    return result == 1 && produced + final_length == 16
        ? CryptoStatus::Ok : CryptoStatus::KeyFailure;
#endif
}

CryptoStatus CryptoProvider::aes128CcmEncrypt(
    const uint8_t key[kAes128KeyBytes],
    const uint8_t nonce[kCcmNonceBytes],
    const uint8_t *aad,
    size_t aad_length,
    const uint8_t *plaintext,
    size_t plaintext_length,
    uint8_t *ciphertext,
    uint8_t tag[kCcmTagBytes]
) {
    if (key == nullptr || nonce == nullptr || tag == nullptr ||
        (aad == nullptr && aad_length != 0) ||
        (plaintext == nullptr && plaintext_length != 0) ||
        (ciphertext == nullptr && plaintext_length != 0)) {
        return CryptoStatus::InvalidArgument;
    }
#if defined(ARDUINO_ARCH_ESP32)
    mbedtls_ccm_context context;
    mbedtls_ccm_init(&context);
    int result = mbedtls_ccm_setkey(&context, MBEDTLS_CIPHER_ID_AES, key, 128);
    if (result == 0) {
        result = mbedtls_ccm_encrypt_and_tag(
            &context,
            plaintext_length,
            nonce,
            kCcmNonceBytes,
            aad,
            aad_length,
            plaintext,
            ciphertext,
            tag,
            kCcmTagBytes
        );
    }
    mbedtls_ccm_free(&context);
    return result == 0 ? CryptoStatus::Ok : CryptoStatus::AuthenticationFailure;
#else
    EVP_CIPHER_CTX *context = EVP_CIPHER_CTX_new();
    if (context == nullptr) return CryptoStatus::KeyFailure;
    int result = EVP_EncryptInit_ex(context, EVP_aes_128_ccm(), nullptr, nullptr, nullptr);
    int produced = 0;
    if (result == 1) result = EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_CCM_SET_IVLEN, kCcmNonceBytes, nullptr);
    if (result == 1) result = EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_CCM_SET_TAG, kCcmTagBytes, nullptr);
    if (result == 1) result = EVP_EncryptInit_ex(context, nullptr, nullptr, key, nonce);
    if (result == 1) result = EVP_EncryptUpdate(context, nullptr, &produced, nullptr,
                                                static_cast<int>(plaintext_length));
    if (result == 1 && aad_length != 0) {
        result = EVP_EncryptUpdate(context, nullptr, &produced, aad, static_cast<int>(aad_length));
    }
    if (result == 1 && plaintext_length != 0) {
        result = EVP_EncryptUpdate(context, ciphertext, &produced, plaintext,
                                   static_cast<int>(plaintext_length));
    }
    if (result == 1) result = EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_CCM_GET_TAG, kCcmTagBytes, tag);
    EVP_CIPHER_CTX_free(context);
    return result == 1 ? CryptoStatus::Ok : CryptoStatus::AuthenticationFailure;
#endif
}

CryptoStatus RANGELINK_CRYPTO_FAST_CODE CryptoProvider::aes128CcmDecrypt(
    const uint8_t key[kAes128KeyBytes],
    const uint8_t nonce[kCcmNonceBytes],
    const uint8_t *aad,
    size_t aad_length,
    const uint8_t *ciphertext,
    size_t ciphertext_length,
    const uint8_t tag[kCcmTagBytes],
    uint8_t *plaintext
) {
    if (key == nullptr || nonce == nullptr || tag == nullptr ||
        (aad == nullptr && aad_length != 0) ||
        (ciphertext == nullptr && ciphertext_length != 0) ||
        (plaintext == nullptr && ciphertext_length != 0)) {
        return CryptoStatus::InvalidArgument;
    }
#if defined(ARDUINO_ARCH_ESP32)
    mbedtls_ccm_context context;
    mbedtls_ccm_init(&context);
    int result = mbedtls_ccm_setkey(&context, MBEDTLS_CIPHER_ID_AES, key, 128);
    if (result == 0) {
        result = mbedtls_ccm_auth_decrypt(
            &context,
            ciphertext_length,
            nonce,
            kCcmNonceBytes,
            aad,
            aad_length,
            ciphertext,
            plaintext,
            tag,
            kCcmTagBytes
        );
    }
    mbedtls_ccm_free(&context);
    if (result != 0 && plaintext != nullptr) secureZero(plaintext, ciphertext_length);
    return result == 0 ? CryptoStatus::Ok : CryptoStatus::AuthenticationFailure;
#else
    EVP_CIPHER_CTX *context = EVP_CIPHER_CTX_new();
    if (context == nullptr) return CryptoStatus::KeyFailure;
    int result = EVP_DecryptInit_ex(context, EVP_aes_128_ccm(), nullptr, nullptr, nullptr);
    int produced = 0;
    if (result == 1) result = EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_CCM_SET_IVLEN, kCcmNonceBytes, nullptr);
    if (result == 1) {
        result = EVP_CIPHER_CTX_ctrl(
            context,
            EVP_CTRL_CCM_SET_TAG,
            kCcmTagBytes,
            const_cast<uint8_t *>(tag)
        );
    }
    if (result == 1) result = EVP_DecryptInit_ex(context, nullptr, nullptr, key, nonce);
    if (result == 1) result = EVP_DecryptUpdate(context, nullptr, &produced, nullptr,
                                                static_cast<int>(ciphertext_length));
    if (result == 1 && aad_length != 0) {
        result = EVP_DecryptUpdate(context, nullptr, &produced, aad, static_cast<int>(aad_length));
    }
    if (result == 1 && ciphertext_length != 0) {
        result = EVP_DecryptUpdate(context, plaintext, &produced, ciphertext,
                                   static_cast<int>(ciphertext_length));
    }
    EVP_CIPHER_CTX_free(context);
    if (result != 1 && plaintext != nullptr) secureZero(plaintext, ciphertext_length);
    return result == 1 ? CryptoStatus::Ok : CryptoStatus::AuthenticationFailure;
#endif
}

CryptoStatus CryptoProvider::generateP256KeyPair(
    uint8_t private_key[kP256PrivateKeyBytes],
    uint8_t public_key[kP256PublicKeyBytes]
) {
    if (private_key == nullptr || public_key == nullptr) return CryptoStatus::InvalidArgument;
#if defined(ARDUINO_ARCH_ESP32)
    mbedtls_ecp_group group;
    mbedtls_mpi private_value;
    mbedtls_ecp_point public_value;
    mbedtls_ecp_group_init(&group);
    mbedtls_mpi_init(&private_value);
    mbedtls_ecp_point_init(&public_value);
    int result = mbedtls_ecp_group_load(&group, MBEDTLS_ECP_DP_SECP256R1);
    if (result == 0) {
        result = mbedtls_ecp_gen_keypair(
            &group,
            &private_value,
            &public_value,
            platformRandom,
            nullptr
        );
    }
    if (result == 0) result = mbedtls_mpi_write_binary(&private_value, private_key, 32);
    size_t public_length = 0;
    if (result == 0) {
        result = mbedtls_ecp_point_write_binary(
            &group,
            &public_value,
            MBEDTLS_ECP_PF_UNCOMPRESSED,
            &public_length,
            public_key,
            65
        );
    }
    mbedtls_ecp_point_free(&public_value);
    mbedtls_mpi_free(&private_value);
    mbedtls_ecp_group_free(&group);
    if (result != 0 || public_length != 65) {
        secureZero(private_key, 32);
        secureZero(public_key, 65);
        return CryptoStatus::KeyFailure;
    }
    return CryptoStatus::Ok;
#else
    EC_KEY *key = newP256Key();
    if (key == nullptr || EC_KEY_generate_key(key) != 1) {
        EC_KEY_free(key);
        return CryptoStatus::KeyFailure;
    }
    const BIGNUM *private_value = EC_KEY_get0_private_key(key);
    const EC_POINT *public_value = EC_KEY_get0_public_key(key);
    const EC_GROUP *group = EC_KEY_get0_group(key);
    const size_t public_length = EC_POINT_point2oct(
        group,
        public_value,
        POINT_CONVERSION_UNCOMPRESSED,
        public_key,
        65,
        nullptr
    );
    const bool ok = private_value != nullptr && BN_bn2binpad(private_value, private_key, 32) == 32 &&
        public_length == 65;
    EC_KEY_free(key);
    if (!ok) {
        secureZero(private_key, 32);
        secureZero(public_key, 65);
        return CryptoStatus::KeyFailure;
    }
    return CryptoStatus::Ok;
#endif
}

CryptoStatus CryptoProvider::p256Ecdh(
    const uint8_t private_key[kP256PrivateKeyBytes],
    const uint8_t peer_public_key[kP256PublicKeyBytes],
    uint8_t shared_secret[kSha256Bytes]
) {
    if (private_key == nullptr || peer_public_key == nullptr || shared_secret == nullptr) {
        return CryptoStatus::InvalidArgument;
    }
#if defined(ARDUINO_ARCH_ESP32)
    mbedtls_ecp_group group;
    mbedtls_mpi private_value;
    mbedtls_mpi shared;
    mbedtls_ecp_point peer;
    mbedtls_ecp_group_init(&group);
    mbedtls_mpi_init(&private_value);
    mbedtls_mpi_init(&shared);
    mbedtls_ecp_point_init(&peer);
    int result = mbedtls_ecp_group_load(&group, MBEDTLS_ECP_DP_SECP256R1);
    if (result == 0) result = mbedtls_mpi_read_binary(&private_value, private_key, 32);
    if (result == 0 && (mbedtls_mpi_cmp_int(&private_value, 1) < 0 ||
                        mbedtls_mpi_cmp_mpi(&private_value, &group.N) >= 0)) {
        result = -1;
    }
    if (result == 0 && !loadP256Public(group, peer, peer_public_key)) result = -1;
    if (result == 0) {
        result = mbedtls_ecdh_compute_shared(
            &group,
            &shared,
            &peer,
            &private_value,
            platformRandom,
            nullptr
        );
    }
    if (result == 0) result = mbedtls_mpi_write_binary(&shared, shared_secret, 32);
    mbedtls_ecp_point_free(&peer);
    mbedtls_mpi_free(&shared);
    mbedtls_mpi_free(&private_value);
    mbedtls_ecp_group_free(&group);
    if (result != 0) {
        secureZero(shared_secret, 32);
        return CryptoStatus::InvalidPublicKey;
    }
    return CryptoStatus::Ok;
#else
    EC_KEY *private_context = newP256Key();
    EC_KEY *peer_context = newP256Key();
    if (private_context == nullptr || peer_context == nullptr ||
        !loadHostPrivate(private_context, private_key) ||
        !loadHostPublic(peer_context, peer_public_key)) {
        EC_KEY_free(peer_context);
        EC_KEY_free(private_context);
        return CryptoStatus::InvalidPublicKey;
    }
    const int length = ECDH_compute_key(
        shared_secret,
        32,
        EC_KEY_get0_public_key(peer_context),
        private_context,
        nullptr
    );
    EC_KEY_free(peer_context);
    EC_KEY_free(private_context);
    if (length != 32) {
        secureZero(shared_secret, 32);
        return CryptoStatus::KeyFailure;
    }
    return CryptoStatus::Ok;
#endif
}

CryptoStatus CryptoProvider::p256SignRawLowS(
    const uint8_t private_key[kP256PrivateKeyBytes],
    const ByteSpan *preimage,
    size_t preimage_count,
    uint8_t signature[kP256RawSignatureBytes]
) {
    if (private_key == nullptr || signature == nullptr || !spansValid(preimage, preimage_count)) {
        return CryptoStatus::InvalidArgument;
    }
    uint8_t digest[32] = {};
    CryptoStatus status = sha256(preimage, preimage_count, digest);
    if (status != CryptoStatus::Ok) return status;
#if defined(ARDUINO_ARCH_ESP32)
    mbedtls_ecp_group group;
    mbedtls_mpi private_value;
    mbedtls_mpi r;
    mbedtls_mpi s;
    mbedtls_mpi half_order;
    mbedtls_ecp_group_init(&group);
    mbedtls_mpi_init(&private_value);
    mbedtls_mpi_init(&r);
    mbedtls_mpi_init(&s);
    mbedtls_mpi_init(&half_order);
    int result = mbedtls_ecp_group_load(&group, MBEDTLS_ECP_DP_SECP256R1);
    if (result == 0) result = mbedtls_mpi_read_binary(&private_value, private_key, 32);
    if (result == 0) {
        result = mbedtls_ecdsa_sign(
            &group,
            &r,
            &s,
            &private_value,
            digest,
            sizeof(digest),
            platformRandom,
            nullptr
        );
    }
    if (result == 0) result = mbedtls_mpi_copy(&half_order, &group.N);
    if (result == 0) result = mbedtls_mpi_shift_r(&half_order, 1);
    if (result == 0 && mbedtls_mpi_cmp_mpi(&s, &half_order) > 0) {
        result = mbedtls_mpi_sub_mpi(&s, &group.N, &s);
    }
    if (result == 0) result = mbedtls_mpi_write_binary(&r, signature, 32);
    if (result == 0) result = mbedtls_mpi_write_binary(&s, signature + 32, 32);
    mbedtls_mpi_free(&half_order);
    mbedtls_mpi_free(&s);
    mbedtls_mpi_free(&r);
    mbedtls_mpi_free(&private_value);
    mbedtls_ecp_group_free(&group);
    secureZero(digest, sizeof(digest));
    if (result != 0) {
        secureZero(signature, 64);
        return CryptoStatus::KeyFailure;
    }
    return CryptoStatus::Ok;
#else
    EC_KEY *key = newP256Key();
    if (key == nullptr || !loadHostPrivate(key, private_key)) {
        EC_KEY_free(key);
        secureZero(digest, sizeof(digest));
        return CryptoStatus::KeyFailure;
    }
    ECDSA_SIG *host_signature = ECDSA_do_sign(digest, sizeof(digest), key);
    if (host_signature == nullptr) {
        EC_KEY_free(key);
        secureZero(digest, sizeof(digest));
        return CryptoStatus::KeyFailure;
    }
    const BIGNUM *r = nullptr;
    const BIGNUM *original_s = nullptr;
    ECDSA_SIG_get0(host_signature, &r, &original_s);
    BIGNUM *canonical_s = BN_dup(original_s);
    BIGNUM *order = BN_new();
    BIGNUM *half = BN_new();
    BN_CTX *context = BN_CTX_new();
    const EC_GROUP *group = EC_KEY_get0_group(key);
    bool ok = canonical_s != nullptr && order != nullptr && half != nullptr && context != nullptr &&
        EC_GROUP_get_order(group, order, context) == 1 && BN_rshift1(half, order) == 1;
    if (ok && BN_cmp(canonical_s, half) > 0) ok = BN_sub(canonical_s, order, canonical_s) == 1;
    if (ok) {
        ok = BN_bn2binpad(r, signature, 32) == 32 &&
             BN_bn2binpad(canonical_s, signature + 32, 32) == 32;
    }
    BN_CTX_free(context);
    BN_free(half);
    BN_free(order);
    BN_clear_free(canonical_s);
    ECDSA_SIG_free(host_signature);
    EC_KEY_free(key);
    secureZero(digest, sizeof(digest));
    if (!ok) {
        secureZero(signature, 64);
        return CryptoStatus::KeyFailure;
    }
    return CryptoStatus::Ok;
#endif
}

CryptoStatus CryptoProvider::p256SignDerKeyRawLowS(
    const uint8_t *private_key_der, size_t private_key_length,
    const ByteSpan *preimage, size_t preimage_count,
    uint8_t signature[kP256RawSignatureBytes]
) {
    if (signature == nullptr) return CryptoStatus::InvalidArgument;
    secureZero(signature, kP256RawSignatureBytes);
    if (private_key_der == nullptr || private_key_length == 0 ||
        private_key_length > 512 || !spansValid(preimage, preimage_count)) {
        return CryptoStatus::InvalidArgument;
    }
    uint8_t raw[32] = {};
    bool ok = false;
#if defined(ARDUINO_ARCH_ESP32)
    mbedtls_pk_context key;
    mbedtls_pk_init(&key);
#if MBEDTLS_VERSION_NUMBER >= 0x03000000
    const int parsed = mbedtls_pk_parse_key(&key, private_key_der,
        private_key_length, nullptr, 0, platformRandom, nullptr);
#else
    const int parsed = mbedtls_pk_parse_key(&key, private_key_der,
        private_key_length, nullptr, 0);
#endif
    if (parsed == 0 && mbedtls_pk_can_do(&key, MBEDTLS_PK_ECKEY)) {
        const mbedtls_ecp_keypair *ec = mbedtls_pk_ec(key);
#if MBEDTLS_VERSION_NUMBER >= 0x03060000
        size_t raw_length = 0;
        ok = ec != nullptr && mbedtls_ecp_keypair_get_group_id(ec) == MBEDTLS_ECP_DP_SECP256R1 &&
            mbedtls_ecp_write_key_ext(ec, &raw_length, raw, sizeof(raw)) == 0 &&
            raw_length == sizeof(raw);
#elif MBEDTLS_VERSION_NUMBER >= 0x03000000
        ok = ec != nullptr && ec->MBEDTLS_PRIVATE(grp).id == MBEDTLS_ECP_DP_SECP256R1 &&
            mbedtls_mpi_write_binary(&ec->MBEDTLS_PRIVATE(d), raw, sizeof(raw)) == 0;
#else
        ok = ec != nullptr && ec->grp.id == MBEDTLS_ECP_DP_SECP256R1 &&
            mbedtls_mpi_write_binary(&ec->d, raw, sizeof(raw)) == 0;
#endif
    }
    mbedtls_pk_free(&key);
#else
    const unsigned char *cursor = private_key_der;
    EVP_PKEY *key = d2i_AutoPrivateKey(nullptr, &cursor, private_key_length);
    EC_KEY *ec = key != nullptr ? EVP_PKEY_get1_EC_KEY(key) : nullptr;
    if (ec != nullptr && cursor == private_key_der + private_key_length &&
        EC_GROUP_get_curve_name(EC_KEY_get0_group(ec)) == NID_X9_62_prime256v1) {
        const BIGNUM *value = EC_KEY_get0_private_key(ec);
        ok = value != nullptr && BN_bn2binpad(value, raw, sizeof(raw)) == sizeof(raw);
    }
    EC_KEY_free(ec);
    EVP_PKEY_free(key);
#endif
    const CryptoStatus status = ok ? p256SignRawLowS(raw, preimage, preimage_count, signature)
                                  : CryptoStatus::KeyFailure;
    secureZero(raw, sizeof(raw));
    return status;
}

CryptoStatus CryptoProvider::p256VerifyRawLowS(
    const uint8_t public_key[kP256PublicKeyBytes],
    const ByteSpan *preimage,
    size_t preimage_count,
    const uint8_t signature[kP256RawSignatureBytes]
) {
    if (public_key == nullptr || signature == nullptr || !spansValid(preimage, preimage_count)) {
        return CryptoStatus::InvalidArgument;
    }
    uint8_t digest[32] = {};
    CryptoStatus status = sha256(preimage, preimage_count, digest);
    if (status != CryptoStatus::Ok) return status;
#if defined(ARDUINO_ARCH_ESP32)
    mbedtls_ecp_group group;
    mbedtls_ecp_point public_value;
    mbedtls_mpi r;
    mbedtls_mpi s;
    mbedtls_mpi half_order;
    mbedtls_ecp_group_init(&group);
    mbedtls_ecp_point_init(&public_value);
    mbedtls_mpi_init(&r);
    mbedtls_mpi_init(&s);
    mbedtls_mpi_init(&half_order);
    int result = mbedtls_ecp_group_load(&group, MBEDTLS_ECP_DP_SECP256R1);
    if (result == 0 && !loadP256Public(group, public_value, public_key)) result = -1;
    if (result == 0) result = mbedtls_mpi_read_binary(&r, signature, 32);
    if (result == 0) result = mbedtls_mpi_read_binary(&s, signature + 32, 32);
    if (result == 0) result = mbedtls_mpi_copy(&half_order, &group.N);
    if (result == 0) result = mbedtls_mpi_shift_r(&half_order, 1);
    if (result == 0 && (mbedtls_mpi_cmp_int(&r, 1) < 0 ||
                        mbedtls_mpi_cmp_int(&s, 1) < 0 ||
                        mbedtls_mpi_cmp_mpi(&r, &group.N) >= 0 ||
                        mbedtls_mpi_cmp_mpi(&s, &half_order) > 0)) {
        result = -1;
    }
    if (result == 0) {
        result = mbedtls_ecdsa_verify(&group, digest, sizeof(digest), &public_value, &r, &s);
    }
    mbedtls_mpi_free(&half_order);
    mbedtls_mpi_free(&s);
    mbedtls_mpi_free(&r);
    mbedtls_ecp_point_free(&public_value);
    mbedtls_ecp_group_free(&group);
    secureZero(digest, sizeof(digest));
    return result == 0 ? CryptoStatus::Ok : CryptoStatus::InvalidSignature;
#else
    EC_KEY *key = newP256Key();
    if (key == nullptr || !loadHostPublic(key, public_key)) {
        EC_KEY_free(key);
        secureZero(digest, sizeof(digest));
        return CryptoStatus::InvalidPublicKey;
    }
    BIGNUM *r = BN_bin2bn(signature, 32, nullptr);
    BIGNUM *s = BN_bin2bn(signature + 32, 32, nullptr);
    const bool low_s = r != nullptr && s != nullptr &&
        hostSignatureIsLowS(EC_KEY_get0_group(key), s);
    ECDSA_SIG *host_signature = ECDSA_SIG_new();
    bool signature_owned = host_signature != nullptr && low_s &&
        ECDSA_SIG_set0(host_signature, r, s) == 1;
    if (signature_owned) {
        r = nullptr;
        s = nullptr;
    }
    const int verified = signature_owned
        ? ECDSA_do_verify(digest, sizeof(digest), host_signature, key)
        : 0;
    BN_free(s);
    BN_free(r);
    ECDSA_SIG_free(host_signature);
    EC_KEY_free(key);
    secureZero(digest, sizeof(digest));
    return verified == 1 ? CryptoStatus::Ok : CryptoStatus::InvalidSignature;
#endif
}

} // namespace production
} // namespace rangelink
