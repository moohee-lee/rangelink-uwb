#if !defined(RANGELINK_FACTORY_PROVISIONING_TOOL)
#error "factory_migration_seed_tool must never be compiled into firmware"
#endif

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <map>
#include <string>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/factory_migration_seed.h"
#include "rangelink_production/persistent_state.h"

namespace {

using rangelink::production::CryptoProvider;
using rangelink::production::FactoryMigrationSeedInput;
using rangelink::production::FactoryMigrationSeedOutput;
using rangelink::production::FactoryMigrationSeedStatus;
using rangelink::production::buildFactoryMigrationSeed;
using rangelink::production::clearFactoryMigrationSeedOutput;
using rangelink::production::kLegacyPersistentV4EncodedBytes;

constexpr char kUsage[] =
    "Usage: factory_migration_seed_tool "
    "--state-a FILE --signed-compatibility-app FILE "
    "--board-id FILE --board-epoch UINT64 "
    "--installed-software-version UINT64 --source-secure-version UINT32 "
    "--hardware-secure-floor UINT32 "
    "--factory-release-binding-sha256 FILE --output-directory DIR\n";

constexpr char kRootAName[] = "migration-authority-root-a.bin";
constexpr char kCommitAName[] = "migration-authority-commit-a.bin";
constexpr char kCommitBName[] = "migration-authority-commit-b.bin";
constexpr char kLifecycleAName[] = "migration-lifecycle-a.bin";
constexpr char kLifecycleBName[] = "migration-lifecycle-b.bin";

class SensitiveGuard final {
public:
    SensitiveGuard(
        uint8_t *state,
        size_t state_capacity,
        FactoryMigrationSeedOutput &output
    ) : state_(state), state_capacity_(state_capacity), output_(output) {}

    ~SensitiveGuard() {
        CryptoProvider::secureZero(state_, state_capacity_);
        clearFactoryMigrationSeedOutput(output_);
    }

private:
    uint8_t *state_;
    size_t state_capacity_;
    FactoryMigrationSeedOutput &output_;
};

int fail(const char *message) {
    std::fprintf(stderr, "factory_migration_seed_tool: %s\n", message);
    return 2;
}

bool parseArguments(
    int argc,
    char **argv,
    std::map<std::string, std::string> &output
) {
    if (argc < 2 || (argc % 2) == 0) return false;
    for (int index = 1; index < argc; index += 2) {
        const std::string key(argv[index]);
        if (key.rfind("--", 0) != 0 || key.size() <= 2U ||
            output.find(key) != output.end()) {
            return false;
        }
        output.emplace(key, argv[index + 1]);
    }
    static const char *required[] = {
        "--state-a",
        "--signed-compatibility-app",
        "--board-id",
        "--board-epoch",
        "--installed-software-version",
        "--source-secure-version",
        "--hardware-secure-floor",
        "--factory-release-binding-sha256",
        "--output-directory",
    };
    if (output.size() != sizeof(required) / sizeof(required[0])) return false;
    for (const char *key : required) {
        if (output.find(key) == output.end()) return false;
    }
    return true;
}

class ReadOnlyFileSnapshot final {
public:
    ReadOnlyFileSnapshot() : descriptor_(-1), data_(nullptr), length_(0) {}
    ~ReadOnlyFileSnapshot() {
        if (data_ != nullptr) {
            (void)munmap(const_cast<uint8_t *>(data_), length_);
        }
        if (descriptor_ >= 0) (void)close(descriptor_);
    }

    bool openExactSignedApp(const std::string &path) {
        descriptor_ = open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        if (descriptor_ < 0) return false;
        struct stat status {};
        if (fstat(descriptor_, &status) != 0 || !S_ISREG(status.st_mode) ||
            status.st_uid != geteuid() || (status.st_mode & 0022) != 0 ||
            status.st_size <= 0 ||
            static_cast<uint64_t>(status.st_size) >
                rangelink::production::kMigrationOperationalPartitionBytes) {
            return false;
        }
        length_ = static_cast<size_t>(status.st_size);
        void *mapped = mmap(
            nullptr, length_, PROT_READ, MAP_PRIVATE, descriptor_, 0);
        if (mapped == MAP_FAILED) {
            length_ = 0;
            return false;
        }
        data_ = static_cast<const uint8_t *>(mapped);
        return true;
    }

    const uint8_t *data() const { return data_; }
    size_t length() const { return length_; }

private:
    int descriptor_;
    const uint8_t *data_;
    size_t length_;
};

bool parseNonzeroUint64(const std::string &text, uint64_t &output) {
    output = 0;
    if (text.empty() || text[0] == '-' || text[0] == '+') return false;
    errno = 0;
    char *end = nullptr;
    const unsigned long long value = std::strtoull(text.c_str(), &end, 10);
    if (errno != 0 || end == nullptr || *end != '\0' || value == 0U) {
        return false;
    }
    output = static_cast<uint64_t>(value);
    return true;
}

bool readExactRegular(
    const std::string &path,
    uint8_t *output,
    size_t exact_length
) {
    if (output == nullptr || exact_length == 0U) return false;
    const int descriptor = open(
        path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (descriptor < 0) return false;
    struct stat status {};
    bool ok = fstat(descriptor, &status) == 0 && S_ISREG(status.st_mode) &&
        status.st_uid == geteuid() && (status.st_mode & 0022) == 0 &&
        status.st_size >= 0 &&
        static_cast<uint64_t>(status.st_size) == exact_length;
    size_t cursor = 0;
    while (ok && cursor < exact_length) {
        const ssize_t count = read(
            descriptor, output + cursor, exact_length - cursor);
        if (count <= 0) {
            ok = false;
            break;
        }
        cursor += static_cast<size_t>(count);
    }
    if (close(descriptor) != 0) ok = false;
    if (!ok) CryptoProvider::secureZero(output, exact_length);
    return ok;
}

bool writeExclusiveAt(
    int directory,
    const char *name,
    const uint8_t *data,
    size_t length
) {
    if (directory < 0 || name == nullptr || data == nullptr || length == 0U) {
        return false;
    }
    const int descriptor = openat(
        directory, name,
        O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW,
        0600);
    if (descriptor < 0) return false;
    size_t cursor = 0;
    bool ok = true;
    while (cursor < length) {
        const ssize_t count = write(descriptor, data + cursor,
                                    length - cursor);
        if (count <= 0) {
            ok = false;
            break;
        }
        cursor += static_cast<size_t>(count);
    }
    if (ok && fsync(descriptor) != 0) ok = false;
    if (close(descriptor) != 0) ok = false;
    if (!ok) unlinkat(directory, name, 0);
    return ok;
}

void removeOutputs(int directory) {
    static const char *names[] = {
        kRootAName, kCommitAName, kCommitBName,
        kLifecycleAName, kLifecycleBName,
    };
    for (const char *name : names) (void)unlinkat(directory, name, 0);
}

} // namespace

int main(int argc, char **argv) {
    std::map<std::string, std::string> arguments;
    if (!parseArguments(argc, argv, arguments)) {
        std::fputs(kUsage, stderr);
        return 2;
    }

    uint64_t board_epoch = 0;
    uint64_t installed_version = 0;
    uint64_t secure_version = 0;
    uint64_t hardware_floor = 0;
    if (!parseNonzeroUint64(arguments["--board-epoch"], board_epoch) ||
        !parseNonzeroUint64(arguments["--installed-software-version"],
                            installed_version) ||
        !parseNonzeroUint64(arguments["--source-secure-version"],
                            secure_version) ||
        !parseNonzeroUint64(arguments["--hardware-secure-floor"],
                            hardware_floor) ||
        secure_version > UINT32_MAX || hardware_floor > UINT32_MAX) {
        return fail("invalid nonzero epoch or version");
    }

    uint8_t state_image[kLegacyPersistentV4EncodedBytes] = {};
    uint8_t board_id[16] = {};
    uint8_t binding_sha256[32] = {};
    ReadOnlyFileSnapshot signed_app;
    FactoryMigrationSeedOutput output = {};
    SensitiveGuard guard(state_image, sizeof(state_image), output);
    if (!signed_app.openExactSignedApp(
            arguments["--signed-compatibility-app"]) ||
        !readExactRegular(arguments["--state-a"], state_image,
                          sizeof(state_image)) ||
        !readExactRegular(arguments["--board-id"], board_id,
                          sizeof(board_id)) ||
        !readExactRegular(arguments["--factory-release-binding-sha256"],
                          binding_sha256, sizeof(binding_sha256))) {
        CryptoProvider::secureZero(board_id, sizeof(board_id));
        CryptoProvider::secureZero(binding_sha256, sizeof(binding_sha256));
        return fail("input is missing, mutable, symlinked, or wrong-sized");
    }

    FactoryMigrationSeedInput input = {};
    input.persistent_v4_image = state_image;
    input.persistent_v4_length = sizeof(state_image);
    input.signed_compatibility_image = signed_app.data();
    input.signed_compatibility_image_length = signed_app.length();
    memcpy(input.expected_board_id, board_id, sizeof(input.expected_board_id));
    input.expected_board_epoch = board_epoch;
    input.expected_installed_software_version = installed_version;
    input.source_image_secure_version = static_cast<uint32_t>(secure_version);
    input.observed_hardware_secure_floor =
        static_cast<uint32_t>(hardware_floor);
    memcpy(input.factory_release_binding_sha256, binding_sha256,
           sizeof(input.factory_release_binding_sha256));
    CryptoProvider::secureZero(board_id, sizeof(board_id));
    CryptoProvider::secureZero(binding_sha256, sizeof(binding_sha256));

    const FactoryMigrationSeedStatus status =
        buildFactoryMigrationSeed(input, output);
    CryptoProvider::secureZero(&input, sizeof(input));
    if (status != FactoryMigrationSeedStatus::Ok) {
        return fail("factory seed contract validation or encoding failed");
    }

    const int directory = open(
        arguments["--output-directory"].c_str(),
        O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_DIRECTORY);
    if (directory < 0) return fail("output directory is unavailable");
    struct stat directory_status {};
    bool ok = fstat(directory, &directory_status) == 0 &&
        S_ISDIR(directory_status.st_mode) &&
        directory_status.st_uid == geteuid() &&
        (directory_status.st_mode & 0077) == 0;
    if (ok) {
        ok = writeExclusiveAt(directory, kRootAName,
                              output.authority_root_a,
                              output.authority_root_a_length) &&
            writeExclusiveAt(directory, kCommitAName,
                             output.authority_commit_a,
                             output.authority_commit_a_length) &&
            writeExclusiveAt(directory, kCommitBName,
                             output.authority_commit_b,
                             output.authority_commit_b_length) &&
            writeExclusiveAt(directory, kLifecycleAName,
                             output.lifecycle_a,
                             output.lifecycle_a_length) &&
            writeExclusiveAt(directory, kLifecycleBName,
                             output.lifecycle_b,
                             output.lifecycle_b_length);
    }
    if (ok && fsync(directory) != 0) ok = false;
    if (!ok) removeOutputs(directory);
    const bool closed = close(directory) == 0;
    ok = ok && closed;
    if (!ok) return fail("exclusive output write or readback boundary failed");

    std::printf(
        "factory_migration_seed_tool: PASS "
        "(root_a=%zu root_b=absent commit_a=%zu commit_b=%zu "
        "life_a=%zu life_b=%zu)\n",
        output.authority_root_a_length,
        output.authority_commit_a_length,
        output.authority_commit_b_length,
        output.lifecycle_a_length,
        output.lifecycle_b_length);
    return 0;
}
