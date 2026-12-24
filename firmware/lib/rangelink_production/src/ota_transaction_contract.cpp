#include "rangelink_production/ota_transaction_contract.h"

#include <string.h>

#include "rangelink_production/byte_order.h"
#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/migration_authority.h"
#include "rangelink_production/ota_reconciliation.h"

namespace rangelink {
namespace production {
namespace {

constexpr uint8_t kContractMagic[4] = {'R', 'L', 'T', 'C'};
constexpr uint8_t kDigestDomain[] =
    "RangeLink-v2/ota-transaction-contract-v2";

class ScopedWorkspaceWipe {
public:
    ScopedWorkspaceWipe(uint8_t *workspace, size_t capacity)
        : workspace_(workspace), length_(workspace == nullptr ? 0U
              : (capacity < kPersistentImageMaximumBytes
                    ? capacity : kPersistentImageMaximumBytes)) {}
    ~ScopedWorkspaceWipe() {
        if (workspace_ != nullptr && length_ != 0) {
            CryptoProvider::secureZero(workspace_, length_);
        }
    }
private:
    uint8_t *workspace_;
    size_t length_;
};

bool bytesAreZero(const uint8_t *bytes, size_t length) {
    uint8_t aggregate = 0;
    for (size_t index = 0; index < length; ++index) {
        aggregate = static_cast<uint8_t>(aggregate | bytes[index]);
    }
    return aggregate == 0;
}

bool imageRoleValid(OtaImageRole role) {
    return role == OtaImageRole::LegacyOperational ||
        role == OtaImageRole::CompatibilityOperational ||
        role == OtaImageRole::V5RescueMigrator ||
        role == OtaImageRole::V5Operational;
}

bool transactionKindValid(OtaTransactionKind kind) {
    return kind == OtaTransactionKind::OperationalUpdate ||
        kind == OtaTransactionKind::CompatibilityUpdate ||
        kind == OtaTransactionKind::RescueValidation ||
        kind == OtaTransactionKind::EnterParkedRescueForMaintenance ||
        kind == OtaTransactionKind::RescueToOperational;
}

bool receiptLinkIsZero(const OtaReceiptLink &link) {
    return link.journal_generation == 0 &&
        link.phase == OtaJournalPhase::None &&
        link.transaction_kind == OtaTransactionKind::Unknown &&
        bytesAreZero(link.transaction_digest,
                     sizeof(link.transaction_digest));
}

bool receiptLinkValid(
    const OtaReceiptLink &link,
    OtaJournalPhase phase,
    OtaTransactionKind kind
) {
    return link.journal_generation != 0 && link.phase == phase &&
        link.transaction_kind == kind &&
        !bytesAreZero(link.transaction_digest,
                      sizeof(link.transaction_digest));
}

bool transactionRolesValid(const OtaTransactionContractInput &input) {
    switch (input.kind) {
        case OtaTransactionKind::OperationalUpdate:
            return input.source.role == OtaImageRole::V5Operational &&
                input.target.role == OtaImageRole::V5Operational;
        case OtaTransactionKind::CompatibilityUpdate:
            return input.source.role ==
                    OtaImageRole::CompatibilityOperational &&
                input.target.role == OtaImageRole::CompatibilityOperational;
        case OtaTransactionKind::RescueValidation:
        case OtaTransactionKind::EnterParkedRescueForMaintenance:
            return input.source.role ==
                    OtaImageRole::CompatibilityOperational &&
                input.target.role == OtaImageRole::V5RescueMigrator;
        case OtaTransactionKind::RescueToOperational:
            return input.source.role == OtaImageRole::V5RescueMigrator &&
                input.target.role == OtaImageRole::V5Operational;
        case OtaTransactionKind::Unknown:
            return false;
    }
    return false;
}

bool transactionReceiptLinkValid(const OtaTransactionContractInput &input) {
    if (input.kind ==
            OtaTransactionKind::EnterParkedRescueForMaintenance) {
        return receiptLinkValid(
            input.predecessor_receipt, OtaJournalPhase::RescueParked,
            OtaTransactionKind::RescueValidation);
    }
    if (input.kind == OtaTransactionKind::RescueToOperational) {
        return receiptLinkValid(
                   input.predecessor_receipt,
                   OtaJournalPhase::RescueMaintenance,
                   OtaTransactionKind::EnterParkedRescueForMaintenance) ||
            receiptLinkValid(
                   input.predecessor_receipt,
                   OtaJournalPhase::RescueRecoveryMaintenance,
                   OtaTransactionKind::RescueToOperational) ||
            receiptLinkValid(
                   input.predecessor_receipt,
                   OtaJournalPhase::RescueReturnRecoveryMaintenance,
                   OtaTransactionKind::RescueValidation);
    }
    return receiptLinkIsZero(input.predecessor_receipt);
}

OtaTransactionContractStatus validateImage(const OtaImageContract &image) {
    if (!isCanonicalOtaPartition(image.partition)) {
        return OtaTransactionContractStatus::InvalidPartition;
    }
    if (bytesAreZero(image.product_id, sizeof(image.product_id)) ||
        !imageRoleValid(image.role) || image.image_size == 0 ||
        image.image_size > image.partition.size ||
        image.verified_image_length != image.image_size ||
        image.software_version == 0 || image.secure_version == 0 ||
        bytesAreZero(image.image_digest, sizeof(image.image_digest))) {
        return OtaTransactionContractStatus::InvalidImage;
    }
    if (image.role == OtaImageRole::LegacyOperational) {
        return image.reader_abi == 0 && image.writer_schema == 0 &&
            image.readable_schema_mask == 0 && image.journal_abi == 0 &&
            image.authority_abi == 0 && image.feature_mask == 0
            ? OtaTransactionContractStatus::Ok
            : OtaTransactionContractStatus::InvalidCapability;
    }
    return otaImageRoleContractValid(
            image.role, image.reader_abi, image.writer_schema,
            image.readable_schema_mask, image.journal_abi,
            image.authority_abi, image.feature_mask)
        ? OtaTransactionContractStatus::Ok
        : OtaTransactionContractStatus::InvalidCapability;
}

void bindImageCapability(
    const OtaImageContract &image,
    OtaImageCapabilityBinding &binding
) {
    memset(&binding, 0, sizeof(binding));
    memcpy(binding.product_id, image.product_id, sizeof(binding.product_id));
    binding.role = image.role;
    binding.reader_abi = image.reader_abi;
    binding.writer_schema = image.writer_schema;
    binding.readable_schema_mask = image.readable_schema_mask;
    binding.journal_abi = image.journal_abi;
    binding.authority_abi = image.authority_abi;
    binding.feature_mask = image.feature_mask;
    binding.verified_image_length = image.verified_image_length;
}

void encodeImage(const OtaImageContract &image, uint8_t *output) {
    memcpy(output, image.product_id, sizeof(image.product_id));
    output[16] = static_cast<uint8_t>(image.role);
    output[17] = static_cast<uint8_t>(image.partition.slot);
    writeBe16(output + 18, image.reader_abi);
    writeBe16(output + 20, image.writer_schema);
    writeBe32(output + 22, image.readable_schema_mask);
    writeBe16(output + 26, image.journal_abi);
    writeBe16(output + 28, image.authority_abi);
    writeBe32(output + 30, image.feature_mask);
    writeBe32(output + 34, image.partition.address);
    writeBe32(output + 38, image.partition.size);
    writeBe32(output + 42, image.image_size);
    writeBe32(output + 46, image.verified_image_length);
    writeBe64(output + 50, image.software_version);
    writeBe32(output + 58, image.secure_version);
    memcpy(output + 62, image.image_digest, sizeof(image.image_digest));
    // Two reserved bytes make each image contract exactly 96 bytes.
    output[94] = 0;
    output[95] = 0;
}

bool imageMatchesManifest(
    const OtaImageContract &image,
    const OtaManifestV2 &manifest
) {
    OtaImageContract from_manifest = {};
    if (makeOtaImageContract(manifest, from_manifest) !=
            OtaTransactionContractStatus::Ok ||
        validateImage(image) != OtaTransactionContractStatus::Ok) {
        return false;
    }
    uint8_t expected[96] = {};
    uint8_t observed[96] = {};
    encodeImage(from_manifest, expected);
    encodeImage(image, observed);
    const bool equal = CryptoProvider::constantTimeEqual(
        expected, observed, sizeof(expected));
    CryptoProvider::secureZero(expected, sizeof(expected));
    CryptoProvider::secureZero(observed, sizeof(observed));
    return equal;
}

OtaTransactionContractStatus evidenceMatchesV2Manifest(
    const VerifiedOtaManifestEvidence &evidence,
    const OtaManifestV2 &manifest
) {
    if (!evidence.valid() ||
        evidence.schema() != kOtaManifestSchemaVersionV2) {
        return OtaTransactionContractStatus::SignedDigestMismatch;
    }
    uint8_t encoded[kOtaManifestV2Bytes] = {};
    if (encodeOtaManifestV2(manifest, encoded) != OtaStatus::Ok) {
        return OtaTransactionContractStatus::InvalidImage;
    }
    uint8_t digest[32] = {};
    const ByteSpan span = {encoded, sizeof(encoded)};
    const CryptoStatus hashed = CryptoProvider::sha256(&span, 1, digest);
    const bool equal = hashed == CryptoStatus::Ok &&
        CryptoProvider::constantTimeEqual(
        digest, evidence.digest(), sizeof(digest));
    CryptoProvider::secureZero(encoded, sizeof(encoded));
    CryptoProvider::secureZero(digest, sizeof(digest));
    return equal ? OtaTransactionContractStatus::Ok
        : hashed == CryptoStatus::ResourceLimit
            ? OtaTransactionContractStatus::ResourceLimit
            : OtaTransactionContractStatus::SignedDigestMismatch;
}

OtaTransactionContractStatus evidenceMatchesV1Manifest(
    const VerifiedOtaManifestEvidence &evidence,
    const OtaManifest &manifest
) {
    if (!evidence.valid() ||
        evidence.schema() != kOtaManifestSchemaVersionV1) {
        return OtaTransactionContractStatus::SignedDigestMismatch;
    }
    uint8_t encoded[kOtaManifestV1Bytes] = {};
    if (encodeOtaManifest(manifest, encoded) != OtaStatus::Ok) {
        return OtaTransactionContractStatus::InvalidImage;
    }
    uint8_t digest[32] = {};
    const ByteSpan span = {encoded, sizeof(encoded)};
    const CryptoStatus hashed = CryptoProvider::sha256(&span, 1, digest);
    const bool equal = hashed == CryptoStatus::Ok &&
        CryptoProvider::constantTimeEqual(
        digest, evidence.digest(), sizeof(digest));
    CryptoProvider::secureZero(encoded, sizeof(encoded));
    CryptoProvider::secureZero(digest, sizeof(digest));
    return equal ? OtaTransactionContractStatus::Ok
        : hashed == CryptoStatus::ResourceLimit
            ? OtaTransactionContractStatus::ResourceLimit
            : OtaTransactionContractStatus::SignedDigestMismatch;
}

} // namespace

AcceptedParkedRescueContinuationPermit::
AcceptedParkedRescueContinuationPermit()
    : valid_(false), issuer_(nullptr), issuer_serial_(0),
      authority_observation_serial_(0), evidence_verifier_(nullptr),
      lifecycle_verifier_(nullptr), journal_issuer_(nullptr),
      journal_store_(nullptr), journal_observation_serial_(0),
      none_generation_(0), workspace_(nullptr), workspace_capacity_(0),
      parked_receipt_{} {}

AcceptedParkedRescueContinuationPermit::
~AcceptedParkedRescueContinuationPermit() {
    clear();
}

bool AcceptedParkedRescueContinuationPermit::valid() const {
    return valid_;
}

void AcceptedParkedRescueContinuationPermit::clear() {
    valid_ = false;
    issuer_ = nullptr;
    issuer_serial_ = 0;
    authority_observation_serial_ = 0;
    evidence_verifier_ = nullptr;
    lifecycle_verifier_ = nullptr;
    journal_issuer_ = nullptr;
    journal_store_ = nullptr;
    journal_observation_serial_ = 0;
    none_generation_ = 0;
    workspace_ = nullptr;
    workspace_capacity_ = 0;
    CryptoProvider::secureZero(&parked_receipt_, sizeof(parked_receipt_));
}

VerifiedOtaTransaction::VerifiedOtaTransaction()
    : valid_(false), transaction_{} {}

VerifiedOtaTransaction::~VerifiedOtaTransaction() { clear(); }

bool VerifiedOtaTransaction::valid() const { return valid_; }

void VerifiedOtaTransaction::clear() {
    CryptoProvider::secureZero(&transaction_, sizeof(transaction_));
    valid_ = false;
}

void VerifiedOtaTransaction::seal(
    const OtaJournalTransaction &transaction
) {
    clear();
    transaction_ = transaction;
    valid_ = true;
}

bool VerifiedOtaTransaction::take(OtaJournalTransaction &transaction) {
    CryptoProvider::secureZero(&transaction, sizeof(transaction));
    if (!valid_) return false;
    transaction = transaction_;
    clear();
    return true;
}

#if defined(RANGELINK_OTA_C2A_STANDALONE) || \
    defined(RANGELINK_NATIVE_TESTING)
VerifiedOtaTransaction &VerifiedOtaTransaction::sealForTesting(
    VerifiedOtaTransaction &verified,
    const OtaJournalTransaction &transaction
) {
    verified.seal(transaction);
    return verified;
}
#endif

bool otaImageCapabilityBindingValid(
    const OtaImageCapabilityBinding &binding
) {
    return memcmp(binding.product_id, kRangeLinkOtaProductId,
                  sizeof(binding.product_id)) == 0 &&
        otaImageRoleContractValid(
            binding.role, binding.reader_abi, binding.writer_schema,
            binding.readable_schema_mask, binding.journal_abi,
            binding.authority_abi, binding.feature_mask) &&
        binding.verified_image_length != 0;
}

bool otaImageContractMatchesBinding(
    const OtaImageContract &contract,
    const OtaImageCapabilityBinding &binding
) {
    return otaImageCapabilityBindingValid(binding) &&
        memcmp(contract.product_id, binding.product_id,
               sizeof(binding.product_id)) == 0 &&
        contract.role == binding.role &&
        contract.reader_abi == binding.reader_abi &&
        contract.writer_schema == binding.writer_schema &&
        contract.readable_schema_mask == binding.readable_schema_mask &&
        contract.journal_abi == binding.journal_abi &&
        contract.authority_abi == binding.authority_abi &&
        contract.feature_mask == binding.feature_mask &&
        contract.verified_image_length == binding.verified_image_length;
}

bool canonicalOtaPartitionIdentity(
    OtaImageSlot slot,
    OtaPartitionIdentity &identity
) {
    if (slot != OtaImageSlot::Ota0 && slot != OtaImageSlot::Ota1) {
        memset(&identity, 0, sizeof(identity));
        return false;
    }
    identity.slot = slot;
    identity.address = slot == OtaImageSlot::Ota0
        ? kCanonicalOta0Address : kCanonicalOta1Address;
    identity.size = kCanonicalOtaPartitionBytes;
    return true;
}

bool isCanonicalOtaPartition(const OtaPartitionIdentity &identity) {
    OtaPartitionIdentity expected = {};
    return canonicalOtaPartitionIdentity(identity.slot, expected) &&
        otaPartitionIdentityEqual(identity, expected);
}

OtaTransactionContractStatus makeOtaImageContract(
    const OtaManifestV2 &manifest,
    OtaImageContract &output
) {
    memset(&output, 0, sizeof(output));
    output.role = manifest.image_role;
    output.reader_abi = manifest.reader_abi;
    output.writer_schema = manifest.writer_schema;
    output.readable_schema_mask = manifest.readable_schema_mask;
    output.journal_abi = manifest.journal_abi;
    output.authority_abi = manifest.authority_abi;
    output.feature_mask = manifest.feature_mask;
    output.partition.slot = manifest.target_partition == OtaPartition::Ota0
        ? OtaImageSlot::Ota0 : OtaImageSlot::Ota1;
    output.partition.address = manifest.target_partition_address;
    output.partition.size = manifest.target_partition_size;
    output.image_size = manifest.image_size;
    output.verified_image_length = manifest.verified_image_length;
    output.software_version = manifest.software_version;
    output.secure_version = manifest.secure_version;
    memcpy(output.product_id, manifest.product_id.bytes,
           sizeof(output.product_id));
    memcpy(output.image_digest, manifest.image_digest,
           sizeof(output.image_digest));
    return validateImage(output);
}

OtaTransactionContractStatus makeLegacyCompatibilityImageContract(
    const OtaManifest &manifest,
    const OtaPartitionIdentity &partition,
    uint16_t measured_reader_abi,
    uint16_t measured_writer_schema,
    uint32_t measured_readable_schema_mask,
    uint16_t measured_journal_abi,
    uint16_t measured_authority_abi,
    uint32_t measured_feature_mask,
    OtaImageContract &output
) {
    memset(&output, 0, sizeof(output));
    output.role = OtaImageRole::CompatibilityOperational;
    output.reader_abi = measured_reader_abi;
    output.writer_schema = measured_writer_schema;
    output.readable_schema_mask = measured_readable_schema_mask;
    output.journal_abi = measured_journal_abi;
    output.authority_abi = measured_authority_abi;
    output.feature_mask = measured_feature_mask;
    output.partition = partition;
    output.image_size = manifest.image_size;
    output.verified_image_length = manifest.image_size;
    output.software_version = manifest.software_version;
    output.secure_version = manifest.secure_version;
    memcpy(output.product_id, manifest.product_id.bytes,
           sizeof(output.product_id));
    memcpy(output.image_digest, manifest.image_digest,
           sizeof(output.image_digest));
    return validateImage(output);
}

OtaTransactionContractStatus encodeOtaTransactionContract(
    const OtaTransactionContractInput &input,
    uint8_t output[kOtaTransactionContractEncodedBytes]
) {
    if (output == nullptr ||
        !transactionKindValid(input.kind) ||
        input.flags != 0 ||
        bytesAreZero(input.board_id, sizeof(input.board_id)) ||
        !input.verified_manifest.valid() ||
        !input.verified_manifest.matchesBoard(input.board_id) ||
        input.source.partition.slot == input.target.partition.slot ||
        input.source_minimum_secure_version == 0 ||
        input.persistent_state_generation == 0 ||
        input.persistent_state_generation == UINT64_MAX ||
        input.persistent_state_installed_software_version == 0 ||
        bytesAreZero(input.persistent_state_digest,
                     sizeof(input.persistent_state_digest)) ||
        bytesAreZero(input.target_persistent_state_digest,
                     sizeof(input.target_persistent_state_digest))) {
        return OtaTransactionContractStatus::InvalidArgument;
    }
    OtaTransactionContractStatus status = validateImage(input.source);
    if (status != OtaTransactionContractStatus::Ok) return status;
    status = validateImage(input.target);
    if (status != OtaTransactionContractStatus::Ok) return status;
    if (memcmp(input.source.product_id, input.target.product_id,
               sizeof(input.source.product_id)) != 0 ||
        input.target.software_version <= input.source.software_version ||
        input.source.secure_version < input.source_minimum_secure_version ||
        input.target.secure_version < input.source_minimum_secure_version ||
        !transactionRolesValid(input) ||
        !transactionReceiptLinkValid(input)) {
        return OtaTransactionContractStatus::InvalidImage;
    }
    const bool preserves_root =
        input.kind == OtaTransactionKind::RescueValidation ||
        input.kind ==
            OtaTransactionKind::EnterParkedRescueForMaintenance ||
        input.kind == OtaTransactionKind::RescueToOperational;
    const bool roots_equal = CryptoProvider::constantTimeEqual(
        input.persistent_state_digest, input.target_persistent_state_digest,
        sizeof(input.persistent_state_digest));
    if (preserves_root != roots_equal ||
        (input.kind != OtaTransactionKind::RescueToOperational &&
         input.persistent_state_installed_software_version !=
            input.source.software_version) ||
        input.target.secure_version != input.source.secure_version) {
        return OtaTransactionContractStatus::InvalidImage;
    }

    memset(output, 0, kOtaTransactionContractEncodedBytes);
    memcpy(output, kContractMagic, sizeof(kContractMagic));
    writeBe16(output + 4, kOtaTransactionContractSchemaVersion);
    writeBe16(output + 6,
              static_cast<uint16_t>(kOtaTransactionContractEncodedBytes));
    output[8] = input.flags;
    output[9] = static_cast<uint8_t>(input.kind);
    memcpy(output + 16, input.board_id, sizeof(input.board_id));
    encodeImage(input.source, output + 32);
    encodeImage(input.target, output + 128);
    writeBe32(output + 224, input.source_minimum_secure_version);
    writeBe64(output + 228, input.persistent_state_generation);
    writeBe64(output + 236,
              input.persistent_state_installed_software_version);
    memcpy(output + 244, input.persistent_state_digest,
           sizeof(input.persistent_state_digest));
    memcpy(output + 276, input.target_persistent_state_digest,
           sizeof(input.target_persistent_state_digest));
    writeBe16(output + 308, input.verified_manifest.schema());
    memcpy(output + 310, input.verified_manifest.digest(), 32);
    writeBe64(output + 342,
              input.predecessor_receipt.journal_generation);
    output[350] = static_cast<uint8_t>(input.predecessor_receipt.phase);
    output[351] = static_cast<uint8_t>(
        input.predecessor_receipt.transaction_kind);
    memcpy(output + 352, input.predecessor_receipt.transaction_digest, 32);
    return OtaTransactionContractStatus::Ok;
}

OtaTransactionContractStatus calculateOtaTransactionDigest(
    const OtaTransactionContractInput &input,
    uint8_t output[32]
) {
    if (output == nullptr) return OtaTransactionContractStatus::InvalidArgument;
    CryptoProvider::secureZero(output, 32);
    uint8_t encoded[kOtaTransactionContractEncodedBytes] = {};
    const OtaTransactionContractStatus encoded_status =
        encodeOtaTransactionContract(input, encoded);
    if (encoded_status != OtaTransactionContractStatus::Ok) {
        CryptoProvider::secureZero(encoded, sizeof(encoded));
        return encoded_status;
    }
    const ByteSpan parts[] = {
        {kDigestDomain, sizeof(kDigestDomain) - 1U},
        {encoded, sizeof(encoded)},
    };
    const CryptoStatus hash_status = CryptoProvider::sha256(
        parts, sizeof(parts) / sizeof(parts[0]), output);
    CryptoProvider::secureZero(encoded, sizeof(encoded));
    if (hash_status != CryptoStatus::Ok) {
        CryptoProvider::secureZero(output, 32);
    }
    return hash_status == CryptoStatus::Ok
        ? OtaTransactionContractStatus::Ok
        : hash_status == CryptoStatus::ResourceLimit
            ? OtaTransactionContractStatus::ResourceLimit
            : OtaTransactionContractStatus::HashFailure;
}

static OtaTransactionContractStatus buildRawOtaJournalTransaction(
    const OtaTransactionContractInput &input,
    OtaJournalTransaction &output
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    const OtaTransactionContractStatus digest_status =
        calculateOtaTransactionDigest(input, output.transaction_digest);
    if (digest_status != OtaTransactionContractStatus::Ok) return digest_status;
    output.flags = input.flags;
    output.kind = input.kind;
    memcpy(output.board_id, input.board_id, sizeof(output.board_id));
    output.source_partition = input.source.partition;
    output.target_partition = input.target.partition;
    output.source_image_size = input.source.image_size;
    output.target_image_size = input.target.image_size;
    output.source_software_version = input.source.software_version;
    output.target_software_version = input.target.software_version;
    output.source_secure_version = input.source.secure_version;
    output.source_minimum_secure_version = input.source_minimum_secure_version;
    output.target_secure_version = input.target.secure_version;
    memcpy(output.source_image_digest, input.source.image_digest,
           sizeof(output.source_image_digest));
    memcpy(output.target_image_digest, input.target.image_digest,
           sizeof(output.target_image_digest));
    bindImageCapability(input.source, output.source_capability);
    bindImageCapability(input.target, output.target_capability);
    output.persistent_state_generation = input.persistent_state_generation;
    output.persistent_state_installed_software_version =
        input.persistent_state_installed_software_version;
    memcpy(output.persistent_state_digest, input.persistent_state_digest,
           sizeof(output.persistent_state_digest));
    memcpy(output.target_persistent_state_digest,
           input.target_persistent_state_digest,
           sizeof(output.target_persistent_state_digest));
    output.predecessor_receipt = input.predecessor_receipt;
    return OtaTransactionContractStatus::Ok;
}

OtaTransactionContractStatus makeVerifiedSignedV2OtaTransaction(
    const OtaManifestV2 &signed_manifest,
    const OtaTransactionContractInput &input,
    VerifiedOtaTransaction &output
) {
    output.clear();
    const OtaTransactionContractStatus evidence_status =
        evidenceMatchesV2Manifest(input.verified_manifest, signed_manifest);
    if (!input.verified_manifest.matchesBoard(input.board_id) ||
        !imageMatchesManifest(input.target, signed_manifest)) {
        return OtaTransactionContractStatus::InvalidImage;
    }
    if (evidence_status != OtaTransactionContractStatus::Ok) {
        return evidence_status;
    }
    OtaJournalTransaction transaction = {};
    const OtaTransactionContractStatus status =
        buildRawOtaJournalTransaction(input, transaction);
    if (status != OtaTransactionContractStatus::Ok) {
        CryptoProvider::secureZero(&transaction, sizeof(transaction));
        return status;
    }
    output.seal(transaction);
    CryptoProvider::secureZero(&transaction, sizeof(transaction));
    return OtaTransactionContractStatus::Ok;
}

OtaTransactionContractStatus makeVerifiedSignedV1OtaTransaction(
    const OtaManifest &signed_manifest,
    const OtaTransactionContractInput &input,
    VerifiedOtaTransaction &output
) {
    output.clear();
    if (input.kind != OtaTransactionKind::CompatibilityUpdate) {
        return OtaTransactionContractStatus::InvalidCapability;
    }
    const OtaTransactionContractStatus evidence_status =
        evidenceMatchesV1Manifest(input.verified_manifest, signed_manifest);
    if (memcmp(input.board_id, signed_manifest.board_id.bytes,
               sizeof(input.board_id)) != 0 ||
        input.target.software_version != signed_manifest.software_version ||
        input.target.secure_version != signed_manifest.secure_version ||
        input.target.image_size != signed_manifest.image_size ||
        input.target.verified_image_length != signed_manifest.image_size ||
        memcmp(input.target.product_id, signed_manifest.product_id.bytes,
               sizeof(input.target.product_id)) != 0 ||
        !CryptoProvider::constantTimeEqual(
            input.target.image_digest, signed_manifest.image_digest,
            sizeof(input.target.image_digest))) {
        return OtaTransactionContractStatus::InvalidImage;
    }
    if (evidence_status != OtaTransactionContractStatus::Ok) {
        return evidence_status;
    }
    OtaJournalTransaction transaction = {};
    const OtaTransactionContractStatus status =
        buildRawOtaJournalTransaction(input, transaction);
    if (status == OtaTransactionContractStatus::Ok) output.seal(transaction);
    CryptoProvider::secureZero(&transaction, sizeof(transaction));
    return status;
}

namespace {

constexpr uint8_t kExistingImageDigestDomain[] =
    "RangeLink-v2/ota-existing-image-transaction-v1";

OtaTransactionContractStatus bindExistingImageTransactionDigest(
    OtaJournalTransaction &transaction
) {
    memset(transaction.transaction_digest, 0xA5,
           sizeof(transaction.transaction_digest));
    OtaJournalRecord preimage = {};
    preimage.schema_version = kOtaJournalSchemaVersion;
    preimage.generation = 2;
    preimage.phase = OtaJournalPhase::ImageVerified;
    preimage.transaction = transaction;
    uint8_t encoded[kOtaJournalEncodedBytes] = {};
    size_t encoded_length = 0;
    const OtaJournalStatus encoded_status = encodeOtaJournal(
        preimage, encoded, sizeof(encoded), encoded_length);
    if (encoded_status != OtaJournalStatus::Ok ||
        encoded_length != sizeof(encoded)) {
        CryptoProvider::secureZero(encoded, sizeof(encoded));
        CryptoProvider::secureZero(
            transaction.transaction_digest,
            sizeof(transaction.transaction_digest));
        return OtaTransactionContractStatus::InvalidImage;
    }
    const ByteSpan parts[] = {
        {kExistingImageDigestDomain,
         sizeof(kExistingImageDigestDomain) - 1U},
        {encoded, sizeof(encoded)},
    };
    uint8_t digest[32] = {};
    const CryptoStatus status = CryptoProvider::sha256(
        parts, sizeof(parts) / sizeof(parts[0]), digest);
    CryptoProvider::secureZero(encoded, sizeof(encoded));
    if (status != CryptoStatus::Ok) {
        CryptoProvider::secureZero(digest, sizeof(digest));
        CryptoProvider::secureZero(
            transaction.transaction_digest,
            sizeof(transaction.transaction_digest));
        return status == CryptoStatus::ResourceLimit
            ? OtaTransactionContractStatus::ResourceLimit
            : OtaTransactionContractStatus::HashFailure;
    }
    memcpy(transaction.transaction_digest, digest,
           sizeof(transaction.transaction_digest));
    CryptoProvider::secureZero(digest, sizeof(digest));
    return OtaTransactionContractStatus::Ok;
}

OtaTransactionContractStatus buildAcceptedParkedRescueTransaction(
    const OtaTerminalReceipt &receipt,
    uint64_t none_generation,
    OtaJournalTransaction &transaction
) {
    CryptoProvider::secureZero(&transaction, sizeof(transaction));
    if (receipt.journal_generation == 0 ||
        receipt.journal_generation == UINT64_MAX ||
        receipt.phase != OtaJournalPhase::RescueParked ||
        receipt.transaction_kind != OtaTransactionKind::RescueValidation ||
        none_generation != receipt.journal_generation + 1U ||
        none_generation == UINT64_MAX) {
        return OtaTransactionContractStatus::InvalidArgument;
    }
    transaction.kind =
        OtaTransactionKind::EnterParkedRescueForMaintenance;
    memcpy(transaction.board_id, receipt.board_id,
           sizeof(transaction.board_id));
    transaction.source_partition = receipt.source.partition;
    transaction.target_partition = receipt.target.partition;
    transaction.source_image_size = receipt.source.image_size;
    transaction.target_image_size = receipt.target.image_size;
    transaction.source_software_version = receipt.source.software_version;
    transaction.target_software_version = receipt.target.software_version;
    transaction.source_secure_version = receipt.source.secure_version;
    transaction.source_minimum_secure_version =
        receipt.persistent_minimum_secure_version;
    transaction.target_secure_version = receipt.target.secure_version;
    memcpy(transaction.source_image_digest, receipt.source.image_digest,
           sizeof(transaction.source_image_digest));
    memcpy(transaction.target_image_digest, receipt.target.image_digest,
           sizeof(transaction.target_image_digest));
    transaction.source_capability = receipt.source.capability;
    transaction.target_capability = receipt.target.capability;
    transaction.persistent_state_generation =
        receipt.persistent_state_generation;
    transaction.persistent_state_installed_software_version =
        receipt.persistent_installed_software_version;
    memcpy(transaction.persistent_state_digest,
           receipt.persistent_state_digest,
           sizeof(transaction.persistent_state_digest));
    memcpy(transaction.target_persistent_state_digest,
           receipt.persistent_state_digest,
           sizeof(transaction.target_persistent_state_digest));
    transaction.predecessor_receipt.journal_generation =
        receipt.journal_generation;
    transaction.predecessor_receipt.phase = receipt.phase;
    transaction.predecessor_receipt.transaction_kind =
        receipt.transaction_kind;
    memcpy(transaction.predecessor_receipt.transaction_digest,
           receipt.transaction_digest,
           sizeof(transaction.predecessor_receipt.transaction_digest));
    OtaTransactionContractStatus status =
        bindExistingImageTransactionDigest(transaction);
    OtaJournalRecord candidate = {};
    if (status == OtaTransactionContractStatus::Ok) {
        candidate.schema_version = kOtaJournalSchemaVersion;
        candidate.generation = none_generation + 1U;
        candidate.phase = OtaJournalPhase::ImageVerified;
        candidate.transaction = transaction;
        if (validateOtaJournalRecord(candidate) != OtaJournalStatus::Ok) {
            status = OtaTransactionContractStatus::InvalidImage;
        }
    }
    CryptoProvider::secureZero(&candidate, sizeof(candidate));
    if (status != OtaTransactionContractStatus::Ok) {
        CryptoProvider::secureZero(&transaction, sizeof(transaction));
    }
    return status;
}

} // namespace

OtaTransactionContractStatus makeVerifiedEnterParkedRescueTransaction(
    const OtaJournalRecord &parked_journal,
    const OtaBootObservation &fresh_observation,
    const OtaTerminalReceipt &parked_receipt,
    VerifiedOtaTransaction &output
) {
    output.clear();
    if (parked_journal.schema_version != kOtaJournalSchemaVersion ||
        parked_journal.phase != OtaJournalPhase::RescueParked ||
        parked_journal.transaction.kind !=
            OtaTransactionKind::RescueValidation ||
        fresh_observation.local_health != OtaLocalHealth::Passed ||
        reconcileOtaBoot(parked_journal, fresh_observation).action !=
            OtaReconcileAction::ContinueNormalBoot ||
        !validateOtaTerminalReceipt(
            parked_journal, fresh_observation, parked_receipt)) {
        return OtaTransactionContractStatus::InvalidArgument;
    }

    OtaJournalTransaction transaction = parked_journal.transaction;
    transaction.kind =
        OtaTransactionKind::EnterParkedRescueForMaintenance;
    memset(&transaction.predecessor_receipt, 0,
           sizeof(transaction.predecessor_receipt));
    transaction.predecessor_receipt.journal_generation =
        parked_receipt.journal_generation;
    transaction.predecessor_receipt.phase = parked_receipt.phase;
    transaction.predecessor_receipt.transaction_kind =
        parked_receipt.transaction_kind;
    memcpy(transaction.predecessor_receipt.transaction_digest,
           parked_receipt.transaction_digest,
           sizeof(transaction.predecessor_receipt.transaction_digest));
    const OtaTransactionContractStatus digest_status =
        bindExistingImageTransactionDigest(transaction);
    if (digest_status != OtaTransactionContractStatus::Ok) {
        CryptoProvider::secureZero(&transaction, sizeof(transaction));
        return digest_status;
    }
    OtaJournalRecord candidate = {};
    candidate.schema_version = kOtaJournalSchemaVersion;
    candidate.generation = parked_journal.generation + 1U;
    candidate.phase = OtaJournalPhase::ImageVerified;
    candidate.transaction = transaction;
    if (parked_journal.generation == UINT64_MAX ||
        validateOtaJournalRecord(candidate) != OtaJournalStatus::Ok) {
        CryptoProvider::secureZero(&transaction, sizeof(transaction));
        return OtaTransactionContractStatus::InvalidImage;
    }
    output.seal(transaction);
    CryptoProvider::secureZero(&transaction, sizeof(transaction));
    return OtaTransactionContractStatus::Ok;
}

OtaTransactionContractStatus makeVerifiedEnterParkedRescueTransaction(
    AcceptedParkedRescueContinuationPermit &permit,
    VerifiedOtaTransaction &output
) {
    output.clear();
    OtaTerminalReceipt receipt = {};
    uint64_t none_generation = 0;
    AtomicMigrationAuthorityStore *const issuer = permit.issuer_;
    if (issuer == nullptr ||
        issuer->consumeAcceptedParkedRescueContinuationBinding(
            permit, receipt, none_generation) !=
            MigrationAuthorityStatus::Ok) {
        permit.clear();
        CryptoProvider::secureZero(&receipt, sizeof(receipt));
        return OtaTransactionContractStatus::InvalidArgument;
    }

    OtaJournalTransaction transaction = {};
    const OtaTransactionContractStatus status =
        buildAcceptedParkedRescueTransaction(
            receipt, none_generation, transaction);
    if (status == OtaTransactionContractStatus::Ok) {
        output.seal(transaction);
    }
    CryptoProvider::secureZero(&transaction, sizeof(transaction));
    CryptoProvider::secureZero(&receipt, sizeof(receipt));
    return status;
}

OtaTransactionContractStatus calculateEnterParkedRescueReceiptLink(
    const OtaTerminalReceipt &accepted_parked_receipt,
    uint64_t exact_none_generation,
    OtaReceiptLink &output
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    OtaJournalTransaction transaction = {};
    const OtaTransactionContractStatus status =
        buildAcceptedParkedRescueTransaction(
            accepted_parked_receipt, exact_none_generation, transaction);
    if (status == OtaTransactionContractStatus::Ok) {
        output.journal_generation = exact_none_generation + 1U;
        output.phase = OtaJournalPhase::RescueMaintenance;
        output.transaction_kind =
            OtaTransactionKind::EnterParkedRescueForMaintenance;
        memcpy(output.transaction_digest, transaction.transaction_digest,
               sizeof(output.transaction_digest));
    }
    CryptoProvider::secureZero(&transaction, sizeof(transaction));
    return status;
}

OtaTransactionContractStatus calculateTargetPersistentStateDigest(
    PersistentState &state,
    uint64_t target_software_version,
    uint32_t target_secure_version,
    uint8_t *workspace,
    size_t workspace_capacity,
    uint8_t output[32]
) {
    ScopedWorkspaceWipe wipe(workspace, workspace_capacity);
    if (output != nullptr) CryptoProvider::secureZero(output, 32);
    if (workspace == nullptr || output == nullptr ||
        state.storage_generation == 0 ||
        state.storage_generation == UINT64_MAX ||
        state.provisioning.ota_pending_confirmation ||
        target_software_version <=
            state.provisioning.installed_software_version ||
        target_secure_version < state.provisioning.minimum_secure_version) {
        return OtaTransactionContractStatus::InvalidArgument;
    }
    if (workspace_capacity < kPersistentImageMaximumBytes) {
        return OtaTransactionContractStatus::ResourceLimit;
    }

    const uint64_t saved_generation = state.storage_generation;
    const uint64_t saved_software =
        state.provisioning.installed_software_version;
    const uint32_t saved_secure = state.provisioning.minimum_secure_version;
    const uint8_t saved_pending_partition =
        state.provisioning.ota_pending_partition;
    const uint32_t saved_pending_secure =
        state.provisioning.ota_pending_secure_version;
    const uint64_t saved_pending_software =
        state.provisioning.ota_pending_software_version;
    uint8_t saved_pending_digest[32] = {};
    memcpy(saved_pending_digest, state.provisioning.ota_pending_image_digest,
           sizeof(saved_pending_digest));

    state.storage_generation = saved_generation + 1U;
    state.provisioning.installed_software_version = target_software_version;
    state.provisioning.minimum_secure_version = target_secure_version;
    state.provisioning.ota_pending_confirmation = false;
    state.provisioning.ota_pending_partition = 0;
    state.provisioning.ota_pending_secure_version = 0;
    state.provisioning.ota_pending_software_version = 0;
    CryptoProvider::secureZero(state.provisioning.ota_pending_image_digest,
                               sizeof(state.provisioning.ota_pending_image_digest));

    size_t encoded_length = 0;
    const StateCodecStatus encoded = encodePersistentState(
        state, workspace, workspace_capacity, encoded_length);
    OtaTransactionContractStatus result =
        OtaTransactionContractStatus::HashFailure;
    if (encoded == StateCodecStatus::Ok) {
        const ByteSpan span = {workspace, encoded_length};
        const CryptoStatus hashed = CryptoProvider::sha256(&span, 1, output);
        result = hashed == CryptoStatus::Ok
            ? OtaTransactionContractStatus::Ok
            : hashed == CryptoStatus::ResourceLimit
                ? OtaTransactionContractStatus::ResourceLimit
                : OtaTransactionContractStatus::HashFailure;
    } else if (encoded == StateCodecStatus::InvalidArgument ||
               encoded == StateCodecStatus::InvalidField) {
        result = OtaTransactionContractStatus::InvalidArgument;
    }

    state.storage_generation = saved_generation;
    state.provisioning.installed_software_version = saved_software;
    state.provisioning.minimum_secure_version = saved_secure;
    state.provisioning.ota_pending_confirmation = false;
    state.provisioning.ota_pending_partition = saved_pending_partition;
    state.provisioning.ota_pending_secure_version = saved_pending_secure;
    state.provisioning.ota_pending_software_version = saved_pending_software;
    memcpy(state.provisioning.ota_pending_image_digest, saved_pending_digest,
           sizeof(saved_pending_digest));
    CryptoProvider::secureZero(saved_pending_digest,
                               sizeof(saved_pending_digest));
    if (result != OtaTransactionContractStatus::Ok) {
        CryptoProvider::secureZero(output, 32);
    }
    return result;
}

} // namespace production
} // namespace rangelink
