#include "rangelink_production/platform_rescue_transport.h"

#include <string.h>

#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/rescue_discovery_scope.h"

namespace rangelink {
namespace production {
namespace {

bool bytesNonzero(const uint8_t *bytes, size_t length) {
    if (bytes == nullptr || length == 0) return false;
    uint8_t aggregate = 0;
    for (size_t index = 0; index < length; ++index) {
        aggregate = static_cast<uint8_t>(aggregate | bytes[index]);
    }
    return aggregate != 0;
}

} // namespace

// Pure, role-neutral projection used by the shared migration authority and
// the role-2 TLS transport. Listener/socket/TLS code remains role-2-only; this
// function deliberately owns no runtime or mutable platform state.
bool makeRescueTransportExporterBinding(
    const RescueOtaSessionBinding &binding,
    RescueTransportExporterBinding &output
) {
    CryptoProvider::secureZero(&output, sizeof(output));
    uint8_t canonical_scope[32] = {};
    const bool scope_valid = calculateRescueDiscoveryScopeHash(
        binding.board_id, binding.board_epoch, binding.credential_epoch,
        binding.credential_generation,
        binding.maintenance_intent_generation, canonical_scope) &&
        CryptoProvider::constantTimeEqual(
            canonical_scope, binding.discovery_scope_hash,
            sizeof(canonical_scope));
    CryptoProvider::secureZero(canonical_scope, sizeof(canonical_scope));
    const bool valid = binding.authority_serial != 0 &&
        binding.board_epoch != 0 && binding.boot_session_nonce != 0 &&
        binding.credential_epoch != 0 &&
        binding.credential_generation != 0 &&
        binding.credential_key_id != 0 &&
        binding.maintenance_intent_generation != 0 &&
        bytesNonzero(binding.board_id, sizeof(binding.board_id)) &&
        bytesNonzero(binding.controller_credential_id,
                     sizeof(binding.controller_credential_id)) &&
        scope_valid &&
        bytesNonzero(binding.product_ca_spki_digest,
                     sizeof(binding.product_ca_spki_digest)) &&
        bytesNonzero(binding.tls_uri_san_digest,
                     sizeof(binding.tls_uri_san_digest));
    if (!valid) return false;

    output.authority_serial = binding.authority_serial;
    output.board_epoch = binding.board_epoch;
    output.boot_session_nonce = binding.boot_session_nonce;
    output.credential_epoch = binding.credential_epoch;
    output.credential_generation = binding.credential_generation;
    output.credential_key_id = binding.credential_key_id;
    output.maintenance_intent_generation =
        binding.maintenance_intent_generation;
    memcpy(output.board_id, binding.board_id, sizeof(output.board_id));
    memcpy(output.controller_credential_id,
           binding.controller_credential_id,
           sizeof(output.controller_credential_id));
    memcpy(output.discovery_scope_hash, binding.discovery_scope_hash,
           sizeof(output.discovery_scope_hash));
    memcpy(output.product_ca_spki_digest,
           binding.product_ca_spki_digest,
           sizeof(output.product_ca_spki_digest));
    memcpy(output.tls_uri_san_digest, binding.tls_uri_san_digest,
           sizeof(output.tls_uri_san_digest));
    return true;
}

} // namespace production
} // namespace rangelink
