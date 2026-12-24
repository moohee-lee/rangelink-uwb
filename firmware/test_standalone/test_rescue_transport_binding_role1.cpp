#include <string.h>

#include "rangelink_production/platform_rescue_transport.h"

using namespace rangelink::production;

int main() {
    RescueOtaSessionBinding binding = {};
    RescueTransportExporterBinding projected = {};
    memset(&projected, 0xA5, sizeof(projected));
    if (makeRescueTransportExporterBinding(binding, projected)) return 1;
    const uint8_t *const bytes =
        reinterpret_cast<const uint8_t *>(&projected);
    for (size_t index = 0; index < sizeof(projected); ++index) {
        if (bytes[index] != 0) return 2;
    }
    return 0;
}
