package com.astrix.rangelink.domain

class UwbCapabilityEvaluator {
    fun evaluate(
        hasUwbFeature: Boolean,
        permissionGranted: Boolean,
        currentlyAvailable: Boolean,
        capabilities: RuntimeUwbCapabilities?,
    ): UwbSupportStatus {
        if (!hasUwbFeature) return UwbSupportStatus.NotPresent
        if (!permissionGranted) return UwbSupportStatus.PermissionRequired
        if (!currentlyAvailable) return UwbSupportStatus.Disabled

        val value = capabilities ?: return UwbSupportStatus.EvaluationFailed(
            CapabilityFailure.SERVICE_UNAVAILABLE,
        )
        if (!value.distanceSupported) {
            return UwbSupportStatus.DiagnosticOnly(DiagnosticOnlyReason.DISTANCE_NOT_SUPPORTED)
        }
        if (SemanticRangingProfile.PROVISIONED_UNICAST_DS_TWR !in value.supportedProfiles) {
            return UwbSupportStatus.DiagnosticOnly(
                DiagnosticOnlyReason.PROVISIONED_UNICAST_NOT_SUPPORTED,
            )
        }
        if (PROVISIONED_SESSION_KEY_BYTES !in value.supportedSessionKeyLengths) {
            return UwbSupportStatus.DiagnosticOnly(
                DiagnosticOnlyReason.SESSION_KEY_LENGTH_NOT_SUPPORTED,
            )
        }
        val address = value.localAddress ?: return UwbSupportStatus.DiagnosticOnly(
            DiagnosticOnlyReason.ADDRESS_LENGTH_NOT_SUPPORTED,
        )
        if (value.supportedChannels.isEmpty()) {
            return UwbSupportStatus.DiagnosticOnly(DiagnosticOnlyReason.CHANNEL_NOT_SUPPORTED)
        }
        if (REQUIRED_SLOT_DURATION_MILLIS !in value.supportedSlotDurationsMillis) {
            return UwbSupportStatus.DiagnosticOnly(
                DiagnosticOnlyReason.SLOT_DURATION_NOT_SUPPORTED,
            )
        }
        return UwbSupportStatus.ProductionCapable(
            ProductionUwbProfile(
                rangingProfile = SemanticRangingProfile.PROVISIONED_UNICAST_DS_TWR,
                sessionKeyLength = PROVISIONED_SESSION_KEY_BYTES,
                localAddress = address,
                supportedChannels = value.supportedChannels,
                slotDurationMillis = REQUIRED_SLOT_DURATION_MILLIS,
                supportedUpdateRates = value.supportedUpdateRates,
                minimumRangingIntervalMillis = value.minimumRangingIntervalMillis,
                backgroundRangingSupported = value.backgroundRangingSupported,
            ),
        )
    }

    companion object {
        const val PROVISIONED_SESSION_KEY_BYTES = 16
        const val REQUIRED_SLOT_DURATION_MILLIS = 2
    }
}
