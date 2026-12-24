package com.astrix.rangelink.service

import com.astrix.rangelink.secure.PhoneProtocolCapabilities

/**
 * Prevents UWB from starting with a capability snapshot from an older secure handshake.
 * Capability changes require a new authenticated handshake; lack of production support fails
 * closed without reconnecting in a loop.
 */
internal object RangingCapabilityGate {
    fun evaluate(
        negotiated: PhoneProtocolCapabilities?,
        current: PhoneProtocolCapabilities,
    ): Decision = when {
        !current.supportsProductionRanging() -> Decision.UNAVAILABLE
        negotiated == null || negotiated != current -> Decision.RENEGOTIATE
        else -> Decision.ALLOW
    }

    enum class Decision {
        ALLOW,
        RENEGOTIATE,
        UNAVAILABLE,
    }
}
