package com.astrix.rangelink.uwb

/**
 * Local monotonic times captured before the two authenticated, correlated exchanges.
 * The board issues each response after the matching request was sent, so charging
 * the entire round trip gives an upper bound on the age of its authenticated deadline.
 * No wall-clock offset is subtracted and neither lifetime is extended.
 */
internal data class RangingRequestTimes(
    val offerRequestedAt: Long,
    val acceptanceRequestedAt: Long,
) {
    fun upperBoardEpochMillis(
        offerExpiresAt: Long,
        startDeadline: Long,
        elapsedNow: Long,
    ): Long? {
        if (offerRequestedAt < 0 || acceptanceRequestedAt < offerRequestedAt ||
            elapsedNow < acceptanceRequestedAt ||
            offerExpiresAt <= OFFER_LIFETIME_MS || startDeadline <= START_LIFETIME_MS
        ) return null
        val offerIssuedAt = offerExpiresAt - OFFER_LIFETIME_MS
        val startIssuedAt = startDeadline - START_LIFETIME_MS
        if (startIssuedAt < offerIssuedAt) return null
        val offerAge = elapsedNow - offerRequestedAt
        val startAge = elapsedNow - acceptanceRequestedAt
        if (offerAge >= OFFER_LIFETIME_MS || startAge >= START_LIFETIME_MS) return null
        if (offerIssuedAt > Long.MAX_VALUE - offerAge ||
            startIssuedAt > Long.MAX_VALUE - startAge
        ) return null
        return maxOf(offerIssuedAt + offerAge, startIssuedAt + startAge)
    }

    companion object {
        // The existing board issuance bounds in ble_application.h.
        const val OFFER_LIFETIME_MS = 30_000L
        const val START_LIFETIME_MS = 5_000L

        fun offerRequestIsFresh(requestedAt: Long, elapsedNow: Long): Boolean =
            requestedAt >= 0 && elapsedNow >= requestedAt &&
                elapsedNow - requestedAt < OFFER_LIFETIME_MS
    }
}
