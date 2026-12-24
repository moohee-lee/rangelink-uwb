package com.astrix.rangelink.uwb

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class RangingRequestTimesTest {
    @Test
    fun chargesTheWholeRoundTripAndKeepsBothOriginalLifetimes() {
        val times = RangingRequestTimes(1_000, 1_200)
        assertEquals(BOARD_TIME + 320, times.upperBoardEpochMillis(
            BOARD_TIME + 30_000, BOARD_TIME + 220 + 5_000, 1_300,
        ))
        assertNull(times.upperBoardEpochMillis(
            BOARD_TIME + 30_000, BOARD_TIME + 220 + 5_000, 6_200,
        ))
        assertTrue(RangingRequestTimes.offerRequestIsFresh(1_000, 30_999))
        assertFalse(RangingRequestTimes.offerRequestIsFresh(1_000, 31_000))
    }

    @Test
    fun rejectsClockRegressionWrongOrderAndInvalidEpochs() {
        for (times in listOf(RangingRequestTimes(-1, 1_200), RangingRequestTimes(1_200, 1_000))) {
            assertNull(times.upperBoardEpochMillis(BOARD_TIME + 30_000, BOARD_TIME + 5_000, 1_300))
        }
        val times = RangingRequestTimes(1_000, 1_200)
        assertNull(times.upperBoardEpochMillis(BOARD_TIME + 30_000, BOARD_TIME + 5_000, 1_199))
        assertNull(times.upperBoardEpochMillis(BOARD_TIME + 30_000, BOARD_TIME + 4_999, 1_300))
        assertNull(times.upperBoardEpochMillis(-1, BOARD_TIME + 5_000, 1_300))
        assertNull(times.upperBoardEpochMillis(BOARD_TIME + 30_000, Long.MIN_VALUE, 1_300))
        assertFalse(RangingRequestTimes.offerRequestIsFresh(1_000, 999))
    }

    @Test
    fun upperBoundNeverUnderstatesBoardTimeForVariableResponseDelays() {
        for (offerRequestDelay in listOf(0L, 10L, 100L)) {
            for (offerResponseDelay in listOf(0L, 20L, 200L)) {
                for (startRequestDelay in listOf(0L, 30L, 300L)) {
                    for (startResponseDelay in listOf(0L, 40L, 400L)) {
                        val offerIssued = 1_000 + offerRequestDelay
                        val acceptSent = offerIssued + offerResponseDelay + 50
                        val startIssued = acceptSent + startRequestDelay
                        val received = startIssued + startResponseDelay
                        val upper = requireNotNull(RangingRequestTimes(1_000, acceptSent)
                            .upperBoardEpochMillis(
                                BOARD_TIME + offerIssued + 30_000,
                                BOARD_TIME + startIssued + 5_000, received,
                            ))
                        assertTrue(upper >= BOARD_TIME + received)
                    }
                }
            }
        }
    }

    private companion object { const val BOARD_TIME = 1_700_000_000_000L }
}
