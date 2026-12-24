package com.astrix.rangelink.secure

import com.astrix.rangelink.protocol.generated.ProductionProtocolV2.ErrorCode
import com.astrix.rangelink.service.RangingRecoveryPolicy
import com.astrix.rangelink.uwb.UwbOfferRejection
import com.astrix.rangelink.uwb.UwbStartResult
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

class RangingBoardOperationTest {
    @Test fun authenticatedPermanentRejectionsDoNotEscapeAsTransportFailures() = runBlocking {
        val expected = mapOf(
            ErrorCode.CAPABILITY_MISMATCH to UwbOfferRejection.CAPABILITY_MISMATCH,
            ErrorCode.FORBIDDEN to UwbOfferRejection.REGISTRATION_UNAVAILABLE,
            ErrorCode.NOT_FOUND to UwbOfferRejection.REGISTRATION_UNAVAILABLE,
            ErrorCode.INVALID_STATE to UwbOfferRejection.BOARD_REJECTED,
            ErrorCode.INTERNAL to UwbOfferRejection.BOARD_REJECTED,
        )
        for ((code, reason) in expected) {
            val result = rangingBoardOperation { throw BoardOperationRejected(code, false) }
            assertEquals(UwbStartResult.Rejected(reason), result)
            assertFalse(RangingRecoveryPolicy().retryStartRejection(reason))
        }
    }

    @Test fun busyAndExpiredResponsesRetryOnlyTheUwbExchange() = runBlocking {
        for ((code, reason) in listOf(
            ErrorCode.RESOURCE_LIMIT to UwbOfferRejection.BOARD_BUSY,
            ErrorCode.EXPIRED to UwbOfferRejection.EXPIRED,
        )) {
            var calls = 0
            val result = rangingBoardOperation { calls++; throw BoardOperationRejected(code, true) }
            assertEquals(1, calls)
            assertEquals(UwbStartResult.Rejected(reason), result)
            assertTrue(RangingRecoveryPolicy().retryStartRejection(reason))
        }
        assertEquals(UwbStartResult.Rejected(UwbOfferRejection.BOARD_REJECTED),
            rangingBoardOperation { throw BoardOperationRejected(ErrorCode.RESOURCE_LIMIT, false) })
    }

    @Test fun cancellationAndActualTransportFailureStillPropagate() = runBlocking {
        for (failure in listOf(CancellationException("cancel"), IllegalStateException("closed"))) {
            var caught: Exception? = null
            try { rangingBoardOperation { throw failure } } catch (actual: Exception) { caught = actual }
            assertSame(failure, caught)
        }
    }
}
