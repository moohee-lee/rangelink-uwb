package com.astrix.rangelink.secure

import com.astrix.rangelink.protocol.generated.ProductionProtocolV2
import com.astrix.rangelink.uwb.UwbOfferRejection
import com.astrix.rangelink.uwb.UwbStartResult

/** A validated board rejection is an application result, not a broken BLE channel. */
internal suspend fun rangingBoardOperation(operation: suspend () -> UwbStartResult): UwbStartResult =
    try {
        operation()
    } catch (rejected: BoardOperationRejected) {
        val reason = when (rejected.code) {
            ProductionProtocolV2.ErrorCode.EXPIRED -> UwbOfferRejection.EXPIRED
            ProductionProtocolV2.ErrorCode.CAPABILITY_MISMATCH -> UwbOfferRejection.CAPABILITY_MISMATCH
            ProductionProtocolV2.ErrorCode.FORBIDDEN,
            ProductionProtocolV2.ErrorCode.NOT_FOUND -> UwbOfferRejection.REGISTRATION_UNAVAILABLE
            ProductionProtocolV2.ErrorCode.RESOURCE_LIMIT -> if (rejected.retryable) {
                UwbOfferRejection.BOARD_BUSY
            } else UwbOfferRejection.BOARD_REJECTED
            else -> UwbOfferRejection.BOARD_REJECTED
        }
        UwbStartResult.Rejected(reason)
    }
