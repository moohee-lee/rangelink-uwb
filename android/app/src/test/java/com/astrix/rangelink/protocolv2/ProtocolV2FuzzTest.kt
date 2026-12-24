package com.astrix.rangelink.protocolv2

import java.util.Random
import org.junit.Assert.fail
import org.junit.Test

class ProtocolV2FuzzTest {
    @Test
    fun arbitraryWireInputsNeverEscapeAsUncheckedParserFailures() {
        val random = Random(0x52504c32)
        repeat(2_000) {
            val wire = ByteArray(random.nextInt(4_200)).also(random::nextBytes)
            assertParserBoundary { BleFragmentCodec.decode(wire) }
            assertParserBoundary { V2RecordCodec.inspect(wire) }
            if (wire.size <= V2WireSpec.Record.MAX_BODY_BYTES) {
                assertParserBoundary { DeterministicCbor.decode(wire) }
            }
        }
    }

    private fun assertParserBoundary(action: () -> Any) {
        try {
            action()
        } catch (_: ProtocolV2Exception) {
            // Expected fail-closed parser result.
        } catch (error: Throwable) {
            fail("Unexpected parser exception ${error.javaClass.name}: ${error.message}")
        }
    }
}
