package com.astrix.rangelink.wifi

import javax.net.ssl.SSLContext
import org.junit.Assert.assertEquals
import org.junit.Test

class BoardTlsVerifierTest {
    @Test
    fun setupTlsProtocolMatchesEsp32Minimum() {
        val context = SSLContext.getInstance(BoardTlsVerifier.SETUP_TLS_PROTOCOL)

        assertEquals("TLSv1.2", context.protocol)
    }
}
