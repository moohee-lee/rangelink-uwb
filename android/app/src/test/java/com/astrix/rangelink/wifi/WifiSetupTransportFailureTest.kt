package com.astrix.rangelink.wifi

import java.io.IOException
import java.net.SocketTimeoutException
import java.security.cert.CertificateException
import java.security.cert.CertPathValidatorException
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.SSLPeerUnverifiedException
import javax.net.ssl.SSLProtocolException
import org.junit.Assert.assertEquals
import org.junit.Test

class WifiSetupTransportFailureTest {
    @Test
    fun certificateAndHostnameFailuresRemainIdentityErrors() {
        for (error in listOf(
            SSLPeerUnverifiedException("test"),
            SSLHandshakeException("test").apply { initCause(CertificateException("untrusted chain")) },
            SSLHandshakeException("test").apply { initCause(IOException(CertPathValidatorException("rejected"))) },
        )) {
            assertEquals(WifiSetupResult.Unavailable.Reason.BOARD_IDENTITY_MISMATCH,
                classifyWifiSetupTransportFailure(error))
        }
    }

    @Test
    fun peerHandshakeAbortIsRetryableWithoutAcceptingUnverifiedTls() {
        for (error in listOf(
            SSLHandshakeException("peer aborted handshake"),
            SSLHandshakeException("peer closed").apply { initCause(IOException("connection reset")) },
        )) assertEquals(WifiSetupResult.Unavailable.Reason.NETWORK,
            classifyWifiSetupTransportFailure(error))
    }

    @Test
    fun transportProtocolTimeoutAndPermissionHaveDifferentResults() {
        for ((error, expected) in listOf(
            SSLProtocolException("test") to WifiSetupResult.Unavailable.Reason.PROTOCOL,
            SocketTimeoutException() to WifiSetupResult.Unavailable.Reason.TIMEOUT,
            SecurityException() to WifiSetupResult.Unavailable.Reason.PERMISSION,
            IOException() to WifiSetupResult.Unavailable.Reason.NETWORK,
        )) assertEquals(expected, classifyWifiSetupTransportFailure(error))
    }

    @Test
    fun callbackUnavailableReasonIsPreserved() {
        val expected = WifiSetupResult.Unavailable.Reason.SETUP_AP_NOT_FOUND
        assertEquals(expected, classifyWifiSetupTransportFailure(WifiSetupTransportException(expected)))
    }
}
