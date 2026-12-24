package com.astrix.rangelink.wifi

import java.io.IOException
import java.net.SocketTimeoutException
import java.security.cert.CertificateException
import java.security.cert.CertPathValidatorException
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.SSLPeerUnverifiedException
import javax.net.ssl.SSLProtocolException

internal class WifiSetupTransportException(
    val reason: WifiSetupResult.Unavailable.Reason,
) : IOException("Wi-Fi setup request failed")

internal fun classifyWifiSetupTransportFailure(error: Exception): WifiSetupResult.Unavailable.Reason =
    when {
        error is WifiSetupTransportException -> error.reason
        generateSequence<Throwable>(error) { it.cause }.take(16).any {
            it is CertificateException || it is CertPathValidatorException || it is SSLPeerUnverifiedException
        } ->
            WifiSetupResult.Unavailable.Reason.BOARD_IDENTITY_MISMATCH
        // A peer can abort TLS before presenting its certificate (e.g. when
        // its temporary handshake allocation fails during a Wi-Fi switch).
        // Retrying status still performs the same CA, leaf and board URI checks.
        error is SSLHandshakeException -> WifiSetupResult.Unavailable.Reason.NETWORK
        error is SSLProtocolException -> WifiSetupResult.Unavailable.Reason.PROTOCOL
        error is SocketTimeoutException -> WifiSetupResult.Unavailable.Reason.TIMEOUT
        error is SecurityException -> WifiSetupResult.Unavailable.Reason.PERMISSION
        else -> WifiSetupResult.Unavailable.Reason.NETWORK
    }
