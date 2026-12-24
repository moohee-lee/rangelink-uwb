package com.astrix.rangelink.wifi

import android.util.Base64
import java.io.ByteArrayInputStream
import java.security.KeyStore
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSession
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

internal class BoardTlsVerifier(private val claim: VerifiedWifiSetupClaim) {
    private val trustManager: X509TrustManager
    val socketFactory: SSLSocketFactory

    init {
        val ca = CertificateFactory.getInstance("X.509").generateCertificate(
            ByteArrayInputStream(claim.productCaDerCopy()),
        ) as X509Certificate
        val keyStore = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
            load(null)
            setCertificateEntry("rangelink-product-ca", ca)
        }
        val factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply {
            init(keyStore)
        }
        trustManager = factory.trustManagers.filterIsInstance<X509TrustManager>().single()
        // ESP32's pinned production configuration provides TLS 1.2. Keep the
        // setup channel at that explicit minimum instead of forcing a TLS 1.3
        // ClientHello that the board cannot negotiate.
        socketFactory = SSLContext.getInstance(SETUP_TLS_PROTOCOL).apply {
            init(null, arrayOf(trustManager), null)
        }.socketFactory
    }

    fun verify(session: SSLSession): Boolean = runCatching {
        val chain = session.peerCertificates.map { it as X509Certificate }.toTypedArray()
        if (chain.isEmpty()) return false
        // The SSLContext's trust manager already authenticated this exact peer
        // chain during the handshake with the negotiated TLS auth type. Do not
        // repeat that operation here using leaf.publicKey.algorithm ("EC"),
        // which is not the negotiated TLS authentication type on every Android
        // provider. This callback adds only the board-specific leaf and URI pin.
        val leaf = chain.first()
        if (!MessageDigest.isEqual(
                MessageDigest.getInstance("SHA-256").digest(leaf.encoded),
                claim.tlsLeafSha256Copy(),
            )
        ) return false
        val expectedBoardId = Base64.encodeToString(
            claim.boardIdCopy(), Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP,
        )
        val expectedUri = "urn:uwb-board:$expectedBoardId"
        val uriSans = leaf.subjectAlternativeNames.orEmpty().mapNotNull { entry ->
            if (entry.size >= 2 && entry[0] == 6) entry[1] as? String else null
        }
        uriSans.size == 1 && uriSans.single() == expectedUri
    }.getOrDefault(false)

    internal companion object {
        const val SETUP_TLS_PROTOCOL = "TLSv1.2"
    }
}
