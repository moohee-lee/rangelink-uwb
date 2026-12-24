package com.astrix.rangelink.transport

import com.astrix.rangelink.protocolv2.CborValue
import com.astrix.rangelink.protocolv2.DeterministicCbor
import com.astrix.rangelink.protocolv2.P256Codec
import com.astrix.rangelink.protocolv2.P256SignatureCodec
import com.astrix.rangelink.protocolv2.ProtocolCrypto
import com.astrix.rangelink.protocolv2.V2RecordCodec
import com.astrix.rangelink.protocolv2.V2WireSpec
import java.io.ByteArrayInputStream
import java.security.SecureRandom
import java.security.cert.CertificateFactory
import java.security.cert.CertPathValidator
import java.security.cert.PKIXParameters
import java.security.cert.TrustAnchor
import java.security.cert.X509Certificate
import java.util.Base64
import java.util.Date

/** Public discovery proves board identity only; the ordinary secure handshake still follows. */
class InstalledBoardIdentity(
    productCaDer: ByteArray,
    private val random: SecureRandom = SecureRandom(),
    private val now: () -> Date = { Date() },
) {
    private val caDer = productCaDer.copyOf()

    fun newRequest(): ByteArray = V2RecordCodec.encodePlaintext(
        V2WireSpec.MessageType.BOARD_IDENTITY_REQUEST,
        ByteArray(16).also(random::nextBytes),
        CborValue.MapValue.of(0 to CborValue.Bytes(ByteArray(32).also(random::nextBytes))),
    )

    fun verify(requestWire: ByteArray, responseWire: ByteArray): BoardFingerprint {
        val request = V2RecordCodec.decodePlaintext(requestWire)
        require(request.header.messageType == V2WireSpec.MessageType.BOARD_IDENTITY_REQUEST)
        val response = V2RecordCodec.decodePlaintext(responseWire)
        require(response.header.messageType == V2WireSpec.MessageType.BOARD_IDENTITY_RESULT)
        require(ProtocolCrypto.constantTimeEquals(request.header.requestId(), response.header.requestId()))
        fun bytes(key: Int) = (response.body[key] as CborValue.Bytes).copyBytes()
        val boardId = bytes(0)
        require(boardId.any { it != 0.toByte() })
        val identityKey = bytes(1)
        P256Codec.decodePublicKey(identityKey)
        val factory = CertificateFactory.getInstance("X.509")
        fun certificate(der: ByteArray): X509Certificate {
            val input = ByteArrayInputStream(der)
            val value = factory.generateCertificate(input) as X509Certificate
            require(input.available() == 0 && value.encoded.contentEquals(der))
            return value
        }
        val ca = certificate(caDer)
        val leaf = certificate(bytes(2))
        val date = now()
        ca.checkValidity(date)
        require(ca.basicConstraints >= 0 && ca.keyUsage?.getOrNull(5) == true)
        leaf.checkValidity(date)
        require(leaf.basicConstraints == -1 && leaf.keyUsage?.getOrNull(0) == true)
        require(leaf.extendedKeyUsage?.contains("1.3.6.1.5.5.7.3.1") == true)
        // A single factory leaf, validated only to this build's product trust root.
        CertPathValidator.getInstance("PKIX").validate(
            factory.generateCertPath(listOf(leaf)),
            PKIXParameters(setOf(TrustAnchor(ca, null))).apply {
                isRevocationEnabled = false
                this.date = date
            },
        )
        P256Codec.encodePublicKey(leaf.publicKey)
        val expectedUri = "urn:uwb-board:" + Base64.getUrlEncoder().withoutPadding().encodeToString(boardId)
        val uriSans = leaf.subjectAlternativeNames.orEmpty().filter { it.size >= 2 && it[0] == 6 }
        require(uriSans.size == 1 && uriSans.single()[1] == expectedUri)
        val preimage = DOMAIN.toByteArray(Charsets.US_ASCII) + requestWire +
            DeterministicCbor.encodeMap(response.body.without(3))
        require(P256SignatureCodec.verifySha256(leaf.publicKey, preimage, bytes(3)))
        return requireNotNull(BoardFingerprint.from(ProtocolCrypto.sha256(identityKey)))
    }

    companion object {
        const val DOMAIN = "RangeLink-v2/installed-board-identity"
    }
}
