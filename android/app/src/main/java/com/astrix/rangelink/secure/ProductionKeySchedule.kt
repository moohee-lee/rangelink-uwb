package com.astrix.rangelink.secure

import com.astrix.rangelink.protocol.generated.ProductionProtocolV2
import com.astrix.rangelink.protocolv2.ProtocolCrypto
import java.nio.charset.StandardCharsets

internal data class DirectionalChannelSecrets(
    val clientToServerWriteKey: ByteArray,
    val serverToClientWriteKey: ByteArray,
    val secureChannelId: ByteArray,
)

/** Frozen RangeLink v2 HKDF schedule; every field and label is fixed-width contract material. */
internal object ProductionKeySchedule {
    fun derive(
        ecdhSharedSecret: ByteArray,
        clientNonce: ByteArray,
        serverNonce: ByteArray,
        connectionId: ByteArray,
        helloTranscriptHash: ByteArray,
    ): DirectionalChannelSecrets {
        require(ecdhSharedSecret.size == 32)
        require(clientNonce.size == 32)
        require(serverNonce.size == 32)
        require(connectionId.size == 4)
        require(helloTranscriptHash.size == 32)
        val salt = ProtocolCrypto.sha256(
            ascii(ProductionProtocolV2.Security.HKDF_SALT_DOMAIN),
            clientNonce,
            serverNonce,
            connectionId,
            helloTranscriptHash,
        )
        val prk = ProtocolCrypto.hkdfExtractSha256(salt, ecdhSharedSecret)
        return try {
            DirectionalChannelSecrets(
                clientToServerWriteKey = ProtocolCrypto.hkdfExpandSha256(
                    prk,
                    ascii(ProductionProtocolV2.Security.HKDF_CLIENT_TO_SERVER_WRITE_KEY_LABEL) +
                        helloTranscriptHash,
                    32,
                ),
                serverToClientWriteKey = ProtocolCrypto.hkdfExpandSha256(
                    prk,
                    ascii(ProductionProtocolV2.Security.HKDF_SERVER_TO_CLIENT_WRITE_KEY_LABEL) +
                        helloTranscriptHash,
                    32,
                ),
                secureChannelId = ProtocolCrypto.hkdfExpandSha256(
                    prk,
                    ascii(ProductionProtocolV2.Security.HKDF_SECURE_CHANNEL_ID_LABEL) +
                        helloTranscriptHash,
                    16,
                ),
            )
        } finally {
            salt.fill(0)
            prk.fill(0)
        }
    }

    private fun ascii(value: String): ByteArray = value.toByteArray(StandardCharsets.US_ASCII)
}
