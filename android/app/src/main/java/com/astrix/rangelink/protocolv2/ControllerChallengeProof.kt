package com.astrix.rangelink.protocolv2

import com.astrix.rangelink.protocol.generated.ProductionProtocolV2
import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.ByteOrder

data class ControllerChallengeBinding(
    val boardId: ByteArray,
    val credentialId: ByteArray,
    val keyId: String,
    val boardEpoch: String,
    val credentialGeneration: String,
    val sessionNonce: ByteArray,
    val messageId: ByteArray,
    val tlsLeafSha256: ByteArray,
    val requestTranscriptSha256: ByteArray,
)

object ControllerChallengeProof {
    const val MODE: Int = ProductionProtocolV2.Lan.CONTROLLER_CHALLENGE_MODE
    const val PROOF_KEY_DOMAIN: String =
        ProductionProtocolV2.Lan.CONTROLLER_PROOF_KEY_DOMAIN
    const val PROOF_DOMAIN: String =
        ProductionProtocolV2.Lan.CONTROLLER_CHALLENGE_PROOF_DOMAIN + "\u0000"
    const val REQUEST_TRANSCRIPT_DOMAIN: String =
        ProductionProtocolV2.Lan.CONTROLLER_REQUEST_TRANSCRIPT_DOMAIN + "\u0000"
    const val PROOF_MARKER: String = ProductionProtocolV2.Lan.CONTROLLER_PROOF_MARKER

    fun requestTranscript(wireTemplate: ByteArray): ByteArray {
        require(wireTemplate.isNotEmpty() && wireTemplate.size <= 4096) {
            "controller request template is invalid"
        }
        val marker = PROOF_MARKER.toByteArray(Charsets.US_ASCII)
        require(marker.size == 43 && wireTemplate.indexOf(marker) >= 0 &&
            wireTemplate.indexOf(marker, wireTemplate.indexOf(marker) + marker.size) < 0) {
            "controller proof marker is invalid"
        }
        return ProtocolCrypto.sha256(
            REQUEST_TRANSCRIPT_DOMAIN.toByteArray(Charsets.US_ASCII),
            wireTemplate,
        )
    }

    fun deriveProofKey(
        pairingToken: ByteArray,
        boardId: ByteArray,
        credentialId: ByteArray,
    ): ByteArray {
        requireNonzero(pairingToken, 32, "pairing token")
        requireNonzero(boardId, 16, "board ID")
        requireNonzero(credentialId, 16, "credential ID")
        return ProtocolCrypto.sha256(
            PROOF_KEY_DOMAIN.toByteArray(Charsets.US_ASCII),
            boardId,
            credentialId,
            pairingToken,
        )
    }

    fun compute(proofKey: ByteArray, binding: ControllerChallengeBinding): ByteArray {
        requireNonzero(proofKey, 32, "controller proof key")
        requireNonzero(binding.boardId, 16, "board ID")
        requireNonzero(binding.credentialId, 16, "credential ID")
        requireNonzero(binding.sessionNonce, 16, "session nonce")
        requireNonzero(binding.messageId, 16, "message ID")
        requireNonzero(binding.tlsLeafSha256, 32, "TLS leaf certificate digest")
        requireNonzero(binding.requestTranscriptSha256, 32, "request transcript digest")
        val keyId = unsignedDecimal(binding.keyId, 4, "key ID", nonzero = true)
        val boardEpoch = unsignedDecimal(binding.boardEpoch, 8, "board epoch", nonzero = true)
        val generation = unsignedDecimal(
            binding.credentialGeneration,
            8,
            "credential generation",
            nonzero = true,
        )
        val preimage = ByteBuffer.allocate(149).order(ByteOrder.BIG_ENDIAN).apply {
            put(MODE.toByte())
            put(binding.boardId.copyOf())
            put(binding.credentialId.copyOf())
            put(keyId)
            put(boardEpoch)
            put(generation)
            put(binding.sessionNonce.copyOf())
            put(binding.messageId.copyOf())
            put(binding.tlsLeafSha256.copyOf())
            put(binding.requestTranscriptSha256.copyOf())
        }.array()
        val input = PROOF_DOMAIN.toByteArray(Charsets.US_ASCII) + preimage
        return try {
            ProtocolCrypto.hmacSha256(proofKey, input)
        } finally {
            keyId.fill(0)
            boardEpoch.fill(0)
            generation.fill(0)
            preimage.fill(0)
            input.fill(0)
        }
    }

    fun verify(
        proofKey: ByteArray,
        binding: ControllerChallengeBinding,
        suppliedProof: ByteArray,
    ): Boolean {
        if (suppliedProof.size != ProtocolCrypto.SHA256_BYTES) return false
        val expected = compute(proofKey, binding)
        return try {
            ProtocolCrypto.constantTimeEquals(expected, suppliedProof)
        } finally {
            expected.fill(0)
        }
    }

    private fun requireNonzero(value: ByteArray, size: Int, label: String) {
        require(value.size == size && value.any { it.toInt() != 0 }) {
            "$label is invalid"
        }
    }

    private fun ByteArray.indexOf(needle: ByteArray, start: Int = 0): Int {
        if (needle.isEmpty() || start < 0) return -1
        for (offset in start..(size - needle.size)) {
            var equal = true
            for (index in needle.indices) {
                if (this[offset + index] != needle[index]) {
                    equal = false
                    break
                }
            }
            if (equal) return offset
        }
        return -1
    }

    private fun unsignedDecimal(
        value: String,
        bytes: Int,
        label: String,
        nonzero: Boolean,
    ): ByteArray {
        require(value.matches(Regex("0|[1-9][0-9]{0,19}"))) { "$label is not canonical" }
        val integer = BigInteger(value)
        require((!nonzero || integer.signum() > 0) && integer.bitLength() <= bytes * 8) {
            "$label is out of range"
        }
        val encoded = integer.toByteArray()
        val sourceOffset = if (encoded.size > bytes && encoded[0] == 0.toByte()) 1 else 0
        val sourceLength = encoded.size - sourceOffset
        require(sourceLength <= bytes) { "$label is out of range" }
        return ByteArray(bytes).also {
            encoded.copyInto(it, bytes - sourceLength, sourceOffset, encoded.size)
            encoded.fill(0)
        }
    }
}
