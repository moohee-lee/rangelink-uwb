package com.astrix.rangelink.protocolv2

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class ControllerChallengeProofTest {
    private val requestTemplate =
        "{\"payload\":{\"controllerProof\":\"${ControllerChallengeProof.PROOF_MARKER}\"}}"
            .toByteArray(Charsets.UTF_8)

    private fun bytes(seed: Int, size: Int) = ByteArray(size) { (seed + it).toByte() }

    private fun binding() = ControllerChallengeBinding(
        boardId = bytes(0x10, 16),
        credentialId = bytes(0x20, 16),
        keyId = "16909060",
        boardEpoch = "72623859790382856",
        credentialGeneration = "9",
        sessionNonce = bytes(0x30, 16),
        messageId = bytes(0x50, 16),
        tlsLeafSha256 = bytes(0x60, 32),
        requestTranscriptSha256 = ControllerChallengeProof.requestTranscript(requestTemplate),
    )

    @Test
    fun `matches firmware and Edge vector and rejects every changed binding`() {
        val token = bytes(0, 32)
        val original = binding()
        val proofKey = ControllerChallengeProof.deriveProofKey(
            token,
            original.boardId,
            original.credentialId,
        )
        assertArrayEquals(
            "7507033e1005ce825cd4ec17e28446ee82f40f5397ed7cf596ef9b10f6a723d2".hex(),
            original.requestTranscriptSha256,
        )
        assertArrayEquals(
            "388a1d61c35136675f5e831eee8f0ace8eefbd61e611fba375018b830308f709".hex(),
            proofKey,
        )
        val proof = ControllerChallengeProof.compute(proofKey, original)
        assertArrayEquals(
            "6b17777e74c44eebc5561f11329a0075f34fce78b21d96cd5059e250b5df279b".hex(),
            proof,
        )
        assertTrue(ControllerChallengeProof.verify(proofKey, original, proof))

        val mutations = listOf(
            original.copy(boardId = original.boardId.flipped()),
            original.copy(credentialId = original.credentialId.flipped()),
            original.copy(keyId = "16909061"),
            original.copy(boardEpoch = "72623859790382857"),
            original.copy(credentialGeneration = "10"),
            original.copy(sessionNonce = original.sessionNonce.flipped()),
            original.copy(messageId = original.messageId.flipped()),
            original.copy(tlsLeafSha256 = original.tlsLeafSha256.flipped()),
            original.copy(requestTranscriptSha256 = original.requestTranscriptSha256.flipped()),
        )
        mutations.forEach { changed ->
            assertFalse(ControllerChallengeProof.verify(proofKey, changed, proof))
        }
        proof.fill(0)
        proofKey.fill(0)
        token.fill(0)
    }

    @Test
    fun `rejects noncanonical overflow and zero authority`() {
        val proofKey = ByteArray(32) { 1 }
        assertThrows(IllegalArgumentException::class.java) {
            ControllerChallengeProof.compute(proofKey, binding().copy(boardEpoch = "01"))
        }
        assertThrows(IllegalArgumentException::class.java) {
            ControllerChallengeProof.compute(
                proofKey,
                binding().copy(boardEpoch = "18446744073709551616"),
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            ControllerChallengeProof.compute(ByteArray(32), binding())
        }
    }

    private fun ByteArray.flipped() = copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }

    private fun String.hex(): ByteArray = chunked(2).map { it.toInt(16).toByte() }.toByteArray()
}
