package com.astrix.rangelink.transport

import com.astrix.rangelink.protocolv2.*
import java.io.File
import java.security.KeyFactory
import java.security.spec.PKCS8EncodedKeySpec
import java.util.Date
import org.junit.Assert.*
import org.junit.Test

class InstalledBoardIdentityTest {
    private fun fixture(name: String): ByteArray {
        val root = generateSequence(File(System.getProperty("user.dir"))) { it.parentFile }
            .first { File(it, "protocol/contract.json").exists() }
        return File(root, "protocol/fixtures/installed_board_identity/$name").readBytes()
    }
    private fun verifier() = InstalledBoardIdentity(fixture("ca.der"), now = { Date(1_788_998_400_000L) })
    private fun response(request: ByteArray, leaf: String = "leaf.der"): ByteArray {
        val identity = fixture("ble-public.sec1")
        val tbs = CborValue.MapValue.of(
            0 to CborValue.Bytes(ByteArray(16) { (it + 1).toByte() }),
            1 to CborValue.Bytes(identity),
            2 to CborValue.Bytes(fixture(leaf)),
        )
        val key = KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(fixture("tls-test-key.der")))
        val signature = P256SignatureCodec.signSha256(key,
            InstalledBoardIdentity.DOMAIN.toByteArray(Charsets.US_ASCII) + request + DeterministicCbor.encodeMap(tbs))
        val body = CborValue.MapValue.of(tbs.entries().associate { it.key to it.value } +
            (3uL to CborValue.Bytes(signature)))
        return V2RecordCodec.encodePlaintext(V2WireSpec.MessageType.BOARD_IDENTITY_RESULT,
            V2RecordCodec.inspect(request).header.requestId(), body, V2WireSpec.Record.FLAG_RESPONSE)
    }

    @Test fun authenticCertificateAndNonceBoundProofProducePinnedFingerprint() {
        val verifier = verifier()
        val request = verifier.newRequest()
        assertArrayEquals(ProtocolCrypto.sha256(fixture("ble-public.sec1")),
            verifier.verify(request, response(request)).copyBytes())
        assertFalse(request.contentEquals(verifier.newRequest()))
    }

    @Test fun independentWireVectorMatchesBoardTranscriptAndAndroidVerifier() {
        assertArrayEquals(ProtocolCrypto.sha256(fixture("ble-public.sec1")),
            verifier().verify(fixture("request.bin"), fixture("response.bin")).copyBytes())
    }

    @Test fun replayAndTamperedIdentityOrCertificateCannotPass() {
        val verifier = verifier()
        val request = verifier.newRequest()
        val wire = response(request)
        assertThrows(Exception::class.java) { verifier.verify(verifier.newRequest(), wire) }
        val replayNonce = request.copyOf().also { it[it.lastIndex] = (it.last().toInt() xor 1).toByte() }
        assertThrows(Exception::class.java) { verifier.verify(replayNonce, wire) }
        val decoded = V2RecordCodec.decodePlaintext(wire)
        val changed = CborValue.MapValue.of(decoded.body.entries().associate { it.key to it.value } +
            (1uL to CborValue.Bytes(P256Codec.encodePublicKey(
                java.security.cert.CertificateFactory.getInstance("X.509")
                    .generateCertificate(fixture("leaf.der").inputStream()).publicKey))))
        val tampered = V2RecordCodec.encodePlaintext(V2WireSpec.MessageType.BOARD_IDENTITY_RESULT,
            decoded.header.requestId(), changed, V2WireSpec.Record.FLAG_RESPONSE)
        assertThrows(Exception::class.java) { verifier.verify(request, tampered) }
        assertThrows(Exception::class.java) { InstalledBoardIdentity(fixture("leaf.der")).verify(request, wire) }
        assertThrows(Exception::class.java) { InstalledBoardIdentity(fixture("different-ca.der")).verify(request, wire) }
    }

    @Test fun certificatePurposeValidityAndBoardIdAreMandatoryEvenWithValidProof() {
        val verifier = verifier()
        val request = verifier.newRequest()
        for (leaf in listOf("wrong-san.der", "no-eku.der", "wrong-usage.der", "expired.der", "ca.der")) {
            assertThrows(leaf, Exception::class.java) { verifier.verify(request, response(request, leaf)) }
        }
        val wire = response(request)
        assertThrows(Exception::class.java) { InstalledBoardIdentity(ByteArray(0)).verify(request, wire) }
        assertThrows(Exception::class.java) { verifier.verify(request, wire.copyOf().also { it[7] = 0 }) }
    }
}
