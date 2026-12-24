package com.astrix.rangelink.protocolv2

import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECFieldFp
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.KeyAgreement

object P256Codec {
    private const val SEC1_UNCOMPRESSED = 0x04
    private const val COORDINATE_BYTES = 32

    private val parameters: ECParameterSpec by lazy {
        AlgorithmParameters.getInstance("EC").apply {
            init(ECGenParameterSpec("secp256r1"))
        }.getParameterSpec(ECParameterSpec::class.java)
    }

    fun encodePublicKey(publicKey: PublicKey): ByteArray {
        val ec = publicKey as? ECPublicKey
            ?: protocolFailure(ProtocolViolation.CRYPTO_FAILURE, "Public key is not EC")
        validateP256Parameters(ec.params)
        validatePoint(ec.w)
        return byteArrayOf(SEC1_UNCOMPRESSED.toByte()) +
            fixedWidth(ec.w.affineX, COORDINATE_BYTES) +
            fixedWidth(ec.w.affineY, COORDINATE_BYTES)
    }

    fun x509ToSec1(x509Encoded: ByteArray): ByteArray {
        val key = try {
            KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(x509Encoded.copyOf()))
        } catch (error: GeneralSecurityException) {
            throw ProtocolV2Exception(
                ProtocolViolation.CRYPTO_FAILURE,
                "X.509 EC public key is invalid",
                error,
            )
        }
        return encodePublicKey(key)
    }

    fun decodePublicKey(sec1: ByteArray): ECPublicKey {
        if (sec1.size != V2WireSpec.Limits.P256_SEC1_PUBLIC_KEY_BYTES ||
            (sec1[0].toInt() and 0xff) != SEC1_UNCOMPRESSED
        ) {
            protocolFailure(ProtocolViolation.CRYPTO_FAILURE, "P-256 SEC1 public key is malformed")
        }
        val x = BigInteger(1, sec1.copyOfRange(1, 33))
        val y = BigInteger(1, sec1.copyOfRange(33, 65))
        val point = ECPoint(x, y)
        validatePoint(point)
        return try {
            KeyFactory.getInstance("EC")
                .generatePublic(ECPublicKeySpec(point, parameters)) as ECPublicKey
        } catch (error: GeneralSecurityException) {
            throw ProtocolV2Exception(
                ProtocolViolation.CRYPTO_FAILURE,
                "P-256 SEC1 public key could not be imported",
                error,
            )
        }
    }

    fun ecdh(privateKey: PrivateKey, peerSec1: ByteArray): ByteArray {
        return try {
            val agreement = KeyAgreement.getInstance("ECDH")
            agreement.init(privateKey)
            agreement.doPhase(decodePublicKey(peerSec1), true)
            normalizeSharedSecret(agreement.generateSecret())
        } catch (error: ProtocolV2Exception) {
            throw error
        } catch (error: GeneralSecurityException) {
            throw ProtocolV2Exception(
                ProtocolViolation.CRYPTO_FAILURE,
                "P-256 ECDH failed",
                error,
            )
        }
    }

    /** Normalizes a provider result to the required 32-byte big-endian affine x coordinate. */
    fun normalizeSharedSecret(secret: ByteArray): ByteArray {
        if (secret.isEmpty()) protocolFailure(ProtocolViolation.CRYPTO_FAILURE, "ECDH secret is empty")
        if (secret.size == COORDINATE_BYTES) return secret.copyOf()
        if (secret.size < COORDINATE_BYTES) {
            return ByteArray(COORDINATE_BYTES).also {
                secret.copyInto(it, COORDINATE_BYTES - secret.size)
            }
        }
        val excess = secret.size - COORDINATE_BYTES
        if (secret.copyOfRange(0, excess).any { it.toInt() != 0 }) {
            protocolFailure(ProtocolViolation.CRYPTO_FAILURE, "ECDH secret exceeds P-256 width")
        }
        return secret.copyOfRange(excess, secret.size)
    }

    private fun validatePoint(point: ECPoint) {
        if (point == ECPoint.POINT_INFINITY) {
            protocolFailure(ProtocolViolation.CRYPTO_FAILURE, "P-256 point at infinity is invalid")
        }
        val field = parameters.curve.field as? ECFieldFp
            ?: protocolFailure(ProtocolViolation.CRYPTO_FAILURE, "P-256 field is unavailable")
        val p = field.p
        val x = point.affineX
        val y = point.affineY
        if (x.signum() < 0 || y.signum() < 0 || x >= p || y >= p) {
            protocolFailure(ProtocolViolation.CRYPTO_FAILURE, "P-256 point coordinate is invalid")
        }
        val left = y.modPow(BigInteger.valueOf(2), p)
        val right = x.modPow(BigInteger.valueOf(3), p)
            .add(parameters.curve.a.multiply(x))
            .add(parameters.curve.b)
            .mod(p)
        if (left != right) {
            protocolFailure(ProtocolViolation.CRYPTO_FAILURE, "P-256 point is not on the curve")
        }
    }

    private fun validateP256Parameters(candidate: ECParameterSpec) {
        if (
            candidate.curve != parameters.curve ||
            candidate.generator != parameters.generator ||
            candidate.order != parameters.order ||
            candidate.cofactor != parameters.cofactor
        ) {
            protocolFailure(ProtocolViolation.CRYPTO_FAILURE, "EC key is not P-256")
        }
    }

    private fun fixedWidth(value: BigInteger, width: Int): ByteArray {
        val encoded = value.toByteArray()
        val unsigned = if (encoded.size > 1 && encoded[0].toInt() == 0) {
            encoded.copyOfRange(1, encoded.size)
        } else {
            encoded
        }
        if (unsigned.size > width) {
            protocolFailure(ProtocolViolation.CRYPTO_FAILURE, "P-256 integer exceeds fixed width")
        }
        return ByteArray(width).also { unsigned.copyInto(it, width - unsigned.size) }
    }
}

object P256SignatureCodec {
    private val order = BigInteger(
        "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551",
        16,
    )
    private val halfOrder = order.shiftRight(1)

    fun derToRawLowS(der: ByteArray): ByteArray {
        val reader = DerReader(der)
        reader.requireTag(0x30)
        val sequenceLength = reader.readLength()
        val sequenceEnd = reader.position + sequenceLength
        if (sequenceEnd != der.size) malformedSignature()
        val r = reader.readPositiveInteger()
        val originalS = reader.readPositiveInteger()
        if (reader.position != sequenceEnd) malformedSignature()
        validateScalar(r)
        validateScalar(originalS)
        val s = if (originalS > halfOrder) order.subtract(originalS) else originalS
        return fixed32(r) + fixed32(s)
    }

    fun rawToDer(raw: ByteArray): ByteArray {
        val (r, s) = parseRawLowS(raw)
        val rEncoded = positiveDerInteger(r)
        val sEncoded = positiveDerInteger(s)
        val contentLength = 2 + rEncoded.size + 2 + sEncoded.size
        return byteArrayOf(
            0x30,
            contentLength.toByte(),
            0x02,
            rEncoded.size.toByte(),
        ) + rEncoded + byteArrayOf(0x02, sEncoded.size.toByte()) + sEncoded
    }

    fun validateRawLowS(raw: ByteArray) {
        parseRawLowS(raw)
    }

    fun signSha256(privateKey: PrivateKey, message: ByteArray): ByteArray {
        return try {
            val signature = Signature.getInstance("SHA256withECDSA")
            signature.initSign(privateKey)
            signature.update(message.copyOf())
            derToRawLowS(signature.sign())
        } catch (error: ProtocolV2Exception) {
            throw error
        } catch (error: GeneralSecurityException) {
            throw ProtocolV2Exception(
                ProtocolViolation.CRYPTO_FAILURE,
                "P-256 signature failed",
                error,
            )
        }
    }

    fun verifySha256(publicKey: PublicKey, message: ByteArray, rawSignature: ByteArray): Boolean {
        val der = rawToDer(rawSignature)
        return try {
            val signature = Signature.getInstance("SHA256withECDSA")
            signature.initVerify(publicKey)
            signature.update(message.copyOf())
            signature.verify(der)
        } catch (error: GeneralSecurityException) {
            throw ProtocolV2Exception(
                ProtocolViolation.CRYPTO_FAILURE,
                "P-256 verification failed",
                error,
            )
        }
    }

    private fun parseRawLowS(raw: ByteArray): Pair<BigInteger, BigInteger> {
        if (raw.size != V2WireSpec.Limits.P256_RAW_SIGNATURE_BYTES) malformedSignature()
        val r = BigInteger(1, raw.copyOfRange(0, 32))
        val s = BigInteger(1, raw.copyOfRange(32, 64))
        validateScalar(r)
        validateScalar(s)
        if (s > halfOrder) malformedSignature()
        return r to s
    }

    private fun validateScalar(value: BigInteger) {
        if (value.signum() <= 0 || value >= order) malformedSignature()
    }

    private fun positiveDerInteger(value: BigInteger): ByteArray = value.toByteArray().let {
        if (it.isEmpty()) byteArrayOf(0) else it
    }

    private fun fixed32(value: BigInteger): ByteArray {
        val encoded = value.toByteArray()
        val unsigned = if (encoded.size == 33 && encoded[0].toInt() == 0) {
            encoded.copyOfRange(1, encoded.size)
        } else {
            encoded
        }
        if (unsigned.size > 32) malformedSignature()
        return ByteArray(32).also { unsigned.copyInto(it, 32 - unsigned.size) }
    }

    private fun malformedSignature(): Nothing =
        protocolFailure(ProtocolViolation.CRYPTO_FAILURE, "P-256 signature encoding is invalid")

    private class DerReader(private val input: ByteArray) {
        var position: Int = 0
            private set

        fun requireTag(expected: Int) {
            if (readByte() != expected) malformedSignature()
        }

        fun readLength(): Int {
            val first = readByte()
            return when {
                first < 0x80 -> first
                first == 0x81 -> readByte().also { if (it < 0x80) malformedSignature() }
                else -> malformedSignature()
            }
        }

        fun readPositiveInteger(): BigInteger {
            requireTag(0x02)
            val length = readLength()
            if (length !in 1..33 || position > input.size - length) malformedSignature()
            val bytes = input.copyOfRange(position, position + length)
            position += length
            if (bytes[0].toInt() and 0x80 != 0) malformedSignature()
            if (bytes.size > 1 && bytes[0].toInt() == 0 && bytes[1].toInt() and 0x80 == 0) {
                malformedSignature()
            }
            return BigInteger(1, bytes)
        }

        private fun readByte(): Int {
            if (position >= input.size) malformedSignature()
            return input[position++].toInt() and 0xff
        }
    }
}
