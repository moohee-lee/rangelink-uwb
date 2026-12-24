package com.astrix.rangelink.security

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import com.astrix.rangelink.protocolv2.P256Codec
import com.astrix.rangelink.protocolv2.P256SignatureCodec
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

class InstallationId private constructor(private val bytes: ByteArray) {
    init {
        require(bytes.size == LENGTH_BYTES)
    }

    fun copyBytes(): ByteArray = bytes.copyOf()

    fun shortFingerprint(): String = MessageDigest.getInstance("SHA-256")
        .digest(bytes)
        .take(SHORT_FINGERPRINT_BYTES)
        .joinToString("") { "%02x".format(it.toInt() and 0xff) }

    override fun equals(other: Any?): Boolean =
        other is InstallationId && MessageDigest.isEqual(bytes, other.bytes)

    override fun hashCode(): Int = bytes.contentHashCode()

    override fun toString(): String = "InstallationId(redacted,length=$LENGTH_BYTES)"

    companion object {
        const val LENGTH_BYTES = 16
        private const val SHORT_FINGERPRINT_BYTES = 4

        fun from(bytes: ByteArray): InstallationId = InstallationId(bytes.copyOf())
    }
}

class PublicDeviceIdentity(
    val installationId: InstallationId,
    signingPublicKey: ByteArray,
) {
    private val signingKey = signingPublicKey.copyOf()

    fun signingPublicKey(): ByteArray = signingKey.copyOf()

    fun shortSigningKeyFingerprint(): String = MessageDigest.getInstance("SHA-256")
        .digest(signingKey)
        .take(SHORT_FINGERPRINT_BYTES)
        .joinToString("") { "%02x".format(it.toInt() and 0xff) }

    override fun toString(): String =
        "PublicDeviceIdentity(installationId=redacted,publicKeys=redacted)"

    private companion object {
        const val SHORT_FINGERPRINT_BYTES = 6
    }
}

interface DeviceIdentityStore {
    suspend fun loadOrCreate(): PublicDeviceIdentity
    suspend fun sign(message: ByteArray): ByteArray
    /** Pin one identity for an entire handshake and the channel it creates. */
    fun snapshot(): DeviceIdentityStore = this
}

class AndroidKeystoreDeviceIdentityStore(
    context: Context,
    private val secureRandom: SecureRandom = SecureRandom(),
    identityNamespace: String? = null,
) : DeviceIdentityStore {
    private val suffix = identityNamespace?.let {
        require(it.matches(Regex("[a-f0-9-]{36}")))
        ".registration.$it"
    }.orEmpty()
    private val signingKeyAlias = SIGNING_KEY_ALIAS + suffix
    private val storageKeyAlias = STORAGE_KEY_ALIAS + suffix
    private val preferences = context.applicationContext.getSharedPreferences(
        PREFERENCES_NAME + suffix,
        Context.MODE_PRIVATE,
    )
    private val lock = Any()

    override suspend fun loadOrCreate(): PublicDeviceIdentity = synchronized(lock) {
        val signing = loadOrCreateSigningKeyPair()
        PublicDeviceIdentity(
            installationId = loadOrCreateInstallationId(),
            signingPublicKey = P256Codec.encodePublicKey(signing.public),
        )
    }

    override suspend fun sign(message: ByteArray): ByteArray = synchronized(lock) {
        val signature = Signature.getInstance(SIGNATURE_ALGORITHM)
        signature.initSign(loadOrCreateSigningKeyPair().private)
        signature.update(message.copyOf())
        P256SignatureCodec.derToRawLowS(signature.sign())
    }

    private fun loadOrCreateSigningKeyPair(): KeyPair = loadKeyPair(signingKeyAlias)
        ?: generateEcKeyPair(
            alias = signingKeyAlias,
            purposes = KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY,
            configure = { setDigests(KeyProperties.DIGEST_SHA256) },
        )

    private fun loadKeyPair(alias: String): KeyPair? {
        val store = keyStore()
        val privateKey = store.getKey(alias, null) as? java.security.PrivateKey ?: return null
        val publicKey = store.getCertificate(alias)?.publicKey ?: return null
        return KeyPair(publicKey, privateKey)
    }

    private fun generateEcKeyPair(
        alias: String,
        purposes: Int,
        configure: KeyGenParameterSpec.Builder.() -> Unit = {},
    ): KeyPair {
        val specification = KeyGenParameterSpec.Builder(alias, purposes)
            .setAlgorithmParameterSpec(ECGenParameterSpec(P256_CURVE))
            .apply(configure)
            .build()
        return KeyPairGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_EC,
            ANDROID_KEYSTORE,
        ).apply { initialize(specification) }.generateKeyPair()
    }

    private fun loadOrCreateInstallationId(): InstallationId {
        val encoded = preferences.getString(KEY_ENCRYPTED_INSTALLATION_ID, null)
        if (encoded != null) {
            return InstallationId.from(decrypt(Base64.decode(encoded, Base64.NO_WRAP)))
        }
        val id = ByteArray(InstallationId.LENGTH_BYTES).also(secureRandom::nextBytes)
        val committed = preferences.edit()
            .putString(
                KEY_ENCRYPTED_INSTALLATION_ID,
                Base64.encodeToString(encrypt(id), Base64.NO_WRAP),
            )
            .commit()
        check(committed) { "Encrypted installation identity could not be committed" }
        return InstallationId.from(id)
    }

    private fun encrypt(plaintext: ByteArray): ByteArray {
        val cipher = Cipher.getInstance(AES_TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, loadOrCreateStorageKey())
        return cipher.iv + cipher.doFinal(plaintext)
    }

    private fun decrypt(payload: ByteArray): ByteArray {
        require(payload.size > GCM_IV_BYTES) { "Stored installation identity is malformed" }
        val cipher = Cipher.getInstance(AES_TRANSFORMATION)
        cipher.init(
            Cipher.DECRYPT_MODE,
            loadOrCreateStorageKey(),
            GCMParameterSpec(GCM_TAG_BITS, payload.copyOfRange(0, GCM_IV_BYTES)),
        )
        val plaintext = cipher.doFinal(payload.copyOfRange(GCM_IV_BYTES, payload.size))
        require(plaintext.size == InstallationId.LENGTH_BYTES) {
            "Stored installation identity has an invalid length"
        }
        return plaintext
    }

    private fun loadOrCreateStorageKey(): SecretKey {
        val store = keyStore()
        (store.getKey(storageKeyAlias, null) as? SecretKey)?.let { return it }
        val specification = KeyGenParameterSpec.Builder(
            storageKeyAlias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE).apply {
            init(specification)
        }.generateKey()
    }

    private fun keyStore(): KeyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

    private companion object {
        const val ANDROID_KEYSTORE = "AndroidKeyStore"
        const val SIGNING_KEY_ALIAS = "com.astrix.rangelink.identity.signing.v1"
        const val STORAGE_KEY_ALIAS = "com.astrix.rangelink.identity.storage.v1"
        const val P256_CURVE = "secp256r1"
        const val SIGNATURE_ALGORITHM = "SHA256withECDSA"
        const val AES_TRANSFORMATION = "AES/GCM/NoPadding"
        const val GCM_IV_BYTES = 12
        const val GCM_TAG_BITS = 128
        const val PREFERENCES_NAME = "rangelink_identity_v1"
        const val KEY_ENCRYPTED_INSTALLATION_ID = "encrypted_installation_id"
    }
}
