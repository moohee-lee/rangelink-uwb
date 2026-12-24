package com.astrix.rangelink.security

import android.annotation.SuppressLint
import android.content.Context
import android.content.SharedPreferences
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.nio.charset.StandardCharsets
import java.security.KeyStore
import java.util.concurrent.CopyOnWriteArraySet
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Small atomic preference blob protected by a non-exportable Android Keystore AES-GCM key.
 * Corruption or key loss clears the ciphertext and fails closed to an empty state.
 */
@SuppressLint("ApplySharedPref") // Security state requires synchronous durability feedback.
class AtomicEncryptedPreferences(
    context: Context,
    storageName: String,
    private val keyAlias: String,
    legacyPlaintextNames: Set<String> = emptySet(),
) : SharedPreferences {
    private val appContext = context.applicationContext
    private val storage = appContext.getSharedPreferences(storageName, Context.MODE_PRIVATE)
    private val aad = ("RangeLink/encrypted-preferences/" + storageName)
        .toByteArray(StandardCharsets.US_ASCII)
    private val lock = Any()
    private val listeners = CopyOnWriteArraySet<SharedPreferences.OnSharedPreferenceChangeListener>()
    /** True only when a persisted ciphertext existed but could not be authenticated/decoded. */
    @Volatile var loadWasCorrupt: Boolean = false
        private set
    @Volatile private var values: Map<String, Any> = loadOrClearCorrupt()

    init {
        // The pre-production foundation stored metadata in plaintext. It is not migrated.
        legacyPlaintextNames.forEach { name ->
            appContext.getSharedPreferences(name, Context.MODE_PRIVATE).edit().clear().commit()
        }
    }

    override fun getAll(): Map<String, *> = synchronized(lock) { defensiveCopy(values) }
    override fun getString(key: String?, defaultValue: String?): String? =
        synchronized(lock) { values[key] as? String ?: defaultValue }
    override fun getStringSet(key: String?, defaultValues: Set<String>?): Set<String>? =
        synchronized(lock) {
            @Suppress("UNCHECKED_CAST")
            (values[key] as? Set<String>)?.toSet() ?: defaultValues?.toSet()
        }
    override fun getInt(key: String?, defaultValue: Int): Int =
        synchronized(lock) { values[key] as? Int ?: defaultValue }
    override fun getLong(key: String?, defaultValue: Long): Long =
        synchronized(lock) { values[key] as? Long ?: defaultValue }
    override fun getFloat(key: String?, defaultValue: Float): Float =
        synchronized(lock) { values[key] as? Float ?: defaultValue }
    override fun getBoolean(key: String?, defaultValue: Boolean): Boolean =
        synchronized(lock) { values[key] as? Boolean ?: defaultValue }
    override fun contains(key: String?): Boolean = synchronized(lock) { values.containsKey(key) }
    override fun edit(): SharedPreferences.Editor = Editor()

    override fun registerOnSharedPreferenceChangeListener(
        listener: SharedPreferences.OnSharedPreferenceChangeListener?,
    ) {
        listener?.let(listeners::add)
    }

    override fun unregisterOnSharedPreferenceChangeListener(
        listener: SharedPreferences.OnSharedPreferenceChangeListener?,
    ) {
        listener?.let(listeners::remove)
    }

    private inner class Editor : SharedPreferences.Editor {
        private val changes = LinkedHashMap<String, Any?>()
        private var clearRequested = false

        override fun putString(key: String, value: String?): SharedPreferences.Editor = apply {
            changes[key] = value
        }
        override fun putStringSet(key: String, values: Set<String>?): SharedPreferences.Editor = apply {
            changes[key] = values?.toSet()
        }
        override fun putInt(key: String, value: Int): SharedPreferences.Editor = apply {
            changes[key] = value
        }
        override fun putLong(key: String, value: Long): SharedPreferences.Editor = apply {
            changes[key] = value
        }
        override fun putFloat(key: String, value: Float): SharedPreferences.Editor = apply {
            changes[key] = value
        }
        override fun putBoolean(key: String, value: Boolean): SharedPreferences.Editor = apply {
            changes[key] = value
        }
        override fun remove(key: String): SharedPreferences.Editor = apply { changes[key] = null }
        override fun clear(): SharedPreferences.Editor = apply { clearRequested = true }

        override fun commit(): Boolean {
            val changedKeys: Set<String>
            synchronized(lock) {
                if (loadWasCorrupt) return false
                val next = if (clearRequested) LinkedHashMap() else LinkedHashMap(values)
                changedKeys = buildSet {
                    if (clearRequested) addAll(values.keys)
                    changes.forEach { (key, value) ->
                        add(key)
                        if (value == null) next.remove(key) else next[key] = value
                    }
                }
                if (!persist(next)) return false
                values = defensiveCopy(next)
            }
            changedKeys.forEach { key -> listeners.forEach { it.onSharedPreferenceChanged(this@AtomicEncryptedPreferences, key) } }
            return true
        }

        override fun apply() {
            commit()
        }
    }

    private fun persist(next: Map<String, Any>): Boolean = try {
        val plaintext = encode(next)
        try {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, loadOrCreateKey())
            cipher.updateAAD(aad)
            val encrypted = cipher.doFinal(plaintext)
            val payload = byteArrayOf(FORMAT_VERSION, cipher.iv.size.toByte()) + cipher.iv + encrypted
            storage.edit().putString(KEY_BLOB, Base64.encodeToString(payload, Base64.NO_WRAP)).commit()
        } finally {
            plaintext.fill(0)
        }
    } catch (_: Exception) {
        false
    }

    private fun loadOrClearCorrupt(): Map<String, Any> {
        if (storage.getBoolean(KEY_QUARANTINED, false)) {
            loadWasCorrupt = true
            return emptyMap()
        }
        val encoded = storage.getString(KEY_BLOB, null) ?: return emptyMap()
        return try {
            val payload = Base64.decode(encoded, Base64.NO_WRAP)
            require(payload.size > 2 + GCM_TAG_BYTES)
            require(payload[0] == FORMAT_VERSION)
            val ivLength = payload[1].toInt() and 0xff
            require(ivLength == GCM_IV_BYTES && payload.size > 2 + ivLength + GCM_TAG_BYTES)
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(
                Cipher.DECRYPT_MODE,
                loadOrCreateKey(),
                GCMParameterSpec(GCM_TAG_BITS, payload.copyOfRange(2, 2 + ivLength)),
            )
            cipher.updateAAD(aad)
            val plaintext = cipher.doFinal(payload.copyOfRange(2 + ivLength, payload.size))
            try {
                decode(plaintext)
            } finally {
                plaintext.fill(0)
            }
        } catch (_: Exception) {
            loadWasCorrupt = true
            storage.edit()
                .remove(KEY_BLOB)
                .putBoolean(KEY_QUARANTINED, true)
                .commit()
            emptyMap()
        }
    }

    private fun loadOrCreateKey(): SecretKey {
        val store = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        (store.getKey(keyAlias, null) as? SecretKey)?.let { return it }
        val specification = KeyGenParameterSpec.Builder(
            keyAlias,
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

    private fun encode(input: Map<String, Any>): ByteArray = ByteArrayOutputStream().use { bytes ->
        DataOutputStream(bytes).use { output ->
            require(input.size <= MAX_ENTRIES)
            output.writeInt(CODEC_MAGIC)
            output.writeShort(input.size)
            input.toSortedMap().forEach { (key, value) ->
                output.writeBoundedUtf8(key, MAX_KEY_BYTES)
                when (value) {
                    is String -> {
                        output.writeByte(TYPE_STRING)
                        output.writeBoundedUtf8(value, MAX_VALUE_BYTES)
                    }
                    is Int -> { output.writeByte(TYPE_INT); output.writeInt(value) }
                    is Long -> { output.writeByte(TYPE_LONG); output.writeLong(value) }
                    is Float -> { output.writeByte(TYPE_FLOAT); output.writeFloat(value) }
                    is Boolean -> { output.writeByte(TYPE_BOOLEAN); output.writeBoolean(value) }
                    is Set<*> -> {
                        output.writeByte(TYPE_STRING_SET)
                        val strings = value.map { it as? String ?: error("Unsupported set value") }.sorted()
                        require(strings.size <= MAX_SET_ITEMS)
                        output.writeShort(strings.size)
                        strings.forEach { output.writeBoundedUtf8(it, MAX_VALUE_BYTES) }
                    }
                    else -> error("Unsupported encrypted preference value")
                }
            }
        }
        bytes.toByteArray()
    }

    private fun decode(input: ByteArray): Map<String, Any> = DataInputStream(ByteArrayInputStream(input)).use { data ->
        require(data.readInt() == CODEC_MAGIC)
        val count = data.readUnsignedShort()
        require(count <= MAX_ENTRIES)
        val result = LinkedHashMap<String, Any>(count)
        repeat(count) {
            val key = data.readBoundedUtf8(MAX_KEY_BYTES)
            require(!result.containsKey(key))
            result[key] = when (data.readUnsignedByte()) {
                TYPE_STRING -> data.readBoundedUtf8(MAX_VALUE_BYTES)
                TYPE_INT -> data.readInt()
                TYPE_LONG -> data.readLong()
                TYPE_FLOAT -> data.readFloat()
                TYPE_BOOLEAN -> data.readBoolean()
                TYPE_STRING_SET -> {
                    val size = data.readUnsignedShort()
                    require(size <= MAX_SET_ITEMS)
                    buildSet { repeat(size) { add(data.readBoundedUtf8(MAX_VALUE_BYTES)) } }
                }
                else -> error("Unknown encrypted preference value type")
            }
        }
        require(data.available() == 0)
        result
    }

    private fun DataOutputStream.writeBoundedUtf8(value: String, maximum: Int) {
        val encoded = value.toByteArray(StandardCharsets.UTF_8)
        require(encoded.size <= maximum)
        writeInt(encoded.size)
        write(encoded)
    }

    private fun DataInputStream.readBoundedUtf8(maximum: Int): String {
        val size = readInt()
        require(size in 0..maximum && size <= available())
        val bytes = ByteArray(size)
        readFully(bytes)
        return String(bytes, StandardCharsets.UTF_8).also {
            require(it.toByteArray(StandardCharsets.UTF_8).contentEquals(bytes))
        }
    }

    private fun defensiveCopy(source: Map<String, Any>): Map<String, Any> = source.mapValues {
        @Suppress("UNCHECKED_CAST")
        if (it.value is Set<*>) (it.value as Set<String>).toSet() else it.value
    }

    private companion object {
        const val ANDROID_KEYSTORE = "AndroidKeyStore"
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val KEY_BLOB = "ciphertext"
        const val KEY_QUARANTINED = "quarantined"
        const val GCM_IV_BYTES = 12
        const val GCM_TAG_BYTES = 16
        const val GCM_TAG_BITS = 128
        const val FORMAT_VERSION: Byte = 1
        const val CODEC_MAGIC = 0x524C4550
        const val TYPE_STRING = 1
        const val TYPE_INT = 2
        const val TYPE_LONG = 3
        const val TYPE_FLOAT = 4
        const val TYPE_BOOLEAN = 5
        const val TYPE_STRING_SET = 6
        const val MAX_ENTRIES = 64
        const val MAX_KEY_BYTES = 128
        const val MAX_VALUE_BYTES = 4096
        const val MAX_SET_ITEMS = 64
    }
}
