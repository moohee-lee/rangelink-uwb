package com.astrix.rangelink.transport

import android.content.Context
import android.util.Base64
import com.astrix.rangelink.security.AtomicEncryptedPreferences
import java.security.MessageDigest

class BoardFingerprint private constructor(private val value: ByteArray) {
    init {
        require(value.size == LENGTH_BYTES)
    }

    fun copyBytes(): ByteArray = value.copyOf()

    fun shortDisplay(): String = value.take(6).joinToString(":") {
        "%02X".format(it.toInt() and 0xff)
    }

    override fun equals(other: Any?): Boolean =
        other is BoardFingerprint && MessageDigest.isEqual(value, other.value)

    override fun hashCode(): Int = value.contentHashCode()
    override fun toString(): String = "BoardFingerprint(redacted)"

    companion object {
        const val LENGTH_BYTES = 32

        fun parse(input: String): BoardFingerprint? {
            val compact = input.filterNot { it == ':' || it == '-' || it.isWhitespace() }
            if (compact.length != LENGTH_BYTES * 2 || compact.any { it.digitToIntOrNull(16) == null }) {
                return null
            }
            return BoardFingerprint(
                ByteArray(LENGTH_BYTES) { index ->
                    compact.substring(index * 2, index * 2 + 2).toInt(16).toByte()
                },
            )
        }

        fun from(bytes: ByteArray): BoardFingerprint? =
            bytes.takeIf { it.size == LENGTH_BYTES }?.let { BoardFingerprint(it.copyOf()) }
    }
}

data class BoardAssociation(
    val associationId: Int,
    val deviceAddress: String,
    val expectedFingerprint: BoardFingerprint,
    val authenticatedBoardId: ByteArray? = null,
    val authenticatedFingerprint: BoardFingerprint? = null,
) {
    val isAuthenticated: Boolean
        get() = authenticatedBoardId?.size == BOARD_ID_BYTES &&
            authenticatedFingerprint == expectedFingerprint

    override fun toString(): String =
        "BoardAssociation(id=$associationId,address=redacted,identity=redacted,authenticated=$isAuthenticated)"

    companion object {
        const val BOARD_ID_BYTES = 16

        // API 31-32 CDM chooser results expose an address but no AssociationInfo.
        // This sentinel is replaced only after API 36+ resolves the same address
        // from the system-owned association list.
        const val LEGACY_ADDRESS_ONLY_ASSOCIATION_ID = 0
    }
}

sealed interface BoardVerificationInput {
    data class Valid(val fingerprint: BoardFingerprint) : BoardVerificationInput
    data object Missing : BoardVerificationInput
    data object Malformed : BoardVerificationInput
}

object BoardVerificationParser {
    fun parseManual(value: String): BoardVerificationInput {
        if (value.isBlank()) return BoardVerificationInput.Missing
        return BoardFingerprint.parse(value)?.let(BoardVerificationInput::Valid)
            ?: BoardVerificationInput.Malformed
    }

}

interface BoardAssociationStore {
    fun load(): BoardAssociation?
    fun saveUnverified(
        associationId: Int,
        deviceAddress: String,
        expectedFingerprint: BoardFingerprint,
    ): BoardAssociation

    fun authenticate(
        boardId: ByteArray,
        presentedFingerprint: BoardFingerprint,
    ): BoardAssociation?

    /**
     * Migrates an API 31-32 address-only association to the system ID exposed
     * after an OS upgrade. Authentication material is preserved. A different
     * already-known ID or address fails closed and requires explicit pairing.
     */
    fun migrateLegacySystemAssociation(
        associationId: Int,
        deviceAddress: String,
    ): BoardAssociation?

    fun clear()
}

object PresenceEventMatcher {
    fun matches(
        association: BoardAssociation,
        associationId: Int?,
        deviceAddress: String?,
        allowUnattributedFilteredScan: Boolean = false,
    ): Boolean {
        if (associationId != null && associationId != association.associationId) return false
        if (deviceAddress != null &&
            !deviceAddress.equals(association.deviceAddress, ignoreCase = true)
        ) return false
        return associationId != null || deviceAddress != null || allowUnattributedFilteredScan
    }
}

class SharedPreferencesBoardAssociationStore(context: Context) : BoardAssociationStore {
    private val preferences = AtomicEncryptedPreferences(
        context = context.applicationContext,
        storageName = PREFERENCES_NAME,
        keyAlias = STORAGE_KEY_ALIAS,
        legacyPlaintextNames = setOf(LEGACY_PLAINTEXT_PREFERENCES_NAME),
    )

    override fun load(): BoardAssociation? {
        val id = preferences.getInt(KEY_ASSOCIATION_ID, NO_ASSOCIATION)
        val address = preferences.getString(KEY_ADDRESS, null)
        val expected = decode(KEY_EXPECTED_FINGERPRINT)?.let(BoardFingerprint::from)
        if (id == NO_ASSOCIATION || address == null || expected == null) return null
        return BoardAssociation(
            associationId = id,
            deviceAddress = address,
            expectedFingerprint = expected,
            authenticatedBoardId = decode(KEY_BOARD_ID)?.takeIf { it.size == BoardAssociation.BOARD_ID_BYTES },
            authenticatedFingerprint = decode(KEY_AUTHENTICATED_FINGERPRINT)
                ?.let(BoardFingerprint::from),
        )
    }

    override fun saveUnverified(
        associationId: Int,
        deviceAddress: String,
        expectedFingerprint: BoardFingerprint,
    ): BoardAssociation {
        require(associationId >= 0)
        require(deviceAddress.isNotBlank())
        persist {
            putInt(KEY_ASSOCIATION_ID, associationId)
            putString(KEY_ADDRESS, deviceAddress)
            putString(KEY_EXPECTED_FINGERPRINT, encode(expectedFingerprint.copyBytes()))
            remove(KEY_BOARD_ID)
            remove(KEY_AUTHENTICATED_FINGERPRINT)
        }
        return requireNotNull(load())
    }

    override fun authenticate(
        boardId: ByteArray,
        presentedFingerprint: BoardFingerprint,
    ): BoardAssociation? {
        val current = load() ?: return null
        if (
            boardId.size != BoardAssociation.BOARD_ID_BYTES ||
            presentedFingerprint != current.expectedFingerprint
        ) return null
        persist {
            putString(KEY_BOARD_ID, encode(boardId.copyOf()))
            putString(KEY_AUTHENTICATED_FINGERPRINT, encode(presentedFingerprint.copyBytes()))
        }
        return load()
    }

    override fun migrateLegacySystemAssociation(
        associationId: Int,
        deviceAddress: String,
    ): BoardAssociation? {
        require(associationId >= 0)
        val current = load() ?: return null
        if (!deviceAddress.equals(current.deviceAddress, ignoreCase = true)) return null
        if (current.associationId == associationId) return current
        if (current.associationId != BoardAssociation.LEGACY_ADDRESS_ONLY_ASSOCIATION_ID) {
            return null
        }
        persist { putInt(KEY_ASSOCIATION_ID, associationId) }
        return load()
    }

    override fun clear() {
        persist { clear() }
    }

    private fun decode(key: String): ByteArray? = preferences.getString(key, null)?.let {
        runCatching { Base64.decode(it, Base64.NO_WRAP) }.getOrNull()
    }

    private fun encode(bytes: ByteArray): String = Base64.encodeToString(bytes, Base64.NO_WRAP)

    private fun persist(block: android.content.SharedPreferences.Editor.() -> Unit) {
        val editor = preferences.edit()
        editor.block()
        check(editor.commit()) { "Encrypted board association could not be committed" }
    }

    private companion object {
        const val PREFERENCES_NAME = "rangelink_board_association_v2_encrypted"
        const val LEGACY_PLAINTEXT_PREFERENCES_NAME = "rangelink_board_association_v2"
        const val STORAGE_KEY_ALIAS = "com.astrix.rangelink.board.storage.v2"
        const val NO_ASSOCIATION = -1
        const val KEY_ASSOCIATION_ID = "association_id"
        const val KEY_ADDRESS = "device_address"
        const val KEY_EXPECTED_FINGERPRINT = "expected_fingerprint"
        const val KEY_BOARD_ID = "authenticated_board_id"
        const val KEY_AUTHENTICATED_FINGERPRINT = "authenticated_fingerprint"
    }
}
