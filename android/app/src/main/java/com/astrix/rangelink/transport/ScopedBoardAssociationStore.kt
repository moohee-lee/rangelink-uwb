package com.astrix.rangelink.transport

import android.annotation.SuppressLint
import android.content.Context
import android.util.Base64
import com.astrix.rangelink.security.AtomicEncryptedPreferences
import java.util.UUID
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

interface BoardScopeRepository : BoardAssociationStore {
    val storageQuarantined: Boolean
    val contexts: StateFlow<List<BoardContext>>
    val activeLocalId: StateFlow<String?>
    fun select(localId: String): Boolean
    fun activeContext(): BoardContext?
    fun context(localId: String): BoardContext?
    fun beginRevocation(localId: String, operationId: String): Boolean
    fun acknowledgeRevoked(localId: String, operationId: String): Boolean
    fun markForgettable(localId: String): Boolean
    fun forget(localId: String): Boolean
    fun stageAddressCandidate(localId: String, address: String): Boolean
    fun clearAddressCandidate(localId: String)
}

/**
 * Encrypted schema-v3 multi-board store. Each board is a separate AEAD blob,
 * while the small index contains only local random UUIDs and active selection.
 * BLE addresses and CDM IDs are discovery hints; authenticate() is the only
 * operation that can establish board identity.
 */
@SuppressLint("ApplySharedPref") // Identity transitions require synchronous durability/readback.
class SharedPreferencesBoardScopeRepository(
    context: Context,
    private val clock: () -> Long = System::currentTimeMillis,
    migrateLegacy: Boolean = true,
) : BoardScopeRepository {
    private val appContext = context.applicationContext
    private val index = AtomicEncryptedPreferences(
        context = appContext,
        storageName = INDEX_STORAGE,
        keyAlias = STORAGE_KEY_ALIAS,
    )
    private val lock = Any()
    private val loadedRegistry = loadRegistry()
    private var registry = loadedRegistry.registry
    override val storageQuarantined: Boolean = loadedRegistry.quarantined
    private val addressCandidates = mutableMapOf<String, String>()
    private val mutableContexts = MutableStateFlow(
        if (storageQuarantined) emptyList() else registry.all(),
    )
    private val mutableActive = MutableStateFlow(
        if (storageQuarantined) null else registry.activeLocalId(),
    )

    override val contexts: StateFlow<List<BoardContext>> = mutableContexts.asStateFlow()
    override val activeLocalId: StateFlow<String?> = mutableActive.asStateFlow()

    init {
        if (!storageQuarantined && migrateLegacy &&
            !index.getBoolean(KEY_LEGACY_MIGRATION_COMPLETE, false)
        ) {
            migrateLegacyScalar(SharedPreferencesBoardAssociationStore(appContext))
        }
    }

    override fun load(): BoardAssociation? = synchronized(lock) {
        if (storageQuarantined) return@synchronized null
        registry.active()?.takeIf { it.trust == BoardScopeTrust.AUTHENTICATED ||
            it.trust == BoardScopeTrust.REVOCATION_PENDING ||
            it.trust == BoardScopeTrust.REVOKED_ACKNOWLEDGED ||
            it.trust == BoardScopeTrust.FORGETTABLE
        }?.association?.deepCopy()
    }

    override fun saveUnverified(
        associationId: Int,
        deviceAddress: String,
        expectedFingerprint: BoardFingerprint,
    ): BoardAssociation = synchronized(lock) {
        check(!storageQuarantined) { "Encrypted board scope storage is quarantined" }
        require(associationId >= 0 && deviceAddress.isNotBlank())
        var localId = registry.activeLocalId()
        val active = localId?.let(registry::context)
        if (active == null || active.scopeId.expectedFingerprint != expectedFingerprint ||
            active.trust == BoardScopeTrust.REVOCATION_PENDING ||
            active.trust == BoardScopeTrust.REVOKED_ACKNOWLEDGED
        ) {
            localId = UUID.randomUUID().toString()
            persistContext(registry.createExpected(localId, expectedFingerprint))
            check(registry.select(localId))
        }
        val associated = requireNotNull(
            registry.associate(localId, associationId, deviceAddress),
        )
        persistContext(associated)
        persistIndex()
        publish()
        requireNotNull(associated.association).deepCopy()
    }

    override fun authenticate(
        boardId: ByteArray,
        presentedFingerprint: BoardFingerprint,
    ): BoardAssociation? = synchronized(lock) {
        if (storageQuarantined) return@synchronized null
        val localId = registry.activeLocalId() ?: return@synchronized null
        var authenticated = registry.authenticate(
            localId, boardId, presentedFingerprint, clock(),
        ) ?: return@synchronized null
        addressCandidates.remove(localId)?.let { candidate ->
            val authenticatedAssociation = requireNotNull(authenticated.association)
            authenticated = requireNotNull(
                registry.updateAddressAfterAuthentication(
                    localId,
                    boardId,
                    presentedFingerprint,
                    authenticatedAssociation.associationId,
                    candidate,
                ),
            )
        }
        persistContext(authenticated)
        persistIndex()
        publish()
        authenticated.association?.deepCopy()
    }

    override fun migrateLegacySystemAssociation(
        associationId: Int,
        deviceAddress: String,
    ): BoardAssociation? = synchronized(lock) {
        if (storageQuarantined) return@synchronized null
        val localId = registry.activeLocalId() ?: return@synchronized null
        val migrated = registry.migrateAssociationHint(
            localId, associationId, deviceAddress,
        ) ?: return@synchronized null
        persistContext(migrated)
        publish()
        migrated.association?.deepCopy()
    }

    /** Refuses to destroy authenticated retry authority before revoke ACK. */
    override fun clear() = synchronized(lock) {
        if (storageQuarantined) return@synchronized
        val localId = registry.activeLocalId() ?: return@synchronized
        if (registry.forget(localId)) {
            scopePreferences(localId).edit().clear().commit()
            persistIndex()
            publish()
        }
    }

    override fun select(localId: String): Boolean = synchronized(lock) {
        if (storageQuarantined) return@synchronized false
        if (!registry.select(localId)) return@synchronized false
        persistIndex()
        publish()
        true
    }

    override fun activeContext(): BoardContext? = synchronized(lock) {
        if (storageQuarantined) null else registry.active()
    }
    override fun context(localId: String): BoardContext? = synchronized(lock) {
        if (storageQuarantined) null else registry.context(localId)
    }

    override fun beginRevocation(localId: String, operationId: String): Boolean =
        mutate(localId) { registry.beginRevocation(localId, operationId) }

    override fun acknowledgeRevoked(localId: String, operationId: String): Boolean =
        mutate(localId) { registry.acknowledgeRevoked(localId, operationId) }

    override fun markForgettable(localId: String): Boolean =
        mutate(localId) { registry.markForgettable(localId) }

    override fun forget(localId: String): Boolean = synchronized(lock) {
        if (storageQuarantined) return@synchronized false
        if (!registry.forget(localId)) return@synchronized false
        check(scopePreferences(localId).edit().clear().commit())
        persistIndex()
        publish()
        true
    }

    override fun stageAddressCandidate(localId: String, address: String): Boolean =
        synchronized(lock) {
            if (storageQuarantined || address.isBlank() ||
                registry.context(localId) == null
            ) return@synchronized false
            addressCandidates[localId] = address
            true
        }

    override fun clearAddressCandidate(localId: String) = synchronized(lock) {
        addressCandidates.remove(localId)
        Unit
    }

    private fun mutate(localId: String, operation: () -> BoardContext?): Boolean =
        synchronized(lock) {
            if (storageQuarantined) return@synchronized false
            val next = operation() ?: return@synchronized false
            persistContext(next)
            persistIndex()
            publish()
            true
        }

    private fun loadRegistry(): LoadedRegistry {
        if (index.loadWasCorrupt) return LoadedRegistry(BoardScopeRegistry(), true)
        val indexValues = index.all
        if (indexValues.isEmpty()) return LoadedRegistry(BoardScopeRegistry(), false)
        if (indexValues.keys == setOf(KEY_LEGACY_MIGRATION_COMPLETE) &&
            index.getBoolean(KEY_LEGACY_MIGRATION_COMPLETE, false)
        ) {
            return LoadedRegistry(BoardScopeRegistry(), false)
        }
        val rawIds = index.getStringSet(KEY_SCOPE_IDS, emptySet()).orEmpty()
        var quarantined = index.getInt(KEY_SCHEMA, 0) != SCHEMA ||
            rawIds.size > BoardScopeRegistry.MAX_SCOPES || rawIds.any { !validUuid(it) }
        val ids = rawIds.filter(::validUuid).sorted()
        val restored = ids.mapNotNull { localId ->
            loadContext(localId).also { if (it == null) quarantined = true }
        }
        val requestedActive = index.getString(KEY_ACTIVE_SCOPE, null)
        val active = requestedActive?.takeIf { candidate ->
            restored.any { it.scopeId.localId == candidate }
        }
        if (requestedActive != null && active == null) quarantined = true
        val registry = runCatching { BoardScopeRegistry(restored, active) }
            .getOrElse {
                quarantined = true
                BoardScopeRegistry()
            }
        return LoadedRegistry(registry, quarantined)
    }

    private fun loadContext(localId: String): BoardContext? {
        val preferences = scopePreferences(localId)
        if (preferences.loadWasCorrupt) return null
        if (preferences.getInt(KEY_SCHEMA, 0) != SCHEMA) return null
        val expected = decode(preferences.getString(KEY_EXPECTED, null))
            ?.let(BoardFingerprint::from) ?: return null
        val trust = preferences.getString(KEY_TRUST, null)?.let {
            runCatching { BoardScopeTrust.valueOf(it) }.getOrNull()
        } ?: return null
        val authenticatedBoardId = decode(preferences.getString(KEY_BOARD_ID, null))
            ?.let(AuthenticatedBoardId::from)
        val associationId = preferences.getInt(KEY_ASSOCIATION_ID, NO_ASSOCIATION)
        val address = preferences.getString(KEY_ADDRESS, null)
        val authenticatedFingerprint = decode(preferences.getString(KEY_AUTHENTICATED, null))
            ?.let(BoardFingerprint::from)
        val association = if (associationId >= 0 && !address.isNullOrBlank()) {
            BoardAssociation(
                associationId, address, expected,
                authenticatedBoardId?.copyBytes(), authenticatedFingerprint,
            )
        } else {
            null
        }
        val scopeId = BoardScopeId(localId, expected, authenticatedBoardId)
        val ledger = runCatching {
            BoardRecoveryLedger(
                desiredConnected = preferences.getBoolean(KEY_DESIRED, false),
                statusGeneration = preferences.getLong(KEY_STATUS_GENERATION, 0),
                pendingOperationId = preferences.getString(KEY_PENDING_OPERATION, null),
                lastAuthenticatedAtEpochMillis = preferences.getLong(KEY_LAST_AUTH, 0),
            )
        }.getOrNull() ?: return null
        return runCatching {
            BoardContext(scopeId, association = association, ledger = ledger, trust = trust)
        }.getOrNull()
    }

    private fun persistContext(context: BoardContext) {
        val association = context.association
        val editor = scopePreferences(context.scopeId.localId).edit().clear()
            .putInt(KEY_SCHEMA, SCHEMA)
            .putString(KEY_EXPECTED, encode(context.scopeId.expectedFingerprint.copyBytes()))
            .putString(KEY_TRUST, context.trust.name)
            .putBoolean(KEY_DESIRED, context.ledger.desiredConnected)
            .putLong(KEY_STATUS_GENERATION, context.ledger.statusGeneration)
            .putLong(KEY_LAST_AUTH, context.ledger.lastAuthenticatedAtEpochMillis)
        context.scopeId.authenticatedBoardId?.let {
            editor.putString(KEY_BOARD_ID, encode(it.copyBytes()))
        }
        association?.let {
            editor.putInt(KEY_ASSOCIATION_ID, it.associationId)
            editor.putString(KEY_ADDRESS, it.deviceAddress)
            it.authenticatedFingerprint?.let { value ->
                editor.putString(KEY_AUTHENTICATED, encode(value.copyBytes()))
            }
        }
        context.ledger.pendingOperationId?.let {
            editor.putString(KEY_PENDING_OPERATION, it)
        }
        check(editor.commit()) { "Encrypted board scope could not be committed" }
        check(loadContext(context.scopeId.localId)?.scopeId == context.scopeId) {
            "Encrypted board scope readback failed"
        }
    }

    private fun persistIndex() {
        val ids = registry.all().map { it.scopeId.localId }.toSet()
        val activeId = registry.activeLocalId()
        // Context-only transitions keep the existing durable index. Compare
        // against successfully committed preferences, never an attempted write.
        check(!index.loadWasCorrupt) { "Encrypted board scope index is quarantined" }
        if (index.getInt(KEY_SCHEMA, 0) == SCHEMA &&
            index.getStringSet(KEY_SCOPE_IDS, null) == ids &&
            (if (activeId == null) !index.contains(KEY_ACTIVE_SCOPE)
             else index.getString(KEY_ACTIVE_SCOPE, null) == activeId)
        ) return
        val editor = index.edit()
            .putInt(KEY_SCHEMA, SCHEMA)
            .putStringSet(KEY_SCOPE_IDS, ids)
        activeId?.let { editor.putString(KEY_ACTIVE_SCOPE, it) }
            ?: editor.remove(KEY_ACTIVE_SCOPE)
        check(editor.commit()) { "Encrypted board scope index could not be committed" }
    }

    private fun publish() {
        mutableContexts.value = if (storageQuarantined) emptyList() else registry.all()
        mutableActive.value = if (storageQuarantined) null else registry.activeLocalId()
    }

    private fun migrateLegacyScalar(legacy: BoardAssociationStore) = synchronized(lock) {
        val value = legacy.load()
        if (value != null && registry.all().isEmpty()) {
            val localId = UUID.randomUUID().toString()
            persistContext(registry.createExpected(localId, value.expectedFingerprint))
            var migrated = requireNotNull(
                registry.associate(localId, value.associationId, value.deviceAddress),
            )
            if (value.isAuthenticated && value.authenticatedBoardId != null &&
                value.authenticatedFingerprint == value.expectedFingerprint
            ) {
                migrated = requireNotNull(
                    registry.authenticate(
                        localId, value.authenticatedBoardId,
                        value.expectedFingerprint, clock().coerceAtLeast(1),
                    ),
                )
            } else {
                migrated = requireNotNull(registry.quarantine(localId))
            }
            persistContext(migrated)
            check(registry.select(localId))
            persistIndex()
            legacy.clear()
        }
        check(index.edit().putBoolean(KEY_LEGACY_MIGRATION_COMPLETE, true).commit())
        publish()
    }

    private fun scopePreferences(localId: String) = AtomicEncryptedPreferences(
        context = appContext,
        storageName = "$SCOPE_STORAGE_PREFIX$localId",
        keyAlias = STORAGE_KEY_ALIAS,
    )

    private fun BoardAssociation.deepCopy() = copy(
        expectedFingerprint = BoardFingerprint.from(expectedFingerprint.copyBytes())!!,
        authenticatedBoardId = authenticatedBoardId?.copyOf(),
        authenticatedFingerprint = authenticatedFingerprint?.let {
            BoardFingerprint.from(it.copyBytes())
        },
    )

    private fun encode(value: ByteArray): String = Base64.encodeToString(value, Base64.NO_WRAP)
    private fun decode(value: String?): ByteArray? = value?.let {
        runCatching { Base64.decode(it, Base64.NO_WRAP) }.getOrNull()
    }
    private fun validUuid(value: String): Boolean = runCatching {
        UUID.fromString(value).toString() == value
    }.getOrDefault(false)

    private companion object {
        const val SCHEMA = 3
        const val INDEX_STORAGE = "rangelink_board_scope_v3_index_encrypted"
        const val SCOPE_STORAGE_PREFIX = "rangelink_board_scope_v3_"
        const val STORAGE_KEY_ALIAS = "com.astrix.rangelink.board.storage.v3"
        const val KEY_SCHEMA = "schema"
        const val KEY_SCOPE_IDS = "scope_ids"
        const val KEY_ACTIVE_SCOPE = "active_scope"
        const val KEY_LEGACY_MIGRATION_COMPLETE = "legacy_migration_complete"
        const val KEY_EXPECTED = "expected_fingerprint"
        const val KEY_BOARD_ID = "authenticated_board_id"
        const val KEY_AUTHENTICATED = "authenticated_fingerprint"
        const val KEY_ASSOCIATION_ID = "association_id"
        const val KEY_ADDRESS = "address_hint"
        const val KEY_TRUST = "trust"
        const val KEY_DESIRED = "desired_connected"
        const val KEY_STATUS_GENERATION = "status_generation"
        const val KEY_PENDING_OPERATION = "pending_operation"
        const val KEY_LAST_AUTH = "last_authenticated_at"
        const val NO_ASSOCIATION = -1
    }

    private data class LoadedRegistry(
        val registry: BoardScopeRegistry,
        val quarantined: Boolean,
    )
}
