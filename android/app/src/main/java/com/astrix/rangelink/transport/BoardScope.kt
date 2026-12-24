package com.astrix.rangelink.transport

import com.astrix.rangelink.domain.RegistrationState
import com.astrix.rangelink.domain.RecoveryState
import java.security.MessageDigest
import java.util.UUID

class AuthenticatedBoardId private constructor(private val value: ByteArray) {
    fun copyBytes(): ByteArray = value.copyOf()
    override fun equals(other: Any?): Boolean =
        other is AuthenticatedBoardId && MessageDigest.isEqual(value, other.value)
    override fun hashCode(): Int = value.contentHashCode()
    override fun toString(): String = "AuthenticatedBoardId(redacted)"

    companion object {
        fun from(value: ByteArray): AuthenticatedBoardId? = value
            .takeIf { it.size == BoardAssociation.BOARD_ID_BYTES && it.any { byte -> byte != 0.toByte() } }
            ?.let { AuthenticatedBoardId(it.copyOf()) }
    }
}

data class BoardScopeId(
    val localId: String,
    val expectedFingerprint: BoardFingerprint,
    val authenticatedBoardId: AuthenticatedBoardId? = null,
) {
    init {
        require(runCatching { UUID.fromString(localId).toString() == localId }.getOrDefault(false))
    }

    override fun toString(): String =
        "BoardScopeId(localId=$localId,expected=redacted,authenticated=${authenticatedBoardId != null})"
}

enum class BoardScopeTrust {
    EXPECTED_IDENTITY,
    ASSOCIATED_UNVERIFIED,
    AUTHENTICATED,
    QUARANTINED,
    REVOCATION_PENDING,
    REVOKED_ACKNOWLEDGED,
    FORGETTABLE,
}

data class BoardRecoveryLedger(
    val desiredConnected: Boolean = false,
    val statusGeneration: Long = 0,
    val pendingOperationId: String? = null,
    val lastAuthenticatedAtEpochMillis: Long = 0,
) {
    init {
        require(statusGeneration >= 0 && lastAuthenticatedAtEpochMillis >= 0)
        require(pendingOperationId == null || runCatching {
            UUID.fromString(pendingOperationId).toString() == pendingOperationId
        }.getOrDefault(false))
    }
}

data class BoardContext(
    val scopeId: BoardScopeId,
    val association: BoardAssociation? = null,
    val registration: RegistrationState = RegistrationState.Unregistered(),
    val recovery: RecoveryState = RecoveryState.Idle,
    val ledger: BoardRecoveryLedger = BoardRecoveryLedger(),
    val trust: BoardScopeTrust = BoardScopeTrust.EXPECTED_IDENTITY,
) {
    /** Reuses a discovery hint only for an explicit request for this exact board. */
    fun userConnectionCandidate(expectedFingerprint: BoardFingerprint): BoardAssociation? =
        association?.takeIf {
            scopeId.expectedFingerprint == expectedFingerprint &&
                it.expectedFingerprint == expectedFingerprint &&
                (trust == BoardScopeTrust.AUTHENTICATED ||
                    trust == BoardScopeTrust.ASSOCIATED_UNVERIFIED)
        }

    /** Discovery hint for a user-requested first handshake; grants no board authority. */
    fun unverifiedHandshakeCandidate(): BoardAssociation? = association?.takeIf {
        trust == BoardScopeTrust.ASSOCIATED_UNVERIFIED && !it.isAuthenticated &&
            it.expectedFingerprint == scopeId.expectedFingerprint
    }

    init {
        when (trust) {
            BoardScopeTrust.AUTHENTICATED,
            BoardScopeTrust.REVOCATION_PENDING,
            BoardScopeTrust.REVOKED_ACKNOWLEDGED,
            BoardScopeTrust.FORGETTABLE,
            -> require(association?.isAuthenticated == true && scopeId.authenticatedBoardId != null)
            BoardScopeTrust.ASSOCIATED_UNVERIFIED -> require(association != null)
            BoardScopeTrust.EXPECTED_IDENTITY,
            BoardScopeTrust.QUARANTINED,
            -> Unit
        }
    }
}

/** Pure multi-board authority policy. It owns no BLE/GATT/UWB session material. */
class BoardScopeRegistry(
    restored: List<BoardContext> = emptyList(),
    activeLocalId: String? = null,
) {
    private val scopes = linkedMapOf<String, BoardContext>()
    private var active = activeLocalId

    init {
        require(restored.size <= MAX_SCOPES)
        restored.forEach { context ->
            require(scopes.put(context.scopeId.localId, context.deepCopy()) == null)
        }
        require(active == null || scopes.containsKey(active))
        rejectDuplicateAuthenticatedBoards()
    }

    fun all(): List<BoardContext> = scopes.values.map { it.deepCopy() }
    fun active(): BoardContext? = active?.let(scopes::get)?.deepCopy()
    fun context(localId: String): BoardContext? = scopes[localId]?.deepCopy()

    fun createExpected(localId: String, fingerprint: BoardFingerprint): BoardContext {
        require(scopes.size < MAX_SCOPES && scopes[localId] == null)
        val created = BoardContext(BoardScopeId(localId, fingerprint))
        scopes[localId] = created
        if (active == null) active = localId
        return created.deepCopy()
    }

    fun select(localId: String): Boolean {
        if (!scopes.containsKey(localId)) return false
        active = localId
        return true
    }

    fun associate(
        localId: String,
        associationId: Int,
        addressHint: String,
    ): BoardContext? {
        val current = scopes[localId] ?: return null
        if (associationId < 0 || addressHint.isBlank()) return null
        val association = BoardAssociation(
            associationId = associationId,
            deviceAddress = addressHint,
            expectedFingerprint = current.scopeId.expectedFingerprint,
        )
        return current.copy(
            association = association,
            trust = BoardScopeTrust.ASSOCIATED_UNVERIFIED,
            ledger = current.ledger.copy(desiredConnected = true),
        ).also { scopes[localId] = it }.deepCopy()
    }

    fun authenticate(
        localId: String,
        boardId: ByteArray,
        presentedFingerprint: BoardFingerprint,
        authenticatedAtEpochMillis: Long,
    ): BoardContext? {
        val current = scopes[localId] ?: return null
        val association = current.association ?: return null
        val authenticatedId = AuthenticatedBoardId.from(boardId) ?: return quarantine(localId)
        if (presentedFingerprint != current.scopeId.expectedFingerprint || authenticatedAtEpochMillis <= 0) {
            return quarantine(localId)
        }
        val collision = scopes.values.any {
            it.scopeId.localId != localId && it.scopeId.authenticatedBoardId == authenticatedId
        }
        if (collision) return quarantine(localId)
        val authenticated = association.copy(
            authenticatedBoardId = boardId.copyOf(),
            authenticatedFingerprint = presentedFingerprint,
        )
        return current.copy(
            scopeId = current.scopeId.copy(authenticatedBoardId = authenticatedId),
            association = authenticated,
            trust = BoardScopeTrust.AUTHENTICATED,
            ledger = current.ledger.copy(
                desiredConnected = true,
                lastAuthenticatedAtEpochMillis = authenticatedAtEpochMillis,
            ),
        ).also { scopes[localId] = it }.deepCopy()
    }

    fun updateAddressAfterAuthentication(
        localId: String,
        boardId: ByteArray,
        fingerprint: BoardFingerprint,
        associationId: Int,
        currentAddress: String,
    ): BoardContext? {
        val context = scopes[localId] ?: return null
        val expectedBoard = context.scopeId.authenticatedBoardId ?: return null
        if (context.trust != BoardScopeTrust.AUTHENTICATED ||
            expectedBoard != AuthenticatedBoardId.from(boardId) ||
            fingerprint != context.scopeId.expectedFingerprint || associationId < 0 ||
            currentAddress.isBlank()
        ) return null
        val association = context.association?.copy(
            associationId = associationId,
            deviceAddress = currentAddress,
        ) ?: return null
        return context.copy(association = association)
            .also { scopes[localId] = it }.deepCopy()
    }

    fun migrateAssociationHint(
        localId: String,
        associationId: Int,
        address: String,
    ): BoardContext? {
        val current = scopes[localId] ?: return null
        val association = current.association ?: return null
        if (associationId < 0 || address.isBlank() ||
            !association.deviceAddress.equals(address, ignoreCase = true) ||
            (association.associationId != BoardAssociation.LEGACY_ADDRESS_ONLY_ASSOCIATION_ID &&
                association.associationId != associationId)
        ) return null
        return current.copy(
            association = association.copy(associationId = associationId),
        ).also { scopes[localId] = it }.deepCopy()
    }

    fun quarantine(localId: String): BoardContext? = quarantineInternal(localId)

    fun beginRevocation(localId: String, operationId: String): BoardContext? =
        transitionRevocation(localId, operationId, BoardScopeTrust.REVOCATION_PENDING)

    fun acknowledgeRevoked(localId: String, operationId: String): BoardContext? =
        transitionRevocation(localId, operationId, BoardScopeTrust.REVOKED_ACKNOWLEDGED)

    fun markForgettable(localId: String): BoardContext? {
        val current = scopes[localId] ?: return null
        if (current.trust != BoardScopeTrust.REVOKED_ACKNOWLEDGED) return null
        return current.copy(
            trust = BoardScopeTrust.FORGETTABLE,
            ledger = current.ledger.copy(desiredConnected = false),
        ).also { scopes[localId] = it }.deepCopy()
    }

    fun forget(localId: String): Boolean {
        val current = scopes[localId] ?: return false
        if (current.trust != BoardScopeTrust.FORGETTABLE &&
            current.trust != BoardScopeTrust.EXPECTED_IDENTITY &&
            current.trust != BoardScopeTrust.ASSOCIATED_UNVERIFIED &&
            current.trust != BoardScopeTrust.QUARANTINED
        ) return false
        scopes.remove(localId)
        if (active == localId) active = scopes.keys.firstOrNull()
        return true
    }

    fun activeLocalId(): String? = active

    private fun quarantineInternal(localId: String): BoardContext? {
        val current = scopes[localId] ?: return null
        return current.copy(
            trust = BoardScopeTrust.QUARANTINED,
            registration = RegistrationState.BoardBindingRequired(),
            recovery = RecoveryState.Idle,
            ledger = current.ledger.copy(desiredConnected = false),
        ).also { scopes[localId] = it }.deepCopy()
    }

    private fun transitionRevocation(
        localId: String,
        operationId: String,
        target: BoardScopeTrust,
    ): BoardContext? {
        val current = scopes[localId] ?: return null
        val validOperation = runCatching {
            UUID.fromString(operationId).toString() == operationId
        }.getOrDefault(false)
        if (!validOperation || current.association?.isAuthenticated != true) return null
        if (target == BoardScopeTrust.REVOCATION_PENDING &&
            current.trust != BoardScopeTrust.AUTHENTICATED
        ) return null
        if (target == BoardScopeTrust.REVOKED_ACKNOWLEDGED &&
            (current.trust != BoardScopeTrust.REVOCATION_PENDING ||
                current.ledger.pendingOperationId != operationId)
        ) return null
        return current.copy(
            trust = target,
            ledger = current.ledger.copy(
                desiredConnected = target == BoardScopeTrust.REVOCATION_PENDING,
                pendingOperationId = operationId,
            ),
        ).also { scopes[localId] = it }.deepCopy()
    }

    private fun rejectDuplicateAuthenticatedBoards() {
        val seen = mutableSetOf<AuthenticatedBoardId>()
        scopes.values.forEach { context ->
            context.scopeId.authenticatedBoardId?.let { require(seen.add(it)) }
        }
    }

    private fun BoardContext.deepCopy() = copy(
        scopeId = scopeId.copy(
            expectedFingerprint = BoardFingerprint.from(
                scopeId.expectedFingerprint.copyBytes(),
            )!!,
            authenticatedBoardId = scopeId.authenticatedBoardId?.let {
                AuthenticatedBoardId.from(it.copyBytes())
            },
        ),
        association = association?.let { value ->
            value.copy(
                expectedFingerprint = BoardFingerprint.from(
                    value.expectedFingerprint.copyBytes(),
                )!!,
                authenticatedBoardId = value.authenticatedBoardId?.copyOf(),
                authenticatedFingerprint = value.authenticatedFingerprint?.let {
                    BoardFingerprint.from(it.copyBytes())
                },
            )
        },
    )

    companion object {
        const val MAX_SCOPES = 16
    }
}
