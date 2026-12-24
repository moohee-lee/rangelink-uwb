package com.astrix.rangelink.data

import android.content.Context
import android.util.Base64
import com.astrix.rangelink.domain.RegistrationState
import com.astrix.rangelink.protocol.generated.ProductionProtocolV2
import com.astrix.rangelink.security.AtomicEncryptedPreferences
import com.astrix.rangelink.transport.BoardAssociation
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.UUID
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

data class RegistrationDraft(
    val normalizedAlias: String,
    val shortSigningKeyFingerprint: String,
    val signingKeyFingerprint: ByteArray? = null,
    val capabilitySnapshotCbor: ByteArray? = null,
    val registrationNonce: ByteArray? = null,
    val requestedAtEpochMillis: Long = 0,
)

enum class WireRegistrationState { PENDING, APPROVED, REJECTED, EXPIRED, REVOKED }

enum class StatusGenerationRelation {
    APPLIED,
    EXACT_IDEMPOTENT,
    STALE,
    EQUAL_GENERATION_DIVERGENT,
}

internal data class RegistrationStatusSnapshot(
    val state: WireRegistrationState,
    val statusGeneration: Long,
    val credentialGeneration: Long?,
    val registrationId: ByteArray?,
    val reasonCode: String?,
    val updatedAtEpochMillis: Long,
    val expiresAtEpochMillis: Long?,
) {
    fun exactlyMatches(other: RegistrationStatusSnapshot): Boolean =
        state == other.state &&
            statusGeneration == other.statusGeneration &&
            credentialGeneration == other.credentialGeneration &&
            nullableBytesEqual(registrationId, other.registrationId) &&
            reasonCode == other.reasonCode &&
            updatedAtEpochMillis == other.updatedAtEpochMillis &&
            expiresAtEpochMillis == other.expiresAtEpochMillis

    companion object {
        fun from(status: RemoteRegistrationStatus) = RegistrationStatusSnapshot(
            state = status.state,
            statusGeneration = status.statusGeneration,
            credentialGeneration = status.credentialGeneration,
            registrationId = status.registrationId?.copyOf(),
            reasonCode = status.reasonCode,
            updatedAtEpochMillis = status.updatedAtEpochMillis,
            expiresAtEpochMillis = status.expiresAtEpochMillis,
        )

        private fun nullableBytesEqual(left: ByteArray?, right: ByteArray?): Boolean = when {
            left == null || right == null -> left == null && right == null
            else -> MessageDigest.isEqual(left, right)
        }
    }
}

internal object RegistrationStatusGenerationPolicy {
    fun classify(
        known: RegistrationStatusSnapshot?,
        incoming: RegistrationStatusSnapshot,
    ): StatusGenerationRelation = when {
        known == null -> StatusGenerationRelation.APPLIED
        incoming.statusGeneration > known.statusGeneration -> StatusGenerationRelation.APPLIED
        incoming.statusGeneration < known.statusGeneration -> StatusGenerationRelation.STALE
        known.exactlyMatches(incoming) -> StatusGenerationRelation.EXACT_IDEMPOTENT
        else -> StatusGenerationRelation.EQUAL_GENERATION_DIVERGENT
    }
}

data class RemoteRegistrationStatus(
    /** Header request_id copied by the board for this transport exchange. */
    val requestId: ByteArray,
    /** Stable logical registration operation identifier carried in the encrypted body. */
    val registrationOperationId: ByteArray,
    val state: WireRegistrationState,
    val statusGeneration: Long,
    val credentialGeneration: Long? = null,
    val registrationId: ByteArray? = null,
    val reasonCode: String? = null,
    val updatedAtEpochMillis: Long,
    val expiresAtEpochMillis: Long? = null,
) {
    init {
        require(requestId.size == REQUEST_ID_BYTES)
        require(registrationOperationId.size == REQUEST_ID_BYTES)
        require(statusGeneration >= 0)
        require(
            credentialGeneration == null || credentialGeneration in 0..UINT32_MAX,
        )
        require(registrationId == null || registrationId.size == REGISTRATION_ID_BYTES)
    }

    companion object {
        const val REQUEST_ID_BYTES = 16
        const val REGISTRATION_ID_BYTES = 16
        const val UINT32_MAX = 0xffff_ffffL
    }
}

sealed interface RegistrationWireResult {
    data class BoardRejected(val code: Int, val retryable: Boolean) : RegistrationWireResult
    data class Status(val status: RemoteRegistrationStatus) : RegistrationWireResult
    data class Unavailable(val retryable: Boolean) : RegistrationWireResult
    data object AuthenticationFailed : RegistrationWireResult
    data object ProtocolRejected : RegistrationWireResult
}

class RegistrationWindowClosedException : Exception()

interface RegistrationTransport {
    /** Returns false for a rejected password; a closed physical window is reported separately. */
    suspend fun unlockRegistration(key: ByteArray): Boolean = false
    /**
     * The logical [registrationOperationId] is stable across reconnects. The authenticated
     * transport creates a fresh header request_id per connection and performs any same-connection
     * exact-wire retry internally.
     */
    suspend fun register(
        registrationOperationId: ByteArray,
        draft: RegistrationDraft,
    ): RegistrationWireResult
    suspend fun query(
        registrationOperationId: ByteArray,
        knownStatusGeneration: Long,
    ): RegistrationWireResult
    suspend fun currentRegistrationCapabilities(): ByteArray?
}

sealed interface RegistrationSubmissionResult {
    data class BoardRejected(val code: Int, val retryable: Boolean) : RegistrationSubmissionResult
    data class Accepted(
        val state: RegistrationState,
        val statusRelation: StatusGenerationRelation,
    ) : RegistrationSubmissionResult
    data object SecureTransportUnavailable : RegistrationSubmissionResult
    data object BoardAuthenticationFailed : RegistrationSubmissionResult
    data object ProtocolRejected : RegistrationSubmissionResult
}

sealed interface LocalStateClearResult {
    data object Cleared : LocalStateClearResult
    data object RevocationPending : LocalStateClearResult
}

interface RegistrationRepository {
    val registration: StateFlow<RegistrationState>
    val onboardingCompleted: Boolean
    /** Null keeps the original installation identity for existing registrations. */
    val identityNamespace: String? get() = null

    suspend fun markOnboardingCompleted()
    suspend fun saveValidatedAlias(normalizedAlias: String)
    suspend fun submit(draft: RegistrationDraft): RegistrationSubmissionResult
    suspend fun synchronize(): RegistrationSubmissionResult
    suspend fun applyAuthenticatedStatus(status: RemoteRegistrationStatus)
    /** Re-evaluates persisted registration material against the current authenticated board. */
    fun refreshBoardBinding()
    /**
     * Clears a transient authentication-failure guard only when the durable registration binding
     * exactly matches the current authenticated board. Registrations without a binding fail closed.
     */
    suspend fun confirmAuthenticatedBoard(): Boolean
    suspend fun markBoardAuthenticationFailed()
    fun hasValidBoardBinding(): Boolean
    suspend fun clearLocalState(): LocalStateClearResult
    /** Explicit user action after an authenticated revoke; never restores old authority. */
    suspend fun beginNewRegistration(): Boolean = false
}

/**
 * Durable registration authority mirror. Only authenticated board responses may create pending,
 * approved, rejected, expired, or revoked UI states; local submission alone never does.
 */
class LocalRegistrationRepository(
    context: Context,
    private val transport: RegistrationTransport = UnavailableRegistrationTransport,
    private val secureRandom: SecureRandom = SecureRandom(),
    private val clock: () -> Long = System::currentTimeMillis,
    private val boardAssociationProvider: () -> BoardAssociation? = { null },
    storageScopeLocalId: String? = null,
) : RegistrationRepository {
    private val preferences = AtomicEncryptedPreferences(
        context = context.applicationContext,
        storageName = storageName(storageScopeLocalId),
        keyAlias = REGISTRATION_STORAGE_KEY_ALIAS,
        legacyPlaintextNames = if (storageScopeLocalId == null) {
            setOf(LEGACY_PLAINTEXT_PREFERENCES_NAME)
        } else {
            emptySet()
        },
    )
    private val lock = Any()
    private val operationMutex = Mutex()
    private var transactionGeneration = 0L
    private val mutableRegistration = MutableStateFlow(loadState())

    override val registration: StateFlow<RegistrationState> = mutableRegistration.asStateFlow()

    override val onboardingCompleted: Boolean
        get() = preferences.getBoolean(KEY_ONBOARDING_COMPLETED, false)

    override val identityNamespace: String?
        get() = synchronized(lock) { preferences.getString(KEY_IDENTITY_NAMESPACE, null) }

    override suspend fun beginNewRegistration(): Boolean = operationMutex.withLock {
        synchronized(lock) {
            // Check persisted authority and exact board binding, not just a UI state or timeout.
            val binding = activeBinding() ?: return@synchronized false
            if (loadState() !is RegistrationState.Revoked || localSafety() != null ||
                !bindingMatches(binding) ||
                preferences.getString(KEY_STATE, null) != WireRegistrationState.REVOKED.name
            ) return@synchronized false
            val retiredOperation = loadBytes(KEY_REGISTRATION_OPERATION_ID)
                ?: return@synchronized false
            val alias = preferences.getString(KEY_ALIAS, null)
            val namespace = UUID.randomUUID().toString()
            // A single encrypted commit changes the identity selector and retires the old
            // operation. A crash cannot combine a new identity with an old approval.
            persist {
                putString(KEY_RETIRED_OPERATION_PREFIX + retiredOperation.toHex(),
                    preferences.getString(KEY_REGISTRATION_ID, "").orEmpty())
                putString(KEY_IDENTITY_NAMESPACE, namespace)
                remove(KEY_SHORT_FINGERPRINT)
                remove(KEY_REGISTRATION_OPERATION_ID)
                remove(KEY_REGISTRATION_NONCE)
                remove(KEY_REGISTRATION_CAPABILITIES)
                remove(KEY_REQUESTED_AT)
                remove(KEY_STATE)
                remove(KEY_STATUS_GENERATION)
                remove(KEY_CREDENTIAL_GENERATION)
                remove(KEY_REGISTRATION_ID)
                remove(KEY_REASON)
                remove(KEY_UPDATED_AT)
                remove(KEY_EXPIRES_AT)
            }
            transactionGeneration += 1
            mutableRegistration.value = RegistrationState.Unregistered(alias)
            true
        }
    }

    override suspend fun markOnboardingCompleted() {
        persist { putBoolean(KEY_ONBOARDING_COMPLETED, true) }
    }

    override suspend fun saveValidatedAlias(normalizedAlias: String) = operationMutex.withLock {
        synchronized(lock) {
            val binding = activeBinding() ?: return@synchronized
            if (
                localSafety() != null ||
                hasDurableAuthorityMaterial() && !bindingMatches(binding)
            ) {
                refreshBoardBinding()
                return@synchronized
            }
            val existingOperation = loadBytes(KEY_REGISTRATION_OPERATION_ID)
            val durableAlias = preferences.getString(KEY_ALIAS, null)
            if (
                existingOperation != null &&
                durableAlias != null &&
                durableAlias != normalizedAlias
            ) return@synchronized
            if (durableAlias != normalizedAlias) {
                persist { putString(KEY_ALIAS, normalizedAlias) }
                transactionGeneration += 1
            }
            if (mutableRegistration.value is RegistrationState.Unregistered) {
                mutableRegistration.value = RegistrationState.Unregistered(normalizedAlias)
            }
        }
    }

    override suspend fun submit(draft: RegistrationDraft): RegistrationSubmissionResult {
        // This is a local snapshot from the already-authenticated channel, but it is still a
        // suspend call and therefore deliberately occurs outside the durable transaction lock.
        val availableCapabilities = draft.capabilitySnapshotCbor?.copyOf()
            ?: transport.currentRegistrationCapabilities()
        val preparation = operationMutex.withLock {
            synchronized(lock) { prepareSubmitLocked(draft, availableCapabilities) }
        }
        if (preparation is ExchangePreparation.Immediate) return preparation.result
        return executePreparedExchange((preparation as ExchangePreparation.Ready).exchange)
    }

    override suspend fun synchronize(): RegistrationSubmissionResult {
        val preparation = operationMutex.withLock {
            synchronized(lock) { prepareSynchronizationLocked() }
        }
        if (preparation is ExchangePreparation.Immediate) return preparation.result
        return executePreparedExchange((preparation as ExchangePreparation.Ready).exchange)
    }

    private suspend fun executePreparedExchange(
        prepared: PreparedExchange,
        allowReplacement: Boolean = true,
    ): RegistrationSubmissionResult {
        var wireResult = if (prepared.draft != null) {
            transport.register(prepared.operationId.copyOf(), prepared.draft)
        } else {
            transport.query(
                prepared.operationId.copyOf(),
                prepared.knownStatusGeneration,
            )
        }
        if (
            allowReplacement && prepared.draft != null &&
            wireResult is RegistrationWireResult.BoardRejected &&
            wireResult.code in setOf(
                ProductionProtocolV2.ErrorCode.EXPIRED,
                ProductionProtocolV2.ErrorCode.CAPABILITY_MISMATCH,
            )
        ) {
            // An old request may already have committed before its response was lost.
            // Only an authenticated NOT_FOUND permits replacing this unconfirmed draft.
            wireResult = transport.query(prepared.operationId.copyOf(), prepared.knownStatusGeneration)
            if (
                wireResult is RegistrationWireResult.BoardRejected &&
                wireResult.code == ProductionProtocolV2.ErrorCode.NOT_FOUND
            ) {
                val capabilities = transport.currentRegistrationCapabilities()
                val replacement = operationMutex.withLock {
                    synchronized(lock) {
                        if (
                            !preparedExchangeStillValid(prepared) ||
                            mutableRegistration.value !is RegistrationState.Unregistered ||
                            localSafety() != null || preferences.contains(KEY_STATE) ||
                            prepared.knownStatusGeneration != 0L
                        ) {
                            ExchangePreparation.Immediate(
                                if (!activeBindingMatches(prepared.binding)) {
                                    RegistrationSubmissionResult.BoardAuthenticationFailed
                                } else {
                                    RegistrationSubmissionResult.ProtocolRejected
                                },
                            )
                        } else {
                            prepareSubmitLocked(
                                prepared.draft,
                                capabilities,
                                replaceUnconfirmedOperation = true,
                            )
                        }
                    }
                }
                if (replacement is ExchangePreparation.Immediate) return replacement.result
                return executePreparedExchange(
                    (replacement as ExchangePreparation.Ready).exchange,
                    allowReplacement = false,
                )
            }
        }
        return operationMutex.withLock {
            synchronized(lock) { reconcileWireResultLocked(prepared, wireResult) }
        }
    }

    override suspend fun applyAuthenticatedStatus(status: RemoteRegistrationStatus) {
        operationMutex.withLock {
            synchronized(lock) {
                if (!hasValidBoardBinding()) {
                    refreshBoardBinding()
                    return@synchronized
                }
                val alias = preferences.getString(KEY_ALIAS, null) ?: return@synchronized
                val fingerprint = preferences.getString(KEY_SHORT_FINGERPRINT, "").orEmpty()
                val operationId = loadBytes(KEY_REGISTRATION_OPERATION_ID)
                    ?: return@synchronized
                if (!operationId.contentEquals(status.registrationOperationId)) return@synchronized
                applyStatusLocked(alias, fingerprint, status, operationId)
            }
        }
    }

    override fun refreshBoardBinding() = synchronized(lock) {
        mutableRegistration.value = loadState()
    }

    override suspend fun confirmAuthenticatedBoard(): Boolean = operationMutex.withLock {
        synchronized(lock) {
            val active = activeBinding()
            if (active == null) {
                markBoardAuthenticationFailedLocked()
                return@synchronized false
            }
            val revocationPending = localSafety() == LocalSafety.REVOCATION_PENDING
            if (hasDurableAuthorityMaterial() && !bindingMatches(active)) {
                // A local revocation intent is stronger than a transient association mismatch.
                // Never let a wrong-board round trip expose the previously-approved state.
                if (!revocationPending) {
                    persist {
                        putString(KEY_LOCAL_SAFETY, LocalSafety.BOARD_IDENTITY_MISMATCH.name)
                    }
                    transactionGeneration += 1
                    mutableRegistration.value = RegistrationState.BoardBindingRequired(
                        preferences.getString(KEY_ALIAS, null),
                    )
                } else {
                    mutableRegistration.value = revocationPendingState()
                }
                return@synchronized false
            }
            if (localSafety() == LocalSafety.BOARD_IDENTITY_MISMATCH) {
                persist { remove(KEY_LOCAL_SAFETY) }
                transactionGeneration += 1
            }
            refreshBoardBinding()
            true
        }
    }

    override suspend fun markBoardAuthenticationFailed() {
        operationMutex.withLock {
            synchronized(lock) { markBoardAuthenticationFailedLocked() }
        }
    }

    override fun hasValidBoardBinding(): Boolean = synchronized(lock) {
        val active = activeBinding() ?: return@synchronized false
        !hasDurableAuthorityMaterial() || bindingMatches(active)
    }

    override suspend fun clearLocalState(): LocalStateClearResult = operationMutex.withLock {
        synchronized(lock) {
            if (hasDurableAuthorityMaterial()) {
                val requestedAt = clock().takeIf { it > 0 } ?: 1L
                persist {
                    putString(KEY_LOCAL_SAFETY, LocalSafety.REVOCATION_PENDING.name)
                    putLong(KEY_LOCAL_SAFETY_AT, requestedAt)
                }
                transactionGeneration += 1
                mutableRegistration.value = revocationPendingState()
                return@synchronized LocalStateClearResult.RevocationPending
            }
            persist {
                remove(KEY_ALIAS)
                remove(KEY_SHORT_FINGERPRINT)
                remove(KEY_REGISTRATION_OPERATION_ID)
                remove(KEY_REGISTRATION_NONCE)
                remove(KEY_REGISTRATION_CAPABILITIES)
                remove(KEY_REQUESTED_AT)
                remove(KEY_STATE)
                remove(KEY_STATUS_GENERATION)
                remove(KEY_CREDENTIAL_GENERATION)
                remove(KEY_REGISTRATION_ID)
                remove(KEY_REASON)
                remove(KEY_UPDATED_AT)
                remove(KEY_EXPIRES_AT)
                remove(KEY_BOUND_BOARD_ID)
                remove(KEY_BOUND_BOARD_FINGERPRINT)
                remove(KEY_LOCAL_SAFETY)
                remove(KEY_LOCAL_SAFETY_AT)
            }
            transactionGeneration += 1
            mutableRegistration.value = RegistrationState.Unregistered()
            LocalStateClearResult.Cleared
        }
    }

    private fun prepareSubmitLocked(
        draft: RegistrationDraft,
        availableCapabilities: ByteArray?,
        replaceUnconfirmedOperation: Boolean = false,
    ): ExchangePreparation {
        val binding = activeBinding()
            ?: return ExchangePreparation.Immediate(
                RegistrationSubmissionResult.BoardAuthenticationFailed,
            )
        if (
            mutableRegistration.value is RegistrationState.Revoked ||
            mutableRegistration.value is RegistrationState.RevocationPending ||
            mutableRegistration.value is RegistrationState.BoardBindingRequired
        ) {
            return ExchangePreparation.Immediate(RegistrationSubmissionResult.ProtocolRejected)
        }
        if (hasDurableAuthorityMaterial() && !bindingMatches(binding)) {
            refreshBoardBinding()
            return ExchangePreparation.Immediate(
                RegistrationSubmissionResult.BoardAuthenticationFailed,
            )
        }
        val terminalRetry = mutableRegistration.value is RegistrationState.Rejected ||
            mutableRegistration.value is RegistrationState.Expired
        var operationId = loadBytes(KEY_REGISTRATION_OPERATION_ID)
        if (terminalRetry || replaceUnconfirmedOperation) operationId = null

        val durableDraft: RegistrationDraft
        if (operationId == null) {
            val capabilitySnapshot = availableCapabilities?.copyOf()
                ?: return ExchangePreparation.Immediate(
                    RegistrationSubmissionResult.SecureTransportUnavailable,
                )
            if (!validCapabilitySnapshot(capabilitySnapshot)) {
                return ExchangePreparation.Immediate(RegistrationSubmissionResult.ProtocolRejected)
            }
            operationId = ByteArray(RemoteRegistrationStatus.REQUEST_ID_BYTES)
                .also(secureRandom::nextBytes)
            val nonce = ByteArray(REGISTRATION_NONCE_BYTES).also(secureRandom::nextBytes)
            val requestedAt = clock()
            if (requestedAt <= 0) {
                return ExchangePreparation.Immediate(RegistrationSubmissionResult.ProtocolRejected)
            }
            persistNewOperation(
                draft = draft,
                operationId = operationId,
                nonce = nonce,
                requestedAt = requestedAt,
                capabilitySnapshot = capabilitySnapshot,
                binding = binding,
            )
            transactionGeneration += 1
            mutableRegistration.value = RegistrationState.Unregistered(draft.normalizedAlias)
            durableDraft = draft.copy(
                capabilitySnapshotCbor = capabilitySnapshot,
                registrationNonce = nonce,
                requestedAtEpochMillis = requestedAt,
            )
        } else {
            durableDraft = loadDurableDraft()
                ?: return ExchangePreparation.Immediate(
                    RegistrationSubmissionResult.ProtocolRejected,
                )
            if (
                durableDraft.normalizedAlias != draft.normalizedAlias ||
                durableDraft.shortSigningKeyFingerprint != draft.shortSigningKeyFingerprint
            ) {
                return ExchangePreparation.Immediate(RegistrationSubmissionResult.ProtocolRejected)
            }
        }
        return ExchangePreparation.Ready(
            preparedExchange(
                binding = binding,
                operationId = operationId,
                alias = durableDraft.normalizedAlias,
                fingerprint = durableDraft.shortSigningKeyFingerprint,
                draft = durableDraft,
            ),
        )
    }

    private fun prepareSynchronizationLocked(): ExchangePreparation {
        if (!hasValidBoardBinding()) {
            refreshBoardBinding()
            return ExchangePreparation.Immediate(
                RegistrationSubmissionResult.BoardAuthenticationFailed,
            )
        }
        val binding = activeBinding()
            ?: return ExchangePreparation.Immediate(
                RegistrationSubmissionResult.BoardAuthenticationFailed,
            )
        val operationId = loadBytes(KEY_REGISTRATION_OPERATION_ID)
            ?: return ExchangePreparation.Immediate(
                RegistrationSubmissionResult.SecureTransportUnavailable,
            )
        val alias = preferences.getString(KEY_ALIAS, null)
            ?: return ExchangePreparation.Immediate(
                RegistrationSubmissionResult.SecureTransportUnavailable,
            )
        val fingerprint = preferences.getString(KEY_SHORT_FINGERPRINT, "").orEmpty()
        val draft = if (mutableRegistration.value is RegistrationState.Unregistered) {
            loadDurableDraft()
                ?: return ExchangePreparation.Immediate(
                    RegistrationSubmissionResult.ProtocolRejected,
                )
        } else {
            null
        }
        return ExchangePreparation.Ready(
            preparedExchange(
                binding = binding,
                operationId = operationId,
                alias = alias,
                fingerprint = fingerprint,
                draft = draft,
            ),
        )
    }

    private fun preparedExchange(
        binding: ActiveBoardBinding,
        operationId: ByteArray,
        alias: String,
        fingerprint: String,
        draft: RegistrationDraft?,
    ) = PreparedExchange(
        transactionGeneration = transactionGeneration,
        binding = binding.deepCopy(),
        operationId = operationId.copyOf(),
        alias = alias,
        fingerprint = fingerprint,
        draft = draft?.copy(
            signingKeyFingerprint = draft.signingKeyFingerprint?.copyOf(),
            capabilitySnapshotCbor = draft.capabilitySnapshotCbor?.copyOf(),
            registrationNonce = draft.registrationNonce?.copyOf(),
        ),
        knownStatusGeneration = preferences.getLong(KEY_STATUS_GENERATION, 0),
        expectedLocalSafety = localSafety(),
    )

    private fun reconcileWireResultLocked(
        prepared: PreparedExchange,
        result: RegistrationWireResult,
    ): RegistrationSubmissionResult {
        if (!preparedExchangeStillValid(prepared)) {
            return if (!activeBindingMatches(prepared.binding)) {
                RegistrationSubmissionResult.BoardAuthenticationFailed
            } else {
                RegistrationSubmissionResult.ProtocolRejected
            }
        }
        return when (result) {
            is RegistrationWireResult.BoardRejected -> RegistrationSubmissionResult.BoardRejected(result.code, result.retryable)
            is RegistrationWireResult.Unavailable ->
                RegistrationSubmissionResult.SecureTransportUnavailable
            RegistrationWireResult.AuthenticationFailed -> {
                markBoardAuthenticationFailedLocked()
                RegistrationSubmissionResult.BoardAuthenticationFailed
            }
            RegistrationWireResult.ProtocolRejected ->
                RegistrationSubmissionResult.ProtocolRejected
            is RegistrationWireResult.Status -> {
                if (!prepared.operationId.contentEquals(result.status.registrationOperationId)) {
                    RegistrationSubmissionResult.ProtocolRejected
                } else {
                    when (
                        val applied = applyStatusLocked(
                            prepared.alias,
                            prepared.fingerprint,
                            result.status,
                            prepared.operationId,
                        )
                    ) {
                        is StatusApplication.Accepted -> RegistrationSubmissionResult.Accepted(
                            state = applied.state,
                            statusRelation = applied.relation,
                        )
                        StatusApplication.Rejected ->
                            RegistrationSubmissionResult.ProtocolRejected
                    }
                }
            }
        }
    }

    private fun applyStatusLocked(
        alias: String,
        fingerprint: String,
        status: RemoteRegistrationStatus,
        registrationOperationId: ByteArray,
    ): StatusApplication {
        val current = mutableRegistration.value
        if (!hasValidBoardBinding()) return StatusApplication.Rejected
        if (
            (
                current is RegistrationState.RevocationPending ||
                    current is RegistrationState.BoardBindingRequired ||
                    localSafety() != null
            ) &&
            status.state != WireRegistrationState.REVOKED
        ) return StatusApplication.Rejected

        val relation = classifyStatusGenerationLocked(status)
        if (
            relation == StatusGenerationRelation.STALE ||
            relation == StatusGenerationRelation.EQUAL_GENERATION_DIVERGENT
        ) return StatusApplication.Rejected
        if (relation == StatusGenerationRelation.EXACT_IDEMPOTENT) {
            return StatusApplication.Accepted(current, relation)
        }
        if (current is RegistrationState.Revoked && status.state != WireRegistrationState.REVOKED) {
            return StatusApplication.Rejected
        }

        val next = when (status.state) {
            WireRegistrationState.PENDING -> RegistrationState.Pending(
                alias = alias,
                requestReference = registrationOperationId.toHex(),
                shortKeyFingerprint = fingerprint,
                submittedAtEpochMillis = status.updatedAtEpochMillis.takeIf { it > 0 } ?: clock(),
                statusGeneration = status.statusGeneration,
                expiresAtEpochMillis = status.expiresAtEpochMillis,
            )
            WireRegistrationState.APPROVED -> {
                val generation = status.credentialGeneration
                val registrationId = status.registrationId
                if (generation == null || generation <= 0 || registrationId == null) {
                    return StatusApplication.Rejected
                }
                RegistrationState.Approved(
                    alias = alias,
                    shortKeyFingerprint = fingerprint,
                    credentialVersion = generation,
                    registrationId = registrationId.copyOf(),
                    statusGeneration = status.statusGeneration,
                    expiresAtEpochMillis = status.expiresAtEpochMillis,
                )
            }
            WireRegistrationState.REJECTED -> RegistrationState.Rejected(alias, status.reasonCode)
            WireRegistrationState.EXPIRED -> RegistrationState.Expired(alias)
            WireRegistrationState.REVOKED -> RegistrationState.Revoked(
                alias,
                status.updatedAtEpochMillis.takeIf { it > 0 } ?: clock(),
                status.reasonCode,
            )
        }
        persist(status)
        transactionGeneration += 1
        mutableRegistration.value = next
        return StatusApplication.Accepted(next, relation)
    }

    private fun preparedExchangeStillValid(prepared: PreparedExchange): Boolean {
        if (transactionGeneration != prepared.transactionGeneration) return false
        if (localSafety() != prepared.expectedLocalSafety) return false
        val currentOperationId = loadBytes(KEY_REGISTRATION_OPERATION_ID) ?: return false
        if (!MessageDigest.isEqual(currentOperationId, prepared.operationId)) return false
        if (preferences.getString(KEY_ALIAS, null) != prepared.alias) return false
        if (preferences.getString(KEY_SHORT_FINGERPRINT, "").orEmpty() != prepared.fingerprint) {
            return false
        }
        return activeBindingMatches(prepared.binding)
    }

    private fun activeBindingMatches(expected: ActiveBoardBinding): Boolean {
        val active = activeBinding() ?: return false
        return MessageDigest.isEqual(active.boardId, expected.boardId) &&
            MessageDigest.isEqual(active.fingerprint, expected.fingerprint) &&
            bindingMatches(active)
    }

    private fun classifyStatusGenerationLocked(
        status: RemoteRegistrationStatus,
    ): StatusGenerationRelation {
        if (!preferences.contains(KEY_STATE)) return StatusGenerationRelation.APPLIED
        val known = persistedStatusSnapshotLocked()
            ?: return StatusGenerationRelation.EQUAL_GENERATION_DIVERGENT
        return RegistrationStatusGenerationPolicy.classify(
            known = known,
            incoming = RegistrationStatusSnapshot.from(status),
        )
    }

    private fun persistedStatusSnapshotLocked(): RegistrationStatusSnapshot? {
        val state = preferences.getString(KEY_STATE, null)?.let {
            runCatching { WireRegistrationState.valueOf(it) }.getOrNull()
        } ?: return null
        if (
            !preferences.contains(KEY_STATUS_GENERATION) ||
            !preferences.contains(KEY_UPDATED_AT)
        ) return null
        val registrationId = if (preferences.contains(KEY_REGISTRATION_ID)) {
            loadBytes(KEY_REGISTRATION_ID) ?: return null
        } else {
            null
        }
        return RegistrationStatusSnapshot(
            state = state,
            statusGeneration = preferences.getLong(KEY_STATUS_GENERATION, -1),
            credentialGeneration = preferences.takeIf {
                it.contains(KEY_CREDENTIAL_GENERATION)
            }?.getLong(KEY_CREDENTIAL_GENERATION, 0),
            registrationId = registrationId,
            reasonCode = preferences.takeIf { it.contains(KEY_REASON) }
                ?.getString(KEY_REASON, null),
            updatedAtEpochMillis = preferences.getLong(KEY_UPDATED_AT, 0),
            expiresAtEpochMillis = preferences.takeIf { it.contains(KEY_EXPIRES_AT) }
                ?.getLong(KEY_EXPIRES_AT, 0),
        )
    }

    private fun markBoardAuthenticationFailedLocked() {
        if (localSafety() == LocalSafety.REVOCATION_PENDING) {
            mutableRegistration.value = revocationPendingState()
            return
        }
        if (localSafety() != LocalSafety.BOARD_IDENTITY_MISMATCH) {
            persist {
                putString(KEY_LOCAL_SAFETY, LocalSafety.BOARD_IDENTITY_MISMATCH.name)
            }
            transactionGeneration += 1
        }
        mutableRegistration.value = RegistrationState.BoardBindingRequired(
            preferences.getString(KEY_ALIAS, null),
        )
    }

    private fun revocationPendingState() = RegistrationState.RevocationPending(
        alias = preferences.getString(KEY_ALIAS, null).orEmpty(),
        requestedAtEpochMillis = preferences.getLong(KEY_LOCAL_SAFETY_AT, 0),
    )

    private fun persist(status: RemoteRegistrationStatus) {
        persist {
            putString(KEY_STATE, status.state.name)
            putLong(KEY_STATUS_GENERATION, status.statusGeneration)
            status.credentialGeneration?.let { putLong(KEY_CREDENTIAL_GENERATION, it) }
                ?: remove(KEY_CREDENTIAL_GENERATION)
            status.registrationId?.let { putString(KEY_REGISTRATION_ID, encode(it)) }
                ?: remove(KEY_REGISTRATION_ID)
            status.reasonCode?.let { putString(KEY_REASON, it) } ?: remove(KEY_REASON)
            putLong(KEY_UPDATED_AT, status.updatedAtEpochMillis)
            status.expiresAtEpochMillis?.let { putLong(KEY_EXPIRES_AT, it) }
                ?: remove(KEY_EXPIRES_AT)
            if (status.state == WireRegistrationState.REVOKED) {
                remove(KEY_LOCAL_SAFETY)
                remove(KEY_LOCAL_SAFETY_AT)
            }
        }
    }

    private fun loadState(): RegistrationState {
        val alias = preferences.getString(KEY_ALIAS, null)
            ?: return RegistrationState.Unregistered()
        when (localSafety()) {
            LocalSafety.REVOCATION_PENDING -> return RegistrationState.RevocationPending(
                alias = alias,
                requestedAtEpochMillis = preferences.getLong(KEY_LOCAL_SAFETY_AT, 0),
            )
            LocalSafety.BOARD_IDENTITY_MISMATCH ->
                return RegistrationState.BoardBindingRequired(alias)
            null -> Unit
        }
        if (hasDurableAuthorityMaterial() && !hasValidBoardBinding()) {
            return RegistrationState.BoardBindingRequired(alias)
        }
        val state = preferences.getString(KEY_STATE, null)?.let {
            runCatching { WireRegistrationState.valueOf(it) }.getOrNull()
        } ?: return RegistrationState.Unregistered(alias)
        val statusGeneration = preferences.getLong(KEY_STATUS_GENERATION, 0)
        val updatedAt = preferences.getLong(KEY_UPDATED_AT, 0)
        val expiresAt = preferences.takeIf { it.contains(KEY_EXPIRES_AT) }
            ?.getLong(KEY_EXPIRES_AT, 0)
        if (state != WireRegistrationState.REVOKED && state != WireRegistrationState.REJECTED &&
            expiresAt != null && expiresAt <= clock()
        ) return RegistrationState.Expired(alias)
        return when (state) {
            WireRegistrationState.PENDING -> RegistrationState.Pending(
                alias,
                loadBytes(KEY_REGISTRATION_OPERATION_ID)?.toHex().orEmpty(),
                updatedAt,
                statusGeneration,
                expiresAt,
                preferences.getString(KEY_SHORT_FINGERPRINT, "").orEmpty(),
            )
            WireRegistrationState.APPROVED -> {
                val registrationId = loadBytes(KEY_REGISTRATION_ID)
                val credential = preferences.getLong(KEY_CREDENTIAL_GENERATION, 0)
                if (registrationId?.size != RemoteRegistrationStatus.REGISTRATION_ID_BYTES || credential <= 0) {
                    RegistrationState.Unregistered(alias)
                } else {
                    RegistrationState.Approved(
                        alias,
                        preferences.getString(KEY_SHORT_FINGERPRINT, "").orEmpty(),
                        credential,
                        registrationId,
                        statusGeneration,
                        expiresAt,
                    )
                }
            }
            WireRegistrationState.REJECTED -> RegistrationState.Rejected(
                alias,
                preferences.getString(KEY_REASON, null),
            )
            WireRegistrationState.EXPIRED -> RegistrationState.Expired(alias)
            WireRegistrationState.REVOKED -> RegistrationState.Revoked(
                alias,
                updatedAt,
                preferences.getString(KEY_REASON, null),
            )
        }
    }

    private fun saveBytes(key: String, bytes: ByteArray) {
        persist { putString(key, encode(bytes)) }
    }

    private fun validCapabilitySnapshot(bytes: ByteArray): Boolean =
        bytes.isNotEmpty() && bytes.size <= MAX_CAPABILITY_SNAPSHOT_BYTES

    private fun persistNewOperation(
        draft: RegistrationDraft,
        operationId: ByteArray,
        nonce: ByteArray,
        requestedAt: Long,
        capabilitySnapshot: ByteArray,
        binding: ActiveBoardBinding,
    ) {
        persist {
            putString(KEY_ALIAS, draft.normalizedAlias)
            putString(KEY_SHORT_FINGERPRINT, draft.shortSigningKeyFingerprint)
            putString(KEY_REGISTRATION_OPERATION_ID, encode(operationId))
            putString(KEY_REGISTRATION_NONCE, encode(nonce))
            putString(KEY_REGISTRATION_CAPABILITIES, encode(capabilitySnapshot))
            putLong(KEY_REQUESTED_AT, requestedAt)
            putString(KEY_BOUND_BOARD_ID, encode(binding.boardId))
            putString(KEY_BOUND_BOARD_FINGERPRINT, encode(binding.fingerprint))
            remove(KEY_STATE)
            remove(KEY_STATUS_GENERATION)
            remove(KEY_CREDENTIAL_GENERATION)
            remove(KEY_REGISTRATION_ID)
            remove(KEY_REASON)
            remove(KEY_UPDATED_AT)
            remove(KEY_EXPIRES_AT)
            remove(KEY_LOCAL_SAFETY)
            remove(KEY_LOCAL_SAFETY_AT)
        }
    }

    private fun loadDurableDraft(): RegistrationDraft? {
        val alias = preferences.getString(KEY_ALIAS, null) ?: return null
        val fingerprint = preferences.getString(KEY_SHORT_FINGERPRINT, null) ?: return null
        val capabilitySnapshot = loadBytes(KEY_REGISTRATION_CAPABILITIES)
            ?.takeIf(::validCapabilitySnapshot) ?: return null
        val nonce = loadBytes(KEY_REGISTRATION_NONCE)
            ?.takeIf { it.size == REGISTRATION_NONCE_BYTES } ?: return null
        val requestedAt = preferences.getLong(KEY_REQUESTED_AT, 0).takeIf { it > 0 } ?: return null
        return RegistrationDraft(
            normalizedAlias = alias,
            shortSigningKeyFingerprint = fingerprint,
            capabilitySnapshotCbor = capabilitySnapshot,
            registrationNonce = nonce,
            requestedAtEpochMillis = requestedAt,
        )
    }

    private fun persist(block: android.content.SharedPreferences.Editor.() -> Unit) {
        val editor = preferences.edit()
        editor.block()
        check(editor.commit()) { "Encrypted registration state could not be committed" }
    }

    private fun loadBytes(key: String): ByteArray? = preferences.getString(key, null)?.let {
        runCatching { Base64.decode(it, Base64.NO_WRAP) }.getOrNull()
    }

    private fun encode(bytes: ByteArray): String = Base64.encodeToString(bytes, Base64.NO_WRAP)
    private fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it.toInt() and 0xff) }

    private fun activeBinding(): ActiveBoardBinding? {
        val association = boardAssociationProvider()?.takeIf { it.isAuthenticated } ?: return null
        val boardId = association.authenticatedBoardId
            ?.takeIf { it.size == BoardAssociation.BOARD_ID_BYTES } ?: return null
        val fingerprint = association.authenticatedFingerprint?.copyBytes() ?: return null
        return ActiveBoardBinding(boardId.copyOf(), fingerprint)
    }

    private fun bindingMatches(active: ActiveBoardBinding): Boolean {
        val storedBoardId = loadBytes(KEY_BOUND_BOARD_ID) ?: return false
        val storedFingerprint = loadBytes(KEY_BOUND_BOARD_FINGERPRINT) ?: return false
        return storedBoardId.size == BoardAssociation.BOARD_ID_BYTES &&
            storedFingerprint.size == 32 &&
            MessageDigest.isEqual(storedBoardId, active.boardId) &&
            MessageDigest.isEqual(storedFingerprint, active.fingerprint)
    }

    private fun hasDurableAuthorityMaterial(): Boolean =
        loadBytes(KEY_REGISTRATION_OPERATION_ID) != null || preferences.contains(KEY_STATE)

    private fun localSafety(): LocalSafety? = preferences.getString(KEY_LOCAL_SAFETY, null)?.let {
        runCatching { LocalSafety.valueOf(it) }.getOrNull()
    }

    private data class ActiveBoardBinding(
        val boardId: ByteArray,
        val fingerprint: ByteArray,
    ) {
        fun deepCopy() = ActiveBoardBinding(boardId.copyOf(), fingerprint.copyOf())
    }

    private data class PreparedExchange(
        val transactionGeneration: Long,
        val binding: ActiveBoardBinding,
        val operationId: ByteArray,
        val alias: String,
        val fingerprint: String,
        val draft: RegistrationDraft?,
        val knownStatusGeneration: Long,
        val expectedLocalSafety: LocalSafety?,
    )

    private sealed interface ExchangePreparation {
        data class Ready(val exchange: PreparedExchange) : ExchangePreparation
        data class Immediate(
            val result: RegistrationSubmissionResult,
        ) : ExchangePreparation
    }

    private sealed interface StatusApplication {
        data class Accepted(
            val state: RegistrationState,
            val relation: StatusGenerationRelation,
        ) : StatusApplication
        data object Rejected : StatusApplication
    }

    private enum class LocalSafety {
        BOARD_IDENTITY_MISMATCH,
        REVOCATION_PENDING,
    }

    companion object {
        internal fun storageName(scopeLocalId: String?): String =
            scopeLocalId?.let { "$SCOPED_PREFERENCES_PREFIX$it" } ?: PREFERENCES_NAME

        const val PREFERENCES_NAME = "rangelink_registration_v2_encrypted"
        private const val SCOPED_PREFERENCES_PREFIX = "rangelink_registration_v3_"
        const val LEGACY_PLAINTEXT_PREFERENCES_NAME = "rangelink_registration_v2"
        const val REGISTRATION_STORAGE_KEY_ALIAS =
            "com.astrix.rangelink.registration.storage.v2"
        const val KEY_ONBOARDING_COMPLETED = "onboarding_completed"
        const val KEY_ALIAS = "validated_alias"
        const val KEY_SHORT_FINGERPRINT = "short_signing_fingerprint"
        const val KEY_REGISTRATION_OPERATION_ID = "registration_operation_id"
        const val KEY_REGISTRATION_NONCE = "registration_nonce"
        const val KEY_REGISTRATION_CAPABILITIES = "registration_capabilities_cbor"
        const val KEY_REQUESTED_AT = "requested_at"
        const val KEY_STATE = "state"
        const val KEY_STATUS_GENERATION = "status_generation"
        const val KEY_CREDENTIAL_GENERATION = "credential_generation"
        const val KEY_REGISTRATION_ID = "registration_id"
        const val KEY_REASON = "reason"
        const val KEY_UPDATED_AT = "updated_at"
        const val KEY_EXPIRES_AT = "expires_at"
        const val KEY_BOUND_BOARD_ID = "bound_board_id"
        const val KEY_BOUND_BOARD_FINGERPRINT = "bound_board_fingerprint"
        const val KEY_LOCAL_SAFETY = "local_safety"
        const val KEY_LOCAL_SAFETY_AT = "local_safety_at"
        const val KEY_IDENTITY_NAMESPACE = "identity_namespace"
        const val KEY_RETIRED_OPERATION_PREFIX = "retired_operation_"
        const val MAX_CAPABILITY_SNAPSHOT_BYTES = 1024
        const val REGISTRATION_NONCE_BYTES = 32
    }
}

private object UnavailableRegistrationTransport : RegistrationTransport {
    override suspend fun register(
        registrationOperationId: ByteArray,
        draft: RegistrationDraft,
    ): RegistrationWireResult = RegistrationWireResult.Unavailable(retryable = true)

    override suspend fun query(
        registrationOperationId: ByteArray,
        knownStatusGeneration: Long,
    ): RegistrationWireResult = RegistrationWireResult.Unavailable(retryable = true)

    override suspend fun currentRegistrationCapabilities(): ByteArray? = null
}
