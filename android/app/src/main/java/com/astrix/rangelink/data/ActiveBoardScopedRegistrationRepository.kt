package com.astrix.rangelink.data

import android.content.Context
import android.content.SharedPreferences
import android.util.Base64
import com.astrix.rangelink.domain.RegistrationState
import com.astrix.rangelink.security.AtomicEncryptedPreferences
import com.astrix.rangelink.transport.BoardAssociation
import com.astrix.rangelink.transport.BoardScopeRepository
import com.astrix.rangelink.transport.BoardScopeTrust
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.UUID
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.launch

internal fun shouldPruneRegistrationRepository(
    contextIds: Set<String>,
    activeLocalId: String?,
    localId: String,
    state: RegistrationState,
): Boolean =
    localId !in contextIds &&
        localId != activeLocalId &&
        state !is RegistrationState.RevocationPending

/**
 * Active-board facade over independently encrypted per-scope registration
 * stores. The UI remains intentionally single-active-board, while every API
 * lookup is pinned to an immutable local scope UUID and exact authenticated
 * board association.
 */
class ActiveBoardScopedRegistrationRepository(
    context: Context,
    private val transport: RegistrationTransport,
    private val scopes: BoardScopeRepository,
    private val secureRandom: SecureRandom = SecureRandom(),
    private val clock: () -> Long = System::currentTimeMillis,
) : RegistrationRepository {
    private val appContext = context.applicationContext
    private val owner = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private val global = AtomicEncryptedPreferences(
        appContext,
        GLOBAL_STORAGE,
        GLOBAL_KEY_ALIAS,
    )
    private val repositoryLock = Any()
    private val repositories = mutableMapOf<String, LocalRegistrationRepository>()
    private val binding = ActiveRegistrationBinding(
        owner = owner,
        currentScope = { if (scopes.storageQuarantined) null else scopes.activeLocalId.value },
        create = ::repositoryFor,
        states = { it.registration },
        onState = { localId, state ->
            if (state is RegistrationState.Revoked) {
                val operationId = scopes.context(localId)?.ledger?.pendingOperationId
                if (operationId != null && scopes.acknowledgeRevoked(localId, operationId)) {
                    scopes.markForgettable(localId)
                }
            }
        },
    )

    override val registration: StateFlow<RegistrationState> = binding.registration
    override val onboardingCompleted: Boolean
        get() = global.getBoolean(KEY_ONBOARDING, migrateGlobalOnboarding())
    override val identityNamespace: String?
        get() = current()?.identityNamespace

    init {
        migrateGlobalOnboarding()
        binding.rebind()
        owner.launch {
            combine(scopes.contexts, scopes.activeLocalId) { contexts, activeLocalId ->
                contexts to activeLocalId
            }.collect { (contexts, activeLocalId) ->
                binding.rebind()
                pruneRepositories(contexts.map { it.scopeId.localId }.toSet(), activeLocalId)
            }
        }
    }

    override suspend fun markOnboardingCompleted() {
        check(global.edit().putBoolean(KEY_ONBOARDING, true).commit())
    }

    override suspend fun saveValidatedAlias(normalizedAlias: String) {
        current()?.saveValidatedAlias(normalizedAlias)
    }

    override suspend fun submit(draft: RegistrationDraft): RegistrationSubmissionResult =
        current()?.submit(draft) ?: RegistrationSubmissionResult.BoardAuthenticationFailed

    override suspend fun synchronize(): RegistrationSubmissionResult =
        current()?.synchronize() ?: RegistrationSubmissionResult.BoardAuthenticationFailed

    override suspend fun applyAuthenticatedStatus(status: RemoteRegistrationStatus) {
        current()?.applyAuthenticatedStatus(status)
    }

    override fun refreshBoardBinding() {
        val selection = binding.current() ?: return
        selection.repository.refreshBoardBinding()
        binding.publish(selection, selection.repository.registration.value)
    }

    override suspend fun confirmAuthenticatedBoard(): Boolean =
        current()?.confirmAuthenticatedBoard() == true

    override suspend fun markBoardAuthenticationFailed() {
        current()?.markBoardAuthenticationFailed()
    }

    override fun hasValidBoardBinding(): Boolean = current()?.hasValidBoardBinding() == true

    override suspend fun clearLocalState(): LocalStateClearResult {
        val selection = binding.current() ?: return LocalStateClearResult.Cleared
        val localId = selection.localId
        val result = selection.repository.clearLocalState()
        if (result == LocalStateClearResult.RevocationPending) {
            val context = scopes.context(localId)
            if (context?.trust == BoardScopeTrust.AUTHENTICATED) {
                scopes.beginRevocation(localId, UUID.randomUUID().toString())
            }
        }
        return result
    }

    override suspend fun beginNewRegistration(): Boolean {
        val selection = binding.current() ?: return false
        val repository = selection.repository
        if (!repository.beginNewRegistration()) return false
        return binding.publish(selection, repository.registration.value)
    }

    private fun current(): LocalRegistrationRepository? = binding.current()?.repository

    private fun repositoryFor(localId: String): LocalRegistrationRepository =
        synchronized(repositoryLock) { repositories[localId] } ?: synchronized(repositoryLock) {
            repositories.getOrPut(localId) {
                migrateLegacyRegistrationIfExact(localId)
                LocalRegistrationRepository(
                    context = appContext,
                    transport = transport,
                    secureRandom = secureRandom,
                    clock = clock,
                    boardAssociationProvider = {
                        scopes.context(localId)?.association?.takeIf { it.isAuthenticated }
                    },
                    storageScopeLocalId = localId,
                )
            }
        }

    private fun pruneRepositories(contextIds: Set<String>, activeLocalId: String?) = synchronized(repositoryLock) {
        repositories.entries.removeAll { (localId, repository) ->
            shouldPruneRegistrationRepository(
                contextIds = contextIds,
                activeLocalId = activeLocalId,
                localId = localId,
                state = repository.registration.value,
            )
        }
    }

    private fun migrateGlobalOnboarding(): Boolean {
        if (global.contains(KEY_ONBOARDING)) {
            return global.getBoolean(KEY_ONBOARDING, false)
        }

        val legacy = AtomicEncryptedPreferences(
            appContext,
            LocalRegistrationRepository.PREFERENCES_NAME,
            LocalRegistrationRepository.REGISTRATION_STORAGE_KEY_ALIAS,
        )
        val value = legacy.getBoolean(LocalRegistrationRepository.KEY_ONBOARDING_COMPLETED, false)
        check(global.edit().putBoolean(KEY_ONBOARDING, value).commit())
        return value
    }

    private fun migrateLegacyRegistrationIfExact(localId: String) {
        val marker = "$KEY_MIGRATED_PREFIX$localId"
        if (global.getBoolean(marker, false)) return
        val target = AtomicEncryptedPreferences(
            appContext,
            LocalRegistrationRepository.storageName(localId),
            LocalRegistrationRepository.REGISTRATION_STORAGE_KEY_ALIAS,
        )
        if (target.all.isEmpty()) {
            val legacy = AtomicEncryptedPreferences(
                appContext,
                LocalRegistrationRepository.PREFERENCES_NAME,
                LocalRegistrationRepository.REGISTRATION_STORAGE_KEY_ALIAS,
            )
            val association = scopes.context(localId)?.association
            if (association != null && association.isAuthenticated &&
                legacyBindingMatches(legacy, association)
            ) {
                val editor = target.edit()
                legacy.all.forEach { (key, value) ->
                    if (key in MIGRATABLE_KEYS && value != null) {
                        editor.putSupported(key, value)
                    }
                }
                check(editor.commit()) { "Scoped registration migration commit failed" }
            }
            // The scalar root is never consulted again. Clearing it after the
            // target commit prevents one board's alias/key metadata from being
            // projected under another active scope.
            check(legacy.edit().clear().commit())
        }
        check(global.edit().putBoolean(marker, true).commit())
    }

    private fun legacyBindingMatches(
        legacy: SharedPreferences,
        association: BoardAssociation,
    ): Boolean {
        val board = decode(legacy.getString(LocalRegistrationRepository.KEY_BOUND_BOARD_ID, null))
        val fingerprint = decode(
            legacy.getString(LocalRegistrationRepository.KEY_BOUND_BOARD_FINGERPRINT, null),
        )
        return board != null && fingerprint != null &&
            association.authenticatedBoardId?.let { MessageDigest.isEqual(board, it) } == true &&
            association.authenticatedFingerprint?.copyBytes()?.let {
                MessageDigest.isEqual(fingerprint, it)
            } == true
    }

    private fun SharedPreferences.Editor.putSupported(key: String, value: Any) {
        when (value) {
            is String -> putString(key, value)
            is Long -> putLong(key, value)
            is Int -> putInt(key, value)
            is Boolean -> putBoolean(key, value)
            else -> error("Unsupported registration migration value")
        }
    }

    private fun decode(value: String?): ByteArray? = value?.let {
        runCatching { Base64.decode(it, Base64.NO_WRAP) }.getOrNull()
    }

    private companion object {
        const val GLOBAL_STORAGE = "rangelink_registration_v3_global_encrypted"
        const val GLOBAL_KEY_ALIAS = "com.astrix.rangelink.registration.global.v3"
        const val KEY_ONBOARDING = "onboarding_completed"
        const val KEY_MIGRATED_PREFIX = "migrated_"
        val MIGRATABLE_KEYS = setOf(
            LocalRegistrationRepository.KEY_ALIAS,
            LocalRegistrationRepository.KEY_SHORT_FINGERPRINT,
            LocalRegistrationRepository.KEY_REGISTRATION_OPERATION_ID,
            LocalRegistrationRepository.KEY_REGISTRATION_NONCE,
            LocalRegistrationRepository.KEY_REGISTRATION_CAPABILITIES,
            LocalRegistrationRepository.KEY_REQUESTED_AT,
            LocalRegistrationRepository.KEY_STATE,
            LocalRegistrationRepository.KEY_STATUS_GENERATION,
            LocalRegistrationRepository.KEY_CREDENTIAL_GENERATION,
            LocalRegistrationRepository.KEY_REGISTRATION_ID,
            LocalRegistrationRepository.KEY_REASON,
            LocalRegistrationRepository.KEY_UPDATED_AT,
            LocalRegistrationRepository.KEY_EXPIRES_AT,
            LocalRegistrationRepository.KEY_BOUND_BOARD_ID,
            LocalRegistrationRepository.KEY_BOUND_BOARD_FINGERPRINT,
            LocalRegistrationRepository.KEY_LOCAL_SAFETY,
            LocalRegistrationRepository.KEY_LOCAL_SAFETY_AT,
        )
    }
}
