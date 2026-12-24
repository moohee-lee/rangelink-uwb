package com.astrix.rangelink

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.astrix.rangelink.data.*
import com.astrix.rangelink.domain.RegistrationState
import com.astrix.rangelink.security.AndroidKeystoreDeviceIdentityStore
import com.astrix.rangelink.transport.BoardAssociation
import com.astrix.rangelink.transport.BoardFingerprint
import java.util.UUID
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class ReRegistrationInstrumentedTest {
    private val context: Context = ApplicationProvider.getApplicationContext()
    private val board = BoardAssociation(7, "AA:BB:CC:DD:EE:01", fingerprint(1),
        authenticatedBoardId = ByteArray(16) { 1 }, authenticatedFingerprint = fingerprint(1))

    @Test
    fun revokedRenewalSurvivesRestartRejectsOldStatusAndNeedsFreshApproval() = runBlocking {
        val scope = UUID.randomUUID().toString()
        val transport = Transport()
        val repository = repository(scope, transport)
        repository.submit(RegistrationDraft("Phone", "old-key"))
        val oldOperation = transport.operation.copyOf()
        repository.applyAuthenticatedStatus(transport.status(WireRegistrationState.APPROVED, 2))
        assertFalse(repository.beginNewRegistration())
        assertNull(repository.identityNamespace)
        repository.applyAuthenticatedStatus(transport.status(WireRegistrationState.REVOKED, 3))
        assertTrue(repository.registration.value is RegistrationState.Revoked)

        assertTrue(repository.beginNewRegistration())
        val namespace = requireNotNull(repository.identityNamespace)
        assertTrue(repository.registration.value is RegistrationState.Unregistered)
        assertFalse(repository.beginNewRegistration())
        val restarted = repository(scope, transport)
        assertEquals(namespace, restarted.identityNamespace)
        assertEquals("Phone", (restarted.registration.value as RegistrationState.Unregistered).savedAlias)
        restarted.applyAuthenticatedStatus(transport.status(WireRegistrationState.APPROVED, 100))
        assertTrue(restarted.registration.value is RegistrationState.Unregistered)
        restarted.submit(RegistrationDraft("Phone", "new-key"))
        assertFalse(oldOperation.contentEquals(transport.operation))
        assertTrue(restarted.registration.value is RegistrationState.Pending)
        restarted.applyAuthenticatedStatus(transport.status(WireRegistrationState.APPROVED, 101)
            .copy(registrationOperationId = oldOperation))
        assertTrue(restarted.registration.value is RegistrationState.Pending)
        restarted.applyAuthenticatedStatus(transport.status(WireRegistrationState.APPROVED, 2))
        assertTrue(restarted.registration.value is RegistrationState.Approved)
    }

    @Test
    fun pendingRevocationAndWrongBoardCannotResetRegistration() = runBlocking {
        val scope = UUID.randomUUID().toString()
        val transport = Transport()
        val repository = repository(scope, transport)
        assertFalse(repository.beginNewRegistration())
        repository.submit(RegistrationDraft("Phone", "old-key"))
        assertFalse(repository.beginNewRegistration())
        assertEquals(LocalStateClearResult.RevocationPending, repository.clearLocalState())
        assertFalse(repository.beginNewRegistration())
        assertNull(repository.identityNamespace)
        repository.applyAuthenticatedStatus(transport.status(WireRegistrationState.REVOKED, 3))
        val wrong = LocalRegistrationRepository(context, transport, clock = { 1_000L },
            storageScopeLocalId = scope, boardAssociationProvider = { BoardAssociation(8,
                "AA:BB:CC:DD:EE:02", fingerprint(2), authenticatedBoardId = ByteArray(16) { 2 },
                authenticatedFingerprint = fingerprint(2)) })
        assertFalse(wrong.beginNewRegistration())
        assertTrue(wrong.registration.value is RegistrationState.BoardBindingRequired)
        assertNull(wrong.identityNamespace)
    }

    @Test
    fun scopedKeystoreRenewalChangesIdAndKeyWhileAnotherBoardKeepsItsIdentity() = runBlocking {
        val originalScope = UUID.randomUUID().toString()
        val newScope = UUID.randomUUID().toString()
        val existing = AndroidKeystoreDeviceIdentityStore(context, identityNamespace = originalScope)
        val originalIdentity = existing.loadOrCreate()
        val renewed = AndroidKeystoreDeviceIdentityStore(context, identityNamespace = newScope).loadOrCreate()
        assertNotEquals(originalIdentity.installationId, renewed.installationId)
        assertFalse(originalIdentity.signingPublicKey().contentEquals(renewed.signingPublicKey()))
        assertEquals(originalIdentity.installationId, existing.loadOrCreate().installationId)
        val restored = AndroidKeystoreDeviceIdentityStore(context, identityNamespace = newScope).loadOrCreate()
        assertEquals(renewed.installationId, restored.installationId)
        assertArrayEquals(renewed.signingPublicKey(), restored.signingPublicKey())
    }

    @Test
    fun revokedStateDoesNotBecomeExpiredAfterItsOldDeadline() = runBlocking {
        val scope = UUID.randomUUID().toString()
        val transport = Transport()
        val repository = repository(scope, transport)
        repository.submit(RegistrationDraft("Phone", "old-key"))
        repository.applyAuthenticatedStatus(transport.status(WireRegistrationState.REVOKED, 3)
            .copy(expiresAtEpochMillis = 2_000L))
        val restarted = LocalRegistrationRepository(context, transport, clock = { 3_000L },
            storageScopeLocalId = scope, boardAssociationProvider = { board })
        assertTrue(restarted.registration.value is RegistrationState.Revoked)
        assertTrue(restarted.beginNewRegistration())
    }

    private fun repository(scope: String, transport: Transport) = LocalRegistrationRepository(
        context, transport, clock = { 1_000L }, storageScopeLocalId = scope, boardAssociationProvider = { board },
    )

    private class Transport : RegistrationTransport {
        var operation = ByteArray(16)
        override suspend fun register(registrationOperationId: ByteArray, draft: RegistrationDraft): RegistrationWireResult {
            operation = registrationOperationId.copyOf()
            return RegistrationWireResult.Status(status(WireRegistrationState.PENDING, 1))
        }
        override suspend fun query(registrationOperationId: ByteArray, knownStatusGeneration: Long) =
            RegistrationWireResult.Status(status(WireRegistrationState.PENDING, 1))
        override suspend fun currentRegistrationCapabilities() = byteArrayOf(0xa0.toByte())
        fun status(state: WireRegistrationState, generation: Long) = RemoteRegistrationStatus(
            requestId = ByteArray(16) { 7 }, registrationOperationId = operation.copyOf(),
            state = state, statusGeneration = generation, updatedAtEpochMillis = 1_000L,
            credentialGeneration = if (state == WireRegistrationState.APPROVED) 1L else null,
            registrationId = if (state == WireRegistrationState.APPROVED) ByteArray(16) { 9 } else null,
        )
    }

    private fun fingerprint(seed: Int) = requireNotNull(BoardFingerprint.from(ByteArray(32) { seed.toByte() }))
}
