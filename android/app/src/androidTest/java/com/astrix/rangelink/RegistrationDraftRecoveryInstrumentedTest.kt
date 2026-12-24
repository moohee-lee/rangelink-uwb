package com.astrix.rangelink

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.astrix.rangelink.data.LocalRegistrationRepository
import com.astrix.rangelink.data.RegistrationDraft
import com.astrix.rangelink.data.RegistrationSubmissionResult
import com.astrix.rangelink.data.RegistrationTransport
import com.astrix.rangelink.data.RegistrationWireResult
import com.astrix.rangelink.data.RemoteRegistrationStatus
import com.astrix.rangelink.data.WireRegistrationState
import com.astrix.rangelink.domain.RegistrationState
import com.astrix.rangelink.protocol.generated.ProductionProtocolV2.ErrorCode
import com.astrix.rangelink.transport.BoardAssociation
import com.astrix.rangelink.transport.BoardFingerprint
import java.util.UUID
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/** Uses only a unique test scope; never clears the installed user's board registration or keys. */
@RunWith(AndroidJUnit4::class)
class RegistrationDraftRecoveryInstrumentedTest {
    private val context: Context = ApplicationProvider.getApplicationContext()
    private val scope = "draft-recovery-test-${UUID.randomUUID()}"
    private var now = 1_000L
    private var association = board(1)
    private val transport = RecoveryTransport()
    private fun repository() = LocalRegistrationRepository(
        context, transport, clock = { now }, boardAssociationProvider = { association },
        storageScopeLocalId = scope,
    )

    @After
    fun removeTestScope() {
        context.getSharedPreferences(LocalRegistrationRepository.storageName(scope), Context.MODE_PRIVATE)
            .edit().clear().commit()
    }

    @Test
    fun expiredUncommittedDraftIsReplacedOnlyAfterNotFound() = runBlocking {
        repository().submit(RegistrationDraft("Test phone", "001122334455"))
        val originalId = transport.ids.single()
        val originalDraft = transport.drafts.single()
        now = 900_000L
        transport.initialFailure = rejected(ErrorCode.EXPIRED)
        val reopened = repository()
        assertTrue(reopened.synchronize() is RegistrationSubmissionResult.Accepted)
        assertArrayEquals(originalId, transport.ids[1])
        assertArrayEquals(originalId, transport.queries.single())
        assertEquals(originalDraft.requestedAtEpochMillis, transport.drafts[1].requestedAtEpochMillis)
        assertFalse(originalId.contentEquals(transport.ids[2]))
        assertFalse(originalDraft.registrationNonce!!.contentEquals(transport.drafts[2].registrationNonce!!))
        assertEquals(now, transport.drafts[2].requestedAtEpochMillis)
        assertTrue(reopened.registration.value is RegistrationState.Pending)
    }

    @Test
    fun expiredAlreadyCommittedRequestRecoversItsStatusWithoutNewOperation() = runBlocking {
        val repository = repository()
        repository.submit(RegistrationDraft("Test phone", "001122334455"))
        transport.initialFailure = rejected(ErrorCode.EXPIRED)
        transport.queryStatus = true
        assertTrue(repository.synchronize() is RegistrationSubmissionResult.Accepted)
        assertEquals(2, transport.ids.size)
        assertArrayEquals(transport.ids[0], transport.ids[1])
        assertTrue(repository.registration.value is RegistrationState.Pending)
    }

    @Test
    fun unavailableQueryPreservesUncertainOperationForNextRetry() = runBlocking {
        val repository = repository()
        repository.submit(RegistrationDraft("Test phone", "001122334455"))
        transport.initialFailure = rejected(ErrorCode.EXPIRED)
        transport.queryFailure = RegistrationWireResult.Unavailable(true)
        assertEquals(RegistrationSubmissionResult.SecureTransportUnavailable, repository.synchronize())
        assertEquals(2, transport.ids.size)
        assertTrue(repository.registration.value is RegistrationState.Unregistered)
        repository.synchronize()
        assertEquals(3, transport.ids.size)
        transport.ids.forEach { assertArrayEquals(transport.ids.first(), it) }
    }

    @Test
    fun boardSwitchDuringNotFoundCannotReplaceRegistration() = runBlocking {
        val repository = repository()
        repository.submit(RegistrationDraft("Test phone", "001122334455"))
        transport.initialFailure = rejected(ErrorCode.EXPIRED)
        transport.duringQuery = { association = board(2) }
        assertEquals(RegistrationSubmissionResult.BoardAuthenticationFailed, repository.synchronize())
        assertEquals(2, transport.ids.size)
    }

    @Test
    fun revocationIntentDuringNotFoundCannotStartNewOperation() = runBlocking {
        val repository = repository()
        repository.submit(RegistrationDraft("Test phone", "001122334455"))
        transport.initialFailure = rejected(ErrorCode.EXPIRED)
        transport.duringQuery = { repository.clearLocalState() }
        assertEquals(RegistrationSubmissionResult.ProtocolRejected, repository.synchronize())
        assertTrue(repository.registration.value is RegistrationState.RevocationPending)
        assertEquals(2, transport.ids.size)
    }

    @Test
    fun replacementRetriesAtMostOnceAndRefreshesCapabilities() = runBlocking {
        val repository = repository()
        repository.submit(RegistrationDraft("Test phone", "001122334455"))
        transport.initialFailure = rejected(ErrorCode.CAPABILITY_MISMATCH)
        transport.acceptReplacement = false
        transport.capabilities = byteArrayOf(0xa1.toByte(), 0x00, 0x01)
        assertEquals(
            RegistrationSubmissionResult.BoardRejected(ErrorCode.CAPABILITY_MISMATCH, false),
            repository.synchronize(),
        )
        assertEquals(3, transport.ids.size)
        assertEquals(1, transport.queries.size)
        assertArrayEquals(transport.capabilities, transport.drafts.last().capabilitySnapshotCbor)
    }

    private class RecoveryTransport : RegistrationTransport {
        val ids = mutableListOf<ByteArray>()
        val drafts = mutableListOf<RegistrationDraft>()
        val queries = mutableListOf<ByteArray>()
        var initialFailure: RegistrationWireResult = RegistrationWireResult.Unavailable(true)
        var queryFailure: RegistrationWireResult = rejected(ErrorCode.NOT_FOUND)
        var queryStatus = false
        var acceptReplacement = true
        var capabilities = byteArrayOf(0xa0.toByte())
        var duringQuery: suspend () -> Unit = {}
        override suspend fun currentRegistrationCapabilities() = capabilities.copyOf()
        override suspend fun register(registrationOperationId: ByteArray, draft: RegistrationDraft): RegistrationWireResult {
            val id = registrationOperationId
            ids += id.copyOf()
            drafts += draft
            return if (acceptReplacement && !id.contentEquals(ids.first())) status(id) else initialFailure
        }
        override suspend fun query(registrationOperationId: ByteArray, knownStatusGeneration: Long): RegistrationWireResult {
            val id = registrationOperationId
            queries += id.copyOf()
            duringQuery()
            return if (queryStatus) status(id) else queryFailure
        }
    }

    private companion object {
        fun rejected(code: Int) = RegistrationWireResult.BoardRejected(code, false)
        fun board(seed: Int): BoardAssociation {
            val fingerprint = requireNotNull(BoardFingerprint.from(ByteArray(32) { seed.toByte() }))
            return BoardAssociation(7, "00:11:22:33:44:55", fingerprint, ByteArray(16) { seed.toByte() }, fingerprint)
        }
        fun status(id: ByteArray) = RegistrationWireResult.Status(
            RemoteRegistrationStatus(ByteArray(16) { 3 }, id.copyOf(), WireRegistrationState.PENDING,
                1, updatedAtEpochMillis = 1_000L, expiresAtEpochMillis = 999_000L),
        )
    }
}
