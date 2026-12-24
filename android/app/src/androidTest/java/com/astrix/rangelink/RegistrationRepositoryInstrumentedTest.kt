package com.astrix.rangelink

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.astrix.rangelink.data.LocalStateClearResult
import com.astrix.rangelink.data.LocalRegistrationRepository
import com.astrix.rangelink.data.RegistrationDraft
import com.astrix.rangelink.data.RegistrationSubmissionResult
import com.astrix.rangelink.data.RegistrationTransport
import com.astrix.rangelink.data.RegistrationWireResult
import com.astrix.rangelink.data.RemoteRegistrationStatus
import com.astrix.rangelink.data.StatusGenerationRelation
import com.astrix.rangelink.data.WireRegistrationState
import com.astrix.rangelink.domain.RegistrationState
import com.astrix.rangelink.transport.BoardAssociation
import com.astrix.rangelink.transport.BoardFingerprint
import java.security.KeyStore
import java.security.SecureRandom
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class RegistrationRepositoryInstrumentedTest {
    private val context: Context = ApplicationProvider.getApplicationContext()

    @Before
    @After
    fun clearExactTestStorage() {
        context.getSharedPreferences(ENCRYPTED_STORAGE, Context.MODE_PRIVATE).edit().clear().commit()
        context.getSharedPreferences(LEGACY_STORAGE, Context.MODE_PRIVATE).edit().clear().commit()
    }

    @Test
    fun submitPendingThenQueryApprovedKeepsLogicalOperationAcrossRecreation() = runBlocking {
        val transport = PendingThenApprovedTransport()
        val repository = LocalRegistrationRepository(
            context = context,
            transport = transport,
            secureRandom = IncrementingSecureRandom(),
            clock = { 1_000L },
            boardAssociationProvider = ::authenticatedAssociation,
        )

        val submitted = repository.submit(RegistrationDraft("현관 Phone", "a1b2c3"))
        assertTrue(submitted is RegistrationSubmissionResult.Accepted)
        assertTrue(repository.registration.value is RegistrationState.Pending)
        val operationId = requireNotNull(transport.registerOperationId)

        val recreatedTransport = PendingThenApprovedTransport(startApproved = true)
        val recreated = LocalRegistrationRepository(
            context = context,
            transport = recreatedTransport,
            secureRandom = IncrementingSecureRandom(64),
            clock = { 2_000L },
            boardAssociationProvider = ::authenticatedAssociation,
        )
        assertTrue(recreated.registration.value is RegistrationState.Pending)
        val synchronized = recreated.synchronize()

        assertTrue(synchronized is RegistrationSubmissionResult.Accepted)
        assertTrue(recreated.registration.value is RegistrationState.Approved)
        assertArrayEquals(operationId, requireNotNull(recreatedTransport.queryOperationId))
        assertFalse(
            recreatedTransport.lastHeaderRequestId.contentEquals(
                transport.lastHeaderRequestId,
            ),
        )
    }

    @Test
    fun lostInitialResponseIsRetransmittedWithTheSameDurableOperationBody() = runBlocking {
        val unavailable = CapturingTransport(RegistrationWireResult.Unavailable(retryable = true))
        val repository = LocalRegistrationRepository(
            context = context,
            transport = unavailable,
            secureRandom = IncrementingSecureRandom(),
            clock = { 5_000L },
            boardAssociationProvider = ::authenticatedAssociation,
        )

        assertEquals(
            RegistrationSubmissionResult.SecureTransportUnavailable,
            repository.submit(RegistrationDraft("응답 유실", "112233")),
        )
        val firstOperation = requireNotNull(unavailable.registerOperationId)
        val firstDraft = requireNotNull(unavailable.registerDraft)

        val recovered = CapturingTransport(null)
        val reopened = LocalRegistrationRepository(
            context = context,
            transport = recovered,
            secureRandom = IncrementingSecureRandom(100),
            clock = { 9_000L },
            boardAssociationProvider = ::authenticatedAssociation,
        )
        val synchronized = reopened.synchronize()

        assertTrue(synchronized is RegistrationSubmissionResult.Accepted)
        assertArrayEquals(firstOperation, requireNotNull(recovered.registerOperationId))
        assertArrayEquals(firstDraft.registrationNonce, recovered.registerDraft?.registrationNonce)
        assertArrayEquals(firstDraft.capabilitySnapshotCbor, recovered.registerDraft?.capabilitySnapshotCbor)
        assertEquals(firstDraft.requestedAtEpochMillis, recovered.registerDraft?.requestedAtEpochMillis)
        assertEquals(null, recovered.queryOperationId)
    }

    @Test
    fun explicitRetryAfterRejectionRotatesLogicalOperationAndNonce() = runBlocking {
        val transport = SequencedRegistrationTransport()
        val repository = LocalRegistrationRepository(
            context = context,
            transport = transport,
            secureRandom = IncrementingSecureRandom(),
            clock = { 7_000L },
            boardAssociationProvider = ::authenticatedAssociation,
        )

        val rejected = repository.submit(RegistrationDraft("재시도 단말", "abcdef"))
        assertTrue(rejected is RegistrationSubmissionResult.Accepted)
        assertTrue(repository.registration.value is RegistrationState.Rejected)
        val rejectedOperation = transport.operations.single().copyOf()
        val rejectedNonce = requireNotNull(transport.drafts.single().registrationNonce).copyOf()

        val pending = repository.submit(RegistrationDraft("재시도 단말", "abcdef"))
        assertTrue(pending is RegistrationSubmissionResult.Accepted)
        assertTrue(repository.registration.value is RegistrationState.Pending)
        assertFalse(rejectedOperation.contentEquals(transport.operations.last()))
        assertFalse(
            rejectedNonce.contentEquals(requireNotNull(transport.drafts.last().registrationNonce)),
        )
    }

    @Test
    fun registrationBoundToAnotherBoardIsHiddenAndNeverQueried() = runBlocking {
        val originalTransport = PendingThenApprovedTransport()
        val original = LocalRegistrationRepository(
            context = context,
            transport = originalTransport,
            secureRandom = IncrementingSecureRandom(),
            clock = { 20_000L },
            boardAssociationProvider = ::authenticatedAssociation,
        )
        original.submit(RegistrationDraft("Bound phone", "aabbcc"))
        original.synchronize()
        assertTrue(original.registration.value is RegistrationState.Approved)

        val wrongBoardTransport = CapturingTransport(null)
        val wrongBoard = association(
            boardId = ByteArray(BoardAssociation.BOARD_ID_BYTES) { (it + 77).toByte() },
            fingerprintBytes = ByteArray(BoardFingerprint.LENGTH_BYTES) { (it + 99).toByte() },
        )
        val reopened = LocalRegistrationRepository(
            context = context,
            transport = wrongBoardTransport,
            clock = { 21_000L },
            boardAssociationProvider = { wrongBoard },
        )

        assertTrue(reopened.registration.value is RegistrationState.BoardBindingRequired)
        assertEquals(
            RegistrationSubmissionResult.BoardAuthenticationFailed,
            reopened.synchronize(),
        )
        assertEquals(null, wrongBoardTransport.registerOperationId)
        assertEquals(null, wrongBoardTransport.queryOperationId)
    }

    @Test
    fun localClearRetainsAuthorityUntilAuthenticatedRevocationArrives() = runBlocking {
        val transport = PendingThenApprovedTransport()
        var selectedAssociation = authenticatedAssociation()
        val repository = LocalRegistrationRepository(
            context = context,
            transport = transport,
            secureRandom = IncrementingSecureRandom(),
            clock = { 30_000L },
            boardAssociationProvider = { selectedAssociation },
        )
        repository.submit(RegistrationDraft("Removal phone", "ddeeff"))
        repository.synchronize()
        val operationId = requireNotNull(transport.registerOperationId)

        assertEquals(LocalStateClearResult.RevocationPending, repository.clearLocalState())
        assertTrue(repository.registration.value is RegistrationState.RevocationPending)

        selectedAssociation = association(
            boardId = ByteArray(BoardAssociation.BOARD_ID_BYTES) { (it + 77).toByte() },
            fingerprintBytes = ByteArray(BoardFingerprint.LENGTH_BYTES) { (it + 99).toByte() },
        )
        assertFalse(repository.confirmAuthenticatedBoard())
        assertTrue(repository.registration.value is RegistrationState.RevocationPending)

        val reopened = LocalRegistrationRepository(
            context = context,
            transport = transport,
            clock = { 31_000L },
            boardAssociationProvider = { selectedAssociation },
        )
        assertTrue(reopened.registration.value is RegistrationState.RevocationPending)
        assertFalse(reopened.confirmAuthenticatedBoard())
        assertTrue(reopened.registration.value is RegistrationState.RevocationPending)

        selectedAssociation = authenticatedAssociation()
        assertTrue(reopened.confirmAuthenticatedBoard())
        assertTrue(reopened.registration.value is RegistrationState.RevocationPending)
        assertEquals(RegistrationSubmissionResult.ProtocolRejected, reopened.synchronize())
        assertTrue(reopened.registration.value is RegistrationState.RevocationPending)

        reopened.applyAuthenticatedStatus(
            RemoteRegistrationStatus(
                requestId = ByteArray(16) { 0x54 },
                registrationOperationId = operationId,
                state = WireRegistrationState.APPROVED,
                statusGeneration = 100,
                credentialGeneration = 8,
                registrationId = ByteArray(16) { 0x34 },
                updatedAtEpochMillis = 31_400L,
            ),
        )
        assertTrue(reopened.registration.value is RegistrationState.RevocationPending)

        reopened.applyAuthenticatedStatus(
            RemoteRegistrationStatus(
                requestId = ByteArray(16) { 0x55 },
                registrationOperationId = operationId,
                state = WireRegistrationState.REVOKED,
                statusGeneration = 101,
                updatedAtEpochMillis = 31_500L,
            ),
        )
        assertTrue(reopened.registration.value is RegistrationState.Revoked)
    }

    @Test
    fun registrationSubmissionWithoutAuthenticatedBoardIsRejectedBeforeTransport() = runBlocking {
        val transport = CapturingTransport(null)
        val repository = LocalRegistrationRepository(
            context = context,
            transport = transport,
            secureRandom = IncrementingSecureRandom(),
            clock = { 40_000L },
        )

        assertEquals(
            RegistrationSubmissionResult.BoardAuthenticationFailed,
            repository.submit(RegistrationDraft("Unbound phone", "001122")),
        )
        assertEquals(null, transport.registerOperationId)
        assertEquals(null, transport.queryOperationId)
    }

    @Test
    fun initialSyncAcceptsOnlyNewerAppliedOrFullFieldExactIdempotentStatus() = runBlocking {
        val seedTransport = PendingThenApprovedTransport()
        val seed = LocalRegistrationRepository(
            context = context,
            transport = seedTransport,
            secureRandom = IncrementingSecureRandom(),
            clock = { 50_000L },
            boardAssociationProvider = ::authenticatedAssociation,
        )
        seed.submit(RegistrationDraft("Generation fence", "778899"))
        seed.synchronize()
        val operationId = requireNotNull(seedTransport.registerOperationId)
        val exact = RemoteRegistrationStatus(
            requestId = ByteArray(16) { 0x61 },
            registrationOperationId = operationId,
            state = WireRegistrationState.APPROVED,
            statusGeneration = 2,
            credentialGeneration = 7,
            registrationId = ByteArray(16) { 0x33 },
            updatedAtEpochMillis = 1_002L,
            expiresAtEpochMillis = 99_000L,
        )

        val exactRepository = repositoryReturning(exact)
        val exactResult = exactRepository.synchronize()
        assertTrue(exactResult is RegistrationSubmissionResult.Accepted)
        assertEquals(
            StatusGenerationRelation.EXACT_IDEMPOTENT,
            (exactResult as RegistrationSubmissionResult.Accepted).statusRelation,
        )

        val rejectedStatuses = listOf(
            exact.copy(requestId = ByteArray(16) { 0x62 }, state = WireRegistrationState.REJECTED),
            exact.copy(requestId = ByteArray(16) { 0x63 }, credentialGeneration = 8),
            exact.copy(requestId = ByteArray(16) { 0x64 }, registrationId = ByteArray(16) { 0x35 }),
            exact.copy(requestId = ByteArray(16) { 0x65 }, reasonCode = "divergent"),
            exact.copy(requestId = ByteArray(16) { 0x66 }, updatedAtEpochMillis = 1_003L),
            exact.copy(requestId = ByteArray(16) { 0x67 }, expiresAtEpochMillis = 99_001L),
            exact.copy(requestId = ByteArray(16) { 0x68 }, statusGeneration = 1),
            exact.copy(
                requestId = ByteArray(16) { 0x69 },
                statusGeneration = 3,
                registrationId = null,
            ),
        )
        rejectedStatuses.forEach { divergent ->
            val repository = repositoryReturning(divergent)
            assertEquals(
                RegistrationSubmissionResult.ProtocolRejected,
                repository.synchronize(),
            )
            val approved = repository.registration.value as RegistrationState.Approved
            assertEquals(7, approved.credentialVersion)
            assertArrayEquals(ByteArray(16) { 0x33 }, approved.registrationId)
        }
    }

    @Test
    fun rapidDoubleSubmitUsesOneDurableOperationAndReconcilesOnlyOneResponse() = runBlocking {
        val transport = ConcurrentRegisterTransport()
        val repository = LocalRegistrationRepository(
            context = context,
            transport = transport,
            secureRandom = IncrementingSecureRandom(),
            clock = { 60_000L },
            boardAssociationProvider = ::authenticatedAssociation,
        )
        val draft = RegistrationDraft("Double submit", "aabb11")

        val submissions = listOf(
            async(Dispatchers.Default) { repository.submit(draft) },
            async(Dispatchers.Default) { repository.submit(draft) },
        )
        withTimeout(2_000L) { transport.bothEntered.await() }
        transport.release.complete(Unit)
        val results = submissions.awaitAll()

        assertEquals(2, transport.operations.size)
        assertArrayEquals(transport.operations[0], transport.operations[1])
        assertEquals(2, transport.maximumConcurrent.get())
        assertEquals(1, results.count { it is RegistrationSubmissionResult.Accepted })
        assertEquals(1, results.count { it == RegistrationSubmissionResult.ProtocolRejected })
        assertTrue(repository.registration.value is RegistrationState.Pending)
    }

    @Test
    fun clearIsNotBlockedByRegisterIoAndDropsLateApprovedResponse() = runBlocking {
        val transport = BlockingRegisterTransport()
        val repository = LocalRegistrationRepository(
            context = context,
            transport = transport,
            secureRandom = IncrementingSecureRandom(),
            clock = { 61_000L },
            boardAssociationProvider = ::authenticatedAssociation,
        )
        val submission = async(Dispatchers.Default) {
            repository.submit(RegistrationDraft("Clear race", "aabb22"))
        }
        withTimeout(2_000L) { transport.entered.await() }

        assertEquals(
            LocalStateClearResult.RevocationPending,
            withTimeout(2_000L) { repository.clearLocalState() },
        )
        transport.release.complete(Unit)

        assertEquals(RegistrationSubmissionResult.ProtocolRejected, submission.await())
        assertTrue(repository.registration.value is RegistrationState.RevocationPending)
    }

    @Test
    fun authenticatedPushRacingClearCannotRestoreApprovedState() = runBlocking {
        val transport = CapturingTransport(null)
        val repository = LocalRegistrationRepository(
            context = context,
            transport = transport,
            secureRandom = IncrementingSecureRandom(),
            clock = { 62_000L },
            boardAssociationProvider = ::authenticatedAssociation,
        )
        repository.submit(RegistrationDraft("Push race", "aabb33"))
        val operationId = requireNotNull(transport.registerOperationId)
        val approved = RemoteRegistrationStatus(
            requestId = ByteArray(16) { 0x71 },
            registrationOperationId = operationId,
            state = WireRegistrationState.APPROVED,
            statusGeneration = 2,
            credentialGeneration = 4,
            registrationId = ByteArray(16) { 0x72 },
            updatedAtEpochMillis = 62_100L,
        )

        listOf(
            async(Dispatchers.Default) { repository.applyAuthenticatedStatus(approved) },
            async(Dispatchers.Default) { repository.clearLocalState() },
        ).awaitAll()

        assertTrue(repository.registration.value is RegistrationState.RevocationPending)
    }

    @Test
    fun encryptedBlobDoesNotExposeAliasAndCorruptionFailsClosed() = runBlocking {
        val alias = "개인 현관 별칭"
        val repository = LocalRegistrationRepository(
            context,
            boardAssociationProvider = ::authenticatedAssociation,
        )
        repository.saveValidatedAlias(alias)

        val raw = context.getSharedPreferences(ENCRYPTED_STORAGE, Context.MODE_PRIVATE)
        assertEquals(setOf("ciphertext"), raw.all.keys)
        assertFalse(raw.getString("ciphertext", "").orEmpty().contains(alias))

        raw.edit().putString("ciphertext", "not-valid-base64").commit()
        val reopened = LocalRegistrationRepository(
            context,
            boardAssociationProvider = ::authenticatedAssociation,
        )
        assertEquals(RegistrationState.Unregistered(), reopened.registration.value)
        assertFalse(raw.contains("ciphertext"))
    }

    @Test
    fun keystoreLossLikeReinstallCannotReuseOldRegistrationBlob() = runBlocking {
        val repository = LocalRegistrationRepository(
            context,
            boardAssociationProvider = ::authenticatedAssociation,
        )
        repository.saveValidatedAlias("Old installation")
        assertTrue(
            context.getSharedPreferences(ENCRYPTED_STORAGE, Context.MODE_PRIVATE)
                .contains("ciphertext"),
        )

        KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            .deleteEntry(REGISTRATION_KEY_ALIAS)
        val newInstallationView = LocalRegistrationRepository(
            context,
            boardAssociationProvider = ::authenticatedAssociation,
        )

        assertEquals(RegistrationState.Unregistered(), newInstallationView.registration.value)
        assertFalse(
            context.getSharedPreferences(ENCRYPTED_STORAGE, Context.MODE_PRIVATE)
                .contains("ciphertext"),
        )
    }

    private fun repositoryReturning(status: RemoteRegistrationStatus) =
        LocalRegistrationRepository(
            context = context,
            transport = StaticStatusTransport(status),
            clock = { 50_100L },
            boardAssociationProvider = ::authenticatedAssociation,
        )

    private class ConcurrentRegisterTransport : RegistrationTransport {
        val operations = java.util.Collections.synchronizedList(ArrayList<ByteArray>())
        val bothEntered = CompletableDeferred<Unit>()
        val release = CompletableDeferred<Unit>()
        val maximumConcurrent = AtomicInteger()
        private val active = AtomicInteger()

        override suspend fun register(
            registrationOperationId: ByteArray,
            draft: RegistrationDraft,
        ): RegistrationWireResult {
            operations += registrationOperationId.copyOf()
            val nowActive = active.incrementAndGet()
            maximumConcurrent.updateAndGet { previous -> maxOf(previous, nowActive) }
            if (operations.size == 2) bothEntered.complete(Unit)
            try {
                release.await()
            } finally {
                active.decrementAndGet()
            }
            return status(registrationOperationId, WireRegistrationState.PENDING, 1)
        }

        override suspend fun query(
            registrationOperationId: ByteArray,
            knownStatusGeneration: Long,
        ): RegistrationWireResult = RegistrationWireResult.Unavailable(retryable = true)

        override suspend fun currentRegistrationCapabilities(): ByteArray =
            byteArrayOf(0xa0.toByte())
    }

    private class BlockingRegisterTransport : RegistrationTransport {
        val entered = CompletableDeferred<Unit>()
        val release = CompletableDeferred<Unit>()

        override suspend fun register(
            registrationOperationId: ByteArray,
            draft: RegistrationDraft,
        ): RegistrationWireResult {
            entered.complete(Unit)
            release.await()
            return RegistrationWireResult.Status(
                RemoteRegistrationStatus(
                    requestId = ByteArray(16) { 0x73 },
                    registrationOperationId = registrationOperationId.copyOf(),
                    state = WireRegistrationState.APPROVED,
                    statusGeneration = 1,
                    credentialGeneration = 5,
                    registrationId = ByteArray(16) { 0x74 },
                    updatedAtEpochMillis = 61_100L,
                ),
            )
        }

        override suspend fun query(
            registrationOperationId: ByteArray,
            knownStatusGeneration: Long,
        ): RegistrationWireResult = RegistrationWireResult.Unavailable(retryable = true)

        override suspend fun currentRegistrationCapabilities(): ByteArray =
            byteArrayOf(0xa0.toByte())
    }

    private class StaticStatusTransport(
        private val status: RemoteRegistrationStatus,
    ) : RegistrationTransport {
        override suspend fun register(
            registrationOperationId: ByteArray,
            draft: RegistrationDraft,
        ): RegistrationWireResult = RegistrationWireResult.Status(status)

        override suspend fun query(
            registrationOperationId: ByteArray,
            knownStatusGeneration: Long,
        ): RegistrationWireResult = RegistrationWireResult.Status(status)

        override suspend fun currentRegistrationCapabilities(): ByteArray =
            byteArrayOf(0xa0.toByte())
    }

    private class PendingThenApprovedTransport(
        private val startApproved: Boolean = false,
    ) : RegistrationTransport {
        var registerOperationId: ByteArray? = null
        var queryOperationId: ByteArray? = null
        var lastHeaderRequestId: ByteArray = ByteArray(16)

        override suspend fun register(
            registrationOperationId: ByteArray,
            draft: RegistrationDraft,
        ): RegistrationWireResult {
            registerOperationId = registrationOperationId.copyOf()
            lastHeaderRequestId = ByteArray(16) { 0x11 }
            return status(
                headerRequestId = lastHeaderRequestId,
                operationId = registrationOperationId,
                state = if (startApproved) WireRegistrationState.APPROVED else WireRegistrationState.PENDING,
                generation = 1,
            )
        }

        override suspend fun query(
            registrationOperationId: ByteArray,
            knownStatusGeneration: Long,
        ): RegistrationWireResult {
            queryOperationId = registrationOperationId.copyOf()
            lastHeaderRequestId = ByteArray(16) { 0x22 }
            return status(
                headerRequestId = lastHeaderRequestId,
                operationId = registrationOperationId,
                state = WireRegistrationState.APPROVED,
                generation = knownStatusGeneration + 1,
            )
        }

        override suspend fun currentRegistrationCapabilities(): ByteArray =
            byteArrayOf(0xa0.toByte())

        private fun status(
            headerRequestId: ByteArray,
            operationId: ByteArray,
            state: WireRegistrationState,
            generation: Long,
        ): RegistrationWireResult.Status = RegistrationWireResult.Status(
            RemoteRegistrationStatus(
                requestId = headerRequestId,
                registrationOperationId = operationId,
                state = state,
                statusGeneration = generation,
                credentialGeneration = if (state == WireRegistrationState.APPROVED) 7 else null,
                registrationId = if (state == WireRegistrationState.APPROVED) ByteArray(16) { 0x33 } else null,
                updatedAtEpochMillis = 1_000L + generation,
                expiresAtEpochMillis = 99_000L,
            ),
        )
    }

    private class CapturingTransport(
        private val firstResult: RegistrationWireResult?,
    ) : RegistrationTransport {
        var registerOperationId: ByteArray? = null
        var registerDraft: RegistrationDraft? = null
        var queryOperationId: ByteArray? = null

        override suspend fun register(
            registrationOperationId: ByteArray,
            draft: RegistrationDraft,
        ): RegistrationWireResult {
            registerOperationId = registrationOperationId.copyOf()
            registerDraft = draft.copy(
                capabilitySnapshotCbor = draft.capabilitySnapshotCbor?.copyOf(),
                registrationNonce = draft.registrationNonce?.copyOf(),
            )
            return firstResult ?: status(
                operationId = registrationOperationId,
                state = WireRegistrationState.PENDING,
                generation = 1,
            )
        }

        override suspend fun query(
            registrationOperationId: ByteArray,
            knownStatusGeneration: Long,
        ): RegistrationWireResult {
            queryOperationId = registrationOperationId.copyOf()
            return status(registrationOperationId, WireRegistrationState.PENDING, 1)
        }

        override suspend fun currentRegistrationCapabilities(): ByteArray =
            byteArrayOf(0xa0.toByte())
    }

    private class SequencedRegistrationTransport : RegistrationTransport {
        val operations = ArrayList<ByteArray>()
        val drafts = ArrayList<RegistrationDraft>()

        override suspend fun register(
            registrationOperationId: ByteArray,
            draft: RegistrationDraft,
        ): RegistrationWireResult {
            operations += registrationOperationId.copyOf()
            drafts += draft.copy(
                capabilitySnapshotCbor = draft.capabilitySnapshotCbor?.copyOf(),
                registrationNonce = draft.registrationNonce?.copyOf(),
            )
            val state = if (operations.size == 1) {
                WireRegistrationState.REJECTED
            } else {
                WireRegistrationState.PENDING
            }
            return status(registrationOperationId, state, 1)
        }

        override suspend fun query(
            registrationOperationId: ByteArray,
            knownStatusGeneration: Long,
        ): RegistrationWireResult = status(
            registrationOperationId,
            WireRegistrationState.PENDING,
            knownStatusGeneration + 1,
        )

        override suspend fun currentRegistrationCapabilities(): ByteArray =
            byteArrayOf(0xa0.toByte())
    }

    private class IncrementingSecureRandom(start: Int = 0) : SecureRandom() {
        private var next = start
        override fun nextBytes(bytes: ByteArray) {
            bytes.indices.forEach { bytes[it] = next++.toByte() }
        }
    }

    private fun authenticatedAssociation(): BoardAssociation = association(
        boardId = BOARD_ID,
        fingerprintBytes = BOARD_FINGERPRINT,
    )

    private fun association(
        boardId: ByteArray,
        fingerprintBytes: ByteArray,
    ): BoardAssociation {
        val fingerprint = requireNotNull(BoardFingerprint.from(fingerprintBytes))
        return BoardAssociation(
            associationId = 7,
            deviceAddress = "00:11:22:33:44:55",
            expectedFingerprint = fingerprint,
            authenticatedBoardId = boardId.copyOf(),
            authenticatedFingerprint = fingerprint,
        )
    }

    private companion object {
        const val ENCRYPTED_STORAGE = "rangelink_registration_v2_encrypted"
        const val LEGACY_STORAGE = "rangelink_registration_v2"
        const val REGISTRATION_KEY_ALIAS = "com.astrix.rangelink.registration.storage.v2"
        val BOARD_ID = ByteArray(BoardAssociation.BOARD_ID_BYTES) { (it + 1).toByte() }
        val BOARD_FINGERPRINT = ByteArray(BoardFingerprint.LENGTH_BYTES) { (it + 33).toByte() }

        fun status(
            operationId: ByteArray,
            state: WireRegistrationState,
            generation: Long,
        ): RegistrationWireResult.Status = RegistrationWireResult.Status(
            RemoteRegistrationStatus(
                requestId = ByteArray(16) { 0x44 },
                registrationOperationId = operationId.copyOf(),
                state = state,
                statusGeneration = generation,
                updatedAtEpochMillis = 10_000L + generation,
                expiresAtEpochMillis = 100_000L,
            ),
        )
    }
}
