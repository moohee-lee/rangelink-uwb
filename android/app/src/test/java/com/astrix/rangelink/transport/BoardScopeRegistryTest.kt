package com.astrix.rangelink.transport

import java.util.UUID
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class BoardScopeRegistryTest {
    private val fingerprintA = BoardFingerprint.parse("01".repeat(32))!!
    private val fingerprintB = BoardFingerprint.parse("02".repeat(32))!!

    @Test
    fun userRetryReusesOnlyExactBoardHintsOutsideRevocationAndQuarantine() {
        val registry = BoardScopeRegistry()
        val localId = UUID.randomUUID().toString()
        registry.createExpected(localId, fingerprintA)
        assertNull(registry.active()?.userConnectionCandidate(fingerprintA))
        registry.associate(localId, 1, "AA:AA:AA:AA:AA:AA")
        val selected = requireNotNull(registry.active())
        assertFalse(requireNotNull(selected.userConnectionCandidate(fingerprintA)).isAuthenticated)
        assertNull(selected.userConnectionCandidate(fingerprintB))
        registry.authenticate(localId, ByteArray(16) { 1 }, fingerprintA, 1000)
        val authenticated = requireNotNull(registry.active())
        assertTrue(requireNotNull(authenticated.userConnectionCandidate(fingerprintA)).isAuthenticated)
        for (trust in listOf(BoardScopeTrust.QUARANTINED, BoardScopeTrust.REVOCATION_PENDING,
                BoardScopeTrust.REVOKED_ACKNOWLEDGED, BoardScopeTrust.FORGETTABLE)) {
            assertNull(authenticated.copy(trust = trust).userConnectionCandidate(fingerprintA))
        }
    }

    @Test
    fun selectedUnverifiedHintCanStartHandshakeWithoutBecomingAuthority() {
        val registry = BoardScopeRegistry()
        val localId = UUID.randomUUID().toString()
        registry.createExpected(localId, fingerprintA)
        assertNull(registry.active()?.unverifiedHandshakeCandidate())
        registry.associate(localId, 1, "AA:AA:AA:AA:AA:AA")
        val selected = requireNotNull(registry.active())
        val hint = requireNotNull(selected.unverifiedHandshakeCandidate())
        assertFalse(hint.isAuthenticated)
        assertNull(selected.scopeId.authenticatedBoardId)
        assertNull(selected.copy(scopeId = selected.scopeId.copy(
            expectedFingerprint = fingerprintB,
        )).unverifiedHandshakeCandidate())
        registry.authenticate(localId, ByteArray(16) { 1 }, fingerprintB, 1000)
        assertNull(registry.active()?.unverifiedHandshakeCandidate())
        assertEquals(BoardScopeTrust.QUARANTINED, registry.active()?.trust)
    }

    @Test
    fun multipleBoardsRemainIsolatedAndMacIsOnlyUpdatedAfterAuthentication() {
        val registry = BoardScopeRegistry()
        val scopeA = UUID.randomUUID().toString()
        val scopeB = UUID.randomUUID().toString()
        registry.createExpected(scopeA, fingerprintA)
        registry.createExpected(scopeB, fingerprintB)
        registry.associate(scopeA, 1, "AA:AA:AA:AA:AA:AA")
        registry.associate(scopeB, 2, "BB:BB:BB:BB:BB:BB")
        val boardA = ByteArray(16) { (it + 1).toByte() }
        val boardB = ByteArray(16) { (it + 21).toByte() }
        assertNotNull(registry.authenticate(scopeA, boardA, fingerprintA, 1000))
        assertNotNull(registry.authenticate(scopeB, boardB, fingerprintB, 1001))
        assertEquals(2, registry.all().size)

        assertNull(
            registry.updateAddressAfterAuthentication(
                scopeA, boardB, fingerprintA, 3, "CC:CC:CC:CC:CC:CC",
            ),
        )
        assertNotNull(
            registry.updateAddressAfterAuthentication(
                scopeA, boardA, fingerprintA, 3, "CC:CC:CC:CC:CC:CC",
            ),
        )
        assertEquals("CC:CC:CC:CC:CC:CC", registry.context(scopeA)?.association?.deviceAddress)
        assertEquals("BB:BB:BB:BB:BB:BB", registry.context(scopeB)?.association?.deviceAddress)
    }

    @Test
    fun wrongFingerprintQuarantinesAndDuplicateBoardCannotBind() {
        val registry = BoardScopeRegistry()
        val scopeA = UUID.randomUUID().toString()
        val scopeB = UUID.randomUUID().toString()
        registry.createExpected(scopeA, fingerprintA)
        registry.createExpected(scopeB, fingerprintB)
        registry.associate(scopeA, 1, "A")
        registry.associate(scopeB, 2, "B")
        val board = ByteArray(16) { (it + 1).toByte() }
        assertEquals(
            BoardScopeTrust.QUARANTINED,
            registry.authenticate(scopeA, board, fingerprintB, 1000)?.trust,
        )

        val clean = BoardScopeRegistry()
        clean.createExpected(scopeA, fingerprintA)
        clean.createExpected(scopeB, fingerprintB)
        clean.associate(scopeA, 1, "A")
        clean.associate(scopeB, 2, "B")
        assertNotNull(clean.authenticate(scopeA, board, fingerprintA, 1000))
        assertEquals(
            BoardScopeTrust.QUARANTINED,
            clean.authenticate(scopeB, board, fingerprintB, 1001)?.trust,
        )
    }

    @Test
    fun authenticatedScopeCannotBeForgottenBeforeRevocationAcknowledgement() {
        val registry = BoardScopeRegistry()
        val localId = UUID.randomUUID().toString()
        val operationId = UUID.randomUUID().toString()
        registry.createExpected(localId, fingerprintA)
        registry.associate(localId, 1, "A")
        registry.authenticate(localId, ByteArray(16) { (it + 1).toByte() }, fingerprintA, 1000)
        assertFalse(registry.forget(localId))
        assertEquals(BoardScopeTrust.REVOCATION_PENDING, registry.beginRevocation(localId, operationId)?.trust)
        assertFalse(registry.forget(localId))
        assertEquals(
            BoardScopeTrust.REVOKED_ACKNOWLEDGED,
            registry.acknowledgeRevoked(localId, operationId)?.trust,
        )
        assertEquals(BoardScopeTrust.FORGETTABLE, registry.markForgettable(localId)?.trust)
        assertTrue(registry.forget(localId))
        assertNull(registry.context(localId))
    }
}
