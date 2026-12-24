package com.astrix.rangelink.data

import org.junit.Assert.assertEquals
import org.junit.Test

class RegistrationStatusGenerationPolicyTest {
    private val known = RegistrationStatusSnapshot(
        state = WireRegistrationState.APPROVED,
        statusGeneration = 7,
        credentialGeneration = 3,
        registrationId = ByteArray(16) { it.toByte() },
        reasonCode = null,
        updatedAtEpochMillis = 1_000,
        expiresAtEpochMillis = 9_000,
    )

    @Test
    fun onlyNewerOrFullFieldExactStatusCanPassInitialSyncFence() {
        assertEquals(
            StatusGenerationRelation.APPLIED,
            RegistrationStatusGenerationPolicy.classify(null, known),
        )
        assertEquals(
            StatusGenerationRelation.APPLIED,
            RegistrationStatusGenerationPolicy.classify(
                known,
                known.copy(statusGeneration = 8, updatedAtEpochMillis = 1_001),
            ),
        )
        assertEquals(
            StatusGenerationRelation.EXACT_IDEMPOTENT,
            RegistrationStatusGenerationPolicy.classify(
                known,
                known.copy(registrationId = known.registrationId?.copyOf()),
            ),
        )
        assertEquals(
            StatusGenerationRelation.STALE,
            RegistrationStatusGenerationPolicy.classify(
                known,
                known.copy(statusGeneration = 6),
            ),
        )
    }

    @Test
    fun everyEqualGenerationAuthoritativeFieldDivergenceFailsClosed() {
        val divergent = listOf(
            known.copy(state = WireRegistrationState.REJECTED),
            known.copy(credentialGeneration = 4),
            known.copy(registrationId = ByteArray(16) { 99 }),
            known.copy(reasonCode = "changed"),
            known.copy(updatedAtEpochMillis = 1_001),
            known.copy(expiresAtEpochMillis = 9_001),
        )

        divergent.forEach { incoming ->
            assertEquals(
                StatusGenerationRelation.EQUAL_GENERATION_DIVERGENT,
                RegistrationStatusGenerationPolicy.classify(known, incoming),
            )
        }
    }
}
