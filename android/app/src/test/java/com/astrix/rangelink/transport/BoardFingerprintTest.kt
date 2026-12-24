package com.astrix.rangelink.transport

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class BoardFingerprintTest {
    @Test
    fun manualVerificationAcceptsOnlyExactSha256Hex() {
        val plain = "0123456789abcdef".repeat(4)
        val separated = plain.chunked(2).joinToString(":")
        val first = BoardVerificationParser.parseManual(plain) as BoardVerificationInput.Valid
        val second = BoardVerificationParser.parseManual(separated) as BoardVerificationInput.Valid
        assertEquals(first.fingerprint, second.fingerprint)
        assertTrue(first.fingerprint.toString().contains("redacted"))
        assertEquals(BoardVerificationInput.Malformed, BoardVerificationParser.parseManual("00"))
        assertEquals(BoardVerificationInput.Missing, BoardVerificationParser.parseManual("  "))
    }

    @Test
    fun fingerprintEqualityDoesNotCollapseDistinctBoards() {
        val first = BoardFingerprint.parse("01".repeat(32))
        val second = BoardFingerprint.parse("02".repeat(32))
        assertNotEquals(first, second)
    }

    @Test
    fun presenceEventsForOtherAssociationsAreIgnored() {
        val fingerprint = requireNotNull(BoardFingerprint.parse("01".repeat(32)))
        val association = BoardAssociation(17, "AA:BB:CC:DD:EE:FF", fingerprint)
        assertTrue(PresenceEventMatcher.matches(association, 17, null))
        assertTrue(PresenceEventMatcher.matches(association, null, "aa:bb:cc:dd:ee:ff"))
        assertEquals(false, PresenceEventMatcher.matches(association, 18, null))
        assertEquals(
            false,
            PresenceEventMatcher.matches(association, 17, "00:00:00:00:00:00"),
        )
        assertEquals(false, PresenceEventMatcher.matches(association, null, null))
        assertTrue(
            PresenceEventMatcher.matches(
                association,
                null,
                null,
                allowUnattributedFilteredScan = true,
            ),
        )
    }
}
