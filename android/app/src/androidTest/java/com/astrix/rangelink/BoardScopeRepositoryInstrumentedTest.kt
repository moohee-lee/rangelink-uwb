package com.astrix.rangelink

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.astrix.rangelink.transport.BoardAssociation
import com.astrix.rangelink.transport.BoardFingerprint
import com.astrix.rangelink.transport.SharedPreferencesBoardScopeRepository
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class BoardScopeRepositoryInstrumentedTest {
    private val context: Context = ApplicationProvider.getApplicationContext()

    @Before
    @After
    fun clearIndex() {
        context.getSharedPreferences(INDEX_STORAGE, Context.MODE_PRIVATE)
            .edit().clear().commit()
    }

    @Test
    fun authenticatedScopeSurvivesRepositoryRecreation() {
        val fingerprint = fingerprint(3)
        val boardId = ByteArray(BoardAssociation.BOARD_ID_BYTES) { (it + 9).toByte() }
        val initial = SharedPreferencesBoardScopeRepository(
            context, clock = { 10_000L }, migrateLegacy = false,
        )
        initial.saveUnverified(7, "AA:BB:CC:DD:EE:01", fingerprint)
        assertNotNull(initial.authenticate(boardId, fingerprint))

        val reopened = SharedPreferencesBoardScopeRepository(
            context, clock = { 11_000L }, migrateLegacy = false,
        )
        assertFalse(reopened.storageQuarantined)
        assertArrayEquals(boardId, reopened.load()?.authenticatedBoardId)
    }

    @Test
    fun contextTransitionsDoNotRewriteTheUnchangedEncryptedIndex() {
        val store = SharedPreferencesBoardScopeRepository(context, clock = { 10_000L }, migrateLegacy = false)
        val fingerprint = fingerprint(11)
        store.saveUnverified(17, "AA:BB:CC:DD:EE:11", fingerprint)
        val localId = requireNotNull(store.activeLocalId.value)
        val rawIndex = context.getSharedPreferences(INDEX_STORAGE, Context.MODE_PRIVATE)
        val before = requireNotNull(rawIndex.getString(CIPHERTEXT_KEY, null))
        assertNotNull(store.authenticate(ByteArray(16) { (it + 11).toByte() }, fingerprint))
        val operation = "10000000-0000-4000-8000-000000000001"
        assertTrue(store.beginRevocation(localId, operation))
        assertTrue(store.acknowledgeRevoked(localId, operation))
        assertTrue(store.markForgettable(localId))
        assertTrue(store.select(localId))
        assertEquals(before, rawIndex.getString(CIPHERTEXT_KEY, null))
        assertTrue(store.forget(localId))
        assertNotEquals(before, rawIndex.getString(CIPHERTEXT_KEY, null))
        val reopened = SharedPreferencesBoardScopeRepository(context, migrateLegacy = false)
        assertFalse(reopened.storageQuarantined)
        assertNull(reopened.activeLocalId.value)
    }

    @Test
    fun corruptEncryptedIndexIsQuarantinedAndCannotCreateAuthority() {
        val initial = SharedPreferencesBoardScopeRepository(
            context, clock = { 20_000L }, migrateLegacy = false,
        )
        initial.saveUnverified(8, "AA:BB:CC:DD:EE:02", fingerprint(5))
        context.getSharedPreferences(INDEX_STORAGE, Context.MODE_PRIVATE)
            .edit().putString(CIPHERTEXT_KEY, "AAAA").commit()

        val reopened = SharedPreferencesBoardScopeRepository(
            context, clock = { 21_000L }, migrateLegacy = false,
        )
        assertTrue(reopened.storageQuarantined)
        assertNull(reopened.load())
        assertTrue(reopened.contexts.value.isEmpty())
        assertNull(reopened.activeLocalId.value)
        val restarted = SharedPreferencesBoardScopeRepository(
            context, clock = { 22_000L }, migrateLegacy = false,
        )
        assertTrue(restarted.storageQuarantined)
        assertNull(restarted.load())
    }

    @Test
    fun corruptEncryptedScopeIsQuarantinedInsteadOfPartiallyRestored() {
        val initial = SharedPreferencesBoardScopeRepository(
            context, clock = { 30_000L }, migrateLegacy = false,
        )
        initial.saveUnverified(9, "AA:BB:CC:DD:EE:03", fingerprint(7))
        val localId = requireNotNull(initial.activeLocalId.value)
        context.getSharedPreferences(SCOPE_PREFIX + localId, Context.MODE_PRIVATE)
            .edit().putString(CIPHERTEXT_KEY, "AAAA").commit()

        val reopened = SharedPreferencesBoardScopeRepository(
            context, clock = { 31_000L }, migrateLegacy = false,
        )
        assertTrue(reopened.storageQuarantined)
        assertNull(reopened.load())
        val restarted = SharedPreferencesBoardScopeRepository(
            context, clock = { 32_000L }, migrateLegacy = false,
        )
        assertTrue(restarted.storageQuarantined)
        assertNull(restarted.load())
    }

    private fun fingerprint(seed: Int): BoardFingerprint = requireNotNull(
        BoardFingerprint.from(ByteArray(BoardFingerprint.LENGTH_BYTES) { (it + seed).toByte() }),
    )

    private companion object {
        const val INDEX_STORAGE = "rangelink_board_scope_v3_index_encrypted"
        const val SCOPE_PREFIX = "rangelink_board_scope_v3_"
        const val CIPHERTEXT_KEY = "ciphertext"
    }
}
