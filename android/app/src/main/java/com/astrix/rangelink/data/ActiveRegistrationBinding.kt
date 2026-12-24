package com.astrix.rangelink.data

import com.astrix.rangelink.domain.RegistrationState
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

/** One owner for repository selection, collection, and publication. */
internal class ActiveRegistrationBinding<R : Any>(
    private val owner: CoroutineScope,
    private val currentScope: () -> String?,
    private val create: (String) -> R,
    private val states: (R) -> StateFlow<RegistrationState>,
    private val onState: (String, RegistrationState) -> Unit,
) {
    class Selection<R>(val localId: String, val repository: R)

    private val lock = Any()
    private var selected: Selection<R>? = null
    private var collector: Job? = null
    private val output = MutableStateFlow<RegistrationState>(RegistrationState.Unregistered())
    val registration = output.asStateFlow()

    fun current(): Selection<R>? = synchronized(lock) {
        selected?.takeIf { it.localId == currentScope() }
    }

    fun publish(selection: Selection<R>, state: RegistrationState): Boolean = synchronized(lock) {
        if (selected !== selection || selection.localId != currentScope()) return@synchronized false
        output.value = state
        onState(selection.localId, state)
        true
    }

    fun rebind() = synchronized(lock) {
        val localId = currentScope()
        val previous = selected
        if (localId != null && previous?.localId == localId) {
            // Context changes may complete revoke cleanup without replacing
            // the same registration collector.
            publish(previous, states(previous.repository).value)
            return@synchronized
        }
        val repository = localId?.let(create)
        // Loading/decrypting a repository can overlap a new scope selection.
        if (currentScope() != localId) return@synchronized
        collector?.cancel()
        collector = null
        selected = null
        if (localId == null || repository == null) {
            output.value = RegistrationState.Unregistered()
            return@synchronized
        }
        val selection = Selection(localId, repository)
        selected = selection
        publish(selection, states(repository).value)
        collector = owner.launch(start = CoroutineStart.LAZY) {
            states(repository).collect { publish(selection, it) }
        }.also { it.start() }
    }
}
