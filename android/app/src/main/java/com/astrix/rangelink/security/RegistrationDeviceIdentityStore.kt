package com.astrix.rangelink.security

/** Existing boards retain their identity; only an explicitly renewed board selects a new one. */
class RegistrationDeviceIdentityStore(
    private val namespace: () -> String?,
    private val createStore: (String?) -> DeviceIdentityStore,
) : DeviceIdentityStore {
    private val stores = mutableMapOf<String?, DeviceIdentityStore>()

    override fun snapshot(): DeviceIdentityStore = synchronized(stores) {
        val selected = namespace()
        stores.getOrPut(selected) { createStore(selected) }
    }

    internal fun pruneNamespaces(retained: Set<String?>) = synchronized(stores) {
        val selected = namespace()
        stores.keys.removeAll { it != selected && it !in retained }
    }

    override suspend fun loadOrCreate(): PublicDeviceIdentity = snapshot().loadOrCreate()
    override suspend fun sign(message: ByteArray): ByteArray = snapshot().sign(message)
}
