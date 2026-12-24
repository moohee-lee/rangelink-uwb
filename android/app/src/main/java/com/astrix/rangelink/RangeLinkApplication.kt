package com.astrix.rangelink

import android.app.Application
import android.content.Context
import com.astrix.rangelink.data.ActiveBoardScopedRegistrationRepository
import com.astrix.rangelink.data.RegistrationDraft
import com.astrix.rangelink.data.RegistrationRepository
import com.astrix.rangelink.data.RegistrationTransport
import com.astrix.rangelink.data.RegistrationWireResult
import com.astrix.rangelink.domain.ConnectionState
import com.astrix.rangelink.domain.RecoveryState
import com.astrix.rangelink.security.AndroidKeystoreDeviceIdentityStore
import com.astrix.rangelink.security.DeviceIdentityStore
import com.astrix.rangelink.transport.BleV2GattClient
import com.astrix.rangelink.transport.BoardAssociationStore
import com.astrix.rangelink.transport.BoardScopeRepository
import com.astrix.rangelink.transport.SharedPreferencesBoardScopeRepository
import com.astrix.rangelink.transport.TrustedBoardClaimResult
import com.astrix.rangelink.transport.TrustedBoardClaimVerifier
import com.astrix.rangelink.transport.TrustedBoardClaim
import com.astrix.rangelink.wifi.AndroidWifiSetupClient
import com.astrix.rangelink.wifi.VerifiedWifiSetupClaim
import com.astrix.rangelink.wifi.WifiSetupResult
import java.util.Base64
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout

class RangeLinkApplication : Application() {
    override fun onCreate() {
        super.onCreate()
        RangeLinkRuntime.initialize(this)
    }
}

/** Process runtime; all durable authority remains in the injected stores. */
class RangeLinkRuntime private constructor(context: Context) {
    private val runtimeScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    val uwbCapabilityRepository = com.astrix.rangelink.capability.AndroidUwbCapabilityRepository(context)
    val scopeRepository: BoardScopeRepository =
        SharedPreferencesBoardScopeRepository(context)
    val associationStore: BoardAssociationStore = scopeRepository
    // Application-owned system association callbacks survive Activity recreation.
    val associationController = com.astrix.rangelink.transport.CompanionBoardAssociationController(
        context.applicationContext, associationStore,
    )
    val gattClient = BleV2GattClient(context)
    val registrationTransport = ActiveRegistrationTransport()
    val registrationRepository: RegistrationRepository =
        ActiveBoardScopedRegistrationRepository(
            context = context,
            transport = registrationTransport,
            scopes = scopeRepository,
        )
    val identityStore: DeviceIdentityStore =
        com.astrix.rangelink.security.RegistrationDeviceIdentityStore(
            namespace = { registrationRepository.identityNamespace },
            createStore = { AndroidKeystoreDeviceIdentityStore(context, identityNamespace = it) },
        ).also { store ->
            runtimeScope.launch { scopeRepository.contexts.collectPrunedIdentityStores(store) }
        }
    private val foregroundServiceRunning = MutableStateFlow(false)

    fun setForegroundServiceRunning(running: Boolean) {
        foregroundServiceRunning.value = running
    }

    suspend fun beginNewRegistration(): Boolean {
        if (registrationRepository.registration.value !is com.astrix.rangelink.domain.RegistrationState.Revoked) return false
        val localId = scopeRepository.activeLocalId.value ?: return false
        // Retire the previous GATT/UWB owner before selecting a new phone identity.
        kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Main) {
            appContext.stopService(android.content.Intent(appContext,
                com.astrix.rangelink.service.RangeLinkForegroundService::class.java))
        }
        withTimeout(5_000) { foregroundServiceRunning.first { !it } }
        if (scopeRepository.activeLocalId.value != localId) return false
        return registrationRepository.beginNewRegistration().also { changed ->
            if (changed) {
                updateConnection(ConnectionState.NotConnected)
                updateRecovery(RecoveryState.Idle)
            }
        }
    }
    private val trustedClaimVerifier = TrustedBoardClaimVerifier(
        runCatching {
            Base64.getDecoder().decode(BuildConfig.MANUFACTURER_CLAIM_PUBLIC_KEY_DER_BASE64)
        }.getOrDefault(ByteArray(0)),
    )
    private val productCaDer = runCatching {
        Base64.getDecoder().decode(BuildConfig.PRODUCT_CA_DER_BASE64)
    }.getOrDefault(ByteArray(0))
    private val wifiSetupClient = AndroidWifiSetupClient(context)
    private val appContext = context.applicationContext

    suspend fun verifyInstalledBoard(associationId: Int, deviceAddress: String):
        com.astrix.rangelink.transport.BoardAssociation = coroutineScope {
        val bootstrap = com.astrix.rangelink.transport.InstalledBoardIdentity(productCaDer)
        val candidateGatt = BleV2GattClient(appContext)
        val fingerprint = try {
            withTimeout(30_000) {
                check(candidateGatt.connect(deviceAddress) is com.astrix.rangelink.transport.BleConnectResult.Connected)
                val request = bootstrap.newRequest()
                val reply = async(start = CoroutineStart.UNDISPATCHED) {
                    candidateGatt.incomingRecords.first()
                }
                check(candidateGatt.sendRecord(request))
                bootstrap.verify(request, reply.await())
            }
        } finally {
            withContext(NonCancellable) { candidateGatt.disconnect() }
        }
        // The subsequent original handshake must prove possession of this verified BLE key.
        associationStore.saveUnverified(associationId, deviceAddress, fingerprint)
    }

    private val mutableConnection = MutableStateFlow<ConnectionState>(ConnectionState.NotConnected)
    private val mutableRecovery = MutableStateFlow<RecoveryState>(RecoveryState.Idle)
    val connection: StateFlow<ConnectionState> = mutableConnection.asStateFlow()
    val recovery: StateFlow<RecoveryState> = mutableRecovery.asStateFlow()
    @Volatile var uiVisible: Boolean = false

    fun updateConnection(value: ConnectionState) {
        mutableConnection.value = value
    }

    fun updateRecovery(value: RecoveryState) {
        mutableRecovery.value = value
    }

    fun verifyBoardClaim(value: String): TrustedBoardClaimResult =
        trustedClaimVerifier.verify(value)

    suspend fun configureWifi(
        claim: TrustedBoardClaim,
        targetSsid: String,
        targetPassword: String,
    ): WifiSetupResult {
        if (productCaDer.isEmpty()) {
            return WifiSetupResult.Unavailable(
                WifiSetupResult.Unavailable.Reason.BOARD_IDENTITY_MISMATCH,
            )
        }
        return wifiSetupClient.configure(
            VerifiedWifiSetupClaim(
                boardId = claim.boardIdCopy(),
                boardIdentityFingerprint = claim.expectedFingerprint.copyBytes(),
                tlsLeafSha256 = claim.tlsLeafSha256Copy(),
                setupSsid = claim.softApSsid,
                setupPassword = claim.softApPassword,
                productCaDer = productCaDer.copyOf(),
            ),
            targetSsid,
            targetPassword,
        )
    }

    companion object {
        @Volatile private var instance: RangeLinkRuntime? = null

        fun initialize(context: Context): RangeLinkRuntime = instance ?: synchronized(this) {
            instance ?: RangeLinkRuntime(context.applicationContext).also { instance = it }
        }

        fun get(context: Context): RangeLinkRuntime = initialize(context)
    }
}

private suspend fun StateFlow<List<com.astrix.rangelink.transport.BoardContext>>.collectPrunedIdentityStores(
    store: com.astrix.rangelink.security.RegistrationDeviceIdentityStore,
) {
    collect { contexts ->
        // Repository identity namespaces are scope-local UUID strings. The legacy null namespace is
        // retained for existing boards whose scoped registration has not explicitly renewed identity.
        store.pruneNamespaces(contexts.map { it.scopeId.localId }.toSet() + setOf(null))
    }
}

/** Routes requests only to a currently authenticated channel. Disconnection fails closed. */
class ActiveRegistrationTransport : RegistrationTransport {
    private val active = AtomicReference<RegistrationTransport?>(null)
    override suspend fun unlockRegistration(key: ByteArray): Boolean =
        active.get()?.unlockRegistration(key) ?: false

    fun attach(authenticated: RegistrationTransport) {
        active.set(authenticated)
    }

    fun detach(authenticated: RegistrationTransport? = null) {
        if (authenticated == null) active.set(null) else active.compareAndSet(authenticated, null)
    }

    override suspend fun register(
        registrationOperationId: ByteArray,
        draft: RegistrationDraft,
    ): RegistrationWireResult = active.get()?.register(registrationOperationId, draft)
        ?: RegistrationWireResult.Unavailable(retryable = true)

    override suspend fun query(
        registrationOperationId: ByteArray,
        knownStatusGeneration: Long,
    ): RegistrationWireResult = active.get()?.query(registrationOperationId, knownStatusGeneration)
        ?: RegistrationWireResult.Unavailable(retryable = true)

    override suspend fun currentRegistrationCapabilities(): ByteArray? =
        active.get()?.currentRegistrationCapabilities()
}
