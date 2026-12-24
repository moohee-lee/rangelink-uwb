package com.astrix.rangelink.secure

import com.astrix.rangelink.data.RegistrationDraft
import com.astrix.rangelink.data.RegistrationTransport
import com.astrix.rangelink.data.RegistrationWireResult
import com.astrix.rangelink.data.RemoteRegistrationStatus
import com.astrix.rangelink.data.WireRegistrationState
import com.astrix.rangelink.domain.OpaqueUwbAddress
import com.astrix.rangelink.domain.RegistrationState
import com.astrix.rangelink.protocol.generated.ProductionProtocolV2
import com.astrix.rangelink.protocolv2.CborValue
import com.astrix.rangelink.protocolv2.DecodedV2Record
import com.astrix.rangelink.protocolv2.DeterministicCbor
import com.astrix.rangelink.protocolv2.P256Codec
import com.astrix.rangelink.protocolv2.P256SignatureCodec
import com.astrix.rangelink.protocolv2.ProtocolCrypto
import com.astrix.rangelink.protocolv2.ProtocolV2Exception
import com.astrix.rangelink.protocolv2.V2RecordCodec
import com.astrix.rangelink.protocolv2.V2WireSpec
import com.astrix.rangelink.security.DeviceIdentityStore
import com.astrix.rangelink.transport.BleV2GattClient
import com.astrix.rangelink.transport.BoardAssociation
import com.astrix.rangelink.transport.BoardAssociationStore
import com.astrix.rangelink.transport.BoardFingerprint
import com.astrix.rangelink.uwb.AndroidProductionUwbController
import com.astrix.rangelink.uwb.AuthenticatedSessionOffer
import com.astrix.rangelink.uwb.AuthenticatedSessionStart
import com.astrix.rangelink.uwb.ExpectedRegistration
import com.astrix.rangelink.uwb.UwbStartResult
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.spec.ECGenParameterSpec
import java.util.LinkedHashMap
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.flow.receiveAsFlow
import kotlinx.coroutines.flow.onCompletion
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeout

data class PhoneProtocolCapabilities(
    val uwbSupported: Boolean,
    val provisionedStsSupported: Boolean,
    val addressLengths: Set<Int>,
    val configIds: Set<Int>,
    val channels: Set<Int>,
    val preambleIndexes: Set<Int>,
    val slotDurationsMillis: Set<Int>,
    val backgroundRangingSupported: Boolean,
) {
    fun toCbor(): CborValue.MapValue = CborValue.MapValue.of(
        0 to CborValue.Bool(uwbSupported),
        1 to CborValue.Bool(provisionedStsSupported),
        2 to uintArray(addressLengths),
        3 to uintArray(configIds),
        4 to uintArray(channels),
        5 to uintArray(preambleIndexes),
        6 to uintArray(slotDurationsMillis),
        7 to CborValue.Bool(backgroundRangingSupported),
    )

    private fun uintArray(values: Set<Int>) = CborValue.ListValue(
        values.sorted().map { CborValue.Unsigned(it.toULong()) },
    )

    fun supportsProductionRanging(): Boolean =
        uwbSupported && provisionedStsSupported &&
            addressLengths.any { it == 2 || it == 8 } &&
            ProductionProtocolV2.Fira.ANDROIDX_CONFIG_ID in configIds &&
            channels.any { it == 5 || it == 9 } &&
            2 in slotDurationsMillis
}

sealed interface SecureChannelOpenResult {
    data class Open(val channel: SecureBoardChannel) : SecureChannelOpenResult
    data object BoardIdentityMismatch : SecureChannelOpenResult
    data object ProtocolFailure : SecureChannelOpenResult
    data object Timeout : SecureChannelOpenResult
}

/**
 * Authenticates the board using its pre-confirmed SHA-256 identity fingerprint, then creates a
 * directional AES-256-GCM record channel. No board identity is accepted through TOFU.
 */
object ProductionBoardHandshake {
    suspend fun open(
        gatt: BleV2GattClient,
        identityStore: DeviceIdentityStore,
        association: BoardAssociation,
        associationStore: BoardAssociationStore,
        capabilities: PhoneProtocolCapabilities,
        secureRandom: SecureRandom = SecureRandom(),
        clock: () -> Long = System::currentTimeMillis,
    ): SecureChannelOpenResult {
        val channelIdentityStore = identityStore.snapshot()
        val inbox = Channel<ByteArray>(capacity = 8)
        val collectorScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        collectorScope.launch(start = CoroutineStart.UNDISPATCHED) {
            gatt.incomingRecords.collect { record ->
                if (!inbox.trySend(record.copyOf()).isSuccess) {
                    gatt.closeNow()
                    inbox.close()
                    cancel("Secure-channel inbox overflow")
                }
            }
        }
        var handedOff = false
        var material: AuthenticatedChannelMaterial? = null
        try {
            return withTimeout(20_000L) {
                val keys = ProductionHandshakeExchange.perform(
                    channelIdentityStore, association.expectedFingerprint,
                    capabilities, secureRandom, clock,
                ) { record ->
                    if (!gatt.sendRecord(record)) throw HandshakeRejected(SecureChannelOpenResult.ProtocolFailure)
                    inbox.receive()
                }
                material = keys
                associationStore.authenticate(keys.boardId, keys.fingerprint)
                    ?: return@withTimeout SecureChannelOpenResult.BoardIdentityMismatch
                SecureChannelOpenResult.Open(
                    SecureBoardChannel(
                        gatt = gatt, inbox = inbox, collectorScope = collectorScope,
                        identityStore = channelIdentityStore, deviceId = keys.deviceId.copyOf(),
                        capabilities = capabilities.toCbor(),
                        productionRangingSupported = capabilities.supportsProductionRanging(),
                        connectionId = keys.connectionId.copyOf(),
                        clientWriteKey = keys.clientWriteKey.copyOf(),
                        serverWriteKey = keys.serverWriteKey.copyOf(),
                        channelBinding = keys.binding.copyOf(),
                        secureChannelExpiresAtEpochMillis = keys.expiresAtMillis,
                        clock = clock, secureRandom = secureRandom,
                        renewalPeer = RenewalPeer(keys.boardId.copyOf(), keys.fingerprint, keys.boardIdentityKey.copyOf()),
                    ),
                ).also { handedOff = true }
            }
        } catch (failure: HandshakeRejected) {
            return failure.reason
        } catch (_: kotlinx.coroutines.TimeoutCancellationException) {
            return SecureChannelOpenResult.Timeout
        } catch (cancellation: CancellationException) {
            throw cancellation
        } catch (_: Exception) {
            return SecureChannelOpenResult.ProtocolFailure
        } finally {
            material?.close()
            if (!handedOff) {
                collectorScope.cancel()
                inbox.close()
            }
        }
    }
}

internal data class RenewalPeer(
    val boardId: ByteArray,
    val fingerprint: BoardFingerprint,
    val identityKey: ByteArray,
)

internal class HandshakeRejected(val reason: SecureChannelOpenResult) : Exception()

internal class AuthenticatedChannelMaterial(
    val deviceId: ByteArray,
    val boardId: ByteArray,
    val fingerprint: BoardFingerprint,
    val connectionId: ByteArray,
    val clientWriteKey: ByteArray,
    val serverWriteKey: ByteArray,
    val binding: ByteArray,
    val expiresAtMillis: Long,
    val boardIdentityKey: ByteArray,
) : AutoCloseable {
    override fun close() {
        connectionId.fill(0)
        clientWriteKey.fill(0)
        serverWriteKey.fill(0)
        binding.fill(0)
    }
}

/** The initial fingerprint-authenticated signed handshake. */
internal object ProductionHandshakeExchange {
    suspend fun perform(
        identityStore: DeviceIdentityStore,
        expectedFingerprint: BoardFingerprint,
        capabilities: PhoneProtocolCapabilities,
        secureRandom: SecureRandom,
        clock: () -> Long,
        exchange: suspend (ByteArray) -> ByteArray,
    ): AuthenticatedChannelMaterial {
        var sharedSecret: ByteArray? = null
        var clientKey: ByteArray? = null
        var serverKey: ByteArray? = null
        var channelId: ByteArray? = null
        try {
            val identity = identityStore.loadOrCreate()
            val deviceId = identity.installationId.copyBytes()
            val signingPublicKey = identity.signingPublicKey()
            val ephemeral = generateEphemeralKeyPair()
            val clientNonce = ByteArray(32).also(secureRandom::nextBytes)
            require(clientNonce.size == 32 && clientNonce.any { it != 0.toByte() })
            val helloRequestId = ByteArray(16).also(secureRandom::nextBytes)
            val clientHelloBody = CborValue.MapValue.of(
                0 to CborValue.ListValue(
                    CborValue.ListValue(CborValue.Unsigned(2u), CborValue.Unsigned(0u)),
                ),
                1 to CborValue.Bytes(clientNonce),
                2 to CborValue.Bytes(deviceId),
                3 to CborValue.Bytes(signingPublicKey),
                4 to CborValue.Bytes(P256Codec.encodePublicKey(ephemeral.public)),
                5 to capabilities.toCbor(),
                6 to CborValue.Bytes(expectedFingerprint.copyBytes()),
            )
            val clientHelloWire = V2RecordCodec.encodePlaintext(
                ProductionProtocolV2.MessageType.CLIENT_HELLO,
                helloRequestId,
                clientHelloBody,
            )
            val serverHelloWire = exchange(clientHelloWire)
            val serverHello = V2RecordCodec.decodePlaintext(serverHelloWire)
            if (
                serverHello.header.messageType != ProductionProtocolV2.MessageType.SERVER_HELLO ||
                serverHello.header.flags and ProductionProtocolV2.Record.FLAG_RESPONSE == 0 ||
                !serverHello.header.requestId().contentEquals(helloRequestId)
            ) throw HandshakeRejected(SecureChannelOpenResult.ProtocolFailure)

            val serverBody = serverHello.body
            val boardId = serverBody.bytes(2, 16)
            val boardIdentityKeyBytes = serverBody.bytes(3, 65)
            val presentedFingerprintBytes = serverBody.bytes(4, 32)
            val presentedFingerprint = BoardFingerprint.from(presentedFingerprintBytes)
                ?: throw HandshakeRejected(SecureChannelOpenResult.BoardIdentityMismatch)
            val computedFingerprint = ProtocolCrypto.sha256(boardIdentityKeyBytes)
            if (
                presentedFingerprint != expectedFingerprint ||
                !ProtocolCrypto.constantTimeEquals(computedFingerprint, presentedFingerprintBytes)
            ) throw HandshakeRejected(SecureChannelOpenResult.BoardIdentityMismatch)
            val boardIdentityKey = P256Codec.decodePublicKey(boardIdentityKeyBytes)
            val boardEphemeral = serverBody.bytes(5, 65)
            val connectionId = serverBody.bytes(7, 4)
            val expectedClientHelloHash = hashDomain(
                ProductionProtocolV2.Security.CLIENT_HELLO_HASH_DOMAIN,
                clientHelloWire,
            )
            if (!ProtocolCrypto.constantTimeEquals(serverBody.bytes(8, 32), expectedClientHelloHash)) {
                throw HandshakeRejected(SecureChannelOpenResult.ProtocolFailure)
            }
            val serverHelloTbs = tbsRecord(serverHello, serverBody.without(9))
            val serverSignaturePreimage = domainBytes(
                ProductionProtocolV2.Security.SERVER_HELLO_SIGNATURE_DOMAIN,
            ) + clientHelloWire + serverHelloTbs
            if (!P256SignatureCodec.verifySha256(
                    boardIdentityKey,
                    serverSignaturePreimage,
                    serverBody.bytes(9, 64),
                )
            ) throw HandshakeRejected(SecureChannelOpenResult.BoardIdentityMismatch)

            val helloHash = hashDomain(
                ProductionProtocolV2.Security.HELLO_TRANSCRIPT_HASH_DOMAIN,
                clientHelloWire,
                serverHelloWire,
            )
            sharedSecret = P256Codec.ecdh(ephemeral.private, boardEphemeral)
            val secrets = ProductionKeySchedule.derive(
                ecdhSharedSecret = requireNotNull(sharedSecret),
                clientNonce = clientNonce,
                serverNonce = serverBody.bytes(1, 32),
                connectionId = connectionId,
                helloTranscriptHash = helloHash,
            )
            clientKey = secrets.clientToServerWriteKey
            serverKey = secrets.serverToClientWriteKey
            channelId = secrets.secureChannelId
            sharedSecret?.fill(0)
            sharedSecret = null

            val signingFingerprint = ProtocolCrypto.sha256(signingPublicKey)
            val finishTbsBody = CborValue.MapValue.of(
                0 to CborValue.Bytes(helloHash),
                2 to CborValue.Bytes(signingFingerprint),
            )
            val finishTbs = tbsRecord(
                ProductionProtocolV2.MessageType.CLIENT_FINISH,
                ProductionProtocolV2.Record.FLAG_ENCRYPTED,
                helloRequestId,
                1u,
                finishTbsBody,
            )
            val finishProof = identityStore.sign(
                domainBytes(ProductionProtocolV2.Security.CLIENT_FINISH_SIGNATURE_DOMAIN) +
                    helloHash + requireNotNull(channelId) + finishTbs,
            )
            val clientFinishBody = CborValue.MapValue.of(
                0 to CborValue.Bytes(helloHash),
                1 to CborValue.Bytes(finishProof),
                2 to CborValue.Bytes(signingFingerprint),
            )
            val clientFinishWire = V2RecordCodec.encodeEncrypted(
                ProductionProtocolV2.MessageType.CLIENT_FINISH,
                helloRequestId,
                1u,
                clientFinishBody,
                requireNotNull(clientKey),
                nonce(connectionId, 1u),
            )
            val serverFinishWire = exchange(clientFinishWire)
            val inspectedFinish = V2RecordCodec.inspect(serverFinishWire)
            if (inspectedFinish.header.sequence != 1uL) {
                throw HandshakeRejected(SecureChannelOpenResult.ProtocolFailure)
            }
            val serverFinish = V2RecordCodec.decodeEncrypted(
                serverFinishWire,
                requireNotNull(serverKey),
                nonce(connectionId, 1u),
            )
            if (
                serverFinish.header.messageType != ProductionProtocolV2.MessageType.SERVER_FINISH ||
                serverFinish.header.flags and ProductionProtocolV2.Record.FLAG_RESPONSE == 0 ||
                !serverFinish.header.requestId().contentEquals(helloRequestId)
            ) throw HandshakeRejected(SecureChannelOpenResult.ProtocolFailure)
            val clientFinishPlain = plaintextRecord(clientFinishWire, clientFinishBody)
            val clientFinishHash = hashDomain(
                ProductionProtocolV2.Security.CLIENT_FINISH_TRANSCRIPT_HASH_DOMAIN,
                helloHash,
                clientFinishPlain,
            )
            if (!ProtocolCrypto.constantTimeEquals(serverFinish.body.bytes(0, 32), clientFinishHash)) {
                throw HandshakeRejected(SecureChannelOpenResult.ProtocolFailure)
            }
            val serverFinishTbs = tbsRecord(serverFinish, serverFinish.body.without(1))
            val serverFinishPreimage = domainBytes(
                ProductionProtocolV2.Security.SERVER_FINISH_SIGNATURE_DOMAIN,
            ) + clientFinishHash + serverFinishTbs
            if (!P256SignatureCodec.verifySha256(
                    boardIdentityKey,
                    serverFinishPreimage,
                    serverFinish.body.bytes(1, 64),
                )
            ) throw HandshakeRejected(SecureChannelOpenResult.BoardIdentityMismatch)
            if (!ProtocolCrypto.constantTimeEquals(
                    serverFinish.body.bytes(2, 16),
                    requireNotNull(channelId),
                )
            ) throw HandshakeRejected(SecureChannelOpenResult.ProtocolFailure)
            val expiry = serverFinish.body.uint(3).toLong()
            if (expiry <= clock()) throw HandshakeRejected(SecureChannelOpenResult.ProtocolFailure)
            if (com.astrix.rangelink.BuildConfig.INTEGRATION_BUILD) {
                if (expiry - clock() < 60_000L) {
                    android.util.Log.i("RangeLinkBle", "Server channel lifetime below one minute")
                } else {
                    android.util.Log.i("RangeLinkBle", "Server channel lifetime at least one minute")
                }
            }
            val serverFinishPlain = plaintextRecord(serverFinishWire, serverFinish.body)
            val binding = hashDomain(
                ProductionProtocolV2.Security.SECURE_CHANNEL_BINDING_DOMAIN,
                helloHash,
                clientFinishPlain,
                serverFinishPlain,
            )
            return AuthenticatedChannelMaterial(
                deviceId, boardId, presentedFingerprint, connectionId,
                requireNotNull(clientKey), requireNotNull(serverKey), binding, expiry, boardIdentityKeyBytes,
            ).also { clientKey = null; serverKey = null }
        } finally {
            sharedSecret?.fill(0)
            clientKey?.fill(0)
            serverKey?.fill(0)
            channelId?.fill(0)
        }
    }

    private fun generateEphemeralKeyPair(): KeyPair = KeyPairGenerator.getInstance("EC").apply {
        initialize(ECGenParameterSpec("secp256r1"))
    }.generateKeyPair()
}

class SecureBoardChannel internal constructor(
    private val gatt: BleV2GattClient,
    private val inbox: Channel<ByteArray>,
    private val collectorScope: CoroutineScope,
    private val identityStore: DeviceIdentityStore,
    private val deviceId: ByteArray,
    private val capabilities: CborValue.MapValue,
    private val productionRangingSupported: Boolean,
    private var connectionId: ByteArray,
    private var clientWriteKey: ByteArray,
    private var serverWriteKey: ByteArray,
    private var channelBinding: ByteArray,
    private var secureChannelExpiresAtEpochMillis: Long,
    private val clock: () -> Long,
    private val secureRandom: SecureRandom,
    private val elapsedClock: () -> Long = android.os.SystemClock::elapsedRealtime,
    private val renewalPeer: RenewalPeer? = null,
) : RegistrationTransport, AutoCloseable {
    private val requestMutex = Mutex()
    private val channelLock = Any()
    private val terminalClosed = AtomicBoolean(false)
    private val abandonedResponses = LinkedHashSet<String>()
    private var activeRangingBinding: RangingRenewalBinding? = null
    private var pendingRenewal: PendingRenewal? = null
    private val renewalWork = ChannelRenewalWork(collectorScope) {
        failInboundClosed("Renewal commit uncertain")
    }
    private var sendSequence = 2uL
    private var receiveSequence = 2uL
    private val exactRetryCache = LinkedHashMap<String, CachedRequest>()
    private val receivedRecordCache = LinkedHashMap<ULong, ByteArray>()
    private val responseInbox = Channel<InboundSecureRecord>(capacity = RESPONSE_INBOX_CAPACITY)
    private val registrationStatusInbox = Channel<RemoteRegistrationStatus>(
        capacity = STATUS_INBOX_CAPACITY,
    )

    val registrationStatusUpdates: Flow<RemoteRegistrationStatus> =
        registrationStatusInbox.receiveAsFlow()

    override suspend fun currentRegistrationCapabilities(): ByteArray =
        DeterministicCbor.encodeMap(capabilities)

    init {
        collectorScope.launch(start = CoroutineStart.UNDISPATCHED) { processInboundRecords() }
        collectorScope.launch {
            while (!terminalClosed.get()) {
                val remaining = synchronized(channelLock) { secureChannelExpiresAtEpochMillis - clock() }
                if (remaining > 0) delay(remaining)
                else synchronized(channelLock) {
                    if (clock() >= secureChannelExpiresAtEpochMillis) failInboundClosed("Secure channel expired")
                }
            }
        }
        if (renewalPeer != null) collectorScope.launch { scheduleRenewals() }
    }

    suspend fun beginRanging(
        controller: AndroidProductionUwbController,
        registration: RegistrationState.Approved,
    ): UwbStartResult {
        synchronized(channelLock) { activeRangingBinding = null }
        renewalWork.interruptForRanging()
        return rangingBoardOperation { requestMutex.withLock {
            if (terminalClosed.get()) return@withLock UwbStartResult.Rejected(
                com.astrix.rangelink.uwb.UwbOfferRejection.UNAUTHENTICATED,
            )
            if (!productionRangingSupported) {
                return@withLock UwbStartResult.Rejected(
                    com.astrix.rangelink.uwb.UwbOfferRejection.UNSUPPORTED_PROFILE,
                )
            }
            val registrationId = registration.registrationId
                ?: return@withLock UwbStartResult.Rejected(
                    com.astrix.rangelink.uwb.UwbOfferRejection.WRONG_REGISTRATION,
                )
            val reservation = controller.reserve()
            val proposal = reservation.proposal
            val capabilityBytes = DeterministicCbor.encodeMap(capabilities)
            val capabilityDigest = hashDomain(
                ProductionProtocolV2.Security.CAPABILITY_DIGEST_DOMAIN,
                capabilityBytes,
            )
            val sessionRequestId = ByteArray(16).also(secureRandom::nextBytes)
            val sessionRequest = CborValue.MapValue.of(
                0 to CborValue.Bytes(deviceId),
                1 to CborValue.Bytes(registrationId),
                2 to CborValue.Unsigned(registration.credentialVersion.toULong()),
                3 to CborValue.Bytes(proposal.nonceCopy()),
                4 to CborValue.Bytes(proposal.phoneAddress.copyBytes()),
                5 to CborValue.Unsigned(proposal.channel.toULong()),
                6 to CborValue.Unsigned(proposal.preambleIndex.toULong()),
                7 to CborValue.ListValue(
                    CborValue.Unsigned(ProductionProtocolV2.Fira.ANDROIDX_CONFIG_ID.toULong()),
                ),
                8 to CborValue.Bytes(capabilityDigest),
                9 to CborValue.Text(ProductionProtocolV2.Fira.PROFILE),
            )
            val offerRequestedAt = elapsedClock()
            val offerRecord = try {
                exchange(
                    ProductionProtocolV2.MessageType.SESSION_REQUEST,
                    sessionRequestId,
                    sessionRequest,
                    ProductionProtocolV2.MessageType.SESSION_OFFER,
                )
            } catch (_: ProtocolV2Exception) {
                return@withLock UwbStartResult.Rejected(
                    com.astrix.rangelink.uwb.UwbOfferRejection.UNAUTHENTICATED,
                )
            }
            val offerBody = offerRecord.body
            val computedOfferHash = hashDomain(
                ProductionProtocolV2.Security.SESSION_OFFER_HASH_DOMAIN,
                tbsRecord(offerRecord, offerBody.without(18)),
            )
            val receivedOfferHash = offerBody.bytes(18, 32)
            if (!ProtocolCrypto.constantTimeEquals(computedOfferHash, receivedOfferHash)) {
                return@withLock UwbStartResult.Rejected(
                    com.astrix.rangelink.uwb.UwbOfferRejection.UNAUTHENTICATED,
                )
            }
            val phoneAddress = OpaqueUwbAddress.from(offerBody.bytesAny(7))
                ?: return@withLock UwbStartResult.Rejected(
                    com.astrix.rangelink.uwb.UwbOfferRejection.ADDRESS_MISMATCH,
                )
            val boardAddress = OpaqueUwbAddress.from(offerBody.bytesAny(8))
                ?: return@withLock UwbStartResult.Rejected(
                    com.astrix.rangelink.uwb.UwbOfferRejection.INVALID_SESSION_MATERIAL,
                )
            val sessionKey = offerBody.bytes(16, 16)
            try {
                val offer = AuthenticatedSessionOffer(
                    deviceId = offerBody.bytes(0, 16),
                    registrationId = offerBody.bytes(1, 16),
                    credentialGeneration = offerBody.uint(2).toLong(),
                    sessionHandle = offerBody.bytes(3, 16),
                    sessionNonce = offerBody.bytes(4, 32),
                    sessionId = offerBody.uint(5).toInt(),
                    subSessionId = offerBody.uint(6).toInt(),
                    phoneAddress = phoneAddress,
                    boardAddress = boardAddress,
                    channel = offerBody.uint(9).toInt(),
                    preambleIndex = offerBody.uint(10).toInt(),
                    slotDurationRstu = offerBody.uint(11).toInt(),
                    firaProfile = offerBody.text(12),
                    firaConfiguration = offerBody.text(13),
                    androidxConfigId = offerBody.uint(14).toInt(),
                    stsMode = offerBody.text(15),
                    provisionedSessionKey = sessionKey,
                    expiresAtEpochMillis = offerBody.uint(17).toLong(),
                    offerHash = receivedOfferHash,
                    hashAuthenticated = true,
                )
                if (!com.astrix.rangelink.uwb.RangingRequestTimes.offerRequestIsFresh(
                        offerRequestedAt, elapsedClock(),
                    )
                ) return@withLock UwbStartResult.Rejected(
                    com.astrix.rangelink.uwb.UwbOfferRejection.EXPIRED,
                )
                val acceptedAt = clock()
                val acceptanceRequestId = ByteArray(16).also(secureRandom::nextBytes)
                val acceptanceTbsBody = CborValue.MapValue.of(
                    0 to CborValue.Bytes(offer.sessionHandle),
                    1 to CborValue.Bytes(receivedOfferHash),
                    2 to CborValue.Unsigned(registration.credentialVersion.toULong()),
                    3 to CborValue.Text(ProductionProtocolV2.Fira.PROFILE),
                    4 to CborValue.Unsigned(acceptedAt.toULong()),
                )
                val acceptanceHash = hashDomain(
                    ProductionProtocolV2.Security.SESSION_ACCEPTANCE_HASH_DOMAIN,
                    tbsRecord(
                        ProductionProtocolV2.MessageType.SESSION_ACCEPT,
                        ProductionProtocolV2.Record.FLAG_ENCRYPTED,
                        acceptanceRequestId,
                        sendSequence,
                        acceptanceTbsBody,
                    ),
                )
                val acceptanceBody = CborValue.MapValue.of(
                    *(acceptanceTbsBody.entries().map { it.key.toInt() to it.value } +
                        (5 to CborValue.Bytes(acceptanceHash))).toTypedArray(),
                )
                val acceptanceRequestedAt = elapsedClock()
                val startRecord = try {
                    exchange(
                        ProductionProtocolV2.MessageType.SESSION_ACCEPT,
                        acceptanceRequestId,
                        acceptanceBody,
                        ProductionProtocolV2.MessageType.SESSION_START,
                    )
                } catch (_: ProtocolV2Exception) {
                    sessionKey.fill(0)
                    return@withLock UwbStartResult.Rejected(
                        com.astrix.rangelink.uwb.UwbOfferRejection.START_MISMATCH,
                    )
                }
                val startBody = startRecord.body
                val start = AuthenticatedSessionStart(
                    sessionHandle = startBody.bytes(0, 16),
                    offerHash = startBody.bytes(1, 32),
                    credentialGeneration = startBody.uint(2).toLong(),
                    startGeneration = startBody.uint(3).toLong(),
                    startDeadlineEpochMillis = startBody.uint(4).toLong(),
                    authenticated = true,
                )
                val result = controller.start(
                    reservation,
                    ExpectedRegistration(
                        deviceId = deviceId,
                        registrationId = registrationId,
                        credentialGeneration = registration.credentialVersion.toLong(),
                    ),
                    offer,
                    start,
                    com.astrix.rangelink.uwb.RangingRequestTimes(offerRequestedAt, acceptanceRequestedAt),
                )
                if (result is UwbStartResult.Started) {
                    val binding = RangingRenewalBinding(
                        registrationId.copyOf(), registration.credentialVersion.toLong(), offer.sessionHandle.copyOf(),
                    )
                    synchronized(channelLock) { activeRangingBinding = binding }
                    UwbStartResult.Started(result.events.onCompletion {
                        synchronized(channelLock) { if (activeRangingBinding === binding) activeRangingBinding = null }
                    })
                } else result
            } finally {
                // Covers cancellation and parsing failures before AndroidProductionUwbController
                // takes ownership. Filling again after a successful hand-off is harmless.
                sessionKey.fill(0)
            }
        } }
    }

    private suspend fun scheduleRenewals() {
        var supported: Boolean? = null
        var retryAt = 0L
        while (!terminalClosed.get()) {
            delay(1_000)
            val binding = synchronized(channelLock) { activeRangingBinding } ?: continue
            if (synchronized(channelLock) { clock() < retryAt } || renewalWork.busy) continue
            if (synchronized(channelLock) { supported } == null) {
                renewalWork.start {
                    try {
                        val response = requestMutex.withLock {
                            checkRangingBinding(binding)
                            exchange(ProductionProtocolV2.MessageType.CHANNEL_RENEWAL_QUERY, freshRequestId(),
                                CborValue.MapValue.of(0 to CborValue.Unsigned(1u)),
                                ProductionProtocolV2.MessageType.CHANNEL_RENEWAL_CAPABILITIES,
                                responseTimeoutMillis = 750)
                        }
                        synchronized(channelLock) {
                            supported = response.body.uint(0) == 1uL &&
                                response.body.uint(1) == ProductionProtocolV2.ChannelRenewal.CHANNEL_LIFETIME_MS.toULong() &&
                                response.body.uint(2) == ProductionProtocolV2.ChannelRenewal.RENEW_AHEAD_MS.toULong()
                        }
                    } catch (failure: BoardOperationRejected) {
                        synchronized(channelLock) {
                            if (failure.code == ProductionProtocolV2.ErrorCode.MALFORMED ||
                                failure.code == ProductionProtocolV2.ErrorCode.UNSUPPORTED_MESSAGE
                            ) supported = false else retryAt = clock() + 3_000
                        }
                    } catch (cancellation: CancellationException) { throw cancellation }
                    catch (_: Exception) { synchronized(channelLock) { retryAt = clock() + 3_000 } }
                }
                continue
            }
            if (synchronized(channelLock) { supported } != true) continue
            val remaining = synchronized(channelLock) { secureChannelExpiresAtEpochMillis - clock() }
            if (remaining > ProductionProtocolV2.ChannelRenewal.RENEW_AHEAD_MS) continue
            synchronized(channelLock) { retryAt = clock() + 3_000 }
            renewalWork.start { lease ->
                var committing = false
                var material: AuthenticatedChannelMaterial? = null
                val token = ByteArray(32).also(secureRandom::nextBytes)
                val oldBinding = synchronized(channelLock) { channelBinding.copyOf() }
                try {
                    checkRangingBinding(binding)
                    if (com.astrix.rangelink.BuildConfig.INTEGRATION_BUILD) {
                        android.util.Log.i("RangeLinkBle", "Secure channel renewal preparing; UWB retained")
                    }
                    val peer = requireNotNull(renewalPeer)
                    val contextNonce = hashDomain(
                        ProductionProtocolV2.ChannelRenewal.CONTEXT_DOMAIN, oldBinding, token, deviceId,
                        binding.registrationId, ByteBuffer.allocate(4).putInt(binding.credential.toInt()).array(),
                        binding.sessionHandle,
                    )
                    try {
                        material = withTimeout(12_000L) {
                            ProductionChannelRenewal.perform(identityStore, deviceId, peer,
                                contextNonce, synchronized(channelLock) { secureChannelExpiresAtEpochMillis }, clock) { hello ->
                                exchangeRenewalStep(binding, token, 0, hello)
                            }
                        }
                    } finally { contextNonce.fill(0) }
                    val candidate = requireNotNull(material)
                    require(candidate.boardId.contentEquals(peer.boardId) && candidate.deviceId.contentEquals(deviceId))
                    require(candidate.expiresAtMillis > synchronized(channelLock) { secureChannelExpiresAtEpochMillis })
                    requestMutex.withLock {
                        checkRangingBinding(binding)
                        if (!lease.enterCommit()) throw CancellationException("Ranging recovery superseded renewal")
                        committing = true
                        commitRenewal(candidate, token, oldBinding)
                        exchange(ProductionProtocolV2.MessageType.CHANNEL_RENEWAL_CONFIRM, freshRequestId(),
                            CborValue.MapValue.of(0 to CborValue.Bytes(token), 1 to CborValue.Bytes(candidate.binding)),
                            ProductionProtocolV2.MessageType.ACK, responseTimeoutMillis = 750)
                        lease.confirmCommit()
                        committing = false
                    }
                    if (com.astrix.rangelink.BuildConfig.INTEGRATION_BUILD) {
                        android.util.Log.i("RangeLinkBle", "Secure channel renewed; UWB retained")
                    }
                } catch (cancellation: CancellationException) {
                    if (committing) failInboundClosed("Renewal commit uncertain")
                    throw cancellation
                } catch (_: Exception) {
                    if (committing) failInboundClosed("Renewal commit uncertain")
                    else if (com.astrix.rangelink.BuildConfig.INTEGRATION_BUILD) {
                        android.util.Log.i("RangeLinkBle", "Secure renewal deferred; current channel retained")
                    }
                } finally {
                    synchronized(channelLock) { pendingRenewal = null; material?.close() }
                    token.fill(0); oldBinding.fill(0)
                }
            }
        }
    }

    private fun checkRangingBinding(binding: RangingRenewalBinding) {
        if (terminalClosed.get() || synchronized(channelLock) { activeRangingBinding !== binding }) {
            throw CancellationException("Ranging ownership changed")
        }
    }

    private suspend fun exchangeRenewalStep(
        binding: RangingRenewalBinding, token: ByteArray, initialStage: Int, inner: ByteArray,
    ): ByteArray {
        var stage = initialStage
        var payload = inner
        while (true) {
            checkRangingBinding(binding)
            val response = requestMutex.withLock {
                checkRangingBinding(binding)
                exchange(ProductionProtocolV2.MessageType.CHANNEL_RENEWAL_REQUEST, freshRequestId(),
                    CborValue.MapValue.of(
                        0 to CborValue.Bytes(token), 1 to CborValue.Unsigned(stage.toULong()),
                        2 to CborValue.Bytes(binding.registrationId), 3 to CborValue.Unsigned(binding.credential.toULong()),
                        4 to CborValue.Bytes(binding.sessionHandle), 5 to CborValue.Bytes(payload),
                    ), ProductionProtocolV2.MessageType.CHANNEL_RENEWAL_RESULT, responseTimeoutMillis = 750)
            }
            require(response.body.bytes(0, 32).contentEquals(token) && response.body.uint(1) == stage.toULong())
            when (response.body.uint(2).toInt()) {
                0 -> { stage = 2; payload = ByteArray(0) }
                1 -> return response.body.bytesAny(3).also { require(it.isNotEmpty()) }
                2 -> { stage = initialStage; payload = inner }
                else -> throw IllegalStateException("Renewal was aborted")
            }
            delay(100)
        }
    }

    private suspend fun commitRenewal(candidate: AuthenticatedChannelMaterial, token: ByteArray, oldBinding: ByteArray) {
        val requestId = freshRequestId()
        val wire = V2RecordCodec.encodeEncrypted(
            ProductionProtocolV2.MessageType.CHANNEL_RENEWAL_COMMIT, requestId, 1u,
            CborValue.MapValue.of(0 to CborValue.Bytes(token), 1 to CborValue.Bytes(oldBinding),
                2 to CborValue.Bytes(candidate.binding)),
            candidate.clientWriteKey, nonce(candidate.connectionId, 1u),
        )
        synchronized(channelLock) { pendingRenewal = PendingRenewal(candidate, token.copyOf(), requestId.copyOf()) }
        repeat(3) {
            if (!gatt.sendRecord(wire)) throw IllegalStateException("Renewal commit transport lost")
            val inbound = try { withTimeout(750L) { nextResponse() } }
            catch (_: kotlinx.coroutines.TimeoutCancellationException) { return@repeat }
            require(inbound.record.header.messageType == ProductionProtocolV2.MessageType.CHANNEL_RENEWAL_COMMITTED &&
                inbound.record.header.requestId().contentEquals(requestId))
            return
        }
        throw IllegalStateException("Renewal commit confirmation timed out")
    }

    private fun freshRequestId(): ByteArray = ByteArray(16).also(secureRandom::nextBytes)

    private data class RangingRenewalBinding(val registrationId: ByteArray, val credential: Long, val sessionHandle: ByteArray)
    private data class PendingRenewal(val material: AuthenticatedChannelMaterial, val token: ByteArray, val requestId: ByteArray)

    override suspend fun unlockRegistration(key: ByteArray): Boolean = requestMutex.withLock {
        if (key.size != 32) return@withLock false
        val value = CborValue.Bytes(key)
        try {
            val requestId = ByteArray(16).also(secureRandom::nextBytes)
            val sequence = sendSequence
            val response = exchange(
                ProductionProtocolV2.MessageType.REGISTRATION_UNLOCK,
                requestId, CborValue.MapValue.of(0 to value),
                ProductionProtocolV2.MessageType.ACK,
            )
            response.body.bytes(0, 16).contentEquals(requestId) &&
                response.body.uint(1) == sequence && response.body.uint(2) != 0UL
        } catch (failure: BoardOperationRejected) {
            if (failure.code == ProductionProtocolV2.ErrorCode.EXPIRED) {
                throw com.astrix.rangelink.data.RegistrationWindowClosedException()
            }
            false
        } catch (cancellation: CancellationException) {
            throw cancellation
        } catch (_: Exception) {
            false
        } finally {
            value.unsafeBytes().fill(0)
        }
    }

    override suspend fun register(
        registrationOperationId: ByteArray,
        draft: RegistrationDraft,
    ): RegistrationWireResult = requestMutex.withLock {
        try {
            require(registrationOperationId.size == RemoteRegistrationStatus.REQUEST_ID_BYTES)
            val transportRequestId = ByteArray(RemoteRegistrationStatus.REQUEST_ID_BYTES)
                .also(secureRandom::nextBytes)
            val capabilityBytes = draft.capabilitySnapshotCbor?.copyOf()
                ?: DeterministicCbor.encodeMap(capabilities)
            val registrationCapabilities = DeterministicCbor.decodeMap(capabilityBytes)
            if (!DeterministicCbor.encodeMap(registrationCapabilities).contentEquals(capabilityBytes)) {
                return@withLock RegistrationWireResult.ProtocolRejected
            }
            val capabilityDigest = hashDomain(
                ProductionProtocolV2.Security.CAPABILITY_DIGEST_DOMAIN,
                capabilityBytes,
            )
            val registrationNonce = draft.registrationNonce?.copyOf()
                ?: ByteArray(32).also(secureRandom::nextBytes)
            val requestedAt = draft.requestedAtEpochMillis.takeIf { it > 0 } ?: clock()
            val signingPublic = identityStore.loadOrCreate().signingPublicKey()
            val tbsBody = CborValue.MapValue.of(
                0 to CborValue.Bytes(deviceId),
                1 to CborValue.Bytes(ProtocolCrypto.sha256(signingPublic)),
                2 to CborValue.Text(draft.normalizedAlias),
                3 to CborValue.ListValue(CborValue.Unsigned(2u), CborValue.Unsigned(0u)),
                4 to registrationCapabilities,
                5 to CborValue.Bytes(capabilityDigest),
                6 to CborValue.Bytes(registrationNonce),
                8 to CborValue.Unsigned(requestedAt.toULong()),
                9 to CborValue.Bytes(registrationOperationId),
            )
            val tbs = tbsRecord(
                ProductionProtocolV2.MessageType.REGISTER_REQUEST,
                ProductionProtocolV2.Record.FLAG_ENCRYPTED,
                transportRequestId,
                sendSequence,
                tbsBody,
            )
            val proof = identityStore.sign(
                domainBytes(
                    ProductionProtocolV2.Security.REGISTER_PROOF_OF_POSSESSION_SIGNATURE_DOMAIN,
                ) + channelBinding + tbs,
            )
            val body = CborValue.MapValue.of(
                *(tbsBody.entries().map { it.key.toInt() to it.value } +
                    (7 to CborValue.Bytes(proof))).toTypedArray(),
            )
            val response = exchange(
                ProductionProtocolV2.MessageType.REGISTER_REQUEST,
                transportRequestId,
                body,
                ProductionProtocolV2.MessageType.REGISTRATION_STATUS,
            )
            parseRegistrationStatus(
                transportRequestId,
                registrationOperationId,
                response,
            )
        } catch (failure: BoardOperationRejected) {
            RegistrationWireResult.BoardRejected(failure.code, failure.retryable)
        } catch (failure: ProtocolV2Exception) {
            failure.toRegistrationWireFailure()
        } catch (_: IllegalArgumentException) {
            RegistrationWireResult.ProtocolRejected
        } catch (cancellation: CancellationException) {
            throw cancellation
        } catch (_: Exception) {
            RegistrationWireResult.Unavailable(retryable = true)
        }
    }

    override suspend fun query(
        registrationOperationId: ByteArray,
        knownStatusGeneration: Long,
    ): RegistrationWireResult = requestMutex.withLock {
        try {
            require(registrationOperationId.size == RemoteRegistrationStatus.REQUEST_ID_BYTES)
            val transportRequestId = ByteArray(RemoteRegistrationStatus.REQUEST_ID_BYTES)
                .also(secureRandom::nextBytes)
            val body = CborValue.MapValue.of(
                0 to CborValue.Bytes(deviceId),
                1 to CborValue.Unsigned(knownStatusGeneration.toULong()),
                2 to CborValue.Bytes(registrationOperationId),
            )
            val response = exchange(
                ProductionProtocolV2.MessageType.STATUS_QUERY,
                transportRequestId,
                body,
                ProductionProtocolV2.MessageType.REGISTRATION_STATUS,
            )
            parseRegistrationStatus(
                transportRequestId,
                registrationOperationId,
                response,
            )
        } catch (failure: BoardOperationRejected) {
            RegistrationWireResult.BoardRejected(failure.code, failure.retryable)
        } catch (failure: ProtocolV2Exception) {
            failure.toRegistrationWireFailure()
        } catch (_: IllegalArgumentException) {
            RegistrationWireResult.ProtocolRejected
        } catch (cancellation: CancellationException) {
            throw cancellation
        } catch (_: Exception) {
            RegistrationWireResult.Unavailable(retryable = true)
        }
    }

    private suspend fun exchange(
        messageType: Int,
        requestId: ByteArray,
        body: CborValue.MapValue,
        expectedResponseType: Int,
        responseTimeoutMillis: Long = RESPONSE_TIMEOUT_MS,
    ): DecodedV2Record = try {
        exchangeRecord(messageType, requestId, body, expectedResponseType, responseTimeoutMillis)
    } catch (cancellation: CancellationException) {
        abandonResponse(requestId)
        throw cancellation
    } catch (failure: ProtocolV2Exception) {
        if (failure.violation == com.astrix.rangelink.protocolv2.ProtocolViolation.TIMEOUT) abandonResponse(requestId)
        throw failure
    }

    private fun abandonResponse(requestId: ByteArray) {
        val id = requestId.joinToString("") { "%02x".format(it.toInt() and 0xff) }
        synchronized(channelLock) {
            abandonedResponses.add(id)
            while (abandonedResponses.size > 16) abandonedResponses.remove(abandonedResponses.first())
        }
    }

    private suspend fun exchangeRecord(
        messageType: Int, requestId: ByteArray, body: CborValue.MapValue,
        expectedResponseType: Int, responseTimeoutMillis: Long,
    ): DecodedV2Record {
        check(!terminalClosed.get()) { "Secure channel closed" }
        if (clock() >= secureChannelExpiresAtEpochMillis) {
            failInboundClosed("Secure channel expired")
            throw ProtocolV2Exception(
                com.astrix.rangelink.protocolv2.ProtocolViolation.EXPIRED,
                "Secure channel expired",
            )
        }
        val bodyBytes = DeterministicCbor.encodeMap(body)
        val idempotencyHash = hashDomain(
            ProductionProtocolV2.Security.IDEMPOTENCY_BODY_HASH_DOMAIN,
            ByteBuffer.allocate(2).order(ByteOrder.BIG_ENDIAN).putShort(messageType.toShort()).array(),
            bodyBytes,
        )
        val cacheKey = requestId.joinToString("") { "%02x".format(it.toInt() and 0xff) }
        val cached = exactRetryCache[cacheKey]
        if (cached != null && !ProtocolCrypto.constantTimeEquals(cached.bodyHash, idempotencyHash)) {
            throw ProtocolV2Exception(
                com.astrix.rangelink.protocolv2.ProtocolViolation.IDEMPOTENCY_CONFLICT,
                "Request ID conflicts with cached content",
            )
        }
        if (cached?.responseWire != null) {
            val responseWire = requireNotNull(cached.responseWire).copyOf()
            val inspected = V2RecordCodec.inspect(responseWire)
            val decoded = V2RecordCodec.decodeEncrypted(
                responseWire,
                serverWriteKey,
                nonce(connectionId, inspected.header.sequence),
            )
            rejectBoardError(decoded, requestId)
            if (
                decoded.header.messageType != expectedResponseType ||
                !decoded.header.requestId().contentEquals(requestId)
            ) throw ProtocolV2Exception(
                com.astrix.rangelink.protocolv2.ProtocolViolation.IDEMPOTENCY_CONFLICT,
                "Cached response does not match request",
            )
            return decoded
        }
        val wire = if (cached != null) {
            cached.wire.copyOf()
        } else {
            val encodedSequence = sendSequence
            val encoded = V2RecordCodec.encodeEncrypted(
                messageType,
                requestId,
                sendSequence,
                body,
                clientWriteKey,
                nonce(connectionId, sendSequence),
            )
            exactRetryCache[cacheKey] = CachedRequest(idempotencyHash, encoded, encodedSequence)
            sendSequence++
            while (exactRetryCache.size > 16) exactRetryCache.remove(exactRetryCache.entries.first().key)
            encoded
        }
        var transportAttempt = 0
        while (transportAttempt < EXACT_TRANSPORT_ATTEMPTS) {
            transportAttempt++
            if (!gatt.sendRecord(wire)) {
                throw ProtocolV2Exception(
                    com.astrix.rangelink.protocolv2.ProtocolViolation.TIMEOUT,
                    "GATT write failed and poisoned the connection",
                )
            }
            val inbound = try {
                withTimeout(responseTimeoutMillis) { nextResponse() }
            } catch (_: kotlinx.coroutines.TimeoutCancellationException) {
                if (transportAttempt < EXACT_TRANSPORT_ATTEMPTS) continue
                throw ProtocolV2Exception(
                    com.astrix.rangelink.protocolv2.ProtocolViolation.TIMEOUT,
                    "Secure response timed out",
                )
            }
            val responseWire = inbound.wire
            val decoded = inbound.record
            rejectBoardError(decoded, requestId)
            if (
                decoded.header.messageType != expectedResponseType ||
                decoded.header.flags and ProductionProtocolV2.Record.FLAG_RESPONSE == 0 ||
                !decoded.header.requestId().contentEquals(requestId)
            ) throw ProtocolV2Exception(
                com.astrix.rangelink.protocolv2.ProtocolViolation.SCHEMA_VIOLATION,
                "Response does not match request",
            )
            exactRetryCache[cacheKey]?.responseWire = responseWire.copyOf()
            return decoded
        }
        throw ProtocolV2Exception(
            com.astrix.rangelink.protocolv2.ProtocolViolation.TIMEOUT,
            "Secure exchange exhausted exact retries",
        )
    }

    private fun decodeInbound(wire: ByteArray): DecodedV2Record? = synchronized(channelLock) {
        if (terminalClosed.get()) return@synchronized null
        val inspected = V2RecordCodec.inspect(wire)
        val pending = pendingRenewal
        if (pending != null &&
            inspected.header.messageType == ProductionProtocolV2.MessageType.CHANNEL_RENEWAL_COMMITTED &&
            !channelBinding.contentEquals(pending.material.binding)
        ) {
            val candidate = pending.material
            require(inspected.header.sequence == 1uL && inspected.header.requestId().contentEquals(pending.requestId))
            val decoded = V2RecordCodec.decodeEncrypted(wire, candidate.serverWriteKey, nonce(candidate.connectionId, 1u))
            require(decoded.body.bytes(0, 32).contentEquals(pending.token) &&
                decoded.body.bytes(1, 32).contentEquals(candidate.binding) &&
                decoded.body.uint(2) == candidate.expiresAtMillis.toULong() && clock() < candidate.expiresAtMillis)
            clientWriteKey.fill(0); serverWriteKey.fill(0); connectionId.fill(0); channelBinding.fill(0)
            clientWriteKey = candidate.clientWriteKey.copyOf()
            serverWriteKey = candidate.serverWriteKey.copyOf()
            connectionId = candidate.connectionId.copyOf()
            channelBinding = candidate.binding.copyOf()
            secureChannelExpiresAtEpochMillis = candidate.expiresAtMillis
            sendSequence = 2u
            receiveSequence = 2u
            exactRetryCache.clear()
            receivedRecordCache.clear()
            abandonedResponses.clear()
            receivedRecordCache[1u] = wire.copyOf()
            return@synchronized decoded
        }
        val sequence = inspected.header.sequence
        if (sequence < receiveSequence) {
            val cached = receivedRecordCache[sequence]
            if (cached != null && MessageDigest.isEqual(cached, wire)) return@synchronized null
            throw ProtocolV2Exception(com.astrix.rangelink.protocolv2.ProtocolViolation.REPLAY,
                "Inbound replay is not byte-identical")
        }
        if (sequence > receiveSequence) throw ProtocolV2Exception(
            com.astrix.rangelink.protocolv2.ProtocolViolation.OUT_OF_ORDER, "Inbound sequence contains a forward gap")
        val decoded = V2RecordCodec.decodeEncrypted(wire, serverWriteKey, nonce(connectionId, sequence))
        receiveSequence++
        receivedRecordCache[sequence] = wire.copyOf()
        while (receivedRecordCache.size > INBOUND_RECORD_CACHE_CAPACITY) {
            receivedRecordCache.remove(receivedRecordCache.entries.first().key)
        }
        decoded
    }

    private suspend fun nextResponse(): InboundSecureRecord {
        while (true) {
            val next = responseInbox.receive()
            val id = next.record.header.requestId().joinToString("") { "%02x".format(it.toInt() and 0xff) }
            if (!synchronized(channelLock) { id in abandonedResponses }) return next
        }
    }

    private suspend fun processInboundRecords() {
        try {
            while (true) {
                val wire = inbox.receive()
                val decoded = decodeInbound(wire) ?: continue

                if (decoded.header.flags and ProductionProtocolV2.Record.FLAG_RESPONSE != 0) {
                    val id = decoded.header.requestId().joinToString("") { "%02x".format(it.toInt() and 0xff) }
                    if (synchronized(channelLock) { id in abandonedResponses }) continue
                    if (!responseInbox.trySend(InboundSecureRecord(decoded, wire.copyOf())).isSuccess) {
                        throw ProtocolV2Exception(
                            com.astrix.rangelink.protocolv2.ProtocolViolation.RESOURCE_LIMIT,
                            "Response dispatcher is full",
                        )
                    }
                    continue
                }
                when (decoded.header.messageType) {
                    ProductionProtocolV2.MessageType.REGISTRATION_STATUS -> {
                        val status = parseRegistrationStatus(
                            decoded.header.requestId(),
                            expectedRegistrationOperationId = null,
                            response = decoded,
                        ) as? RegistrationWireResult.Status ?: throw ProtocolV2Exception(
                            com.astrix.rangelink.protocolv2.ProtocolViolation.SCHEMA_VIOLATION,
                            "Unsolicited registration status is invalid",
                        )
                        if (!registrationStatusInbox.trySend(status.status).isSuccess) {
                            throw ProtocolV2Exception(
                                com.astrix.rangelink.protocolv2.ProtocolViolation.RESOURCE_LIMIT,
                                "Registration status dispatcher is full",
                            )
                        }
                    }
                    ProductionProtocolV2.MessageType.TELEMETRY,
                    ProductionProtocolV2.MessageType.ACK,
                    -> Unit // Authenticated and sequence-checked; UWB distance remains phone-local.
                    ProductionProtocolV2.MessageType.SESSION_STOP -> {
                        failInboundClosed("Board stopped the authenticated session")
                        return
                    }
                    else -> throw ProtocolV2Exception(
                        com.astrix.rangelink.protocolv2.ProtocolViolation.UNSUPPORTED_MESSAGE,
                        "Unexpected server-initiated record",
                    )
                }
            }
        } catch (cancellation: CancellationException) {
            throw cancellation
        } catch (_: Exception) {
            failInboundClosed("Authenticated inbound record failed validation")
        }
    }

    private fun failInboundClosed(reason: String) {
        if (!terminalClosed.compareAndSet(false, true)) return
        if (com.astrix.rangelink.BuildConfig.INTEGRATION_BUILD) {
            when (reason) {
                "Secure channel expired" -> android.util.Log.i("RangeLinkBle", "Closing expired channel")
                "Board stopped the authenticated session" -> android.util.Log.i("RangeLinkBle", "Board requested channel stop")
                "Renewal commit uncertain" -> android.util.Log.i("RangeLinkBle", "Renewal interrupted during key commit; reconnecting")
                else -> android.util.Log.i("RangeLinkBle", "Closing channel after inbound validation failure")
            }
        }
        responseInbox.close(IllegalStateException(reason))
        // This is a connection-scoped event stream, not a request result.
        // Cancel its consumers and discard queued events without turning a
        // normal expiry/transport loss into an uncaught service exception.
        registrationStatusInbox.cancel(CancellationException(reason))
        gatt.closeNow()
    }

    private fun parseRegistrationStatus(
        requestId: ByteArray,
        expectedRegistrationOperationId: ByteArray?,
        response: DecodedV2Record,
    ): RegistrationWireResult {
        val body = response.body
        if (!body.bytes(0, 16).contentEquals(deviceId)) return RegistrationWireResult.ProtocolRejected
        val responseOperationId = body.bytes(9, 16)
        if (
            expectedRegistrationOperationId != null &&
            !responseOperationId.contentEquals(expectedRegistrationOperationId)
        ) {
            return RegistrationWireResult.ProtocolRejected
        }
        val stateNumber = body.uint(2).toInt()
        val state = when (stateNumber) {
            ProductionProtocolV2.RegistrationState.PENDING -> WireRegistrationState.PENDING
            ProductionProtocolV2.RegistrationState.APPROVED -> WireRegistrationState.APPROVED
            ProductionProtocolV2.RegistrationState.REJECTED -> WireRegistrationState.REJECTED
            ProductionProtocolV2.RegistrationState.EXPIRED -> WireRegistrationState.EXPIRED
            ProductionProtocolV2.RegistrationState.REVOKED -> WireRegistrationState.REVOKED
            else -> return RegistrationWireResult.ProtocolRejected
        }
        return RegistrationWireResult.Status(
            RemoteRegistrationStatus(
                requestId = requestId.copyOf(),
                registrationOperationId = responseOperationId,
                state = state,
                statusGeneration = body.uint(3).toLong(),
                credentialGeneration = body.uintOrNull(4)?.toLong()?.takeIf { it > 0 },
                registrationId = body.bytesOrNull(1, 16),
                reasonCode = body.uintOrNull(5)?.toString(),
                updatedAtEpochMillis = body.uint(6).toLong(),
                expiresAtEpochMillis = body.uintOrNull(7)?.toLong(),
            ),
        )
    }

    override fun close() {
        terminalClosed.set(true)
        renewalWork.close()
        synchronized(channelLock) {
            clientWriteKey.fill(0)
            serverWriteKey.fill(0)
            channelBinding.fill(0)
            connectionId.fill(0)
            pendingRenewal?.material?.close()
            pendingRenewal = null
            activeRangingBinding = null
            abandonedResponses.clear()
        }
        collectorScope.cancel()
        inbox.close()
        responseInbox.close()
        registrationStatusInbox.close()
    }

    private data class CachedRequest(
        val bodyHash: ByteArray,
        val wire: ByteArray,
        val sequence: ULong,
        var responseWire: ByteArray? = null,
    )
    private data class InboundSecureRecord(
        val record: DecodedV2Record,
        val wire: ByteArray,
    )
    private companion object {
        const val RESPONSE_TIMEOUT_MS = 15_000L
        const val EXACT_TRANSPORT_ATTEMPTS = 2
        const val INBOUND_RECORD_CACHE_CAPACITY = 16
        const val RESPONSE_INBOX_CAPACITY = 4
        const val STATUS_INBOX_CAPACITY = 8
    }
}

private fun CborValue.MapValue.bytes(key: Int, expected: Int): ByteArray {
    val value = (this[key] as? CborValue.Bytes)?.copyBytes()
        ?: throw IllegalArgumentException("CBOR field $key is not bytes")
    require(value.size == expected)
    return value
}

private fun CborValue.MapValue.bytesOrNull(key: Int, expected: Int): ByteArray? = when (val value = this[key]) {
    CborValue.Null -> null
    is CborValue.Bytes -> value.copyBytes().also { require(it.size == expected) }
    else -> throw IllegalArgumentException("CBOR field $key is invalid")
}

private fun CborValue.MapValue.bytesAny(key: Int): ByteArray =
    (this[key] as? CborValue.Bytes)?.copyBytes()
        ?: throw IllegalArgumentException("CBOR field $key is not bytes")

private fun CborValue.MapValue.text(key: Int): String =
    (this[key] as? CborValue.Text)?.value
        ?: throw IllegalArgumentException("CBOR field $key is not text")

private fun CborValue.MapValue.uint(key: Int): ULong =
    (this[key] as? CborValue.Unsigned)?.value ?: throw IllegalArgumentException("CBOR field $key is not uint")

private fun CborValue.MapValue.uintOrNull(key: Int): ULong? = when (val value = this[key]) {
    CborValue.Null -> null
    is CborValue.Unsigned -> value.value
    else -> throw IllegalArgumentException("CBOR field $key is invalid")
}

private fun hashDomain(domain: String, vararg parts: ByteArray): ByteArray =
    ProtocolCrypto.sha256(domainBytes(domain), *parts)

private fun ProtocolV2Exception.toRegistrationWireFailure(): RegistrationWireResult =
    if (
        violation == com.astrix.rangelink.protocolv2.ProtocolViolation.TIMEOUT ||
        violation == com.astrix.rangelink.protocolv2.ProtocolViolation.EXPIRED
    ) {
        RegistrationWireResult.Unavailable(retryable = true)
    } else {
        RegistrationWireResult.ProtocolRejected
    }

private fun domainBytes(value: String): ByteArray = value.toByteArray(StandardCharsets.US_ASCII)

private fun nonce(connectionId: ByteArray, sequence: ULong): ByteArray =
    connectionId + ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN).putLong(sequence.toLong()).array()

private fun tbsRecord(record: DecodedV2Record, tbsBody: CborValue.MapValue): ByteArray {
    val body = DeterministicCbor.encodeMap(tbsBody)
    val header = record.wireHeader()
    ByteBuffer.wrap(header, 32, 4).order(ByteOrder.BIG_ENDIAN).putInt(body.size)
    return header + body
}

private fun tbsRecord(
    messageType: Int,
    flags: Int,
    requestId: ByteArray,
    sequence: ULong,
    body: CborValue.MapValue,
): ByteArray {
    val encodedBody = DeterministicCbor.encodeMap(body)
    val header = ByteBuffer.allocate(ProductionProtocolV2.Record.HEADER_BYTES)
        .order(ByteOrder.BIG_ENDIAN)
        .putShort(ProductionProtocolV2.Record.MAGIC.toShort())
        .put(ProductionProtocolV2.MAJOR.toByte())
        .put(ProductionProtocolV2.MINOR.toByte())
        .putShort(messageType.toShort())
        .putShort(flags.toShort())
        .put(requestId)
        .putLong(sequence.toLong())
        .putInt(encodedBody.size)
        .array()
    return header + encodedBody
}

private fun plaintextRecord(wire: ByteArray, body: CborValue.MapValue): ByteArray =
    wire.copyOfRange(0, ProductionProtocolV2.Record.HEADER_BYTES) + DeterministicCbor.encodeMap(body)

internal class BoardOperationRejected(val code: Int, val retryable: Boolean) : Exception()

/** Call only after AEAD, sequence and body-schema verification. Never expose peer detail text. */
internal fun rejectBoardError(record: DecodedV2Record, requestId: ByteArray) {
    if (record.header.messageType != ProductionProtocolV2.MessageType.ERROR) return
    if (record.header.flags and ProductionProtocolV2.Record.FLAG_RESPONSE == 0 ||
        record.header.flags and ProductionProtocolV2.Record.FLAG_ERROR == 0 ||
        !record.header.requestId().contentEquals(requestId) ||
        !record.body.bytes(1, 16).contentEquals(requestId)
    ) throw ProtocolV2Exception(
        com.astrix.rangelink.protocolv2.ProtocolViolation.SCHEMA_VIOLATION,
        "Board error does not match request",
    )
    val code = record.body.uint(0).toInt()
    if (com.astrix.rangelink.BuildConfig.INTEGRATION_BUILD) {
        when (code) {
            ProductionProtocolV2.ErrorCode.INTERNAL -> android.util.Log.i("RangeLinkBle", "Board request rejected: internal")
            ProductionProtocolV2.ErrorCode.RESOURCE_LIMIT -> android.util.Log.i("RangeLinkBle", "Board request rejected: resource limit")
            ProductionProtocolV2.ErrorCode.CAPABILITY_MISMATCH -> android.util.Log.i("RangeLinkBle", "Board request rejected: capability mismatch")
            ProductionProtocolV2.ErrorCode.EXPIRED -> android.util.Log.i("RangeLinkBle", "Board request rejected: expired")
            ProductionProtocolV2.ErrorCode.MALFORMED -> android.util.Log.i("RangeLinkBle", "Board request rejected: malformed")
            ProductionProtocolV2.ErrorCode.FORBIDDEN -> android.util.Log.i("RangeLinkBle", "Board request rejected: forbidden")
            ProductionProtocolV2.ErrorCode.INVALID_STATE -> android.util.Log.i("RangeLinkBle", "Board request rejected: invalid state")
            else -> android.util.Log.i("RangeLinkBle", "Board request rejected")
        }
    }
    val retryable = (record.body[3] as? CborValue.Bool)?.value ?: throw ProtocolV2Exception(
        com.astrix.rangelink.protocolv2.ProtocolViolation.SCHEMA_VIOLATION,
        "Board error retry policy is missing",
    )
    throw BoardOperationRejected(code, retryable)
}
