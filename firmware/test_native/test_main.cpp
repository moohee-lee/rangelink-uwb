#include "test_support.h"

#include <new>
#include <stdlib.h>

size_t g_cpp_allocation_count = 0;

void *operator new(size_t size) {
    ++g_cpp_allocation_count;
    void *pointer = malloc(size == 0 ? 1 : size);
    if (pointer == nullptr) throw std::bad_alloc();
    return pointer;
}

void *operator new[](size_t size) {
    ++g_cpp_allocation_count;
    void *pointer = malloc(size == 0 ? 1 : size);
    if (pointer == nullptr) throw std::bad_alloc();
    return pointer;
}

void operator delete(void *pointer) noexcept {
    free(pointer);
}

void operator delete[](void *pointer) noexcept {
    free(pointer);
}

void operator delete(void *pointer, size_t) noexcept {
    free(pointer);
}

void operator delete[](void *pointer, size_t) noexcept {
    free(pointer);
}

namespace {

struct TestCase {
    const char *name;
    bool (*function)();
};

} // namespace

int main() {
    const TestCase tests[] = {
        {"Wi-Fi save-only policy and legacy migration", testWifiPowerSaveOnlyAndLegacyMigration},
        {"Wi-Fi power settings validation and storage failures", testWifiPowerRejectsInvalidAndFailedStorage},
        {"Wi-Fi power configuration session binding and units", testWifiPowerConfigurationSessionAndUnits},
        {"installed board identity proof and physical window", testInstalledBoardIdentityProofAndWindow},
        {"testPhysicalRegistrationButton", testPhysicalRegistrationButton},
        {"pairing advertisement reaches late discovery", testPairingAdvertisementRefresh},
        {"testRegistrationAccessPersistenceAndWindow", testRegistrationAccessPersistenceAndWindow},
        {"testRegistrationAccessGlobalRateLimit", testRegistrationAccessGlobalRateLimit},
        {"testCaptiveDnsBoundaries", testCaptiveDnsBoundaries},
        {"testPasswordPbkdf2KnownAnswer", testPasswordPbkdf2KnownAnswer},
        {"testRegistrationConfigurationSessionBinding", testRegistrationConfigurationSessionBinding},
        {"alias accepts policy boundaries", testAliasAcceptsPolicyBoundaries},
        {"alias rejects malformed UTF-8", testAliasRejectsMalformedUtf8},
        {"alias rejects forbidden scalars", testAliasRejectsForbiddenScalars},
        {"alias rejects edge whitespace and noncharacters", testAliasRejectsEdgeWhitespaceAndNoncharacters},
        {"registry capacity and duplicate aliases", testRegistryCapacityAndDuplicateAliases},
        {"registry request idempotency and conflict", testRegistryRequestIdempotencyAndConflict},
        {"registry transitions and epochs", testRegistryTransitionsAndEpochs},
        {"registry revoke tombstone precedence", testRegistryRevokeTombstonePrecedence},
        {"registry request cache bound", testRegistryRequestCacheBound},
        {"replay ordering and duplicates", testReplayWindowOrderingAndDuplicates},
        {"replay epoch and bounds", testReplayWindowEpochAndBounds},
        {"scheduler fair round-boundary rotation", testSchedulerFairRoundBoundaryRotation},
        {"scheduler timeout and error isolation", testSchedulerTimeoutAndErrorIsolation},
        {"scheduler eligibility, removal and capacity", testSchedulerEligibilityRemovalAndCapacity},
        {"scheduler lease expiry and saturation", testSchedulerLeaseExpiryAndSaturation},
        {"presence entry evidence and quality", testPresenceEntryEvidenceAndQuality},
        {"presence median, hysteresis and transition-only events", testPresenceMedianHysteresisAndTransitionOnly},
        {"presence stale, cooldown and clock order", testPresenceStaleCooldownAndClockOrder},
        {"presence security gates", testPresenceSecurityGates},
        {"presence configuration validation", testPresenceConfigurationValidation},
        {"core operations do not allocate", testCoreOperationsDoNotAllocate},
        {"v2 wire fragmentation and records", testV2WireFragmentationAndRecords},
        {"BLE inbound storage isolation and release", testBleInboundStorageIsolationAndRelease},
        {"BLE small inbound records under heap limit", testBleInboundStorageSmallRecordsUnderHeapLimit},
        {"BLE inbound storage validates record bounds", testBleInboundStorageRejectsInvalidBounds},
        {"canonical CBOR strictness", testCanonicalCborStrictness},
        {"production crypto known answers", testProductionCryptoKnownAnswers},
        {"P-256 and secure channel lifecycle", testP256AndSecureChannelLifecycle},
        {"Provisioned STS known answer and tamper", testProvisionedStsKnownAnswerAndTamper},
        {"persistent state round trip and validation", testPersistentStateRoundTripAndValidation},
        {"persistent state atomic recovery", testPersistentStateAtomicRecovery},
        {"persistent state v3 migration", testPersistentStateV3Migration},
        {"factory identity mirrored binding and clone rejection",
         testFactoryIdentityMirroredBindingAndCloneRejection},
        {"controller challenge proof binds identity and transcript",
         testControllerChallengeProofBinding},
        {"controller rotation proves new generation before commit",
         testControllerRotationProofBeforeCommitLifecycle},
        {"controller rotation A/B recovery and power cuts",
         testControllerRotationAtomicRecoveryAndPowerCuts},
        {"controller rotation boot reconciles committed authority",
         testControllerRotationRuntimeReconcilesCommittedAuthority},
        {"owner recovery proof lock and phone revocation",
         testOwnerRecoveryProofLockAndStateRevocation},
        {"owner recovery A/B journal power cuts and divergence",
         testOwnerRecoveryJournalPowerCutsAndDivergence},
        {"owner recovery runtime resumes every authority boundary",
         testOwnerRecoveryRuntimeResumesEveryAuthorityBoundary},
        {"TLS identity dual-generation lifecycle and power cuts",
         testTlsIdentityRotationLifecycleAndPowerCuts},
        {"TLS identity credential slots and full readback",
         testTlsIdentityCredentialSlotsAndReadback},
        {"TLS identity package is board and manifest bound",
         testTlsIdentityEncryptedPackageBinding},
        {"TLS identity runtime resumes active-root power cuts",
         testTlsIdentityRuntimePowerCutRecovery},
        {"TLS identity runtime resumes prepared activation at boot",
         testTlsIdentityRuntimePreparedActivationBootResume},
        {"Wi-Fi active/candidate journal survives power cuts",
         testWifiCredentialJournalPowerCuts},
        {"Wi-Fi journal repairs one mirror and quarantines divergence",
         testWifiCredentialJournalMirrorRecoveryAndDivergence},
        {"Wi-Fi reset cannot resurrect credentials after a power cut",
         testWifiCredentialResetCannotResurrectCredentials},
        {"Wi-Fi small credential work survives unavailable full-state codec",
         testWifiCredentialSmallWorkSurvivesCodecPressure},
        {"Wi-Fi setup session authenticates one client and rate limits",
         testWifiSetupSessionAuthenticationAndRateLimit},
        {"trusted time requires an authenticated assertion",
         testTrustedTimeRequiresAuthenticatedAssertion},
        {"trusted time detects rollback and expires holdover",
         testTrustedTimeRollbackAndHoldoverExpiry},
        {"trusted time A/B anchor survives power cuts and divergence",
         testTrustedTimeAnchorJournalPowerCutsAndDivergence},
        {"LAN envelope and pairing payloads", testLanEnvelopeAndPairingPayloads},
        {"LAN envelope negative cases", testLanEnvelopeNegativeCases},
        {"LAN 2.1 negotiation, receipts and typed operation hashes",
         testLan21ProtocolAndOperationHashVectors},
        {"TLS identity rotation LAN package is bounded and canonical",
         testTlsIdentityRotationLanPayloadBounds},
        {"LAN fixed inbound frame bounds and scrub",
         testProductionLanInboundFrameBoundsAndScrub},
        {"explicit physical re-pairing", testExplicitPhysicalRepairingPreservesBoardAndPhones},
        {"physical controller replacement power recovery", testPhysicalControllerReplacementPowerRecovery},
        {"physical pairing claim lifecycle", testPhysicalPairingClaimLifecycle},
        {"physical pairing bootstraps before trusted clock", testPhysicalPairingTimeBootstrap},
        {"button pairing without claim code", testButtonPairingWithoutClaimCode},
        {"active pairing survives rejected replacement", testActivePairingCredentialPreservedUntilStagedRotation},
        {"persistent LAN replay ledger", testPersistentLanReplayLedger},
        {"LAN control persistent idempotency", testLanControlPersistentIdempotency},
        {"LAN terminal authorization barrier matrix", testLanTerminalBarrierMatrix},
        {"LAN receipt mutation write-ahead ordering",
         testLanReceiptMutationOrdering},
        {"LAN receipt journal codec and atomicity",
         testLanReceiptJournalCodecAndAtomicity},
        {"LAN receipt journal power-cut and recovery",
         testLanReceiptJournalPowerCutAndRecovery},
        {"LAN receipt journal reconciliation and capacity",
         testLanReceiptJournalReconciliationAndCapacity},
        {"LAN live receipt acknowledgement", testLanReceiptLiveAcknowledgement},
        {"physical pairing retires prior-controller receipts",
         testLanReceiptPhysicalPairingRetiresPriorController},
        {"LAN serialization round trip and bounds", testLanSerializationRoundTripAndBounds},
        {"signed OTA manifest and boot confirmation", testSignedOtaManifestAndBootConfirmation},
        {"OTA journal canonical codec", testOtaJournalCodecAndValidation},
        {"OTA journal atomic recovery", testOtaJournalAtomicRecovery},
        {"OTA journal power-cut recovery", testOtaJournalPowerCutRecovery},
        {"OTA reconciliation table", testOtaReconciliationTable},
        {"OTA legacy-schema hardware floor evidence", testOtaLegacySchemaHardwareFloorEvidence},
        {"OTA reconciliation exhaustive safety", testOtaReconciliationExhaustiveSafety},
        {"OTA v2 manifest transaction contract", testOtaManifestV2TransactionContract},
        {"OTA coordinator power-cut boundaries", testOtaCoordinatorCutPoints},
        {"migration lifecycle latch", testMigrationLifecycleLatch},
        {"OTA coordinator observation bound", testOtaCoordinatorObservationBound},
        {"OTA coordinator failure matrix", testOtaCoordinatorFailureMatrix},
        {"OTA installer contract gate", testOtaInstallerContractGate},
        {"legacy OTA compatibility bridge", testLegacyOtaCompatibilityBridge},
        {"persistent-store scratch lease", testAtomicPersistentScratchLease},
        {"v5 state capsule round trip and validation", testStateCapsuleV5RoundTripAndValidation},
        {"v5 state capsule atomic recovery", testStateCapsuleV5AtomicRecovery},
        {"migration authority codec and boot policy", testMigrationAuthorityCodecAndPolicy},
        {"migration authority transitions and binding", testMigrationAuthorityTransitionsAndBinding},
        {"migration authority atomic recovery", testMigrationAuthorityAtomicRecovery},
        {"rescue OTA session fail-closed contract", testRescueOtaSessionCore},
        {"role-1 authenticated migration runtime", testRole1MigrationRuntimeFacade},
        {"role-1 authenticated migration transport service",
         testRole1MigrationTransportService},
        {"role-1 ESP LAN migration platform seam",
         testPlatformRole1MigrationTransport},
        {"role-1 local migration continuation",
         testRole1MigrationLocalContinuationBoundary},
        {"role-1 replay-floor catch-up power-cut recovery",
         testRole1ReplayFloorCatchUpPowerCutRecovery},
        {"role-1 cutover protected request store",
         testRole1CutoverParkingRequestStore},
        {"role-1 cutover exact result write ordering",
         testRole1CutoverParkingResultWriteOrdering},
        {"role-1 cutover boot physical readback matrix",
         testRole1CutoverBootReadbackMatrix},
        {"role-1 cutover preallocated resource reservation",
         testRole1CutoverParkingResourceReservation},
        {"production presence threshold policy", testProductionPresenceThresholdPolicy},
        {"production signed and stationary presence", testProductionPresenceSignedAndStationary},
        {"distance telemetry requires a measurement", testDistanceTelemetryRequiresMeasurement},
        {"raw samples share receiver budget", testRawSamplesShareReceiverBudget},
        {"BLE v2 handshake transcript and retry", testBleV2HandshakeTranscriptAndRetry},
        {"BLE renewal preserves ranging and commit retry", testBleChannelRenewalKeepsRangingAndRetriesCommit},
        {"BLE renewal context proof and queued cancellation", testBleChannelRenewalContextProofAndQueuedCancellation},
        {"BLE renewal two-phone concurrency and independent recovery", testBleChannelRenewalTwoPhonesShareWorkerAndRecoverIndependently},
        {"BLE renewal memory admission prioritizes runtime", testBleRenewalMemoryGatePrioritizesRuntimeWithoutBlockingIt},
        {"TLS records wait for BLE renewal stack release", testTlsRecordsWaitForBleRenewalStackRelease},
        {"TLS header preserves every fragmentation", testTlsHeaderReadBufferPreservesEveryFragmentation},
        {"TLS header EOF, errors, reconnect and body reads", testTlsHeaderReadBufferEofErrorResetAndBodyReads},
        {"BLE renewal cannot restore revoked authority", testBleChannelRenewalCannotRestoreRevokedAuthority},
        {"BLE renewal disconnect permits immediate ranging", testBleChannelRenewalDisconnectAllowsImmediateFreshRanging},
        {"BLE renewal expiry and generation fences", testBleChannelRenewalDeadlineAndChangedGenerationRejectCommit},
        {"BLE application registration and session lifecycle", testBleApplicationRegistrationAndSessionLifecycle},
        {"BLE ranging follows fresh authenticated capabilities", testBleRangingUsesCurrentAuthenticatedCapabilities},
        {"BLE application delete and commit recovery", testBleApplicationDeleteAndCommitRecovery},
        {"BLE deleted registration slot reuse", testBleDeletedRegistrationSlotReuse},
        {"production ranging authorization matrix", testProductionRangingAuthorizationMatrix},
        {"production UWB round indexes and ToF", testProductionUwbRoundIndexesAndTof},
        {"production UWB authenticated control", testProductionUwbAuthenticatedControl},
        {"production UWB hopped control block keys", testProductionUwbHoppedControl},
        {"production UWB prepared block keys", testProductionUwbPreparedBlockKeys},
        {"transient UWB telemetry secure discard", testTransientUwbTelemetrySecureDiscard},
        {"absolute pre-authentication deadline", testAbsoluteAdmissionDeadline},
        {"bounded IPv4 peer cooldown", testIpv4PeerCooldownTable},
    };

    size_t passed = 0;
    for (size_t index = 0; index < sizeof(tests) / sizeof(tests[0]); ++index) {
        if (!tests[index].function()) {
            fprintf(stderr, "[FAIL] %s\n", tests[index].name);
            return 1;
        }
        ++passed;
        printf("[PASS] %s\n", tests[index].name);
    }
    printf("RangeLink native core: PASS (%zu tests)\n", passed);
    return 0;
}
