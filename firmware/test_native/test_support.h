#pragma once

bool testWifiPowerSaveOnlyAndLegacyMigration();
bool testWifiPowerRejectsInvalidAndFailedStorage();
bool testWifiPowerConfigurationSessionAndUnits();

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "rangelink_core/rangelink_core.h"

#define RL_CHECK(expression)                                                        \
    do {                                                                            \
        if (!(expression)) {                                                        \
            fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__,   \
                    #expression);                                                   \
            return false;                                                           \
        }                                                                           \
    } while (false)

#define RL_CHECK_EQ(left, right) RL_CHECK((left) == (right))

namespace test_support {

template <typename FixedType>
FixedType fixedValue(uint8_t seed) {
    FixedType value = {};
    for (size_t index = 0; index < sizeof(value.bytes); ++index) {
        value.bytes[index] = static_cast<uint8_t>(seed + index * 13U);
    }
    return value;
}

inline rangelink::core::Alias validAlias(const char *text) {
    rangelink::core::Alias alias = {};
    const rangelink::core::AliasStatus status = rangelink::core::assignAlias(
        alias,
        reinterpret_cast<const uint8_t *>(text),
        strlen(text),
        true
    );
    if (status != rangelink::core::AliasStatus::Valid) {
        fprintf(stderr, "test fixture alias is invalid\n");
    }
    return alias;
}

inline rangelink::core::RegistrationRequest registrationRequest(
    uint8_t device_seed,
    uint8_t request_seed,
    const rangelink::core::Alias &alias,
    uint64_t epoch
) {
    rangelink::core::RegistrationRequest request = {};
    request.device_id = fixedValue<rangelink::core::DeviceId>(device_seed);
    request.request_id = fixedValue<rangelink::core::RequestId>(request_seed);
    request.public_key_fingerprint =
        fixedValue<rangelink::core::PublicKeyFingerprint>(static_cast<uint8_t>(device_seed + 91U));
    request.alias = alias;
    request.epoch = epoch;
    return request;
}

inline rangelink::core::MessageFingerprint messageFingerprint(uint8_t seed) {
    return fixedValue<rangelink::core::MessageFingerprint>(seed);
}

} // namespace test_support

bool testAliasAcceptsPolicyBoundaries();
bool testAliasRejectsMalformedUtf8();
bool testAliasRejectsForbiddenScalars();
bool testAliasRejectsEdgeWhitespaceAndNoncharacters();
bool testRegistryCapacityAndDuplicateAliases();
bool testRegistryRequestIdempotencyAndConflict();
bool testRegistryTransitionsAndEpochs();
bool testRegistryRevokeTombstonePrecedence();
bool testRegistryRequestCacheBound();
bool testReplayWindowOrderingAndDuplicates();
bool testReplayWindowEpochAndBounds();
bool testSchedulerFairRoundBoundaryRotation();
bool testSchedulerTimeoutAndErrorIsolation();
bool testSchedulerEligibilityRemovalAndCapacity();
bool testSchedulerLeaseExpiryAndSaturation();
bool testPresenceEntryEvidenceAndQuality();
bool testPresenceMedianHysteresisAndTransitionOnly();
bool testPresenceStaleCooldownAndClockOrder();
bool testPresenceSecurityGates();
bool testPresenceConfigurationValidation();
bool testCoreOperationsDoNotAllocate();
bool testV2WireFragmentationAndRecords();
bool testBleInboundStorageIsolationAndRelease();
bool testBleInboundStorageSmallRecordsUnderHeapLimit();
bool testBleInboundStorageRejectsInvalidBounds();
bool testCanonicalCborStrictness();
bool testProductionCryptoKnownAnswers();
bool testP256AndSecureChannelLifecycle();
bool testProvisionedStsKnownAnswerAndTamper();
bool testPersistentStateRoundTripAndValidation();
bool testPersistentStateAtomicRecovery();
bool testPersistentStateV3Migration();
bool testFactoryIdentityMirroredBindingAndCloneRejection();
bool testControllerChallengeProofBinding();
bool testControllerRotationProofBeforeCommitLifecycle();
bool testControllerRotationAtomicRecoveryAndPowerCuts();
bool testControllerRotationRuntimeReconcilesCommittedAuthority();
bool testOwnerRecoveryProofLockAndStateRevocation();
bool testOwnerRecoveryJournalPowerCutsAndDivergence();
bool testOwnerRecoveryRuntimeResumesEveryAuthorityBoundary();
bool testTlsIdentityRotationLifecycleAndPowerCuts();
bool testTlsIdentityCredentialSlotsAndReadback();
bool testTlsIdentityEncryptedPackageBinding();
bool testTlsIdentityRuntimePowerCutRecovery();
bool testTlsIdentityRuntimePreparedActivationBootResume();
bool testWifiCredentialJournalPowerCuts();
bool testWifiCredentialJournalMirrorRecoveryAndDivergence();
bool testWifiCredentialResetCannotResurrectCredentials();
bool testWifiCredentialSmallWorkSurvivesCodecPressure();
bool testWifiSetupSessionAuthenticationAndRateLimit();
bool testTrustedTimeRequiresAuthenticatedAssertion();
bool testTrustedTimeRollbackAndHoldoverExpiry();
bool testTrustedTimeAnchorJournalPowerCutsAndDivergence();
bool testLanEnvelopeAndPairingPayloads();
bool testLanEnvelopeNegativeCases();
bool testLan21ProtocolAndOperationHashVectors();
bool testTlsIdentityRotationLanPayloadBounds();
bool testProductionLanInboundFrameBoundsAndScrub();
bool testExplicitPhysicalRepairingPreservesBoardAndPhones();
bool testPhysicalControllerReplacementPowerRecovery();
bool testPhysicalPairingClaimLifecycle();
bool testPhysicalPairingTimeBootstrap();
bool testButtonPairingWithoutClaimCode();
bool testActivePairingCredentialPreservedUntilStagedRotation();
bool testPersistentLanReplayLedger();
bool testLanControlPersistentIdempotency();
bool testLanTerminalBarrierMatrix();
bool testLanReceiptMutationOrdering();
bool testLanReceiptJournalCodecAndAtomicity();
bool testLanReceiptJournalPowerCutAndRecovery();
bool testLanReceiptJournalReconciliationAndCapacity();
bool testLanReceiptLiveAcknowledgement();
bool testLanReceiptPhysicalPairingRetiresPriorController();
bool testLanSerializationRoundTripAndBounds();
bool testSignedOtaManifestAndBootConfirmation();
bool testOtaJournalCodecAndValidation();
bool testOtaJournalAtomicRecovery();
bool testOtaJournalPowerCutRecovery();
bool testOtaReconciliationTable();
bool testOtaLegacySchemaHardwareFloorEvidence();
bool testOtaReconciliationExhaustiveSafety();
bool testOtaManifestV2TransactionContract();
bool testOtaCoordinatorCutPoints();
bool testMigrationLifecycleLatch();
bool testOtaCoordinatorObservationBound();
bool testOtaCoordinatorFailureMatrix();
bool testOtaInstallerContractGate();
bool testLegacyOtaCompatibilityBridge();
bool testAtomicPersistentScratchLease();
bool testStateCapsuleV5RoundTripAndValidation();
bool testStateCapsuleV5AtomicRecovery();
bool testMigrationAuthorityCodecAndPolicy();
bool testMigrationAuthorityTransitionsAndBinding();
bool testMigrationAuthorityAtomicRecovery();
bool testRescueOtaSessionCore();
bool testRole1MigrationRuntimeFacade();
bool testRole1MigrationTransportService();
bool testPlatformRole1MigrationTransport();
bool testRole1MigrationLocalContinuationBoundary();
bool testRole1ReplayFloorCatchUpPowerCutRecovery();
bool testRole1CutoverParkingRequestStore();
bool testRole1CutoverParkingResultWriteOrdering();
bool testRole1CutoverBootReadbackMatrix();
bool testRole1CutoverParkingResourceReservation();
bool testProductionPresenceThresholdPolicy();
bool testProductionPresenceSignedAndStationary();
bool testDistanceTelemetryRequiresMeasurement();
bool testRawSamplesShareReceiverBudget();
bool testBleV2HandshakeTranscriptAndRetry();
bool testBleChannelRenewalKeepsRangingAndRetriesCommit();
bool testBleChannelRenewalContextProofAndQueuedCancellation();
bool testBleChannelRenewalTwoPhonesShareWorkerAndRecoverIndependently();
bool testBleRenewalMemoryGatePrioritizesRuntimeWithoutBlockingIt();
bool testTlsRecordsWaitForBleRenewalStackRelease();
bool testTlsHeaderReadBufferPreservesEveryFragmentation();
bool testTlsHeaderReadBufferEofErrorResetAndBodyReads();
bool testBleChannelRenewalCannotRestoreRevokedAuthority();
bool testBleChannelRenewalDisconnectAllowsImmediateFreshRanging();
bool testBleChannelRenewalDeadlineAndChangedGenerationRejectCommit();
bool testInstalledBoardIdentityProofAndWindow();
bool testBleApplicationRegistrationAndSessionLifecycle();
bool testBleRangingUsesCurrentAuthenticatedCapabilities();
bool testBleApplicationDeleteAndCommitRecovery();
bool testBleDeletedRegistrationSlotReuse();
bool testProductionRangingAuthorizationMatrix();
bool testProductionUwbRoundIndexesAndTof();
bool testProductionUwbAuthenticatedControl();
bool testProductionUwbHoppedControl();
bool testProductionUwbPreparedBlockKeys();
bool testTransientUwbTelemetrySecureDiscard();
bool testAbsoluteAdmissionDeadline();
bool testIpv4PeerCooldownTable();

bool testPhysicalRegistrationButton();
bool testPairingAdvertisementRefresh();
bool testRegistrationAccessPersistenceAndWindow();
bool testRegistrationAccessGlobalRateLimit();
bool testCaptiveDnsBoundaries();
bool testPasswordPbkdf2KnownAnswer();

bool testRegistrationConfigurationSessionBinding();
