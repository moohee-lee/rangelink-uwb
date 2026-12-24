"""Test-only signer/backend fixture for the intent-only factory ceremony."""

from __future__ import annotations

import base64
import hashlib
from datetime import UTC, datetime, timedelta
from typing import Mapping

from cryptography.hazmat.primitives.asymmetric import ec

from factory_ceremony_contract import (
    ACTION_CAPABILITIES,
    ACTION_FINAL,
    ACTION_FLASH,
    ACTION_FLOOR,
    ACTION_PRELOCK,
    ACTION_RELEASE,
    APPROVAL_DOMAIN,
    APPROVAL_SCHEMA,
    EVIDENCE_DOMAIN,
    EVIDENCE_SCHEMA,
    POLICY_ID,
    PREFINAL_WR_DIS,
    FINAL_WR_DIS,
    PLAN_DOMAIN,
    PLAN_SCHEMA,
    RECOVERY_CAPABILITY,
    RUNTIME_RECEIPT_DOMAIN,
    RUNTIME_SECURITY_FIELDS,
    TrustedAuthorities,
    action_semantic_intention,
    canonical_json,
    public_key_sec1_sha256,
    public_key_spki_sha256,
    raw_low_s_signature_hex,
    runtime_receipt_binding_digests,
    sha256_bytes,
    utc_text,
    validate_mutation_intent,
)


class MockCeremonyBackend:
    """Produces signed observations only; it cannot touch physical hardware."""

    def __init__(self, now: datetime):
        self.now = now.astimezone(UTC)
        self.plan_private = ec.generate_private_key(ec.SECP256R1())
        self.approval_private = ec.generate_private_key(ec.SECP256R1())
        self.fixture_private = ec.generate_private_key(ec.SECP256R1())
        self.executor_private = ec.generate_private_key(ec.SECP256R1())
        self.readback_private = ec.generate_private_key(ec.SECP256R1())
        self.board_private = ec.generate_private_key(ec.SECP256R1())
        self.authorities = TrustedAuthorities(
            plan=self.plan_private.public_key(),
            approval=self.approval_private.public_key(),
            fixture=self.fixture_private.public_key(),
            executor_evidence=self.executor_private.public_key(),
            factory_readback=self.readback_private.public_key(),
            board_identity=self.board_private.public_key(),
        )
        self.counter = 1
        self.board_id_bytes = bytes.fromhex("101112131415161718191a1b1c1d1e1f")
        self.board_id = base64.urlsafe_b64encode(self.board_id_bytes).rstrip(b"=").decode("ascii")
        self.mac_hex = "7cdfa1234567"
        self.wafer = 3
        self.coding = 0
        self.secure_version = 3
        self.plan = self._unsigned_plan()
        self.plan_bytes = self._sign(self.plan, self.plan_private, PLAN_DOMAIN)
        self.plan_sha256 = sha256_bytes(self.plan_bytes)
        self.backend_invocations: list[str] = []

    def tick(self, seconds: int = 1) -> datetime:
        self.now += timedelta(seconds=seconds)
        return self.now

    def nonce(self, size: int = 32) -> str:
        value = self.counter.to_bytes(size, "big")
        self.counter += 1
        return value.hex()

    def _unsigned_plan(self) -> dict[str, object]:
        chip_identity = sha256_bytes(
            b"RangeLink-v2/chip-identity-v1\x00"
            + bytes.fromhex(self.mac_hex)
            + self.wafer.to_bytes(4, "big")
            + self.coding.to_bytes(4, "big")
        )
        signed_boot = "21" * 32
        signed_image = "22" * 32
        artifacts = [
            ("signedBootloader", 0x1000, 65536, signed_boot, "31" * 32, True),
            ("partitionTable", 0x10000, 3072, "23" * 32, "32" * 32, True),
            ("nvsKeysCiphertext", 0x17000, 4096, "24" * 32, "33" * 32, True),
            ("bootApp0", 0x18000, 8192, "25" * 32, "34" * 32, True),
            ("signedOta0", 0x30000, 524288, signed_image, "35" * 32, True),
            ("protectedNvsCiphertext", 0x830000, 262144, "26" * 32, "26" * 32, False),
        ]
        artifact_records = [
            {
                "address": address,
                "name": name,
                "requiresAddressBoundEncryption": encrypted,
                "size": size,
                "sourceSha256": source,
                "stagedSha256": staged,
            }
            for name, address, size, source, staged, encrypted in artifacts
        ]
        return {
            "schema": PLAN_SCHEMA,
            "domain": PLAN_DOMAIN,
            "ceremonyIdHex": "01" * 32,
            "createdAtUtc": utc_text(self.now - timedelta(minutes=1)),
            "expiresAtUtc": utc_text(self.now + timedelta(days=1)),
            "board": {
                "boardId": self.board_id,
                "boardIdHex": self.board_id_bytes.hex(),
                "chipIdentitySha256": chip_identity,
                "codingScheme": self.coding,
                "efuseMacHex": self.mac_hex,
                "factoryBundleJsonSha256": "11" * 32,
                "waferVersionMajor": self.wafer,
            },
            "release": {
                "buildEvidenceSha256": "12" * 32,
                "releaseJsonSha256": "13" * 32,
                "releaseSpecSha256": "14" * 32,
                "resolvedToolchainManifestSha256": "15" * 32,
                "secureBootEfuseKeyDigestHex": "16" * 32,
                "secureVersion": self.secure_version,
                "signedBootloaderSha256": signed_boot,
                "signedBootloaderSize": 65536,
                "signedImageSha256": signed_image,
                "signedImageSize": 524288,
                "softwareVersion": "7",
                "sourceInputManifestSha256": "17" * 32,
                "targetPartitionAddress": 0x30000,
            },
            "artifacts": artifact_records,
            "keys": {
                "approvalAuthoritySpkiSha256": public_key_spki_sha256(self.approval_private.public_key()),
                "boardIdentityPublicKeySec1Sha256": public_key_sec1_sha256(self.board_private.public_key()),
                "boardIdentityPublicKeySpkiSha256": public_key_spki_sha256(self.board_private.public_key()),
                "executorEvidenceAuthoritySpkiSha256": public_key_spki_sha256(self.executor_private.public_key()),
                "factoryReadbackAuthoritySpkiSha256": public_key_spki_sha256(self.readback_private.public_key()),
                "fixtureAuthoritySpkiSha256": public_key_spki_sha256(self.fixture_private.public_key()),
                "flashEncryptionKeySha256": "18" * 32,
                "otaPublicKeySpkiSha256": "19" * 32,
                "planAuthoritySpkiSha256": public_key_spki_sha256(self.plan_private.public_key()),
                "productCaCertificateSha256": "1a" * 32,
            },
            "policy": {
                "dryRunJsonSha256": "1b" * 32,
                "factoryPolicyId": POLICY_ID,
                "factoryPolicySha256": "1c" * 32,
                "requiredExecutionOrderSha256": "1d" * 32,
            },
            "actions": {
                ACTION_FLOOR: {
                    "action": ACTION_FLOOR,
                    "capability": ACTION_CAPABILITIES[ACTION_FLOOR],
                    "irreversible": True,
                    "parameters": {
                        "expectedEffectiveVersion": self.secure_version,
                        "expectedRawValue": (1 << self.secure_version) - 1,
                        "mustPrecedeSecondStageBoot": True,
                    },
                },
                ACTION_PRELOCK: {
                    "action": ACTION_PRELOCK,
                    "capability": ACTION_CAPABILITIES[ACTION_PRELOCK],
                    "irreversible": True,
                    "parameters": {
                        "approvedEfuseBatchReviewSha256": "1e" * 32,
                        "forbiddenWrDisMask": 1 << 9,
                        "requiredWrDisMask": PREFINAL_WR_DIS,
                        "uartDownloadMustRemainEnabled": True,
                    },
                },
                ACTION_FLASH: {
                    "action": ACTION_FLASH,
                    "capability": ACTION_CAPABILITIES[ACTION_FLASH],
                    "irreversible": True,
                    "parameters": {
                        "addressBindingsSha256": "1f" * 32,
                        "completeFlashLayoutSha256": "20" * 32,
                    },
                },
                ACTION_FINAL: {
                    "action": ACTION_FINAL,
                    "capability": ACTION_CAPABILITIES[ACTION_FINAL],
                    "irreversible": True,
                    "parameters": {
                        "atomicFields": ["UART_DOWNLOAD_DIS", "WR_DIS.bit2"],
                        "forbiddenWrDisMask": 1 << 9,
                        "requiredFinalWrDisMask": FINAL_WR_DIS,
                        "requiredPrefinalWrDisMask": PREFINAL_WR_DIS,
                    },
                },
            },
        }

    def _sign(
        self,
        tbs: Mapping[str, object],
        private: ec.EllipticCurvePrivateKey,
        domain: str,
    ) -> bytes:
        result = dict(tbs)
        result["signatureHex"] = raw_low_s_signature_hex(private, domain, canonical_json(tbs))
        return canonical_json(result)

    def resign_plan(self, plan: Mapping[str, object]) -> bytes:
        tbs = dict(plan)
        tbs.pop("signatureHex", None)
        return self._sign(tbs, self.plan_private, PLAN_DOMAIN)

    def evidence(
        self,
        executor: object,
        kind: str,
        payload: Mapping[str, object],
        *,
        role: str | None = None,
        private: ec.EllipticCurvePrivateKey | None = None,
        head: str | None = None,
        sequence: int | None = None,
        observed: datetime | None = None,
        nonce: str | None = None,
        board_id_hex: str | None = None,
    ) -> bytes:
        expected_role = role or {
            "identity-preflight": "fixtureAuthority",
            "mutation-interlock": "fixtureAuthority",
            "floor-readback": "executorEvidenceAuthority",
            "prelock-readback": "executorEvidenceAuthority",
            "flash-readback": "executorEvidenceAuthority",
            "uart-open-acceptance": "executorEvidenceAuthority",
            "final-readback": "executorEvidenceAuthority",
            "post-lock-runtime-acceptance": "factoryReadbackAuthority",
            "factory-authority-readback": "factoryReadbackAuthority",
        }[kind]
        signer = private or {
            "fixtureAuthority": self.fixture_private,
            "executorEvidenceAuthority": self.executor_private,
            "boardIdentity": self.board_private,
            "factoryReadbackAuthority": self.readback_private,
        }[expected_role]
        snapshot = executor.snapshot
        tbs = {
            "schema": EVIDENCE_SCHEMA,
            "domain": EVIDENCE_DOMAIN,
            "kind": kind,
            "ceremonyIdHex": self.plan["ceremonyIdHex"],
            "planSha256": executor.plan_sha256,
            "boardIdHex": board_id_hex or self.board_id_bytes.hex(),
            "efuseMacHex": self.mac_hex,
            "journalHeadSha256": head or snapshot.head_sha256,
            "journalSequence": sequence if sequence is not None else snapshot.sequence + 1,
            "nonceHex": nonce or self.nonce(),
            "observedAtUtc": utc_text(observed or self.now),
            "payload": dict(payload),
            "producerRole": expected_role,
            "producerSpkiSha256": public_key_spki_sha256(signer.public_key()),
        }
        return self._sign(tbs, signer, EVIDENCE_DOMAIN)

    def approval(
        self,
        executor: object,
        *,
        action: str,
        kind: str,
        evidence_sha256: str,
        semantic_sha256: str,
        expected_phase: str | None = None,
        head: str | None = None,
        sequence: int | None = None,
        token_id: str | None = None,
        issued: datetime | None = None,
        expires: datetime | None = None,
        private: ec.EllipticCurvePrivateKey | None = None,
    ) -> bytes:
        signer = private or self.approval_private
        snapshot = executor.snapshot
        issued_time = issued or self.now
        expires_time = expires or (issued_time + timedelta(minutes=5))
        tbs = {
            "schema": APPROVAL_SCHEMA,
            "domain": APPROVAL_DOMAIN,
            "approvalKind": kind,
            "action": action,
            "capability": RECOVERY_CAPABILITY if kind == "recovery" else ACTION_CAPABILITIES[action],
            "ceremonyIdHex": self.plan["ceremonyIdHex"],
            "planSha256": executor.plan_sha256,
            "boardIdHex": self.board_id_bytes.hex(),
            "expectedPhase": expected_phase or snapshot.phase,
            "journalHeadSha256": head or snapshot.head_sha256,
            "journalSequence": sequence if sequence is not None else snapshot.sequence + 1,
            "evidenceSha256": evidence_sha256,
            "semanticIntentionSha256": semantic_sha256,
            "tokenIdHex": token_id or self.nonce(),
            "issuedAtUtc": utc_text(issued_time),
            "expiresAtUtc": utc_text(expires_time),
            "approvalAuthoritySpkiSha256": public_key_spki_sha256(signer.public_key()),
        }
        return self._sign(tbs, signer, APPROVAL_DOMAIN)

    def identity_payload(self) -> dict[str, object]:
        return {
            "codingScheme": self.coding,
            "fixtureCycleIdHex": self.nonce(16),
            "fixtureLatchClosed": True,
            "observedFlashCryptCount": 0,
            "observedSecureVersionEffective": 0,
            "observedSecureVersionRaw": 0,
            "observedUartDownloadDisabled": False,
            "observedWrDis": 0,
            "releasedOnlyToRomLoader": True,
            "resetHeldBeforeSession": True,
            "romLoaderSessionActive": True,
            "secondStageBootObserved": False,
            "waferVersionMajor": self.wafer,
        }

    def interlock_payload(self, action: str) -> dict[str, object]:
        return {
            "action": action,
            "codingScheme": self.coding,
            "fixtureCycleIdHex": self.nonce(16),
            "fixtureLatchClosed": True,
            "observedSecureVersionRaw": (
                0 if action == ACTION_FLOOR else (1 << self.secure_version) - 1
            ),
            "observedUartDownloadDisabled": False,
            "observedWrDis": (
                0 if action in {ACTION_FLOOR, ACTION_PRELOCK} else PREFINAL_WR_DIS
            ),
            "releasedOnlyToRomLoader": True,
            "resetHeldBeforeSession": True,
            "romLoaderSessionActive": True,
            "secondStageBootObserved": False,
            "waferVersionMajor": self.wafer,
        }

    def mutation_inputs(self, executor: object, action: str) -> tuple[bytes, bytes]:
        fixture = self.evidence(
            executor, "mutation-interlock", self.interlock_payload(action)
        )
        _, semantic = action_semantic_intention(executor.plan, action)
        approval = self.approval(
            executor,
            action=action,
            kind="mutation",
            evidence_sha256=sha256_bytes(fixture),
            semantic_sha256=semantic,
        )
        return fixture, approval

    def exact_readback_payload(self, executor: object, action: str) -> dict[str, object]:
        intent = executor.snapshot.pending_intent_sha256
        raw = (1 << self.secure_version) - 1
        if action == ACTION_FLOOR:
            return {
                "action": action,
                "intentSha256": intent,
                "secondStageBootObserved": False,
                "secureVersionEffective": self.secure_version,
                "secureVersionRaw": raw,
                "secureVersionReadable": True,
                "secureVersionWriteable": True,
            }
        if action == ACTION_PRELOCK:
            return {
                "action": action,
                "approvedEfuseBatchReviewSha256": "1e" * 32,
                "flashCryptConfig": 0xF,
                "flashCryptCount": 0x7F,
                "intentSha256": intent,
                "secureBootEnabled": True,
                "secureVersionEffective": self.secure_version,
                "secureVersionRaw": raw,
                "secureVersionWriteable": True,
                "uartDownloadDisabled": False,
                "wrDisValue": PREFINAL_WR_DIS,
            }
        if action == ACTION_FLASH:
            return {
                "action": action,
                "allAddressBindingsMatched": True,
                "allArtifactDigestsMatched": True,
                "encryptedFlashReadbackManifestSha256": "71" * 32,
                "intentSha256": intent,
                "uartDownloadDisabled": False,
            }
        if action == ACTION_FINAL:
            return {
                "action": action,
                "finalAllEfuseReadbackSha256": "72" * 32,
                "finalUartEfuseBatchReceiptSha256": "73" * 32,
                "intentSha256": intent,
                "secureVersionEffective": self.secure_version,
                "secureVersionRaw": raw,
                "secureVersionWriteable": True,
                "uartDownloadDisabled": True,
                "wrDisBit2Set": True,
                "wrDisBit9Set": False,
                "wrDisValue": FINAL_WR_DIS,
            }
        raise AssertionError(action)

    def readback_inputs(
        self,
        executor: object,
        action: str,
        payload: Mapping[str, object] | None = None,
    ) -> tuple[bytes, bytes]:
        evidence_kind = {
            ACTION_FLOOR: "floor-readback",
            ACTION_PRELOCK: "prelock-readback",
            ACTION_FLASH: "flash-readback",
            ACTION_FINAL: "final-readback",
        }[action]
        evidence = self.evidence(
            executor,
            evidence_kind,
            payload or self.exact_readback_payload(executor, action),
        )
        _, semantic = action_semantic_intention(executor.plan, action)
        recovery = self.approval(
            executor,
            action=action,
            kind="recovery",
            evidence_sha256=sha256_bytes(evidence),
            semantic_sha256=semantic,
        )
        return evidence, recovery

    def invoke_mock(self, intent: bytes, executor: object) -> None:
        # The test mock records a call only.  It performs no real operation.
        validate_mutation_intent(
            intent,
            executor.journal.read()[-1],
            executor.plan,
            executor.plan_sha256,
            self.authorities,
            now=self.now,
        )
        action = str(__import__("json").loads(intent)["action"])
        self.backend_invocations.append(action)

    def uart_acceptance_payload(self) -> dict[str, object]:
        return {
            "hardwareSecurityExceptFinalUartPassed": True,
            "offlineHealthPassed": True,
            "productionCredentialsEnabled": False,
            "releaseJsonSha256": "13" * 32,
            "result": "passed",
            "runningImageSha256": "22" * 32,
            "transcriptSha256": "74" * 32,
            "uartDownloadDisabled": False,
        }

    def runtime_payload(self) -> dict[str, object]:
        payload: dict[str, object] = {
            "boardIdHex": self.board_id_bytes.hex(),
            "bootCounter": 9,
            "bootNonceHex": "79" * 32,
            "ceremonyIdHex": self.plan["ceremonyIdHex"],
            "challengeNonceHex": self.nonce(),
            "hardwareSecureFloor": self.secure_version,
            "hardwareSecurity": {name: True for name in sorted(RUNTIME_SECURITY_FIELDS)},
            "observedAtUtc": utc_text(self.now),
            "offlineHealthPassed": True,
            "persistentInstalledSoftwareVersion": 7,
            "persistentMinimumSecureVersion": self.secure_version,
            "receiptDomain": RUNTIME_RECEIPT_DOMAIN,
            "releaseJsonSha256": "13" * 32,
            "result": "passed",
            "runningImageSha256": "22" * 32,
            "runningOtaState": "VALID",
            "runningSecureVersion": self.secure_version,
            "runtimeTranscriptSha256": "75" * 32,
        }
        payload["boardSignatureHex"] = raw_low_s_signature_hex(
            self.board_private,
            RUNTIME_RECEIPT_DOMAIN,
            canonical_json(payload) + b"\n",
        )
        return payload

    def authority_payload(
        self,
        runtime_evidence_sha256: str,
        runtime_payload: Mapping[str, object],
    ) -> dict[str, object]:
        frame_sha256, projection_sha256 = runtime_receipt_binding_digests(
            runtime_payload
        )
        return {
            "allArtifactBindingsVerified": True,
            "allEfusesVerified": True,
            "boardRuntimeReceiptFrameSha256": frame_sha256,
            "boardRuntimeReceiptProjectionSha256": projection_sha256,
            "deviceProductionReadbackSha256": "76" * 32,
            "finalStage": "deviceProductionReady-post-lock",
            "result": "passed",
            "runtimeReceiptEvidenceSha256": runtime_evidence_sha256,
        }
