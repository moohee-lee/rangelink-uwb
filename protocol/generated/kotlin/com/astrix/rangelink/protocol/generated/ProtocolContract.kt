// Generated from protocol/contract.json by tools/protocol_codegen.py.
// Registry SHA-256: c1c2df8f89195135e771b4145c8b86e23a4d65c71361ac06f84d930bb1e9a033
// DO NOT EDIT.

package com.astrix.rangelink.protocol.generated

object ProtocolContract {
    const val REGISTRY_SHA256: String = "c1c2df8f89195135e771b4145c8b86e23a4d65c71361ac06f84d930bb1e9a033"
    const val CONTRACT_REVISION: Int = 1

    object LegacyV1 {
        const val VERSION: Int = 1
        const val SESSION_PACKET_BYTES: Int = 21
        const val TELEMETRY_PACKET_BYTES: Int = 20
        const val SERVICE_UUID: String = "7a0a0001-7e6d-4f42-9a39-54b83f134001"
        const val BOARD_INFO_UUID: String = "7a0a0002-7e6d-4f42-9a39-54b83f134001"
        const val SESSION_UUID: String = "7a0a0003-7e6d-4f42-9a39-54b83f134001"
        const val COMMAND_UUID: String = "7a0a0004-7e6d-4f42-9a39-54b83f134001"
        const val TELEMETRY_UUID: String = "7a0a0005-7e6d-4f42-9a39-54b83f134001"
    }

    object V2 {
        const val MAJOR: Int = 2
        const val MINOR: Int = 0
        const val SERVICE_UUID: String = "7a0a1001-7e6d-4f42-9a39-54b83f134001"
        const val CAPABILITIES_UUID: String = "7a0a1002-7e6d-4f42-9a39-54b83f134001"
        const val CONTROL_RX_UUID: String = "7a0a1003-7e6d-4f42-9a39-54b83f134001"
        const val CONTROL_TX_UUID: String = "7a0a1004-7e6d-4f42-9a39-54b83f134001"
        const val TELEMETRY_UUID: String = "7a0a1005-7e6d-4f42-9a39-54b83f134001"

        object Fragment {
            const val MAGIC: Int = 0x5557
            const val HEADER_BYTES: Int = 12
            const val MAX_RECORD_BYTES: Int = 4096
            const val REASSEMBLY_TIMEOUT_MS: Long = 5000L
            const val OFFSET_MAGIC: Int = 0
            const val OFFSET_MAJOR: Int = 2
            const val OFFSET_FLAGS: Int = 3
            const val OFFSET_TRANSFER_ID: Int = 4
            const val OFFSET_OFFSET: Int = 8
            const val OFFSET_TOTAL_LENGTH: Int = 10
            const val FLAG_START: Int = 0x01
            const val FLAG_END: Int = 0x02
            const val FLAG_ABORT: Int = 0x04
        }

        object Record {
            const val MAGIC: Int = 0x5557
            const val HEADER_BYTES: Int = 36
            const val AEAD_TAG_BYTES: Int = 16
            const val MAX_BODY_BYTES: Int = 4044
            const val OFFSET_MAGIC: Int = 0
            const val OFFSET_MAJOR: Int = 2
            const val OFFSET_MINOR: Int = 3
            const val OFFSET_MESSAGE_TYPE: Int = 4
            const val OFFSET_FLAGS: Int = 6
            const val OFFSET_REQUEST_ID: Int = 8
            const val OFFSET_SEQUENCE: Int = 24
            const val OFFSET_BODY_LENGTH: Int = 32
            const val FLAG_ENCRYPTED: Int = 0x0001
            const val FLAG_RESPONSE: Int = 0x0002
            const val FLAG_ERROR: Int = 0x0004
        }

        object Security {
            const val ECDH_SHARED_SECRET_BYTES: Int = 32
            const val HKDF_SALT_DOMAIN: String = "RangeLink-v2/handshake-salt"
            const val HKDF_CLIENT_TO_SERVER_WRITE_KEY_LABEL: String = "RangeLink-v2/client-write-key"
            const val HKDF_SERVER_TO_CLIENT_WRITE_KEY_LABEL: String = "RangeLink-v2/server-write-key"
            const val HKDF_SECURE_CHANNEL_ID_LABEL: String = "RangeLink-v2/secure-channel-id"
            const val CLIENT_HELLO_HASH_DOMAIN: String = "RangeLink-v2/client-hello-hash"
            const val SERVER_HELLO_SIGNATURE_DOMAIN: String = "RangeLink-v2/server-hello-signature"
            const val HELLO_TRANSCRIPT_HASH_DOMAIN: String = "RangeLink-v2/hello-transcript-hash"
            const val CLIENT_FINISH_SIGNATURE_DOMAIN: String = "RangeLink-v2/client-finish-signature"
            const val CLIENT_FINISH_TRANSCRIPT_HASH_DOMAIN: String = "RangeLink-v2/client-finish-transcript-hash"
            const val SERVER_FINISH_SIGNATURE_DOMAIN: String = "RangeLink-v2/server-finish-signature"
            const val SECURE_CHANNEL_BINDING_DOMAIN: String = "RangeLink-v2/secure-channel-binding"
            const val REGISTER_PROOF_OF_POSSESSION_SIGNATURE_DOMAIN: String = "RangeLink-v2/register-proof-of-possession"
            const val CAPABILITY_DIGEST_DOMAIN: String = "RangeLink-v2/capability-digest"
            const val REGISTRATION_OPERATION_HASH_DOMAIN: String = "RangeLink-v2/registration-operation-hash"
            const val SESSION_OFFER_HASH_DOMAIN: String = "RangeLink-v2/session-offer-hash"
            const val SESSION_ACCEPTANCE_HASH_DOMAIN: String = "RangeLink-v2/session-acceptance-hash"
            const val IDEMPOTENCY_BODY_HASH_DOMAIN: String = "RangeLink-v2/idempotency-body-hash"
        }

        object MessageType {
            const val CLIENT_HELLO: Int = 0x0001
            const val SERVER_HELLO: Int = 0x0002
            const val CLIENT_FINISH: Int = 0x0003
            const val SERVER_FINISH: Int = 0x0004
            const val BOARD_IDENTITY_REQUEST: Int = 0x0005
            const val BOARD_IDENTITY_RESULT: Int = 0x0006
            const val CHANNEL_RENEWAL_QUERY: Int = 0x0007
            const val CHANNEL_RENEWAL_CAPABILITIES: Int = 0x0008
            const val CHANNEL_RENEWAL_REQUEST: Int = 0x0009
            const val CHANNEL_RENEWAL_RESULT: Int = 0x000A
            const val CHANNEL_RENEWAL_COMMIT: Int = 0x000B
            const val CHANNEL_RENEWAL_COMMITTED: Int = 0x000C
            const val CHANNEL_RENEWAL_CONFIRM: Int = 0x000D
            const val REGISTER_REQUEST: Int = 0x0100
            const val REGISTRATION_STATUS: Int = 0x0101
            const val STATUS_QUERY: Int = 0x0102
            const val REGISTRATION_UNLOCK: Int = 0x0103
            const val SESSION_REQUEST: Int = 0x0200
            const val SESSION_OFFER: Int = 0x0201
            const val SESSION_ACCEPT: Int = 0x0202
            const val SESSION_START: Int = 0x0203
            const val SESSION_STOP: Int = 0x0204
            const val TELEMETRY: Int = 0x0300
            const val ACK: Int = 0x7FFE
            const val ERROR: Int = 0x7FFF
        }

        object BodyKey {
            object ChannelRenewalQuery {
                const val EXTENSION_VERSION: Int = 0
            }
            object ChannelRenewalCapabilities {
                const val EXTENSION_VERSION: Int = 0
                const val CHANNEL_LIFETIME_MS: Int = 1
                const val RENEW_AHEAD_MS: Int = 2
            }
            object ChannelRenewalRequest {
                const val RENEWAL_NONCE: Int = 0
                const val STAGE: Int = 1
                const val REGISTRATION_ID: Int = 2
                const val CREDENTIAL_GENERATION: Int = 3
                const val SESSION_HANDLE: Int = 4
                const val HANDSHAKE_RECORD: Int = 5
            }
            object ChannelRenewalResult {
                const val RENEWAL_NONCE: Int = 0
                const val STAGE: Int = 1
                const val STATE: Int = 2
                const val HANDSHAKE_RECORD: Int = 3
            }
            object ChannelRenewalCommit {
                const val RENEWAL_NONCE: Int = 0
                const val OLD_CHANNEL_BINDING: Int = 1
                const val NEW_CHANNEL_BINDING: Int = 2
            }
            object ChannelRenewalCommitted {
                const val RENEWAL_NONCE: Int = 0
                const val NEW_CHANNEL_BINDING: Int = 1
                const val CHANNEL_EXPIRES_AT_MS: Int = 2
            }
            object ChannelRenewalConfirm {
                const val RENEWAL_NONCE: Int = 0
                const val NEW_CHANNEL_BINDING: Int = 1
            }
            object BoardIdentityRequest {
                const val NONCE: Int = 0
            }
            object BoardIdentityResult {
                const val BOARD_ID: Int = 0
                const val BOARD_IDENTITY_PUBLIC_KEY: Int = 1
                const val TLS_CERTIFICATE_DER: Int = 2
                const val IDENTITY_SIGNATURE: Int = 3
            }
            object ClientHello {
                const val SUPPORTED_VERSIONS: Int = 0
                const val CLIENT_NONCE: Int = 1
                const val DEVICE_ID: Int = 2
                const val IDENTITY_PUBLIC_KEY: Int = 3
                const val EPHEMERAL_PUBLIC_KEY: Int = 4
                const val CAPABILITIES: Int = 5
                const val EXPECTED_BOARD_IDENTITY_FINGERPRINT: Int = 6
            }
            object ServerHello {
                const val SELECTED_VERSION: Int = 0
                const val SERVER_NONCE: Int = 1
                const val BOARD_ID: Int = 2
                const val BOARD_IDENTITY_PUBLIC_KEY: Int = 3
                const val BOARD_IDENTITY_FINGERPRINT: Int = 4
                const val EPHEMERAL_PUBLIC_KEY: Int = 5
                const val CAPABILITIES: Int = 6
                const val CONNECTION_ID: Int = 7
                const val CLIENT_HELLO_HASH: Int = 8
                const val TRANSCRIPT_SIGNATURE: Int = 9
                const val CERTIFICATE_CHAIN_DER: Int = 10
            }
            object ClientFinish {
                const val TRANSCRIPT_HASH: Int = 0
                const val IDENTITY_PROOF_SIGNATURE: Int = 1
                const val CLIENT_KEY_FINGERPRINT: Int = 2
            }
            object ServerFinish {
                const val TRANSCRIPT_HASH: Int = 0
                const val SERVER_CONFIRMATION_SIGNATURE: Int = 1
                const val SECURE_CHANNEL_ID: Int = 2
                const val SECURE_CHANNEL_EXPIRES_AT_MS: Int = 3
            }
            object RegisterRequest {
                const val DEVICE_ID: Int = 0
                const val IDENTITY_PUBLIC_KEY_FINGERPRINT: Int = 1
                const val ALIAS: Int = 2
                const val PROTOCOL_VERSION: Int = 3
                const val CAPABILITIES: Int = 4
                const val CAPABILITY_DIGEST: Int = 5
                const val REGISTRATION_NONCE: Int = 6
                const val PROOF_OF_POSSESSION_SIGNATURE: Int = 7
                const val REQUESTED_AT_MS: Int = 8
                const val REGISTRATION_OPERATION_ID: Int = 9
            }
            object RegistrationStatus {
                const val DEVICE_ID: Int = 0
                const val REGISTRATION_ID: Int = 1
                const val STATE: Int = 2
                const val STATUS_GENERATION: Int = 3
                const val CREDENTIAL_GENERATION: Int = 4
                const val REASON_CODE: Int = 5
                const val UPDATED_AT_MS: Int = 6
                const val EXPIRES_AT_MS: Int = 7
                const val RETRY_AFTER_MS: Int = 8
                const val REGISTRATION_OPERATION_ID: Int = 9
            }
            object RegistrationUnlock {
                const val REGISTRATION_KEY: Int = 0
            }
            object StatusQuery {
                const val DEVICE_ID: Int = 0
                const val KNOWN_STATUS_GENERATION: Int = 1
                const val REGISTRATION_OPERATION_ID: Int = 2
            }
            object SessionRequest {
                const val DEVICE_ID: Int = 0
                const val REGISTRATION_ID: Int = 1
                const val CREDENTIAL_GENERATION: Int = 2
                const val CLIENT_SESSION_NONCE: Int = 3
                const val PHONE_ADDRESS: Int = 4
                const val SELECTED_CHANNEL: Int = 5
                const val SELECTED_PREAMBLE_INDEX: Int = 6
                const val SUPPORTED_CONFIG_IDS: Int = 7
                const val CAPABILITY_DIGEST: Int = 8
                const val REQUESTED_FIRA_PROFILE: Int = 9
            }
            object SessionOffer {
                const val DEVICE_ID: Int = 0
                const val REGISTRATION_ID: Int = 1
                const val CREDENTIAL_GENERATION: Int = 2
                const val SESSION_HANDLE: Int = 3
                const val SESSION_NONCE: Int = 4
                const val SESSION_ID: Int = 5
                const val SUB_SESSION_ID: Int = 6
                const val PHONE_ADDRESS: Int = 7
                const val BOARD_ADDRESS: Int = 8
                const val CHANNEL: Int = 9
                const val PREAMBLE_INDEX: Int = 10
                const val SLOT_DURATION_RSTU: Int = 11
                const val FIRA_PROFILE: Int = 12
                const val FIRA_CONFIGURATION: Int = 13
                const val ANDROIDX_CONFIG_ID: Int = 14
                const val STS_MODE: Int = 15
                const val PROVISIONED_STS_SESSION_KEY: Int = 16
                const val EXPIRES_AT_MS: Int = 17
                const val OFFER_HASH: Int = 18
            }
            object SessionAccept {
                const val SESSION_HANDLE: Int = 0
                const val OFFER_HASH: Int = 1
                const val CREDENTIAL_GENERATION: Int = 2
                const val ACCEPTED_FIRA_PROFILE: Int = 3
                const val ACCEPTED_AT_MS: Int = 4
                const val ACCEPTANCE_HASH: Int = 5
            }
            object SessionStart {
                const val SESSION_HANDLE: Int = 0
                const val OFFER_HASH: Int = 1
                const val CREDENTIAL_GENERATION: Int = 2
                const val START_GENERATION: Int = 3
                const val START_DEADLINE_MS: Int = 4
            }
            object SessionStop {
                const val SESSION_HANDLE: Int = 0
                const val STOP_GENERATION: Int = 1
                const val REASON_CODE: Int = 2
                const val STOPPED_AT_MS: Int = 3
            }
            object Telemetry {
                const val DEVICE_ID: Int = 0
                const val REGISTRATION_ID: Int = 1
                const val CREDENTIAL_GENERATION: Int = 2
                const val SESSION_HANDLE: Int = 3
                const val SAMPLE_SEQUENCE: Int = 4
                const val MEASURED_AT_MS: Int = 5
                const val DISTANCE_MM: Int = 6
                const val STS_QUALITY: Int = 7
                const val RANGING_FLAGS: Int = 8
                const val AUTHORIZED: Int = 9
                const val STS_MODE: Int = 10
                const val FIRA_PROFILE: Int = 11
            }
            object Ack {
                const val ACKED_REQUEST_ID: Int = 0
                const val ACKED_SEQUENCE: Int = 1
                const val RESULT_GENERATION: Int = 2
            }
            object Error {
                const val ERROR_CODE: Int = 0
                const val FAILED_REQUEST_ID: Int = 1
                const val SAFE_DETAIL: Int = 2
                const val RETRYABLE: Int = 3
                const val CURRENT_GENERATION: Int = 4
            }
        }

        object RegistrationState {
            const val UNREGISTERED: Int = 0
            const val PENDING: Int = 1
            const val APPROVED: Int = 2
            const val REJECTED: Int = 3
            const val EXPIRED: Int = 4
            const val REVOKED: Int = 5
        }

        object ErrorCode {
            const val MALFORMED: Int = 1
            const val UNSUPPORTED_VERSION: Int = 2
            const val UNSUPPORTED_MESSAGE: Int = 3
            const val INVALID_STATE: Int = 4
            const val UNAUTHORIZED: Int = 5
            const val FORBIDDEN: Int = 6
            const val REPLAY: Int = 7
            const val OUT_OF_ORDER: Int = 8
            const val EXPIRED: Int = 9
            const val IDEMPOTENCY_CONFLICT: Int = 10
            const val CAPABILITY_MISMATCH: Int = 11
            const val ALIAS_INVALID: Int = 12
            const val ADDRESS_LENGTH_UNSUPPORTED: Int = 13
            const val RESOURCE_LIMIT: Int = 14
            const val CRYPTO_FAILURE: Int = 15
            const val NOT_FOUND: Int = 16
            const val REVOCATION_REQUIRED: Int = 17
            const val INTERNAL: Int = 255
        }

        object Limits {
            const val REQUEST_ID_BYTES: Int = 16
            const val DEVICE_ID_BYTES: Int = 16
            const val BOARD_ID_BYTES: Int = 16
            const val NONCE_BYTES: Int = 32
            const val FINGERPRINT_SHA256_BYTES: Int = 32
            const val ALIAS_MAX_UNICODE_SCALARS: Int = 32
            const val ALIAS_MAX_UTF8_BYTES: Int = 64
            val SUPPORTED_UWB_ADDRESS_LENGTHS_BYTES: IntArray = intArrayOf(2, 8)
            val PROVISIONED_STS_KEY_LENGTHS_BYTES: IntArray = intArrayOf(16, 32)
            const val ANDROIDX_UWB_1_0_PROVISIONED_STS_KEY_BYTES: Int = 16
        }

        object Lan {
            const val MAJOR: Int = 2
            const val BASELINE_MINOR: Int = 0
            const val CURRENT_MINOR: Int = 1
            const val FRAME_LENGTH_PREFIX_BYTES: Int = 4
            const val FRAME_LENGTH_PREFIX_ENDIAN: String = "big"
            const val MAX_MESSAGE_BYTES: Int = 65536
            const val MAX_REGISTRATIONS_PER_SNAPSHOT: Int = 8
            const val MAX_REGISTRATION_SUBJECTS_PER_SNAPSHOT: Int = 8
            const val MAX_RECONCILE_INTENTS: Int = 8
            const val MAX_RECEIPT_WAL_ENTRIES: Int = 8
            const val MAX_ACTIVE_UPGRADE_TRANSITIONS_PER_CREDENTIAL: Int = 1
            const val MAX_SAMPLES_PER_BATCH: Int = 64
            const val MAX_ERROR_DETAIL_UTF8_BYTES: Int = 192
            const val DEFAULT_EXPIRY_MS: Long = 30000L
            const val MAXIMUM_CLOCK_SKEW_MS: Long = 120000L
            const val MAINTENANCE_MAXIMUM_AUTHENTICATED_FORWARD_GAP: Long = 32L
            const val EXACT_DUPLICATE_RESULT_CACHE_ENTRIES: Int = 64
            const val SEQUENCE_DECIMAL_DIGITS: Int = 20
            const val JSON_MAX_DEPTH: Int = 8
            const val JSON_MAX_STRING_BYTES: Int = 4096
            const val JSON_MAX_NODES_MINOR_0: Int = 256
            const val JSON_MAX_NODES_MINOR_1: Int = 320
            const val PRODUCTION_INBOUND_REQUEST_BYTES: Int = 4096
            const val PRODUCTION_OUTBOUND_MINIMUM_FRAME_BYTES: Int = 8192
            const val MAX_CANONICAL_HELLO_REQUEST_MINOR_0_BYTES: Int = 857
            const val MAX_CANONICAL_HELLO_REQUEST_MINOR_1_BYTES: Int = 2006
            const val MAX_CANONICAL_CONTROL_HELLO_RESULT_MINOR_0_BYTES: Int = 1044
            const val MAX_CANONICAL_CONTROL_HELLO_RESULT_MINOR_1_BYTES: Int = 1042
            const val MAX_CANONICAL_AUTHENTICATED_MIGRATION_RESUME_BYTES: Int = 1051
            const val MAX_CANONICAL_AUTHENTICATED_MIGRATION_OPEN_BYTES: Int = 1049
            const val MAX_CANONICAL_AUTHENTICATED_MIGRATION_CUTOVER_BYTES: Int = 1063
            const val MAX_CANONICAL_SNAPSHOT_MINOR_0_BYTES: Int = 4732
            const val MAX_CANONICAL_SNAPSHOT_MINOR_1_BYTES: Int = 6304
            const val MAX_SNAPSHOT_JSON_NODES_MINOR_0: Int = 132
            const val MAX_SNAPSHOT_JSON_NODES_MINOR_1: Int = 175
            const val PAIRING_TOKEN_BYTES: Int = 32
            const val CONTROLLER_CHALLENGE_ACTIVATION_MINOR: Int = 0
            const val CONTROLLER_CHALLENGE_MODE: Int = 1
            const val CONTROLLER_PROOF_KEY_DOMAIN: String = "RangeLink-v2/pairing-token-verifier"
            const val CONTROLLER_REQUEST_TRANSCRIPT_DOMAIN: String = "RangeLink-v2/controller-request-transcript-v1"
            const val CONTROLLER_PROOF_MARKER: String = "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"
            const val CONTROLLER_CHALLENGE_PROOF_DOMAIN: String = "RangeLink-v2/controller-challenge-proof-v1"
            const val CONTROLLER_ROTATION_HASH_DOMAIN: String = "RangeLink-v2/controller-credential-rotation-v1"
            const val CONTROLLER_ROTATED_PROOF_KEY_DOMAIN: String = "RangeLink-v2/controller-rotated-proof-key-v1"
            const val OWNER_RECOVERY_PROOF_DOMAIN: String = "RangeLink-v2/owner-recovery-proof-v1"
            const val OWNER_RECOVERY_WINDOW_MS: Long = 120000L
            const val OWNER_RECOVERY_MAXIMUM_FAILURES: Int = 5
            const val TLS_IDENTITY_ROTATION_MANIFEST_DOMAIN: String = "RangeLink-v2/tls-identity-rotation-manifest-v1"
            const val TLS_IDENTITY_ROTATION_KEY_WRAP_DOMAIN: String = "RangeLink-v2/tls-identity-key-wrap-v1"
            const val TLS_IDENTITY_ROTATION_MAXIMUM_PROBE_WINDOW_MS: Long = 300000L
            const val TLS_IDENTITY_ROTATION_OLD_IDENTITY_GRACE_MS: Long = 604800000L
            const val PAIRING_CLAIM_WINDOW_MS: Long = 120000L
            const val PAIRING_CLAIM_MAX_FAILED_ATTEMPTS: Int = 5
            const val THRESHOLD_MIN_MM: Int = 100
            const val THRESHOLD_MAX_MM: Int = 30000
            const val DECISION_OPERATION_HASH_DOMAIN: String = "RangeLink-v2/lan-registration-decision-payload"
            const val THRESHOLD_OPERATION_HASH_DOMAIN: String = "RangeLink-v2/lan-threshold-set-payload"
            const val UPGRADE_TRANSITION_HASH_DOMAIN: String = "RangeLink-v2/lan-upgrade-transition"
            const val MIGRATION_RESUME_AUTH_HASH_DOMAIN: String = "RangeLink-v2/lan-migration-resume-authenticated-request"
            const val MIGRATION_OPEN_AUTH_HASH_DOMAIN: String = "RangeLink-v2/lan-migration-open-authenticated-request"
            const val MIGRATION_CUTOVER_AUTH_HASH_DOMAIN: String = "RangeLink-v2/lan-migration-cutover-authenticated-request"
            const val CONTROL_SEQUENCE: Long = 0L
            const val DECISION_ACTION_APPROVE: Int = 0
            const val DECISION_ACTION_REJECT: Int = 1
            const val DECISION_ACTION_REVOKE: Int = 2
            const val DECISION_ACTION_DELETE: Int = 3
            val NEGOTIATION_TRANSITION_STATES: List<String> = listOf(
                "ACTIVE_BASELINE",
                "PROBE_IN_FLIGHT",
                "PREPARED_TARGET",
                "ACTIVE_TARGET",
            )
            val RECEIPT_DISPOSITIONS: Set<String> = setOf(
                "applied",
                "notApplied",
                "conflict",
            )
            val RECEIPT_WAL_STAGES: List<String> = listOf(
                "WITNESSED_NOT_APPLIED",
                "APPLYING",
                "APPLIED",
            )
            val MAINTENANCE_MESSAGE_TYPES: Set<String> = setOf(
                "migration.resume",
                "migration.open",
                "migration.ready",
                "migration.result",
                "migration.cutover",
                "migration.cutover.result",
            )
            val MESSAGE_TYPES: Set<String> = setOf(
                "pairing.claim.request",
                "pairing.claim.result",
                "hello.request",
                "hello.result",
                "snapshot",
                "registration.pending",
                "registration.decision",
                "registration.result",
                "threshold.set",
                "threshold.result",
                "ranging.sample",
                "ranging.batch",
                "presence.changed",
                "heartbeat",
                "ack",
                "error",
                "controller.rotate.prepare",
                "controller.rotate.prepare.result",
                "controller.rotate.prove",
                "controller.rotate.prove.result",
                "controller.rotate.commit",
                "controller.rotate.commit.result",
                "owner.recovery.challenge",
                "owner.recovery.challenge.result",
                "owner.recovery.authorize",
                "owner.recovery.authorize.result",
                "tls.rotate.stage",
                "tls.rotate.stage.result",
                "tls.rotate.probe",
                "tls.rotate.probe.result",
                "tls.rotate.activate",
                "tls.rotate.activate.result",
                "tls.rotate.finalize",
                "tls.rotate.finalize.result",
                "pairing.button.request",
            )
            val REQUIRED_ENVELOPE_FIELDS: Set<String> = setOf(
                "protocol",
                "type",
                "messageId",
                "correlationId",
                "boardId",
                "pairingCredentialId",
                "keyId",
                "epoch",
                "sequence",
                "sessionNonce",
                "sentAtMs",
                "expiresAtMs",
                "payload",
            )
        }

        object Fira {
            const val LEGACY_CONFIG_NAME: String = "unicast_deferred_ds_twr_static_sts"
            const val LEGACY_ANDROIDX_CONFIG_ID: Int = 1
            const val PRODUCTION_CONFIG_NAME: String = "unicast_deferred_ds_twr_provisioned_sts"
            const val PRODUCTION_ANDROIDX_CONFIG_ID: Int = 4
            const val LEGACY_PROFILE: String = "legacy_static_sts_deferred_ds_twr_6slot_v1"
            const val PRODUCTION_PROFILE: String = "production_provisioned_sts_deferred_ds_twr_6slot_v1"
        }
    }
}
