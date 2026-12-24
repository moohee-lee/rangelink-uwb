#!/usr/bin/env python3
"""Typed fake adapter used only by power-cut campaign contract tests."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys


def canonical(value: object) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode("ascii")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--mode",
        choices=(
            "pass",
            "credential-lost",
            "sticky-recovery",
            "retired-old",
            "unknown-field",
            "wrong-invocation",
            "noncanonical",
            "exit-secret",
            "image-mismatch",
            "secure-version-mismatch",
            "duplicate-evidence",
            "terminal-spoof",
            "wrong-tuple",
            "wrong-fault-mode",
            "boundary-not-reached",
            "fault-not-applied",
            "power-not-interrupted",
            "missing-witness",
            "duplicate-witness",
            "mutate-self",
        ),
        default="pass",
    )
    parser.add_argument("--control-dir")
    # The production coordinator receipts this opaque calibration file and
    # binds its argv index.  The fake never interprets its contents.
    parser.add_argument("--calibration-receipt")
    arguments = parser.parse_args()
    mode = arguments.mode
    if arguments.control_dir:
        with open(arguments.control_dir + "/mode", "r", encoding="ascii") as stream:
            mode = stream.read().strip()
    raw = sys.stdin.buffer.read()
    try:
        request = json.loads(raw)
    except json.JSONDecodeError:
        return 9
    if mode == "exit-secret":
        sys.stderr.write("wifi_psk=DO_NOT_EXPOSE claim=DO_NOT_EXPOSE\n")
        return 8
    invocation = request.get("invocationId", "")
    if mode == "wrong-invocation":
        invocation = "f" * 64
    if request.get("schema") == "rangelink.power-cut-adapter.request.v2":
        tuple_value = request.get("tuple", {})
        old_terminal = request.get("oldTerminal")
        new_terminal = request.get("newTerminal")
        allowed = tuple_value.get("allowedTerminalStates", [])
        if "complete-old" not in allowed:
            observed_terminal = new_terminal
        elif "complete-new" not in allowed:
            observed_terminal = old_terminal
        else:
            observed_terminal = old_terminal if request.get("repetition", 0) % 2 else new_terminal
        if mode == "terminal-spoof":
            observed_terminal = dict(observed_terminal or {})
            observed_terminal["installedImageSha256"] = "f" * 64
        elif mode == "image-mismatch":
            observed_terminal = dict(observed_terminal or {})
            observed_terminal["installedImageSha256"] = "f" * 64
        elif mode == "secure-version-mismatch":
            observed_terminal = dict(observed_terminal or {})
            observed_terminal["secureVersion"] = observed_terminal.get("secureVersion", 0) + 1

        tuple_sha256 = request.get("tupleSha256")
        if mode == "wrong-tuple":
            tuple_sha256 = "f" * 64
        fault_mode = tuple_value.get("faultMode")
        if mode == "wrong-fault-mode":
            fault_mode = "adapter-contract-test-wrong-mode"
        boundary_reached = mode != "boundary-not-reached"
        fault_applied = mode != "fault-not-applied"
        power_interrupted = tuple_value.get("powerInterrupted")
        if mode == "power-not-interrupted":
            power_interrupted = not power_interrupted
        result = {
            "schema": "rangelink.power-cut-adapter.result.v2",
            "invocationId": invocation,
            "tupleSha256": tuple_sha256,
            "faultModeObserved": fault_mode,
            "boundaryReached": boundary_reached,
            "faultApplied": fault_applied,
            "powerInterrupted": power_interrupted,
            "boundaryWitnessSha256": "0" * 64,
            "observedTerminal": observed_terminal,
            "observedCredentialContinuitySha256": (
                "e" * 64 if mode == "credential-lost" else request.get("credentialContinuitySha256")
            ),
            "observedCredentialGeneration": request.get("credentialGeneration", 0),
            "recoveryState": "sticky" if mode == "sticky-recovery" else "clear",
            "retiredOldAccepted": mode == "retired-old",
            "bootCount": 2,
            "durationMs": 25,
            "evidenceDigestSha256": (
                "d" * 64 if mode == "duplicate-evidence"
                else hashlib.sha256(canonical(request) + b"sanitized-v2").hexdigest()
            ),
            "evidenceByteLength": 128,
        }
        witness_source = {
            "schema": "rangelink.power-cut-boundary-witness.v2",
            "invocationId": result["invocationId"],
            "tupleSha256": result["tupleSha256"],
            "faultModeObserved": result["faultModeObserved"],
            "boundaryReached": result["boundaryReached"],
            "faultApplied": result["faultApplied"],
            "powerInterrupted": result["powerInterrupted"],
            "observedTerminal": result["observedTerminal"],
            "observedCredentialContinuitySha256": result["observedCredentialContinuitySha256"],
            "observedCredentialGeneration": result["observedCredentialGeneration"],
            "recoveryState": result["recoveryState"],
            "retiredOldAccepted": result["retiredOldAccepted"],
            "evidenceDigestSha256": result["evidenceDigestSha256"],
            "evidenceByteLength": result["evidenceByteLength"],
        }
        result["boundaryWitnessSha256"] = hashlib.sha256(canonical(witness_source)).hexdigest()
        if mode == "duplicate-witness":
            result["boundaryWitnessSha256"] = "c" * 64
        if mode == "missing-witness":
            result.pop("boundaryWitnessSha256")
    else:
        terminal = "complete-old" if request.get("repetition", 0) % 2 else "complete-new"
        image_key = "sourceImageSha256" if terminal == "complete-old" else "targetImageSha256"
        secure_key = "sourceSecureVersion" if terminal == "complete-old" else "targetSecureVersion"
        result = {
            "schema": "rangelink.power-cut-adapter.result.v1",
            "invocationId": invocation,
            "terminalState": terminal,
            "observedImageSha256": "f" * 64 if mode == "image-mismatch" else request.get(image_key),
            "observedSecureVersion": request.get(secure_key, 0) + (1 if mode == "secure-version-mismatch" else 0),
            "observedCredentialContinuitySha256": (
                "e" * 64 if mode == "credential-lost" else request.get("credentialBaselineSha256")
            ),
            "observedCredentialGeneration": request.get("credentialGeneration", 0),
            "recoveryState": "sticky" if mode == "sticky-recovery" else "clear",
            "retiredOldAccepted": mode == "retired-old",
            "bootCount": 2,
            "durationMs": 25,
            "evidenceDigestSha256": (
                "d" * 64 if mode == "duplicate-evidence"
                else hashlib.sha256(("sanitized:" + invocation).encode("ascii")).hexdigest()
            ),
            "evidenceByteLength": 128,
        }
    if mode == "unknown-field":
        result["serialNumber"] = "SECRET-SERIAL"
    encoded = canonical(result)
    if mode == "mutate-self":
        with open(__file__, "ab") as stream:
            stream.write(b"\n# post-execution mutation\n")
    if mode == "noncanonical":
        encoded = json.dumps(result, indent=2).encode("utf-8")
    sys.stdout.buffer.write(encoded)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
