#!/usr/bin/env python3
"""Prepare coherent public production inputs; build and verify the Android APK.

This tool never creates production keys, provisions a board, burns eFuses, or
publishes an Edge channel. A prepared set is not a production release permit.
Firmware builds and their signed evidence remain owned by the existing release
triad/factory tools. Android signing requires an explicitly supplied keystore.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import zipfile

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "firmware/scripts"))
from ota_release_common import parse_release_spec, _rename_noreplace  # noqa: E402
from product_trust_anchor import product_trust_anchor_from_certificate_bytes  # noqa: E402

APPLICATION_ID = "com.astrix.rangelink"
CONFIG_KEYS = {"schema", "releaseId", "evidenceClass", "android", "edgeNamespace",
               "productCaCertificate", "manufacturerClaimPublicKey", "firmwareSpecs"}
ANDROID_KEYS = {"versionCode", "versionName", "signingCertificate"}
ROLE_ENVIRONMENTS = ("rangelink_production", "rangelink_production_rescue", "rangelink_production_v5")
PROPERTY_KEYS = ("RANGELINK_MANUFACTURER_CLAIM_PUBLIC_KEY_DER_BASE64",
                 "RANGELINK_PRODUCT_CA_DER_BASE64", "RANGELINK_ANDROID_VERSION_CODE",
                 "RANGELINK_ANDROID_VERSION_NAME")


class ReleaseError(ValueError):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ReleaseError(message)


def read(path: Path, limit: int = 65536) -> bytes:
    require(path.is_file() and not path.is_symlink(), f"regular input required: {path.name}")
    require(0 < path.stat().st_size <= limit, f"input size invalid: {path.name}")
    return path.read_bytes()


def strict_object(pairs: list[tuple[str, object]]) -> dict:
    result: dict = {}
    for key, value in pairs:
        require(key not in result, f"duplicate JSON key: {key}")
        result[key] = value
    return result


def read_json(path: Path, limit: int = 65536) -> dict:
    value = json.loads(read(path, limit), object_pairs_hook=strict_object)
    require(isinstance(value, dict), "JSON object required")
    return value


def digest(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def write_json(path: Path, value: object) -> None:
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def public_file(value: object) -> bytes:
    require(isinstance(value, str) and Path(value).is_absolute(), "public input path must be absolute")
    encoded = read(Path(value))
    require(b"PRIVATE KEY" not in encoded, "private key supplied where public input was required")
    return encoded


def certificate(encoded: bytes) -> x509.Certificate:
    if encoded.startswith(b"-----BEGIN CERTIFICATE-----"):
        require(encoded.count(b"-----BEGIN CERTIFICATE-----") == 1, "exactly one certificate required")
        return x509.load_pem_x509_certificate(encoded)
    cert = x509.load_der_x509_certificate(encoded)
    require(cert.public_bytes(serialization.Encoding.DER) == encoded, "certificate DER is not canonical")
    return cert


def run(argv: list[str], *, cwd: Path = ROOT, log: Path | None = None) -> str:
    completed = subprocess.run(argv, cwd=cwd, stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               text=True, errors="replace")
    if log is not None:
        log.write_text(completed.stdout)
    # Do not relay arbitrary tool diagnostics from a private signing process.
    require(completed.returncode == 0, f"{Path(argv[0]).name} failed (exit {completed.returncode})")
    return completed.stdout


def trust_set(ca: bytes, claim: bytes, spec_paths: list[Path]) -> tuple[object, bytes, list]:
    anchor = product_trust_anchor_from_certificate_bytes(ca)
    cert = certificate(ca)
    from datetime import datetime, timezone
    require(cert.not_valid_before_utc <= datetime.now(timezone.utc) <= cert.not_valid_after_utc,
            "product CA is outside its validity period")
    key = (serialization.load_pem_public_key(claim) if claim.startswith(b"-----BEGIN PUBLIC KEY-----")
           else serialization.load_der_public_key(claim))
    require(isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1),
            "manufacturer claim authority must be P-256")
    claim_der = key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    specs = [parse_release_spec(path)[0] for path in spec_paths]
    for index, spec in enumerate(specs):
        require(spec.image_role == index + 1 and spec.environment == ROLE_ENVIRONMENTS[index],
                "firmware roles must be exactly Role-1/Role-2/Role-3")
        require(spec.product_trust_anchor.record() == anchor.record(), "firmware product CA differs")
        require(spec.factory_identity_authority.record() == specs[0].factory_identity_authority.record(),
                "firmware factory identity authorities differ")
        require(spec.secure_version == specs[0].secure_version and
                spec.source_secure_version == specs[0].source_secure_version, "firmware secure-version floors differ")
    require(specs[0].software_version < specs[1].software_version < specs[2].software_version,
            "firmware versions must increase from Role-1 to Role-3")
    require(digest(claim_der) not in {anchor.spki_sha256, specs[0].factory_identity_authority.spki_sha256},
            "manufacturer claim key must be distinct from product CA and factory identity authority")
    return anchor, claim_der, specs


def prepare(config_path: Path, output: Path, previous: Path | None = None) -> dict:
    config = read_json(config_path)
    require(set(config) == CONFIG_KEYS and config["schema"] == 1, "release configuration schema differs")
    require(config["evidenceClass"] in {"production-inputs", "preproduction"}, "invalid evidence class")
    require(isinstance(config["releaseId"], str) and
            re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,63}", config["releaseId"]), "invalid releaseId")
    android = config["android"]
    require(isinstance(android, dict) and set(android) == ANDROID_KEYS, "Android configuration differs")
    require(type(android["versionCode"]) is int and 1 <= android["versionCode"] <= 2100000000,
            "invalid Android versionCode")
    require(isinstance(android["versionName"], str) and
            re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?", android["versionName"]),
            "invalid Android versionName")
    require(isinstance(config["edgeNamespace"], str) and
            re.fullmatch(r"[a-z][a-z0-9]{2,63}", config["edgeNamespace"]) and
            config["edgeNamespace"] != "smartthings", "account-owned Edge namespace required")
    roles = config["firmwareSpecs"]
    require(isinstance(roles, dict) and set(roles) == {"role1", "role2", "role3"}, "three firmware specs required")
    ca = public_file(config["productCaCertificate"])
    claim = public_file(config["manufacturerClaimPublicKey"])
    signer = certificate(public_file(android["signingCertificate"]))
    signer_der = signer.public_bytes(serialization.Encoding.DER)
    require("android debug" not in signer.subject.rfc4514_string().lower(), "Android debug signer is not a release signer")
    version = {"applicationId": APPLICATION_ID, "variant": "productionRelease",
               "versionCode": android["versionCode"], "versionName": android["versionName"],
               "signerCertificateSha256": digest(signer_der)}
    if previous is not None:
        old = read_json(previous, 4 * 1024 * 1024)["android"]
        require(old["applicationId"] == APPLICATION_ID and version["versionCode"] > old["versionCode"],
                "Android versionCode must increase over the previous production release")
        require(version["signerCertificateSha256"] == old["signerCertificateSha256"],
                "signer changed; an explicit Android signing-lineage migration is required")
    output = output.absolute()
    require(not output.exists() and not output.is_symlink(), "refusing to overwrite prepared release")
    output.parent.mkdir(parents=True, exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix=".rangelink-release-", dir=output.parent))
    try:
        (stage / "public").mkdir()
        (stage / "firmware").mkdir()
        spec_paths = []
        for role in (1, 2, 3):
            path = stage / f"firmware/role{role}-release-spec.json"
            path.write_bytes(public_file(roles[f"role{role}"]))
            path.chmod(0o600)  # Required by the existing release-triad consumer.
            spec_paths.append(path)
        anchor, claim_der, specs = trust_set(ca, claim, spec_paths)
        ca_pem = certificate(anchor.certificate_der).public_bytes(serialization.Encoding.PEM)
        (stage / "public/product-root-ca.pem").write_bytes(ca_pem)
        (stage / "public/manufacturer-claim-public-key.der").write_bytes(claim_der)
        (stage / "public/android-signing-certificate.der").write_bytes(signer_der)
        properties = dict(zip(PROPERTY_KEYS, (base64.b64encode(claim_der).decode(),
                          base64.b64encode(anchor.certificate_der).decode(),
                          str(version["versionCode"]), version["versionName"])))
        (stage / "android-release.properties").write_text("".join(f"{key}={value}\n" for key, value in properties.items()))
        run([sys.executable, str(ROOT / "smartthings-edge/scripts/prepare_driver.py"),
             "--namespace", config["edgeNamespace"], "--ca-cert", str(stage / "public/product-root-ca.pem"),
             "--output", str(stage / "edge"), "--timing-diagnostics", "off"])
        edge = read_json(stage / "edge/BUILD-MANIFEST.json", 4 * 1024 * 1024)
        require(edge["distributionVariant"] == "production" and edge["mdnsService"] == "_uwb-access._tcp"
                and edge["caCertificateSha256"].lower() == anchor.certificate_sha256, "Edge production trust differs")
        files = {p.relative_to(stage).as_posix(): {"sha256": digest(p.read_bytes()), "size": p.stat().st_size}
                 for p in sorted(stage.rglob("*")) if p.is_file()}
        manifest = {"schema": 1, "releaseId": config["releaseId"], "evidenceClass": config["evidenceClass"],
                    "productionReady": False, "android": version,
                    "edge": {"namespace": config["edgeNamespace"], "packageKey": "rangelink-production",
                             "mdnsService": "_uwb-access._tcp", "timingDiagnostics": "off"},
                    "productCaSha256": anchor.certificate_sha256, "manufacturerClaimSpkiSha256": digest(claim_der),
                    "firmware": [s.contract_json() for s in specs],
                    "protocolContractSha256": digest((ROOT / "protocol/contract.json").read_bytes()),
                    "files": files}
        write_json(stage / "product-release.json", manifest)
        _rename_noreplace(stage, output)
        return manifest
    finally:
        if stage.exists():
            shutil.rmtree(stage)


def verify_inputs(prepared: Path) -> dict:
    manifest = read_json(prepared / "product-release.json", 4 * 1024 * 1024)
    require(manifest.get("schema") == 1 and manifest.get("productionReady") is False,
            "prepared inputs cannot claim production readiness")
    require(manifest["android"]["applicationId"] == APPLICATION_ID and
            manifest["android"]["variant"] == "productionRelease", "prepared Android variant differs")
    actual = {p.relative_to(prepared).as_posix() for p in prepared.rglob("*")
              if p.is_file() and p != prepared / "product-release.json"}
    require(set(manifest["files"]) == actual, "prepared file inventory differs")
    for relative, expected in manifest["files"].items():
        require(not Path(relative).is_absolute() and ".." not in Path(relative).parts, "unsafe prepared path")
        path = prepared / relative
        value = read(path, 4 * 1024 * 1024)
        require(path.resolve().is_relative_to(prepared.resolve()), "prepared input escaped its root")
        require({"sha256": digest(value), "size": len(value)} == expected, f"prepared input changed: {relative}")
    for role in (1, 2, 3):
        status = (prepared / f"firmware/role{role}-release-spec.json").stat()
        require(status.st_uid == os.getuid() and status.st_nlink == 1 and
                stat.S_IMODE(status.st_mode) & 0o077 == 0,
                "firmware specs require private owner-only files for triad verification")
    anchor, claim, specs = trust_set(read(prepared / "public/product-root-ca.pem"),
                                   read(prepared / "public/manufacturer-claim-public-key.der"),
                                   [prepared / f"firmware/role{r}-release-spec.json" for r in (1, 2, 3)])
    require(anchor.certificate_sha256 == manifest["productCaSha256"] and
            digest(claim) == manifest["manufacturerClaimSpkiSha256"], "prepared trust metadata differs")
    require([s.contract_json() for s in specs] == manifest["firmware"], "prepared firmware versions differ")
    require(digest(read(prepared / "public/android-signing-certificate.der")) ==
            manifest["android"]["signerCertificateSha256"], "prepared Android signer differs")
    edge = read_json(prepared / "edge/BUILD-MANIFEST.json", 4 * 1024 * 1024)
    require(edge["distributionVariant"] == "production" and edge["timingDiagnostics"] == "off" and
            edge["mdnsService"] == "_uwb-access._tcp" and
            manifest["edge"]["mdnsService"] == "_uwb-access._tcp" and
            manifest["edge"]["packageKey"] == "rangelink-production" and
            manifest["edge"]["timingDiagnostics"] == "off" and
            edge["namespace"] == manifest["edge"]["namespace"] and
            edge["caCertificateSha256"].lower() == anchor.certificate_sha256, "prepared Edge metadata differs")
    edge_ca = product_trust_anchor_from_certificate_bytes(read(prepared / "edge/driver/src/board-root-ca.pem"))
    require(edge_ca.record() == anchor.record(), "Edge runtime CA differs")
    edge_config = read(prepared / "edge/driver/config.yml").decode()
    require(re.search(r"^packageKey: rangelink-production$", edge_config, re.M) is not None,
            "integration/template Edge package cannot enter production release")
    runtime_config = read(prepared / "edge/driver/src/config.lua").decode()
    for field, value in (("mdns_service", '"_uwb-access._tcp"'), ("timing_diagnostics", "false"),
                         ("namespace", json.dumps(manifest["edge"]["namespace"])),
                         ("product_ca_sha256", json.dumps(anchor.certificate_sha256.upper()))):
        require(re.search(r"\b" + field + r"\s*=\s*" + re.escape(value) + r"\s*[,}]", runtime_config) is not None,
                f"prepared Edge runtime {field} differs")
    lines = (prepared / "android-release.properties").read_text().splitlines()
    require(len(lines) == len(PROPERTY_KEYS), "Android public build inputs must be unique")
    properties = dict(line.split("=", 1) for line in lines)
    expected = dict(zip(PROPERTY_KEYS, (base64.b64encode(claim).decode(), base64.b64encode(anchor.certificate_der).decode(),
                   str(manifest["android"]["versionCode"]), manifest["android"]["versionName"])))
    require(properties == expected, "Android public build inputs differ")
    return manifest


def verify_apk(prepared: Path, apk: Path, build_tools: Path, *, signed: bool = True) -> dict:
    manifest = verify_inputs(prepared)
    require(apk.is_file() and not apk.is_symlink(), "regular APK required")
    require(apk.stat().st_size <= 128 * 1024 * 1024, "APK exceeds validation size limit")
    badging = run([str(build_tools / "aapt2"), "dump", "badging", str(apk)])
    match = re.search(r"^package: name='([^']+)' versionCode='([^']+)' versionName='([^']+)'", badging, re.M)
    android = manifest["android"]
    require(match is not None and match.groups() == (APPLICATION_ID, str(android["versionCode"]), android["versionName"]),
            "APK package or version differs from prepared release")
    require("application-debuggable" not in badging, "debuggable APK is not a production artifact")
    require(re.search(r"^(?:minSdkVersion|sdkVersion):'31'$", badging, re.M) is not None and
            re.search(r"^targetSdkVersion:'37'$", badging, re.M) is not None, "APK SDK contract differs")
    with zipfile.ZipFile(apk) as archive:
        require(sum(item.file_size for item in archive.infolist()) <= 256 * 1024 * 1024,
                "APK expanded size exceeds validation limit")
        dex = b"\n".join(archive.read(name) for name in archive.namelist() if re.fullmatch(r"classes[0-9]*\.dex", name))
    for name, public in (("manufacturer claim", read(prepared / "public/manufacturer-claim-public-key.der")),
                         ("product CA", certificate(read(prepared / "public/product-root-ca.pem")).public_bytes(serialization.Encoding.DER))):
        require(base64.b64encode(public) in dex, f"APK does not embed the prepared {name}")
    signer = None
    if signed:
        verified = run([str(build_tools / "apksigner"), "verify", "--verbose", "--print-certs", str(apk)])
        signers = re.findall(r"^(?:Signer #[0-9]+|V[123](?:\.[0-9]+)? Signer:) certificate SHA-256 digest: ([a-fA-F0-9]{64})$",
                             verified, re.M)
        # Build-tools 37 reports scheme-prefixed signer records. Multiple
        # signature schemes may repeat the same certificate, but an APK with
        # multiple signers or any unpinned signer must still be rejected.
        require(re.findall(r"^Number of signers: ([0-9]+)$", verified, re.M) == ["1"] and
                {s.lower() for s in signers} == {android["signerCertificateSha256"]}, "APK signer differs")
        signer = signers[0].lower()
    return {"apkSha256": digest(apk.read_bytes()), "signed": signed, "signerCertificateSha256": signer,
            "applicationId": APPLICATION_ID, "versionCode": android["versionCode"], "versionName": android["versionName"],
            "preparedManifestSha256": digest((prepared / "product-release.json").read_bytes()),
            "productionReady": False}


def build_android(prepared: Path, output: Path, build_tools: Path) -> dict:
    manifest = verify_inputs(prepared)
    require(digest((ROOT / "protocol/contract.json").read_bytes()) == manifest["protocolContractSha256"], "protocol changed after preparation")
    require(not output.exists(), "refusing to overwrite Android output")
    require(not output.resolve().is_relative_to(prepared.resolve()), "Android outputs must be separate from prepared inputs")
    output.mkdir(parents=True, mode=0o700)
    run([str(ROOT / "android/gradlew"), "--no-daemon", "assembleProductionRelease", "lintProductionRelease",
         f"-PRANGELINK_RELEASE_INPUTS_FILE={prepared.resolve() / 'android-release.properties'}"],
        cwd=ROOT / "android", log=output / "build.log")
    apk = ROOT / "android/app/build/outputs/apk/production/release/app-production-release-unsigned.apk"
    receipt = verify_apk(prepared, apk, build_tools, signed=False)
    shutil.copyfile(apk, output / apk.name)
    shutil.copyfile(ROOT / "android/app/build/outputs/mapping/productionRelease/mapping.txt", output / "mapping.txt")
    write_json(output / "android-build.json", receipt)
    return receipt


def sign_android(args: argparse.Namespace) -> dict:
    verify_apk(args.prepared, args.apk, args.build_tools, signed=False)
    require(not args.output.resolve().is_relative_to(args.prepared.resolve()),
            "signed outputs must be separate from prepared inputs")
    require(not args.output.exists() and not args.output.is_symlink(), "refusing to overwrite signed APK")
    receipt_path = args.output.with_suffix(".verification.json")
    require(not receipt_path.exists() and not receipt_path.is_symlink(), "refusing to overwrite signing receipt")
    require(args.keystore.is_file() and args.keystore.resolve().is_relative_to(ROOT) is False,
            "release keystore must be outside the repository")
    for name in (args.store_password_env, args.key_password_env):
        require(re.fullmatch(r"RANGELINK_[A-Z0-9_]+", name) is not None and bool(os.environ.get(name)),
                "release signing password environment is missing")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".rangelink-sign-", dir=args.output.parent) as directory:
        temporary = Path(directory) / "signed.apk"
        # Gradle aligns the APK. Verify that before signing; never alter it afterwards.
        run([str(args.build_tools / "zipalign"), "-c", "-P", "16", "4", str(args.apk)])
        run([str(args.build_tools / "apksigner"), "sign", "--ks", str(args.keystore), "--ks-key-alias", args.key_alias,
             "--ks-pass", f"env:{args.store_password_env}", "--key-pass", f"env:{args.key_password_env}",
             "--v4-signing-enabled", "false", "--out", str(temporary), str(args.apk)])
        receipt = verify_apk(args.prepared, temporary, args.build_tools)
        os.link(temporary, args.output)  # No replacement if another writer won the path.
        with receipt_path.open("x") as stream:
            stream.write(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    return receipt


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    prepare_parser = sub.add_parser("prepare")
    prepare_parser.add_argument("--config", type=Path, required=True)
    prepare_parser.add_argument("--output", type=Path, required=True)
    prepare_parser.add_argument("--previous-manifest", type=Path)
    for command in ("verify-inputs", "build-android", "verify-android", "sign-android"):
        p = sub.add_parser(command)
        p.add_argument("--prepared", type=Path, required=True)
        if command != "verify-inputs":
            p.add_argument("--build-tools", type=Path, required=True)
        if command in {"build-android", "sign-android"}:
            p.add_argument("--output", type=Path, required=True)
        if command in {"verify-android", "sign-android"}:
            p.add_argument("--apk", type=Path, required=True)
        if command == "sign-android":
            p.add_argument("--keystore", type=Path, required=True)
            p.add_argument("--key-alias", required=True)
            p.add_argument("--store-password-env", default="RANGELINK_ANDROID_STORE_PASSWORD")
            p.add_argument("--key-password-env", default="RANGELINK_ANDROID_KEY_PASSWORD")
    args = parser.parse_args()
    try:
        if args.command == "prepare":
            result = prepare(args.config, args.output, args.previous_manifest)
        elif args.command == "verify-inputs":
            result = verify_inputs(args.prepared)
        elif args.command == "build-android":
            result = build_android(args.prepared, args.output, args.build_tools)
        elif args.command == "sign-android":
            result = sign_android(args)
        else:
            result = verify_apk(args.prepared, args.apk, args.build_tools)
        print(f"Product release {args.command}: PASS (productionReady=false)")
        if "apkSha256" in result:
            print(f"APK SHA-256: {result['apkSha256']}")
        return 0
    except (ValueError, OSError, KeyError, TypeError, zipfile.BadZipFile) as error:
        print(f"Product release {args.command}: FAIL ({type(error).__name__}: {error})", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
