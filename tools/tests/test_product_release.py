from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys
import stat
import tempfile
import unittest
from unittest import mock
import zipfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "firmware/scripts"))
import product_release as release
import make_preproduction_release_specs as preproduction


class ProductReleaseTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.anchor = preproduction._ephemeral_product_trust_anchor()
        self.fib = preproduction._ephemeral_factory_identity_authority()
        self.ca = self.root / "ca.der"
        self.ca.write_bytes(bytes.fromhex(self.anchor["certificateDerHex"]))
        self.claim = self.root / "claim.der"
        self.claim.write_bytes(ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))
        self.signer_key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "RangeLink release fixture")])
        self.signer = self.root / "signer.der"
        self.signer.write_bytes(x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(self.signer_key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(datetime.now(timezone.utc) - timedelta(days=1))
            .not_valid_after(datetime.now(timezone.utc) + timedelta(days=365))
            .sign(self.signer_key, hashes.SHA256()).public_bytes(serialization.Encoding.DER))
        specs = {}
        for role in (1, 2, 3):
            path = self.root / f"role{role}.json"
            path.write_text(json.dumps(preproduction._spec(role, self.anchor, self.fib, 1),
                                       sort_keys=True, separators=(",", ":")) + "\n")
            specs[f"role{role}"] = str(path)
        self.config = {"schema": 1, "releaseId": "fixture-1.0.0", "evidenceClass": "preproduction",
                       "android": {"versionCode": 42, "versionName": "1.0.0", "signingCertificate": str(self.signer)},
                       "edgeNamespace": "fixturetest123", "productCaCertificate": str(self.ca),
                       "manufacturerClaimPublicKey": str(self.claim), "firmwareSpecs": specs}
        self.config_path = self.root / "config.json"
        self.prepared = self.root / "prepared"

    def tearDown(self):
        self.temporary.cleanup()

    def save_config(self):
        self.config_path.write_text(json.dumps(self.config))

    def fake_edge(self, argv, **_):
        output = Path(argv[argv.index("--output") + 1])
        ca = Path(argv[argv.index("--ca-cert") + 1]).read_bytes()
        (output / "driver/src").mkdir(parents=True)
        (output / "driver/src/board-root-ca.pem").write_bytes(ca)
        (output / "driver/config.yml").write_text("name: RangeLink LAN Bridge\npackageKey: rangelink-production\n")
        (output / "driver/src/config.lua").write_text('return {mdns_service="_uwb-access._tcp",timing_diagnostics=false,'
            'namespace="' + self.config["edgeNamespace"] + '",product_ca_sha256="' + self.anchor["certificateSha256"].upper() + '",}')
        release.write_json(output / "BUILD-MANIFEST.json", {
            "distributionVariant": "production", "mdnsService": "_uwb-access._tcp", "timingDiagnostics": "off",
            "namespace": self.config["edgeNamespace"], "caCertificateSha256": self.anchor["certificateSha256"].upper()})
        self.assertNotIn("--integration-test-only", argv)
        return ""

    def prepare(self, *, previous=None):
        self.save_config()
        with mock.patch.object(release, "run", side_effect=self.fake_edge):
            return release.prepare(self.config_path, self.prepared, previous)

    def test_coherent_public_inputs_and_no_release_permit(self):
        result = self.prepare()
        self.assertEqual(release.verify_inputs(self.prepared), result)
        self.assertFalse(result["productionReady"])
        self.assertEqual(result["android"]["variant"], "productionRelease")
        self.assertEqual(result["edge"]["packageKey"], "rangelink-production")
        for role in (1, 2, 3):
            path = self.prepared / f"firmware/role{role}-release-spec.json"
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        for path in self.prepared.rglob("*"):
            if path.is_file():
                self.assertNotIn(b"PRIVATE" + b" KEY-----", path.read_bytes())
        with self.assertRaisesRegex(release.ReleaseError, "overwrite"):
            self.prepare()

    def test_different_firmware_ca_is_rejected_before_packaging(self):
        path = Path(self.config["firmwareSpecs"]["role2"])
        value = json.loads(path.read_text())
        value["productTrustAnchor"] = preproduction._ephemeral_product_trust_anchor()
        path.write_text(json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n")
        with self.assertRaisesRegex(release.ReleaseError, "product CA differs"):
            self.prepare()
        self.assertFalse(self.prepared.exists())

    def test_role_swap_and_wrong_version_order_are_rejected(self):
        specs = self.config["firmwareSpecs"]
        specs["role1"], specs["role2"] = specs["role2"], specs["role1"]
        with self.assertRaisesRegex(release.ReleaseError, "exactly Role"):
            self.prepare()

    def test_claim_authority_cannot_reuse_product_ca(self):
        key = x509.load_der_x509_certificate(self.ca.read_bytes()).public_key()
        self.claim.write_bytes(key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))
        with self.assertRaisesRegex(release.ReleaseError, "distinct"):
            self.prepare()

    def test_private_input_and_ambiguous_json_are_rejected(self):
        self.claim.write_bytes(self.signer_key.private_bytes(serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        with self.assertRaisesRegex(release.ReleaseError, "private key"):
            self.prepare()
        self.config_path.write_text('{"schema":1,"schema":1}')
        with self.assertRaisesRegex(release.ReleaseError, "duplicate"):
            release.prepare(self.config_path, self.prepared)

    def test_previous_release_requires_increasing_version_and_same_signer(self):
        self.prepare()
        previous = self.prepared / "product-release.json"
        self.prepared = self.root / "next"
        with self.assertRaisesRegex(release.ReleaseError, "increase"):
            self.prepare(previous=previous)
        self.config["android"]["versionCode"] += 1
        self.prepare(previous=previous)
        self.prepared = self.root / "wrong-signer"
        self.config["android"]["signingCertificate"] = str(self.ca)
        with self.assertRaisesRegex(release.ReleaseError, "signer changed"):
            self.prepare(previous=previous)

    def test_changed_input_and_unlisted_file_fail_closed(self):
        self.prepare()
        path = self.prepared / "android-release.properties"
        original = path.read_bytes()
        path.write_bytes(original.replace(b"VERSION_CODE=42", b"VERSION_CODE=43"))
        with self.assertRaisesRegex(release.ReleaseError, "input changed"):
            release.verify_inputs(self.prepared)
        path.write_bytes(original)
        (self.prepared / "unlisted.txt").write_text("unexpected")
        with self.assertRaisesRegex(release.ReleaseError, "inventory"):
            release.verify_inputs(self.prepared)

    def test_specs_keep_the_triad_consumers_private_file_contract(self):
        self.prepare()
        path = self.prepared / "firmware/role1-release-spec.json"
        path.chmod(0o644)
        with self.assertRaisesRegex(release.ReleaseError, "private owner-only files"):
            release.verify_inputs(self.prepared)

    def test_metadata_rehash_does_not_authorize_mixed_android_inputs(self):
        self.prepare()
        path = self.prepared / "android-release.properties"
        value = path.read_bytes().replace(b"VERSION_CODE=42", b"VERSION_CODE=43")
        path.write_bytes(value)
        manifest_path = self.prepared / "product-release.json"
        manifest = json.loads(manifest_path.read_text())
        manifest["files"]["android-release.properties"] = {"sha256": release.digest(value), "size": len(value)}
        release.write_json(manifest_path, manifest)
        with self.assertRaisesRegex(release.ReleaseError, "Android public build inputs differ"):
            release.verify_inputs(self.prepared)

    def test_metadata_rehash_does_not_hide_integration_discovery(self):
        self.prepare()
        relative = "edge/driver/src/config.lua"
        path = self.prepared / relative
        value = path.read_bytes().replace(b"_uwb-access._tcp", b"_rangelink-test._tcp")
        path.write_bytes(value)
        manifest_path = self.prepared / "product-release.json"
        manifest = json.loads(manifest_path.read_text())
        manifest["files"][relative] = {"sha256": release.digest(value), "size": len(value)}
        release.write_json(manifest_path, manifest)
        with self.assertRaisesRegex(release.ReleaseError, "runtime mdns_service differs"):
            release.verify_inputs(self.prepared)

    def test_apk_package_version_debug_signer_and_embedded_ca(self):
        manifest = self.prepare()
        apk = self.root / "app.apk"
        def write_apk(ca):
            with zipfile.ZipFile(apk, "w") as out:
                out.writestr("classes.dex", base64.b64encode(self.claim.read_bytes()) + b"\0" + base64.b64encode(ca))
        write_apk(self.ca.read_bytes())
        good = "package: name='com.astrix.rangelink' versionCode='42' versionName='1.0.0'\nminSdkVersion:'31'\ntargetSdkVersion:'37'\n"
        signer = "Number of signers: 1\nV3.0 Signer: certificate SHA-256 digest: " + manifest["android"]["signerCertificateSha256"] + "\n"
        for version in (signer, signer.replace("V3.0 Signer:", "Signer #1")):
            with mock.patch.object(release, "run", side_effect=[good, version]):
                self.assertTrue(release.verify_apk(self.prepared, apk, self.root)["signed"])
        for bad in (good.replace("com.astrix.rangelink'", "com.astrix.rangelink.integration'"),
                    good.replace("versionCode='42'", "versionCode='41'"),
                    good.replace("minSdkVersion:'31'", "minSdkVersion:'30'"), good + "application-debuggable\n"):
            with mock.patch.object(release, "run", return_value=bad), self.assertRaises(release.ReleaseError):
                release.verify_apk(self.prepared, apk, self.root)
        with mock.patch.object(release, "run", side_effect=[good, signer.replace(manifest["android"]["signerCertificateSha256"], "0" * 64)]), self.assertRaisesRegex(release.ReleaseError, "signer differs"):
            release.verify_apk(self.prepared, apk, self.root)
        with mock.patch.object(release, "run", side_effect=[good, signer.replace("Number of signers: 1", "Number of signers: 2")]), self.assertRaisesRegex(release.ReleaseError, "signer differs"):
            release.verify_apk(self.prepared, apk, self.root)
        write_apk(b"different CA")
        with mock.patch.object(release, "run", return_value=good), self.assertRaisesRegex(release.ReleaseError, "product CA"):
            release.verify_apk(self.prepared, apk, self.root, signed=False)


if __name__ == "__main__":
    unittest.main()
