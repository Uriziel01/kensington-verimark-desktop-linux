from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec


ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import verimark_pair
import verimark_tls_smoke


def signed_certificate(
    public_key: ec.EllipticCurvePublicKey,
    signer: ec.EllipticCurvePrivateKey,
) -> bytes:
    unsigned = verimark_pair.SensorCertificate(0, public_key, b"")
    signature = signer.sign(unsigned.signing_bytes(), ec.ECDSA(hashes.SHA256()))
    return verimark_pair.SensorCertificate(0, public_key, signature).serialize()


class TlsSmokeTests(unittest.TestCase):
    def test_pairing_bundle_loads_and_validates_offline(self) -> None:
        private_key = ec.generate_private_key(ec.SECP256R1())
        host_signer = ec.generate_private_key(ec.SECP256R1())
        sensor_signer = ec.generate_private_key(ec.SECP256R1())
        host = signed_certificate(private_key.public_key(), host_signer)
        sensor = signed_certificate(
            ec.generate_private_key(ec.SECP256R1()).public_key(), sensor_signer
        )
        bundle = (
            private_key.private_numbers().private_value.to_bytes(68, "little")
            + host
            + sensor
        )
        metadata = {
            "firmware": {
                "firmware": "10.1.3235317",
                "product_id": 65,
                "advanced_security": True,
                "key_flag": True,
                "provision_state": 3,
            }
        }
        with tempfile.TemporaryDirectory() as directory:
            pairing_path = Path(directory) / "pairing.bin"
            metadata_path = Path(directory) / "pairing.json"
            pairing_path.write_bytes(bundle)
            metadata_path.write_text(json.dumps(metadata))
            original = verimark_tls_smoke.load_sensor_key
            verimark_tls_smoke.load_sensor_key = (  # type: ignore[assignment]
                lambda _version: sensor_signer.public_key()
            )
            try:
                loaded = verimark_tls_smoke.load_pairing_bundle(
                    pairing_path, metadata_path, require_root_owner=False
                )
            finally:
                verimark_tls_smoke.load_sensor_key = original
            self.assertTrue(
                verimark_pair.public_keys_equal(
                    loaded.private_key.public_key(), private_key.public_key()
                )
            )

    def test_pinned_tudor_client_hello_has_valid_endpoint_zero_shape(self) -> None:
        tudor = verimark_tls_smoke.load_pinned_tudor()
        private_key = ec.generate_private_key(ec.SECP256R1())
        host = tudor.sensor.SensorCertificate(0, private_key.public_key(), b"\x30\0")
        sensor = tudor.sensor.SensorCertificate(
            0, ec.generate_private_key(ec.SECP256R1()).public_key(), b"\x30\0"
        )
        pairing = tudor.sensor.SensorPairingData(private_key, host, sensor)
        shape = verimark_tls_smoke.offline_client_hello_shape(tudor, pairing)
        self.assertEqual(shape["tls_content_type"], 22)
        self.assertEqual(shape["tls_version"], "0303")
        self.assertEqual(shape["logical_length_with_tls_data_prefix"], 76)
        self.assertEqual(shape["wire_length"], 80)
        self.assertEqual(shape["wValue"], 4)
        self.assertEqual(shape["offered_cipher_suite_count"], 2)

    def test_dry_run_never_reads_pairing_or_opens_usb(self) -> None:
        report = verimark_tls_smoke.dry_run_report()
        self.assertTrue(report["dry_run"])
        self.assertFalse(report["usb_opened"])
        self.assertFalse(report["pairing_read"])
        self.assertIn("PAIR", report["forbidden_operations"])

    def test_communication_facade_rejects_every_non_tls_command(self) -> None:
        class FakeTransport:
            calls = 0

            def send_command(self, _command: bytes, _response_size: int) -> bytes:
                self.calls += 1
                return b""

            def remote_tls_status(self) -> bool:
                return False

        transport = FakeTransport()
        communication = verimark_tls_smoke.KensingtonTudorCommunication(transport)  # type: ignore[arg-type]
        for command in (b"\x01", b"\x93" + bytes(400), b"\x80"):
            with self.assertRaises(verimark_pair.PairingError):
                communication.send_command(command, 38, raw=True)
        with self.assertRaises(verimark_pair.PairingError):
            communication.send_command(b"\x44", 256, raw=False)
        self.assertEqual(transport.calls, 0)


if __name__ == "__main__":
    unittest.main()
