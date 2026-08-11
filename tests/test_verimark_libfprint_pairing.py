from __future__ import annotations

import stat
import sys
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from gi.repository import GLib


ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import verimark_libfprint_pairing
import verimark_pair


def certificate_for(
    public_key: ec.EllipticCurvePublicKey,
    signer: ec.EllipticCurvePrivateKey,
) -> bytes:
    unsigned = verimark_pair.SensorCertificate(0, public_key, b"")
    signature = signer.sign(unsigned.signing_bytes(), ec.ECDSA(hashes.SHA256()))
    return verimark_pair.SensorCertificate(0, public_key, signature).serialize()


def pairing_bundle() -> tuple[bytes, ec.EllipticCurvePrivateKey]:
    private_key = ec.generate_private_key(ec.SECP256R1())
    signer = ec.generate_private_key(ec.SECP256R1())
    sensor = ec.generate_private_key(ec.SECP256R1())
    scalar = private_key.private_numbers().private_value.to_bytes(68, "little")
    return (
        scalar
        + certificate_for(private_key.public_key(), signer)
        + certificate_for(sensor.public_key(), signer),
        private_key,
    )


class LibfprintPairingTests(unittest.TestCase):
    def test_serialized_variant_round_trip(self) -> None:
        bundle, expected_key = pairing_bundle()
        serialized = verimark_libfprint_pairing.serialize_pairing_bundle(bundle)
        stored = GLib.Variant.new_from_bytes(
            GLib.VariantType.new("(issv)"), GLib.Bytes.new(serialized), False
        )
        version, driver, device_id, driver_data = stored.unpack()
        host, sensor, private_pem = driver_data
        self.assertEqual(version, 1)
        self.assertEqual(driver, "synatlsmoc")
        self.assertEqual(device_id, "0")
        self.assertEqual(bytes(host), bundle[68:468])
        self.assertEqual(bytes(sensor), bundle[468:])
        restored_key = serialization.load_pem_private_key(
            private_pem.encode("ascii"), password=None
        )
        self.assertEqual(
            restored_key.private_numbers().private_value,
            expected_key.private_numbers().private_value,
        )

    def test_mismatched_host_certificate_is_rejected(self) -> None:
        bundle, _ = pairing_bundle()
        wrong_key = ec.generate_private_key(ec.SECP256R1())
        signer = ec.generate_private_key(ec.SECP256R1())
        tampered = bundle[:68] + certificate_for(wrong_key.public_key(), signer) + bundle[468:]
        with self.assertRaises(verimark_libfprint_pairing.LibfprintPairingError):
            verimark_libfprint_pairing.serialize_pairing_bundle(tampered)

    def test_secure_conversion_refuses_overwrite(self) -> None:
        bundle, _ = pairing_bundle()
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "pairing.bin"
            output = Path(directory) / "persistent.bin"
            source.write_bytes(bundle)
            source.chmod(0o600)
            report = verimark_libfprint_pairing.secure_convert(
                source, output, require_root=False
            )
            self.assertTrue(report["success"])
            self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o600)
            with self.assertRaises(
                verimark_libfprint_pairing.LibfprintPairingError
            ):
                verimark_libfprint_pairing.secure_convert(
                    source, output, require_root=False
                )


if __name__ == "__main__":
    unittest.main()
