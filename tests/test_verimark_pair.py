from __future__ import annotations

import stat
import struct
import sys
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec


ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import verimark_pair


def certificate_for(
    public_key: ec.EllipticCurvePublicKey,
    signer: ec.EllipticCurvePrivateKey,
) -> bytes:
    unsigned = verimark_pair.SensorCertificate(0, public_key, b"")
    signature = signer.sign(unsigned.signing_bytes(), ec.ECDSA(hashes.SHA256()))
    return verimark_pair.SensorCertificate(0, public_key, signature).serialize()


def version_response() -> bytes:
    return struct.pack(
        "<2xxxxxIBBxbxxxx6sbbxxxxxxxxxxxB",
        3235317,
        10,
        1,
        ord("A"),
        b"sensor",
        0x0B,
        -95,
        3,
    )


class FakeTransport:
    def __init__(
        self,
        host_signer: ec.EllipticCurvePrivateKey,
        sensor_signer: ec.EllipticCurvePrivateKey,
    ) -> None:
        self.host_signer = host_signer
        self.sensor_signer = sensor_signer
        self.status_values = [True, False, False]
        self.transfer_count = 0
        self.pair_attempts = 0
        self.commands: list[bytes] = []

    def remote_tls_status(self) -> bool:
        self.transfer_count += 1
        return self.status_values.pop(0)

    def send_command(self, command: bytes, response_size: int) -> bytes:
        self.transfer_count += 2
        self.commands.append(command)
        if command == bytes([verimark_pair.GET_VERSION]):
            if len(self.commands) == 1:
                return bytes([21, 3, 3, 0, 2, 2, 40])
            return version_response()
        if command[0] != verimark_pair.PAIR:
            raise AssertionError("unexpected command")
        self.pair_attempts += 1
        request = verimark_pair.SensorCertificate.parse(command[1:])
        host = certificate_for(request.public_key, self.host_signer)
        sensor_private = ec.generate_private_key(ec.SECP256R1())
        sensor = certificate_for(sensor_private.public_key(), self.sensor_signer)
        return b"\0\0" + host + sensor


class PairingTests(unittest.TestCase):
    def test_pair_frame_has_capture_confirmed_padding(self) -> None:
        value, wire = verimark_pair.pad_command(
            bytes([verimark_pair.PAIR]) + bytes(verimark_pair.CERTIFICATE_SIZE)
        )
        self.assertEqual(value, 1)
        self.assertEqual(len(wire), 408)
        self.assertEqual(wire[-7:], bytes(7))

    def test_version_parser_redacts_sensor_id(self) -> None:
        version = verimark_pair.parse_version(version_response())
        self.assertEqual((version.fw_major, version.fw_minor), (10, 1))
        self.assertTrue(version.advanced_security)
        self.assertTrue(version.key_flag)
        self.assertEqual(version.provision_state, 3)
        self.assertNotIn("sensor_id", version.redacted())

    def test_certificate_round_trip_and_signature(self) -> None:
        signer = ec.generate_private_key(ec.SECP256R1())
        subject = ec.generate_private_key(ec.SECP256R1())
        raw = certificate_for(subject.public_key(), signer)
        parsed = verimark_pair.SensorCertificate.parse(raw)
        self.assertTrue(
            verimark_pair.public_keys_equal(parsed.public_key, subject.public_key())
        )
        verimark_pair.verify_sensor_certificate(parsed, signer.public_key())

    def test_certificate_tampering_is_rejected(self) -> None:
        signer = ec.generate_private_key(ec.SECP256R1())
        subject = ec.generate_private_key(ec.SECP256R1())
        raw = bytearray(certificate_for(subject.public_key(), signer))
        raw[144] ^= 1
        parsed = verimark_pair.SensorCertificate.parse(bytes(raw))
        with self.assertRaises(verimark_pair.PairingError):
            verimark_pair.verify_sensor_certificate(parsed, signer.public_key())

    def test_pinned_project_keys_load_for_captured_firmware(self) -> None:
        version = verimark_pair.parse_version(version_response())
        self.assertIsInstance(verimark_pair.load_hs_key(), ec.EllipticCurvePrivateKey)
        self.assertIsInstance(
            verimark_pair.load_sensor_key(version), ec.EllipticCurvePublicKey
        )

    def test_pair_once_clears_stale_session_and_stores_private_bundle(self) -> None:
        hs_key = ec.generate_private_key(ec.SECP256R1())
        host_signer = ec.generate_private_key(ec.SECP256R1())
        sensor_signer = ec.generate_private_key(ec.SECP256R1())
        transport = FakeTransport(host_signer, sensor_signer)
        with tempfile.TemporaryDirectory() as directory:
            store = verimark_pair.SecurePairingStore(
                Path(directory) / "pairing", require_root=False
            )
            result = verimark_pair.pair_once(
                transport,
                store,
                hs_key=hs_key,
                sensor_key_loader=lambda _version: sensor_signer.public_key(),
            )
            self.assertTrue(result["success"])
            self.assertTrue(result["stale_session_cleared"])
            self.assertEqual(result["pair_attempts"], 1)
            self.assertEqual(store.pairing_path.stat().st_size, 868)
            self.assertEqual(stat.S_IMODE(store.pairing_path.stat().st_mode), 0o600)
            self.assertFalse(store.pending_path.exists())
            self.assertNotIn(store.pairing_path.read_bytes().hex(), str(result))

            with self.assertRaises(verimark_pair.PairingError):
                store.prepare()

    def test_pair_once_retains_pending_key_if_response_is_invalid(self) -> None:
        hs_key = ec.generate_private_key(ec.SECP256R1())
        host_signer = ec.generate_private_key(ec.SECP256R1())
        sensor_signer = ec.generate_private_key(ec.SECP256R1())
        transport = FakeTransport(host_signer, sensor_signer)

        original = transport.send_command

        def truncated(command: bytes, response_size: int) -> bytes:
            response = original(command, response_size)
            return response[:-1] if command[0] == verimark_pair.PAIR else response

        transport.send_command = truncated  # type: ignore[method-assign]
        with tempfile.TemporaryDirectory() as directory:
            store = verimark_pair.SecurePairingStore(
                Path(directory) / "pairing", require_root=False
            )
            with self.assertRaises(verimark_pair.PairingError):
                verimark_pair.pair_once(
                    transport,
                    store,
                    hs_key=hs_key,
                    sensor_key_loader=lambda _version: sensor_signer.public_key(),
                )
            self.assertTrue(store.pending_path.exists())
            self.assertEqual(stat.S_IMODE(store.pending_path.stat().st_mode), 0o600)
            self.assertFalse(store.pairing_path.exists())

    def test_capture_gate_stops_before_pair_and_retains_pending_key(self) -> None:
        hs_key = ec.generate_private_key(ec.SECP256R1())
        host_signer = ec.generate_private_key(ec.SECP256R1())
        sensor_signer = ec.generate_private_key(ec.SECP256R1())
        transport = FakeTransport(host_signer, sensor_signer)

        def stopped_capture() -> None:
            raise verimark_pair.PairingError("capture stopped")

        with tempfile.TemporaryDirectory() as directory:
            store = verimark_pair.SecurePairingStore(
                Path(directory) / "pairing", require_root=False
            )
            with self.assertRaises(verimark_pair.PairingError):
                verimark_pair.pair_once(
                    transport,
                    store,
                    hs_key=hs_key,
                    sensor_key_loader=lambda _version: sensor_signer.public_key(),
                    before_pair=stopped_capture,
                )
            self.assertEqual(transport.pair_attempts, 0)
            self.assertTrue(store.pending_path.exists())


if __name__ == "__main__":
    unittest.main()
