import io
import tarfile
import unittest
from unittest.mock import Mock, patch

import harness


class HarnessTest(unittest.TestCase):
    def test_matrix_pins_one_dialect_and_required_signing(self):
        self.assertEqual(len(harness.CASES), 7)
        self.assertEqual(len(set(harness.CASES)), 7)
        for dialect, protection in harness.CASES:
            cfg = harness.config(dialect, protection)
            self.assertIn(f"server min protocol = {dialect}", cfg)
            self.assertIn(f"server max protocol = {dialect}", cfg)
            self.assertIn("server signing = mandatory", cfg)
            self.assertIn("read only = yes", cfg)
            self.assertIn("guest ok = no", cfg)
            self.assertIn(f"server smb encrypt = {'required' if protection == 'encrypt' else 'off'}", cfg)
        self.assertNotIn(("SMB2_10", "encrypt"), harness.CASES)

    def test_explicit_guest_fixture_does_not_change_default_policy(self):
        guest = harness.config("SMB2_10", "sign", guest_fixture=True)
        self.assertIn("server signing = auto", guest)
        self.assertIn("[public-photos]", guest)
        self.assertIn("guest only = yes", guest)
        self.assertIn("valid users = fixture", guest)
        ordinary = harness.config("SMB2_10", "sign")
        self.assertIn("server signing = mandatory", ordinary)
        self.assertNotIn("guest ok = yes", ordinary)
        with self.assertRaises(ValueError):
            harness.config("SMB3_11", "encrypt", guest_fixture=True)

    def test_archive_contains_only_generated_files_and_private_password(self):
        with tarfile.open(fileobj=io.BytesIO(harness.bundle("SMB3_11", "encrypt", b"fake\n"))) as tar:
            self.assertEqual(set(tar.getnames()), {
                "usmb", "usmb/share", "usmb/share/nested", "usmb/password",
                "usmb/smb.conf", "usmb/share/nested/sample.txt",
            })
            self.assertEqual(tar.getmember("usmb/password").mode, 0o600)
            self.assertEqual(tar.extractfile("usmb/password").read(), b"fake\n")
            self.assertEqual(tar.extractfile("usmb/share/nested/sample.txt").read(), harness.PAYLOAD)

    def test_cleanup_checks_label_on_failed_startup(self):
        for label_matches in (False, True):
            with self.subTest(label_matches=label_matches), patch.object(harness, "docker") as docker:
                docker.side_effect = [
                    Mock(stdout=(64 * "a").encode()),
                    Mock(),
                    RuntimeError("mock startup error"),
                    Mock(returncode=0, stdout=(b"f" * 16 if label_matches else b"other")),
                    Mock(),
                ]
                with patch.object(harness.secrets, "token_hex", return_value="f" * 16):
                    with self.assertRaisesRegex(RuntimeError, "mock startup error"):
                        harness.run("SMB3_11", "encrypt", 10445, 5, False)
                self.assertEqual(docker.call_count, 5 if label_matches else 4)
                self.assertIn("127.0.0.1:10445:445/tcp", docker.call_args_list[0].args)
                if label_matches:
                    self.assertEqual(docker.call_args.args, ("rm", "-f", "-v", "usmb-samba-" + "f" * 16))


if __name__ == "__main__":
    unittest.main()
