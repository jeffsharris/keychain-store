import subprocess
import unittest
from unittest.mock import patch

from keychain_store import macos_biometric_keychain as ks


class KeychainStoreTest(unittest.TestCase):
    def test_get_secret_not_found_returns_none(self) -> None:
        with patch.object(
            ks,
            "_run_helper",
            return_value=subprocess.CompletedProcess(args=[], returncode=3, stdout="", stderr=""),
        ):
            value = ks.get_secret(service="svc", account="acct", reason="reason")
        self.assertIsNone(value)

    def test_get_many_parses_json(self) -> None:
        with patch.object(
            ks,
            "_run_helper",
            return_value=subprocess.CompletedProcess(
                args=[], returncode=0, stdout='{"a":"1","b":"2"}', stderr=""
            ),
        ):
            payload = ks.get_many_secrets(
                service="svc",
                accounts=["a", "b"],
                reason="reason",
            )
        self.assertEqual(payload, {"a": "1", "b": "2"})

    def test_get_many_with_empty_accounts_short_circuit(self) -> None:
        with patch.object(ks, "_run_helper") as mock_run:
            payload = ks.get_many_secrets(service="svc", accounts=[], reason="reason")
        self.assertEqual(payload, {})
        mock_run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
