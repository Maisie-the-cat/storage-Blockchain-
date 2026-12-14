"""Tests for Vault transit URL safety (SSRF via key_name path injection).

Runs with the standard library only: no real Vault, and `cryptography` is
stubbed if it is not installed, because these tests only exercise URL
construction and request dispatch in blockchain/encryption.py.
"""

import base64
import importlib.util
import io
import json
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]


def _load_encryption():
    try:
        import cryptography  # noqa: F401
    except ImportError:
        # Minimal stub so the module imports without the dependency.
        for name in (
            "cryptography",
            "cryptography.hazmat",
            "cryptography.hazmat.primitives",
            "cryptography.hazmat.primitives.ciphers",
            "cryptography.hazmat.primitives.ciphers.aead",
        ):
            sys.modules.setdefault(name, types.ModuleType(name))
        aead = sys.modules["cryptography.hazmat.primitives.ciphers.aead"]
        aead.AESGCM = object
    spec = importlib.util.spec_from_file_location(
        "blockchain_encryption", ROOT / "blockchain" / "encryption.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


enc = _load_encryption()


class FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False


class FakeOpener:
    """Captures the request instead of performing HTTP."""

    def __init__(self, response):
        self.response = response
        self.requests = []

    def open(self, req, timeout=None):
        self.requests.append(req)
        return FakeResponse(json.dumps(self.response).encode("utf-8"))


class VaultUrlSafetyTests(unittest.TestCase):
    def setUp(self):
        self._saved = (enc.VAULT_ADDR, enc.VAULT_TOKEN)
        enc.VAULT_ADDR = "http://127.0.0.1:8200"
        enc.VAULT_TOKEN = "test-token"

    def tearDown(self):
        enc.VAULT_ADDR, enc.VAULT_TOKEN = self._saved

    def run_with_fake_vault(self, response, func, *args):
        opener = FakeOpener(response)
        with mock.patch.object(
            enc.urllib.request, "build_opener", return_value=opener
        ):
            result = func(*args)
        return result, opener.requests

    # -- legitimate use must keep working, especially a local Vault -------

    def test_encrypt_local_vault(self):
        result, requests = self.run_with_fake_vault(
            {"data": {"ciphertext": "vault:v1:abc"}},
            enc._vault_transit_encrypt, b"dek-bytes", "blockvault-kek",
        )
        self.assertEqual(result, "vault:v1:abc")
        self.assertEqual(len(requests), 1)
        self.assertEqual(
            requests[0].full_url,
            "http://127.0.0.1:8200/v1/transit/encrypt/blockvault-kek",
        )
        self.assertEqual(requests[0].get_header("X-vault-token"), "test-token")

    def test_decrypt_local_vault(self):
        plaintext = base64.b64encode(b"dek-bytes").decode("ascii")
        result, requests = self.run_with_fake_vault(
            {"data": {"plaintext": plaintext}},
            enc._vault_transit_decrypt, "vault:v1:abc", "blockvault-kek",
        )
        self.assertEqual(result, b"dek-bytes")
        self.assertEqual(
            requests[0].full_url,
            "http://127.0.0.1:8200/v1/transit/decrypt/blockvault-kek",
        )

    def test_legitimate_vault_addresses(self):
        for addr, expected_base in [
            ("http://localhost:8200", "http://localhost:8200"),
            ("http://127.0.0.1:8200/", "http://127.0.0.1:8200"),
            ("https://vault.lan:8200", "https://vault.lan:8200"),
            ("http://192.168.1.50:8200", "http://192.168.1.50:8200"),
            ("http://[::1]:8200", "http://[::1]:8200"),
            ("https://example.org/vault", "https://example.org/vault"),
            ("https://example.org/vault/", "https://example.org/vault"),
        ]:
            with self.subTest(addr=addr):
                enc.VAULT_ADDR = addr
                self.assertEqual(
                    enc._vault_transit_url("encrypt", "my.key_1-2"),
                    f"{expected_base}/v1/transit/encrypt/my.key_1-2",
                )

    def test_unconfigured_vault_returns_none_without_request(self):
        enc.VAULT_ADDR = None
        result, requests = self.run_with_fake_vault(
            {}, enc._vault_transit_decrypt, "vault:v1:abc", "blockvault-kek"
        )
        self.assertIsNone(result)
        self.assertEqual(requests, [])

    # -- key_name injection (decrypt key comes from the blob header) ------

    def test_malicious_key_names_rejected_before_any_request(self):
        bad_keys = [
            "",
            ".",
            "..",
            "../sys/mounts",
            "../../sys/policy/acl/root",
            "key/../../sys/health",
            "key/extra",
            "/absolute/path",
            "%2e%2e%2fsys%2fhealth",
            "..%2fsys",
            "key%2fextra",
            "key?redirect=1",
            "key#fragment",
            "key name",
            "key\tname",
            "key\nname",
            "key\x00name",
            "key\\extra",
            "-leading-dash",
            ".leading-dot",
            "a..b",
            "x" * 129,
            None,
            123,
            ["blockvault-kek"],
        ]
        for key in bad_keys:
            with self.subTest(key=key):
                for func, args in (
                    (enc._vault_transit_encrypt, (b"dek", key)),
                    (enc._vault_transit_decrypt, ("vault:v1:abc", key)),
                ):
                    opener = FakeOpener({})
                    with mock.patch.object(
                        enc.urllib.request, "build_opener", return_value=opener
                    ):
                        with self.assertRaises(enc.EncryptionError):
                            func(*args)
                    self.assertEqual(opener.requests, [])

    def test_operation_is_fixed(self):
        for operation in ("", "delete", "encrypt/../decrypt", "ENCRYPT", None):
            with self.subTest(operation=operation):
                with self.assertRaises(enc.EncryptionError):
                    enc._vault_transit_url(operation, "blockvault-kek")

    # -- VAULT_ADDR smuggling ---------------------------------------------

    def test_malicious_vault_addresses_rejected(self):
        bad_addrs = [
            "",
            "127.0.0.1:8200",                      # no scheme
            "ftp://127.0.0.1:8200",                # wrong scheme
            "file:///etc/passwd",
            "http://user:pass@127.0.0.1:8200",     # embedded credentials
            "http://127.0.0.1:8200?x=1",           # query smuggling
            "http://127.0.0.1:8200#frag",          # fragment smuggling
            "http://127.0.0.1:8200/%2e%2e/sys",    # percent-encoded path
            "http://127.0.0.1:8200/../sys",        # dot-dot segment
            "http://127.0.0.1:8200//sys",          # empty segment
            "http://127.0.0.1:99999",              # invalid port
            "http://127.0.0.1:8200\\@evil.example",  # backslash confusion
            "http://127.0.0.1 :8200",              # whitespace
            "http://",                             # no host
        ]
        for addr in bad_addrs:
            with self.subTest(addr=addr):
                enc.VAULT_ADDR = addr
                with self.assertRaises(enc.EncryptionError):
                    enc._vault_transit_url("decrypt", "blockvault-kek")

    def test_redirects_are_refused(self):
        handler = enc._NoRedirectHandler()
        self.assertIsNone(
            handler.redirect_request(
                None, None, 302, "Found", {}, "http://169.254.169.254/"
            )
        )


if __name__ == "__main__":
    unittest.main()
