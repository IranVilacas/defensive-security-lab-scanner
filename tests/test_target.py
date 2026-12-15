import unittest

from lab_scanner.target import validate_target


class TargetAllowListTest(unittest.TestCase):
    def test_loopback_allowed(self):
        for url in ("http://127.0.0.1:8000/", "http://localhost:3000",
                    "http://app.localhost:8080/", "http://[::1]:9000/"):
            self.assertTrue(validate_target(url).allowed, url)

    def test_public_targets_refused(self):
        for url in ("https://example.com/", "http://8.8.8.8/",
                    "https://sub.example.org/login"):
            self.assertFalse(validate_target(url).allowed, url)

    def test_metadata_and_link_local_refused_even_as_lab(self):
        check = validate_target(
            "http://169.254.169.254/latest/meta-data/",
            allow_private_lab=True, confirm_own_lab=True)
        self.assertFalse(check.allowed)

    def test_private_requires_both_flags(self):
        self.assertFalse(validate_target("http://192.168.1.10:8000/").allowed)
        self.assertFalse(validate_target(
            "http://192.168.1.10:8000/", allow_private_lab=True).allowed)
        self.assertTrue(validate_target(
            "http://192.168.1.10:8000/",
            allow_private_lab=True, confirm_own_lab=True).allowed)

    def test_lab_hostname_must_resolve_to_private(self):
        ok = validate_target(
            "http://nas.local:8000/", allow_private_lab=True,
            confirm_own_lab=True, resolver=lambda host: ("192.168.1.20",))
        self.assertTrue(ok.allowed)
        evil = validate_target(
            "http://nas.local:8000/", allow_private_lab=True,
            confirm_own_lab=True, resolver=lambda host: ("93.184.216.34",))
        self.assertFalse(evil.allowed)

    def test_credentials_and_schemes_refused(self):
        self.assertFalse(validate_target("http://user:pass@127.0.0.1/").allowed)
        self.assertFalse(validate_target("file:///etc/passwd").allowed)
        self.assertFalse(validate_target("ftp://127.0.0.1/").allowed)


if __name__ == "__main__":
    unittest.main()
