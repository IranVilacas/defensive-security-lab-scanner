import unittest

from lab_scanner.config_check import analyze_config
from lab_scanner.headers import analyze_headers

GOOD = {
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'self'",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=()",
    "Set-Cookie": "session=abc; HttpOnly; Secure; SameSite=Lax",
}


def ids(findings):
    return {f.id for f in findings}


class HeadersTest(unittest.TestCase):
    def test_hardened_headers_have_no_findings(self):
        self.assertEqual(analyze_headers(GOOD, is_https=True), [])

    def test_missing_headers_flagged(self):
        found = ids(analyze_headers({}, is_https=True))
        self.assertTrue({"hdr-csp-missing", "hdr-hsts-missing", "hdr-nosniff",
                         "hdr-frame", "hdr-referrer"} <= found)

    def test_cors_wildcard_with_credentials_is_high(self):
        findings = analyze_headers({
            **GOOD,
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Credentials": "true",
        }, is_https=True)
        self.assertIn("hdr-cors-wildcard-credentials", ids(findings))
        self.assertEqual(
            next(f for f in findings if f.id == "hdr-cors-wildcard-credentials").severity,
            "high")

    def test_cookie_flags_and_version_disclosure(self):
        findings = analyze_headers(
            [("Set-Cookie", "session=abc; Path=/"), ("Server", "nginx/1.24.0")],
            is_https=True)
        self.assertIn("hdr-cookie-flags", ids(findings))
        self.assertIn("hdr-disclosure-server", ids(findings))


class ConfigTest(unittest.TestCase):
    def test_risky_config_flagged_without_leaking_secret(self):
        findings = analyze_config({
            "debug": True,
            "secret_key": "changeme",
            "cors_origins": ["*"],
            "allowed_hosts": ["*"],
            "verify_tls": False,
            "auth": {"password_min_length": 6},
        })
        found = ids(findings)
        self.assertTrue({"cfg-debug", "cfg-weak-secret", "cfg-cors-wildcard",
                         "cfg-allowed-hosts", "cfg-tls-verify-off",
                         "cfg-password-length"} <= found)
        self.assertNotIn("changeme", str([f.to_dict() for f in findings]))

    def test_safe_config_clean(self):
        self.assertEqual(analyze_config({
            "debug": False,
            "secret_key": "x" * 48,
            "cors_origins": ["http://localhost:3000"],
            "allowed_hosts": ["localhost"],
            "verify_tls": True,
            "password_min_length": 14,
        }), [])


if __name__ == "__main__":
    unittest.main()
