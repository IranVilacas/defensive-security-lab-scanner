import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from lab_scanner.checklist import checklist, checklist_markdown
from lab_scanner.log_analysis import analyze_logs, parse_log
from lab_scanner.scanner import BlockedTargetError, scan_url


def line(ip, path, status, ua="Mozilla/5.0"):
    return (f'{ip} - - [15/Dec/2026:10:00:00 -0300] "GET {path} HTTP/1.1" '
            f'{status} 123 "-" "{ua}"')


class LogAnalysisTest(unittest.TestCase):
    def test_detects_bursts_and_scanner(self):
        text = "\n".join(
            [line("203.0.113.9", "/login", 401)] * 12
            + [line("203.0.113.9", f"/missing-{i}", 404) for i in range(25)]
            + [line("198.51.100.7", "/.env", 404, ua="sqlmap/1.7")]
            + [line("192.0.2.1", "/", 200)]
        )
        entries = parse_log(text)
        self.assertEqual(len(entries), 39)
        found = {f.id for f in analyze_logs(entries)}
        self.assertTrue({"log-auth-failure-burst", "log-404-burst",
                         "log-scanner-ua", "log-sensitive-path"} <= found)

    def test_quiet_log_is_clean(self):
        entries = parse_log("\n".join([line("192.0.2.1", "/", 200)] * 5))
        self.assertEqual(analyze_logs(entries), [])


class ChecklistTest(unittest.TestCase):
    def test_all_ten_categories_with_manual_guidance(self):
        items = checklist()
        self.assertEqual(len(items), 10)
        self.assertTrue(all(i["manual_pt"] and i["manual_en"] for i in items))
        self.assertIn("A05:2021", checklist_markdown("pt"))
        self.assertIn("A10:2021", checklist_markdown("en"))


class _Handler(BaseHTTPRequestHandler):
    requests = 0

    def do_GET(self):
        type(self).requests += 1
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Server", "lab/1.0")
        self.end_headers()
        self.wfile.write(b"<h1>lab</h1>")

    def log_message(self, *args):
        pass


class ScannerTest(unittest.TestCase):
    def test_scan_localhost_server_single_request(self):
        server = HTTPServer(("127.0.0.1", 0), _Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            _Handler.requests = 0
            result = scan_url(f"http://127.0.0.1:{server.server_port}/")
        finally:
            server.shutdown()
            server.server_close()
        self.assertEqual(result.status, 200)
        self.assertEqual(_Handler.requests, 1)  # exactly one plain GET
        self.assertIn("hdr-csp-missing", {f.id for f in result.findings})
        self.assertLess(result.score, 100)

    def test_public_target_blocked_before_any_request(self):
        with self.assertRaises(BlockedTargetError):
            scan_url("https://example.com/")


if __name__ == "__main__":
    unittest.main()
