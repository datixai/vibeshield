"""Unit tests for the live probe: the authorization gate, the SSRF guard, and each
live check against a local server. Standard library unittest.

All network activity is to 127.0.0.1 servers started in-process. Nothing external
is contacted.

Run: python -m unittest discover -s tests -v
"""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "skills" / "vibe-audit" / "scripts"))
sys.path.insert(0, str(ROOT / "benchmark" / "live"))

import server  # noqa: E402
from vibeshield.live.client import BlockedTarget, Client, validate_target, is_local_host  # noqa: E402
from vibeshield.live import checks as live  # noqa: E402


class Gate(unittest.TestCase):
    def test_nothing_without_authorization(self):
        with self.assertRaises(BlockedTarget):
            validate_target("https://example.com", authorized=False)

    def test_scheme_must_be_http(self):
        with self.assertRaises(BlockedTarget):
            validate_target("ftp://example.com", authorized=True)
        with self.assertRaises(BlockedTarget):
            validate_target("file:///etc/passwd", authorized=True)

    def test_localhost_allowed(self):
        self.assertTrue(is_local_host("localhost"))
        self.assertTrue(is_local_host("127.0.0.1"))
        self.assertTrue(is_local_host("app.localhost"))
        self.assertTrue(is_local_host("staging.test"))
        self.assertFalse(is_local_host("example.com"))
        self.assertEqual(validate_target("http://localhost:3000", authorized=True), "http://localhost:3000")


class SsrfGuard(unittest.TestCase):
    def test_refuses_metadata_and_private(self):
        for bad in ("http://169.254.169.254", "http://10.0.0.5", "http://192.168.1.1", "http://172.16.0.1"):
            with self.assertRaises(BlockedTarget, msg=bad):
                validate_target(bad, authorized=True)

    def test_allows_public(self):
        self.assertTrue(validate_target("https://example.com", authorized=True).startswith("https://"))

    def test_client_refuses_other_host(self):
        c = Client("http://localhost:9", authorized=True)
        with self.assertRaises(BlockedTarget):
            c.get("http://evil.example.com/x")

    def test_only_get_head(self):
        c = Client("http://localhost:9", authorized=True)
        with self.assertRaises(BlockedTarget):
            c._request("POST", "/")

    def test_request_budget(self):
        c = Client("http://localhost:9", authorized=True, max_requests=0)
        from vibeshield.live.client import BudgetExhausted
        with self.assertRaises(BudgetExhausted):
            c.get("/")


class LiveChecksVulnerable(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.httpd, cls.base = server.start(vulnerable=True)

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()

    def ids(self):
        c = lambda u=None: Client(u or self.base, authorized=True)
        found = set()
        for fn in (lambda: live.security_headers_live(c()),
                   lambda: live.exposed_files_live(c()),
                   lambda: live.open_endpoints_live(c(), ["/api/users"]),
                   lambda: live.supabase_live(self.base, "anon-demo-key", c)):
            found |= {f.check for f in fn()}
        return found

    def test_all_fire(self):
        ids = self.ids()
        for expected in ("supabase_live", "exposed_file_live", "security_headers_live", "cors_live", "open_endpoint_live"):
            self.assertIn(expected, ids)

    def test_supabase_names_the_table(self):
        c = lambda u=None: Client(u or self.base, authorized=True)
        findings = live.supabase_live(self.base, "anon-demo-key", c)
        self.assertTrue(findings)
        self.assertEqual(findings[0].severity, "CRITICAL")
        self.assertIn("readable with only the public anon key", findings[0].title)


class LiveChecksHardened(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.httpd, cls.base = server.start(vulnerable=False)

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()

    def test_no_actionable_findings(self):
        c = lambda u=None: Client(u or self.base, authorized=True)
        findings = (live.security_headers_live(c()) + live.exposed_files_live(c())
                    + live.open_endpoints_live(c(), ["/api/users"])
                    + live.supabase_live(self.base, "anon-demo-key", c))
        actionable = [f for f in findings if f.severity != "INFO"]
        self.assertEqual(actionable, [], [f.check for f in actionable])


class Cli(unittest.TestCase):
    def setUp(self):
        import probe
        self.probe = probe

    def test_no_flag_refuses_with_code_4(self):
        self.assertEqual(self.probe.main(["--target", "https://example.com"]), 4)

    def test_no_target_is_usage_error(self):
        self.assertEqual(self.probe.main(["--i-am-authorized"]), 4)

    def test_blocked_target_returns_4_not_a_verdict(self):
        # a refused target must not read as a near-clean verdict (exit 1)
        self.assertEqual(self.probe.main(["--target", "http://10.0.0.5", "--i-am-authorized"]), 4)


if __name__ == "__main__":
    unittest.main()
