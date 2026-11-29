"""Unit tests for the VibeShield checks. Standard library unittest, no pytest.

Run: python -m unittest discover -s tests -v
"""

import base64
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "skills" / "vibe-audit" / "scripts"))

from vibeshield.core import Project, decode_jwt_payload, shannon_entropy, looks_like_placeholder, verdict_for  # noqa: E402
from vibeshield.checks import run_all  # noqa: E402
from vibeshield import sarif  # noqa: E402


def scan(files: dict) -> set:
    """Write files to a temp dir, run every check, return the set of check ids raised."""
    with tempfile.TemporaryDirectory() as d:
        for rel, content in files.items():
            p = Path(d) / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding="utf-8")
        return {f.check for f in run_all(Project(d))}


def jwt(role: str) -> str:
    seg = lambda x: base64.urlsafe_b64encode(json.dumps(x).encode()).rstrip(b"=").decode()
    return f"{seg({'alg': 'HS256', 'typ': 'JWT'})}.{seg({'iss': 'demo', 'role': role})}.SYNTHETICsignature0000demo"


class Helpers(unittest.TestCase):
    def test_entropy(self):
        self.assertGreater(shannon_entropy("8f3a9c2b1d7e4f60"), 3.0)
        self.assertLess(shannon_entropy("aaaaaaaa"), 1.0)

    def test_placeholder(self):
        self.assertTrue(looks_like_placeholder("process.env.KEY"))
        self.assertTrue(looks_like_placeholder("your_api_key_here"))
        self.assertFalse(looks_like_placeholder("aVeryLongRandomLookingApiKey1234567890"))

    def test_jwt_decode(self):
        self.assertEqual(decode_jwt_payload(jwt("service_role"))["role"], "service_role")
        self.assertIsNone(decode_jwt_payload("not.a.jwt!"))


class Secrets(unittest.TestCase):
    def test_provider_keys(self):
        self.assertIn("secret_provider", scan({"c.js": "const k='" + "AKIA" + "IOSFODNN7EXAMPLE'"}))
        self.assertIn("secret_provider", scan({"c.js": "key='" + "sk_" + "live_51H8abcdeFGHIJKLMNOPqrstuv'"}))
        self.assertIn("secret_provider", scan({"k.pem": "-----BEGIN RSA PRIVATE KEY-----\nMII...\n"}))

    def test_hardcoded_generic(self):
        self.assertIn("secret_hardcoded", scan({"c.js": "const apiKey = 'aVeryLongRandomLookingApiKey1234567890'"}))

    def test_env_ref_is_clean(self):
        self.assertEqual(scan({"c.js": "const apiKey = process.env.API_KEY"}), set())

    def test_example_value_is_clean(self):
        self.assertEqual(scan({"c.js": "const token = 'your_token_here'"}), set())


class Credentials(unittest.TestCase):
    def test_weak_jwt_secret(self):
        self.assertIn("weak_jwt_secret", scan({"a.js": "const JWT_SECRET = 'supersecretjwt'"}))
        self.assertIn("weak_jwt_secret", scan({"a.js": "jwtSecret: 'secret'"}))

    def test_strong_jwt_from_env_is_clean(self):
        self.assertNotIn("weak_jwt_secret", scan({"a.js": "const JWT_SECRET = process.env.JWT_SECRET"}))

    def test_default_password(self):
        self.assertIn("default_credentials", scan({"a.js": "const ADMIN_PASSWORD = 'admin'"}))


class Supabase(unittest.TestCase):
    def test_service_role_is_critical(self):
        ids = scan({"s.js": f"const k = '{jwt('service_role')}'"})
        self.assertIn("supabase_service_role_exposed", ids)

    def test_anon_key_is_informational(self):
        files = {"s.js": f"createClient('https://abcdefghij.supabase.co', '{jwt('anon')}')"}
        self.assertIn("supabase_anon_key", scan(files))

    def test_rls(self):
        ids = scan({"m.sql": "alter table t disable row level security;\ncreate policy p on t for select using (true);"})
        self.assertIn("supabase_rls_disabled", ids)
        self.assertIn("supabase_rls_permissive", ids)

    def test_rls_never_enabled(self):
        ids = scan({"m.sql": "create table notes (id uuid);\ncreate policy p on notes for select using (auth.uid() = owner);"})
        self.assertIn("supabase_rls_not_enabled", ids)

    def test_rls_enabled_is_clean(self):
        ids = scan({"m.sql": "create table notes (id uuid);\nalter table notes enable row level security;\ncreate policy p on notes for select using (auth.uid() = owner);"})
        self.assertNotIn("supabase_rls_not_enabled", ids)


class Firebase(unittest.TestCase):
    def test_open_firestore_rule(self):
        self.assertIn("firebase_open_rule", scan({"firestore.rules": "match /x {\n allow read, write: if true;\n}"}))

    def test_open_realtime_rule(self):
        self.assertIn("firebase_open_rule", scan({"database.rules.json": json.dumps({"rules": {".read": True}})}))

    def test_closed_rule_is_clean(self):
        files = {"firestore.rules": "match /x { allow read: if request.auth != null; }"}
        self.assertNotIn("firebase_open_rule", scan(files))


class Payments(unittest.TestCase):
    def test_client_price(self):
        self.assertIn("payment_client_price", scan({"c.js": "stripe.create({ unit_amount: req.body.amount })"}))

    def test_unverified_webhook(self):
        files = {"w.js": "import Stripe from 'stripe'\napp.post('/webhook', (req,res)=>{ const e=JSON.parse(req.body); })"}
        self.assertIn("payment_webhook_unverified", scan(files))

    def test_verified_webhook_is_clean(self):
        files = {"w.js": "import Stripe from 'stripe'\napp.post('/webhook', (req,res)=>{ const e=stripe.webhooks.constructEvent(req.body,sig,secret); })"}
        self.assertNotIn("payment_webhook_unverified", scan(files))

    def test_checkout_create_is_not_a_webhook(self):
        # creating a checkout session is not a webhook handler (live-test false positive)
        files = {"pay.js": "export async function pay(req,res){ await stripe.checkout.sessions.create({}) }"}
        self.assertNotIn("payment_webhook_unverified", scan(files))


class Exposure(unittest.TestCase):
    def test_committed_env(self):
        self.assertIn("committed_env", scan({".env": "DATABASE_PASSWORD=Pr0dP4ssw0rd2024xyz"}))

    def test_env_example_is_clean(self):
        self.assertNotIn("committed_env", scan({".env.example": "DATABASE_PASSWORD="}))

    def test_committed_env_names_the_secret_keys(self):
        from vibeshield.checks.exposure import committed_env
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / ".env").write_text("OPENAI_API_KEY=" + "sk-proj-" + "abc123def456ghi789jkl"
                                          + "\nDATABASE_PASSWORD=Pr0dDbP4ss2024xyz\n")
            findings = committed_env(Project(d))
        self.assertTrue(findings)
        text = findings[0].title + findings[0].evidence
        self.assertIn("DATABASE_PASSWORD", text)
        self.assertIn("OPENAI_API_KEY", text)

    def test_cors_wildcard_with_credentials(self):
        files = {"a.js": "res.header('Access-Control-Allow-Origin','*')\nres.header('Access-Control-Allow-Credentials','true')"}
        self.assertIn("cors_wildcard", scan(files))

    def test_debug(self):
        self.assertIn("debug_enabled", scan({"settings.py": "DEBUG = True"}))


class AiAndAuthz(unittest.TestCase):
    def test_model_in_browser(self):
        files = {"src/components/Chat.jsx": "new OpenAI({ apiKey:'" + "sk-" + "abc', dangerouslyAllowBrowser: true })"}
        self.assertIn("ai_key_in_browser", scan(files))

    def test_client_side_authz(self):
        files = {"src/pages/Admin.jsx": "const role = localStorage.getItem('role'); if (role !== 'admin') return null;"}
        self.assertIn("client_side_authz", scan(files))

    def test_server_side_auth_is_clean(self):
        files = {"src/pages/Admin.jsx": "if (me.role !== 'admin') return null;"}
        self.assertNotIn("client_side_authz", scan(files))


class Output(unittest.TestCase):
    def test_sarif_is_valid_json_with_results(self):
        from vibeshield.core import Finding
        f = Finding("secret_provider", "CRITICAL", "t", "e", "fix", "a.js:3", "A07:2025", "CWE-798", "Exposed secrets")
        doc = json.loads(sarif.to_sarif([f], "app"))
        self.assertEqual(doc["version"], "2.1.0")
        self.assertEqual(doc["runs"][0]["results"][0]["level"], "error")
        self.assertEqual(doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"], 3)

    def test_verdict_levels(self):
        from vibeshield.core import Finding
        self.assertEqual(verdict_for([]), "SECURE")
        self.assertEqual(verdict_for([Finding("x", "MEDIUM", "", "", "")]), "HARDENING ADVISED")
        self.assertEqual(verdict_for([Finding("x", "CRITICAL", "", "", "")]), "CRITICAL")

    def test_clean_project_has_no_findings(self):
        self.assertEqual(scan({"app.js": "const k = process.env.API_KEY\nexport const x = 1\n"}), set())


if __name__ == "__main__":
    unittest.main()
