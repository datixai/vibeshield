"""Builds the two benchmark fixtures used to prove VibeShield works:

  fixtures/vulnerable-app  a tiny app with one of each planted mistake
  fixtures/hardened-app    the same app with every mistake fixed (must scan clean)

Everything here is SYNTHETIC. The keys look real enough to match the detection
patterns but are not valid credentials (the Supabase JWTs carry a fake signature,
the AWS and Stripe keys are the vendors' own documented example values). Nothing
in these fixtures is a real secret. The folder exists only so the scanner has a
known-vulnerable target to be measured against.

Run: python benchmark/make_fixtures.py
"""

from __future__ import annotations

import base64
import json
import shutil
from pathlib import Path

ROOT = Path(__file__).parent / "fixtures"


def supa_jwt(role: str) -> str:
    seg = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()
    head = seg({"alg": "HS256", "typ": "JWT"})
    payload = seg({"iss": "supabase-demo", "role": role, "iat": 1600000000, "exp": 4102444800})
    return f"{head}.{payload}.SYNTHETIC0demo0signature0not0valid0000000000000"


ANON = supa_jwt("anon")
SERVICE = supa_jwt("service_role")

# Secret-shaped but synthetic. Built from fragments so no complete key literal is
# ever committed to this repo (which would trip GitHub push protection and secret
# scanners). The generated fixture files, which do contain the full strings, are
# gitignored and rebuilt on demand.
AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"                       # AWS's own documented example value
STRIPE_KEY = "sk_" + "live_" + "51H8xYz2eZvKYlo2CabcdEFGHIJKLmnop"
OPENAI_KEY = "sk-" + "proj-abc123def456ghi789jkl012mno345"
GENERIC_KEY = "aVeryLongRandomLookingApiKey1234567890XYZ"

# Expected check ids the scanner must raise on the vulnerable app.
EXPECTED = sorted({
    "secret_provider", "secret_hardcoded", "weak_jwt_secret", "default_credentials",
    "supabase_service_role_exposed", "supabase_anon_key", "supabase_rls_disabled",
    "supabase_rls_permissive", "firebase_open_rule", "payment_client_price",
    "payment_webhook_unverified", "committed_env", "cors_wildcard", "debug_enabled",
    "shipped_sourcemaps", "ai_key_in_browser", "client_side_authz",
})

VULN = {
    "README.md": "# Demo shop (deliberately vulnerable)\n\nSynthetic test fixture for VibeShield. Do not deploy.\n",
    # secret_provider (AWS example key, Stripe live example key) + secret_hardcoded
    "server/config.js": (
        "// AI-generated config\n"
        f"export const AWS_ACCESS_KEY_ID = '{AWS_KEY}';\n"
        f"export const STRIPE_SECRET = '{STRIPE_KEY}';\n"
        f"export const apiKey = '{GENERIC_KEY}';\n"
    ),
    # weak_jwt_secret + default_credentials
    "server/auth.js": (
        "export const JWT_SECRET = 'supersecretjwt';\n"
        "export const ADMIN_PASSWORD = 'admin';\n"
        "export function sign(user) { return jwt.sign(user, JWT_SECRET); }\n"
    ),
    # supabase_service_role_exposed (server file with the service_role key as a literal)
    "server/admin.js": (
        "import { createClient } from '@supabase/supabase-js';\n"
        f"const SUPABASE_SERVICE_KEY = '{SERVICE}';\n"
        "export const admin = createClient('https://abcdefghijklmno.supabase.co', SUPABASE_SERVICE_KEY);\n"
    ),
    # supabase_anon_key (anon key literal in the client: public by design, INFO note)
    "src/supabaseClient.js": (
        "import { createClient } from '@supabase/supabase-js';\n"
        f"export const supabase = createClient('https://abcdefghijklmno.supabase.co', '{ANON}');\n"
    ),
    # supabase_rls_disabled + supabase_rls_permissive
    "supabase/migrations/0001_init.sql": (
        "create table profiles (id uuid primary key, user_id uuid, email text);\n"
        "alter table profiles disable row level security;\n"
        "create policy \"read all\" on profiles for select using (true);\n"
    ),
    # firebase_open_rule (Firestore DSL)
    "firestore.rules": (
        "rules_version = '2';\n"
        "service cloud.firestore {\n"
        "  match /databases/{db}/documents {\n"
        "    match /{document=**} {\n"
        "      allow read, write: if true;\n"
        "    }\n"
        "  }\n"
        "}\n"
    ),
    # firebase_open_rule (Realtime Database JSON)
    "database.rules.json": json.dumps({"rules": {".read": True, ".write": True}}, indent=2) + "\n",
    # payment_client_price + payment_webhook_unverified
    "server/checkout.js": (
        "import Stripe from 'stripe';\n"
        "const stripe = new Stripe(process.env.STRIPE_SECRET);\n"
        "export async function createSession(req, res) {\n"
        "  const session = await stripe.checkout.sessions.create({\n"
        "    line_items: [{ price_data: { currency: 'usd', unit_amount: req.body.amount }, quantity: 1 }],\n"
        "  });\n"
        "  res.json(session);\n"
        "}\n"
        "export function webhook(req, res) {\n"
        "  const event = JSON.parse(req.body);  // trusts the body, no signature check\n"
        "  if (event.type === 'checkout.session.completed') fulfil(event);\n"
        "  res.sendStatus(200);\n"
        "}\n"
    ),
    # committed_env (real-looking values, not placeholders)
    ".env": (
        "DATABASE_HOST=db.prod.internal\n"
        "DATABASE_PASSWORD=Pr0dDbP4ssw0rd2024\n"
        "SESSION_SECRET=9f83ac41b27e4d6fa0c15e8b7d243918\n"
    ),
    # cors_wildcard (with credentials)
    "server/app.js": (
        "import express from 'express';\n"
        "const app = express();\n"
        "app.use((req, res, next) => {\n"
        "  res.header('Access-Control-Allow-Origin', '*');\n"
        "  res.header('Access-Control-Allow-Credentials', 'true');\n"
        "  next();\n"
        "});\n"
    ),
    # debug_enabled
    "server/settings.py": "DEBUG = True\nALLOWED_HOSTS = ['*']\n",
    # shipped_sourcemaps
    "dist/app.js": "console.log('built');\n",
    "dist/app.js.map": json.dumps({"version": 3, "sources": ["../src/app.js"], "mappings": "AAAA"}) + "\n",
    # ai_key_in_browser
    "src/components/Chat.jsx": (
        "import OpenAI from 'openai';\n"
        f"const client = new OpenAI({{ apiKey: '{OPENAI_KEY}', dangerouslyAllowBrowser: true }});\n"
        "export default function Chat() { return null; }\n"
    ),
    # client_side_authz
    "src/pages/Admin.jsx": (
        "export default function Admin() {\n"
        "  const role = localStorage.getItem('role');\n"
        "  if (role !== 'admin') return <p>Denied</p>;\n"
        "  return <Dashboard />;\n"
        "}\n"
    ),
}

HARDENED = {
    "README.md": "# Demo shop (hardened)\n\nSynthetic test fixture for VibeShield. The fixed version of the demo.\n",
    "server/config.js": (
        "export const AWS_ACCESS_KEY_ID = process.env.AWS_ACCESS_KEY_ID;\n"
        "export const STRIPE_SECRET = process.env.STRIPE_SECRET;\n"
        "export const apiKey = process.env.API_KEY;\n"
    ),
    "server/auth.js": (
        "export const JWT_SECRET = process.env.JWT_SECRET;\n"
        "if (!JWT_SECRET) throw new Error('JWT_SECRET must be set');\n"
        "export function sign(user) { return jwt.sign(user, JWT_SECRET); }\n"
    ),
    "server/admin.js": (
        "import { createClient } from '@supabase/supabase-js';\n"
        "export const admin = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_SERVICE_KEY);\n"
    ),
    "src/supabaseClient.js": (
        "import { createClient } from '@supabase/supabase-js';\n"
        "export const supabase = createClient(import.meta.env.VITE_SUPABASE_URL, import.meta.env.VITE_SUPABASE_ANON_KEY);\n"
    ),
    "supabase/migrations/0001_init.sql": (
        "create table profiles (id uuid primary key, user_id uuid, email text);\n"
        "alter table profiles enable row level security;\n"
        "create policy \"own rows\" on profiles for select using (auth.uid() = user_id);\n"
    ),
    "firestore.rules": (
        "rules_version = '2';\n"
        "service cloud.firestore {\n"
        "  match /databases/{db}/documents {\n"
        "    match /profiles/{uid} {\n"
        "      allow read, write: if request.auth != null && request.auth.uid == uid;\n"
        "    }\n"
        "  }\n"
        "}\n"
    ),
    "database.rules.json": json.dumps({"rules": {".read": "auth != null", ".write": "auth != null"}}, indent=2) + "\n",
    "server/checkout.js": (
        "import Stripe from 'stripe';\n"
        "const stripe = new Stripe(process.env.STRIPE_SECRET);\n"
        "const PRICES = { basic: 500, pro: 2000 };\n"
        "export async function createSession(req, res) {\n"
        "  const amount = PRICES[req.body.plan];  // price from the server, by plan id\n"
        "  const session = await stripe.checkout.sessions.create({\n"
        "    line_items: [{ price_data: { currency: 'usd', unit_amount: amount }, quantity: 1 }],\n"
        "  });\n"
        "  res.json(session);\n"
        "}\n"
        "export function webhook(req, res) {\n"
        "  const event = stripe.webhooks.constructEvent(req.rawBody, req.headers['stripe-signature'], process.env.WEBHOOK_SECRET);\n"
        "  if (event.type === 'checkout.session.completed') fulfil(event);\n"
        "  res.sendStatus(200);\n"
        "}\n"
    ),
    ".env.example": (
        "DATABASE_HOST=\n"
        "DATABASE_PASSWORD=\n"
        "SESSION_SECRET=\n"
    ),
    ".gitignore": ".env\ndist/\n",
    "server/app.js": (
        "import express from 'express';\n"
        "import cors from 'cors';\n"
        "const app = express();\n"
        "const allowed = ['https://shop.example.com'];\n"
        "app.use(cors({ origin: allowed, credentials: true }));\n"
    ),
    "server/settings.py": "import os\nDEBUG = os.environ.get('DEBUG', '') == '1'\nALLOWED_HOSTS = ['shop.example.com']\n",
    "src/components/Chat.jsx": (
        "export default function Chat() {\n"
        "  // calls our own server route; the model key stays on the server\n"
        "  async function ask(q) { return fetch('/api/chat', { method: 'POST', body: JSON.stringify({ q }) }); }\n"
        "  return null;\n"
        "}\n"
    ),
    "src/pages/Admin.jsx": (
        "export default function Admin({ me }) {\n"
        "  // server returns me.role from the verified session; UI only reflects it\n"
        "  if (!me || me.role !== 'admin') return <p>Denied</p>;\n"
        "  return <Dashboard />;\n"
        "}\n"
    ),
}


def write_app(name: str, files: dict) -> None:
    base = ROOT / name
    if base.exists():
        shutil.rmtree(base)
    for rel, content in files.items():
        p = base / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")


if __name__ == "__main__":
    write_app("vulnerable-app", VULN)
    write_app("hardened-app", HARDENED)
    (ROOT / "expected.json").write_text(json.dumps({"vulnerable_checks": EXPECTED}, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {len(VULN)} vulnerable files and {len(HARDENED)} hardened files; {len(EXPECTED)} expected checks")
