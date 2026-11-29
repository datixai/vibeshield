"""Unsafe checkout and payment logic: trusting a client-sent price, and webhook
handlers that never verify the signature. Server-side guidance in references/payments.md.
"""

from __future__ import annotations

import re

from ..core import Finding

# amount / price / unit_amount taken straight from the request body or query.
CLIENT_PRICE = re.compile(
    r"(amount|unit_amount|price|total|subtotal)\s*[:=]\s*(req\.(body|query|params)|request\.(json|form|args)|"
    r"ctx\.request\.body|event\.body)\b", re.I)

SERVER_HINT = re.compile(r"req\.(body|query|params)|request\.(json|form|args)|express|fastify|flask|django|"
                         r"stripe\.checkout|createPaymentIntent|PaymentIntent", re.I)
# Must look like an INCOMING webhook handler, not ordinary checkout code that
# merely mentions checkout.sessions. Require a webhook-specific signal.
WEBHOOK_HINT = re.compile(r"\bwebhook\b|/webhook|stripe-signature|stripe\.webhooks", re.I)
VERIFY_HINT = re.compile(r"constructEvent|verifyHeader|webhooks?\.construct|stripe-signature", re.I)


def client_trusted_price(project) -> list:
    findings = []
    for f, lineno, _line, m in project.grep(CLIENT_PRICE):
        findings.append(Finding(
            check="payment_client_price", severity="HIGH",
            title=f"Charge amount taken from the client ('{m.group(1)}')",
            evidence="The price or amount charged comes straight from the request, so a buyer can change it in the "
                     "browser and pay one cent for anything.",
            fix="Look up the price on the server from your own database or price list using only a product id from "
                "the client. Never trust an amount the client sends.",
            where=f"{f.path}:{lineno}", owasp="A04:2025", cwe="CWE-602", category="Unsafe payments",
            confidence="review"))
    return findings


def unverified_webhook(project) -> list:
    findings = []
    for f in project.files:
        if not WEBHOOK_HINT.search(f.text) or "stripe" not in f.text.lower():
            continue
        if VERIFY_HINT.search(f.text):
            continue
        m = WEBHOOK_HINT.search(f.text)
        findings.append(Finding(
            check="payment_webhook_unverified", severity="HIGH",
            title="Stripe webhook handler without signature verification",
            evidence="This handler reacts to payment events but never verifies the Stripe signature, so anyone can "
                     "POST a fake 'payment succeeded' event and get goods for free.",
            fix="Verify every webhook with stripe.webhooks.constructEvent(rawBody, sig, endpointSecret) before "
                "trusting it. See references/payments.md.",
            where=f"{f.path}:{f.line_of(m.start())}", owasp="A04:2025", cwe="CWE-345",
            category="Unsafe payments", confidence="review"))
    return findings


CHECKS = [client_trusted_price, unverified_webhook]
