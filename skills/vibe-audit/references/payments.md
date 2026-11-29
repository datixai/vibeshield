# Payments: never trust the client

Two payment mistakes show up again and again in vibe-coded shops, and both let someone pay less than they should or get goods for free.

## 1. The price comes from the browser

If the amount charged is taken from the request, a buyer opens dev tools and changes it.

Wrong:
```js
const session = await stripe.checkout.sessions.create({
  line_items: [{ price_data: { currency: 'usd', unit_amount: req.body.amount }, quantity: 1 }],
});
```

Right: the client sends only a product or plan id; the server decides the price.
```js
const PRICES = { basic: 500, pro: 2000 };            // cents, server-side source of truth
const amount = PRICES[req.body.plan];
if (amount == null) return res.status(400).json({ error: 'unknown plan' });
const session = await stripe.checkout.sessions.create({
  line_items: [{ price_data: { currency: 'usd', unit_amount: amount }, quantity: 1 }],
});
```
Better still, use Stripe Price IDs created in the dashboard and pass only the price id you look up server-side.

## 2. The webhook is not verified

A payment webhook that trusts the request body lets anyone POST a fake "payment succeeded" and trigger fulfilment.

Wrong:
```js
app.post('/webhook', (req, res) => {
  const event = JSON.parse(req.body);              // forgeable
  if (event.type === 'checkout.session.completed') fulfil(event);
  res.sendStatus(200);
});
```

Right: verify the Stripe signature against the raw body with your endpoint secret.
```js
app.post('/webhook', express.raw({ type: 'application/json' }), (req, res) => {
  let event;
  try {
    event = stripe.webhooks.constructEvent(
      req.body,                                    // the raw body, not parsed JSON
      req.headers['stripe-signature'],
      process.env.STRIPE_WEBHOOK_SECRET,
    );
  } catch (err) {
    return res.status(400).send(`invalid signature`);
  }
  if (event.type === 'checkout.session.completed') fulfil(event.data.object);
  res.json({ received: true });
});
```

Two more: keep the Stripe secret key (`sk_live_...`) on the server only, never in client code, and treat fulfilment as idempotent so a retried webhook does not ship twice.
