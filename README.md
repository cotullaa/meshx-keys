# MeshX Keys

**API Key Management, Rate Limiting, Usage Analytics & Prepaid ₹99 Credit Gateway.**
Inspired by `unkeyed/unkey` (`MIT`). Zero external dependencies.

## Features
- **SHA-256 Hashed Keys:** Raw keys are shown **only once** at creation; only hashes & masked previews are stored.
- **Ultra-Fast Verification (`POST /v1/keys/verify`):** Enforces existence, API namespace, revocation, expiration, sliding-window rate limits, and atomic prepaid credit deduction.
- **Multi-API Namespaces:** Manage keys across multiple products/apps.
- **₹99 / ₹299 / ₹999 UPI Checkout Flow:** Instant key issuance (ready to wire to Razorpay webhook signature verification in production).
- **Live SSE Audit Stream + Interactive Playground + `cURL`/Node.js/Python Middleware Snippets.**

## Quick Start

```powershell
cd C:\Users\rfcmi\.gemini\antigravity\scratch\meshx-keys
node server/index.js
```

Open **http://localhost:4500**.

## Run Automated Tests

```powershell
npm test
```

## License
MIT License.
