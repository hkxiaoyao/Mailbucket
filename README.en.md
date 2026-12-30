# Mailbucket personal edition

[hkxiaoyao/Mailbucket](https://github.com/hkxiaoyao/Mailbucket) runs a single-writer inbox console and API. Read the [migration guide](docs/migration.md) before upgrading. The image publishing target is ghcr.io/hkxiaoyao/mailbucket.

For a fresh installation review deploy/install.sh, then run `sudo bash deploy/install.sh all` on the intended host. Keep ingress closed until tested. The installer generates data/mailbucket.env, preserves existing credentials and refuses dirty or unrelated checkouts. Set domains and enabled in data/domains.json, leave sending empty and set MAILGO_MAIL_HOST in Compose's .env before recreating the service.

Both bundled and standalone Inbucket must use this 3.1.1 image, INBUCKET_MAILBOXNAMING=full, file storage on a fresh /storage volume and TCP 25:2500.

```text
inbucket/inbucket@sha256:4a4c4cf553967e1863e4f48c828774786ac9ee73c53b3a3ecef10f66e5a2cdfb
```

For an external backend use `sudo bash deploy/install.sh mailbucket --inbucket-url http://inbucket.internal:9000` and retain INBUCKET_URL for Compose. The container must reach that private address. Test two controlled domains like sam@example.com and sam@example.net with distinct SMTP markers. Read each source, delete A and verify B survives before routing traffic. Quarantine the old mixed volume. SMTP catch-all may still accept unregistered addresses. Monitor disk usage and retention (24 hours in Compose).

Expose only TCP 25 and 443 on IPv4 and IPv6. Proxy HTTPS 443 to 127.0.0.1:8090 only, preserving Host and overwriting forwarding headers. Never publish the native UI, API, WebSocket or submission ports. Set MAILGO_TRUSTED_PROXIES only to trusted immediate proxy CIDRs. See [Nginx example](README.md). Configure MX and wildcard MX, create a TXT challenge in the domain console, publish it at _mailbucket under your domain and verify within 24 hours. Keep TXT in place for rechecks and refresh MX status.

Use same-origin POST /auth for an eight-hour Secure HttpOnly Strict session, GET /auth for the CSRF token, X-CSRF-Token for mutations and POST /logout to revoke. Script clients use X-API-Key or Bearer. Child keys are shown once and scoped by domain. Temporary tokens default to read for one hour. Refresh rotates without extending expiry. See [OpenAPI](baseline/openapi.yaml).

Per-minute defaults are MAILGO_RATE_LOGIN=5, MAILGO_RATE_CREATE=20, MAILGO_RATE_READ=120 and MAILGO_RATE_SEND=5. Login is limited by IP, the others by IP and principal. MAILGO_ADDRESS_QUOTA=2000 counts active addresses. Only account deletion frees a slot. MAILGO_SEND_ENABLED defaults to false. Sending also requires a verified, healthy sending domain. Webhooks are at least once. Verify signatures and deduplicate by deliveryId, including across restarts.

Stop writes before preflight, migrate, backup or restore. Keep encrypted copies of the old state, secrets and volumes separately. Reissue temporary tokens, sign in again, verify DNS, reconcile watches and repeat the two-domain check. A rollback requires the matching old binary and volume plus credential rotation.
