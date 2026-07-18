## 2026-07-18 - Missing Webhook Payload Validation
**Vulnerability:** The `/location_update` endpoint lacked payload validation, directly passing incoming JSON from potentially untrusted sources to a Discord webhook. This allows for injection of massive payloads or unexpected fields to disrupt service or exploit the webhook receiver.
**Learning:** Even internal or proxy endpoints must validate incoming payload structures if they bridge untrusted user input to external services (like Discord webhooks). A utility `validate_webhook_payload` was already available but unused.
**Prevention:** Always enforce schema or structure validation on incoming requests, particularly those interacting with external integrations, using existing validation utilities.
