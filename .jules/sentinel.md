## 2024-07-19 - Fix unvalidated webhook payload forwarding
**Vulnerability:** The `/location_update` endpoint blindly forwarded user-provided JSON payloads to Discord webhooks without validation.
**Learning:** This could allow malicious actors to send abusive payloads to Discord via our server, potentially leading to webhook deletion or abuse of the Discord API.
**Prevention:** Always validate and sanitize external inputs before forwarding them to third-party services.
