🚨 Severity: HIGH
💡 Vulnerability: The `/location_update` and `/image` endpoints in `port_forward.py` were missing rate limiting and sufficient payload validation. The `/location_update` endpoint accepted arbitrary JSON payloads and forwarded them to a Discord webhook, while `/image` only checked file extensions, not the actual file content.
🎯 Impact: Attackers could abuse these endpoints to perform Denial of Service against the webhook target, send malicious payloads, and bypass file upload restrictions by spoofing extensions.
🔧 Fix: Imported and used security utilities from `security.py`: `is_rate_limited` for rate limiting, `validate_webhook_payload` for location data structure checking, and `validate_file_content` for proper image byte validation on the uploaded files.
✅ Verification: Tested against large invalid payloads and high request rates locally. `test_port_forward.py` successfully returns 429 for rate limit hits and 400 for payload structure failures.
