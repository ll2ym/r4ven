## 2024-06-03 - Fix information disclosure and validation gaps
**Vulnerability:** Discord webhook URL exposed via /dwebhook.js endpoint, missing JSON payload validation in /location_update, and insecure file uploads lacking magic bytes validation in /image.
**Learning:** These vulnerabilities allow unauthenticated users to scrape the Discord webhook URL, potentially leading to webhook spam/abuse, allow malicious JSON payloads to be parsed, and permit uploading malicious files bypassing extension checks.
**Prevention:** Always restrict access to sensitive files using proper HTTP responses (403 Forbidden), actively utilize validation utilities like `validate_webhook_payload` for JSON payloads, and employ `validate_file_content` to verify file magic bytes.
