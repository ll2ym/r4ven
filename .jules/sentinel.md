## Sentinel Journal

## 2024-05-24 - Information Disclosure in Webhook Serving
**Vulnerability:** The `/dwebhook.js` endpoint served the raw Discord webhook URL in plain text to any client, representing an information disclosure vulnerability.
**Learning:** Returning static configuration files that contain secrets directly to the client exposes critical backend infrastructure credentials.
**Prevention:** Avoid serving files containing secrets directly to clients. Configuration and secret management should happen server-side, and clients should only receive data if authenticated and authorized. The endpoint should be disabled or return a 403 Forbidden.

## 2024-05-24 - Insecure File Upload in Image Endpoint
**Vulnerability:** The `/image` route validated file uploads using only extension checks and file size limits, allowing malicious files with spoofed extensions to be uploaded.
**Learning:** Relying solely on file extensions for upload validation is insufficient, as extensions can be easily manipulated to bypass checks, potentially leading to remote code execution or malware hosting.
**Prevention:** Implement deep content inspection (e.g., verifying magic bytes) using tools like `validate_file_content` to ensure uploaded files genuinely match their claimed formats.
