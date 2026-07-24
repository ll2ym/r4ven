## 2024-07-24 - Information Disclosure in Webhook Route
**Vulnerability:** The `/dwebhook.js` route returned the discord webhook file which contains sensitive urls, resulting in potential information disclosure.
**Learning:** Returning static files with sensitive secrets exposes internal infrastructure. The frontend expects this route to proxy via backend and return a 403.
**Prevention:** Hardcode routes serving sensitive credentials to return HTTP 403 Forbidden instead of serving the file, or keep secrets completely out of the static/webroot space.

## 2024-07-24 - Insufficient File Upload Validation
**Vulnerability:** The `/image` route in `port_forward.py` only checked file extension and size, not the file contents, allowing potentially malicious files to be uploaded if disguised with a fake image extension.
**Learning:** Extension checks can easily be bypassed by changing the name of an exploit script to `script.jpg`.
**Prevention:** Leverage existing utilities (like `validate_file_content` in `security.py`) to verify magic bytes of files upon upload.
