## 2024-05-27 - Information Disclosure via Static Webhook File
**Vulnerability:** The `/dwebhook.js` endpoint explicitly served the file containing the Discord webhook URL, causing critical information disclosure.
**Learning:** Directly serving files containing credentials or secrets via an API endpoint completely bypasses any intended proxy architecture.
**Prevention:** Hardcoded secrets and their containing files must be treated as server-side only configurations. Endpoint handlers should either return a 403 Forbidden or simply not exist if they aren't intended for client consumption.
