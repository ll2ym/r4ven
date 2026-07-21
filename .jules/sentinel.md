## 2024-06-25 - Information Disclosure in Webhook Endpoint
**Vulnerability:** The `/dwebhook.js` endpoint served the Discord webhook URL in plain text to any client making a GET request, leading to information disclosure.
**Learning:** Hardcoding or exposing sensitive URLs like webhooks in client-accessible endpoints allows attackers to extract and potentially abuse them (e.g., spamming the webhook).
**Prevention:** Avoid serving sensitive backend configuration data directly to the frontend unless absolutely necessary and properly authenticated. Webhook URLs should only be used server-side.
